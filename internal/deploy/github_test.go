package deploy

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/git"
	"github.com/zontaggio/jangada/internal/sshkey"
)

func TestPreviewRef(t *testing.T) {
	for _, tc := range []struct{ head, commit, want string }{
		{"ORG/Repo", "abc", "feature"}, {"org/repo", "", "feature"}, {"fork/repo", "abc", "abc"}, {"fork/repo", "", "abc"}, {"org/repo", "old", "old"},
	} {
		pr := git.Response{Data: map[string]any{"head": map[string]any{"repo": map[string]any{"full_name": tc.head}, "ref": "feature", "sha": "abc"}}}
		if got := previewRef(tc.commit, "org/repo", pr); got != tc.want {
			t.Fatal(tc, got)
		}
	}
}

func TestGithubSync(t *testing.T) {
	for raw, want := range map[string]string{"caddy_0=demo.example.com:80": "http://demo.example.com", "traefik.http.routers.app.rule=Host(`${DOMAIN}`)": "", "traefik.http.routers.app.rule=Host(`a.example.org`)\ntraefik.http.routers.ssl.rule=Host(`a.example.org`)\ntraefik.http.routers.ssl.tls=true": "https://a.example.org"} {
		if got := labelURL(raw); got != want {
			t.Fatal(got, want)
		}
	}
	a, r := setup(t)
	db := a.DB
	Register(a)
	key, _, err := sshkey.Generate(2048)
	if err != nil {
		t.Fatal(err)
	}
	private := db.Create("private_keys", map[string]any{"name": "github-test", "team_id": 0, "private_key": key})
	source := db.Create("github_apps", map[string]any{"name": "test", "team_id": 0, "private_key_id": private.ID(), "is_public": false, "app_id": 1, "installation_id": 2, "api_url": "https://example.org", "html_url": "https://example.org", "deployments": "write"})
	db.Update(r, map[string]any{"source_id": source.ID(), "source_type": app.Class("github_apps"), "git_repository": "org/repo", "fqdn": "https://app.example.org"})
	Queue(a, db, r, Options{Commit: "abc"})
	q := db.One(queues, "")
	g := github{a: a, s: source, r: r, j: app.Job{Context: t.Context(), Args: map[string]any{"id": q.ID()}}, repo: "repos/org/repo"}
	if db.Value("SELECT count(*) FROM jobs WHERE kind='sync_github_deployment'") != int64(1) {
		t.Fatal("missing sync job")
	}
	created := 0
	var states []string
	a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
		if deadline, ok := req.Context().Deadline(); !ok || time.Until(deadline) > 10*time.Second {
			t.Error("missing GitHub deadline")
		}
		if strings.HasSuffix(req.URL.Path, "/access_tokens") {
			return 201, `{"token":"test"}`
		}
		if req.URL.Path == "/repos/org/repo" && req.Method == "GET" {
			return 200, `{"id":4242}`
		}
		var body map[string]any
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		switch req.URL.Path {
		case "/repos/org/repo/deployments":
			created++
			if body["ref"] != "abc" || body["production_environment"] != true {
				t.Error(body)
			}
			return 201, `{"id":17}`
		case "/repos/org/repo/deployments/17/statuses":
			state := body["state"].(string)
			if state == "success" && body["environment_url"] != "https://new.shop.example.com" {
				t.Error(body)
			}
			states = append(states, state)
			if len(states) == 1 {
				return 422, `{"message":"retry"}`
			}
			return 201, "{}"
		default:
			t.Error(req.URL.Path)
			return 404, "{}"
		}
	})

	dep := deployment{ctx: t.Context(), a: a, r: r}
	for _, raw := range []string{"git@example.org:org/repo.git", "ssh://git@example.org:2222/org/repo.git", "org/repo"} {
		db.Update(r, map[string]any{"git_repository": raw, "repository_project_id": 1})
		dep.refreshGitHubRepository()
		if db.Find("applications", r.ID()).Int("repository_project_id") != 4242 {
			t.Fatal("repository ID not refreshed", raw)
		}
	}
	if g.sync() == nil {
		t.Fatal("expected failed status post")
	}
	sync := func() {
		if err := g.sync(); err != nil {
			t.Fatal(err)
		}
	}
	sync()
	sync()
	db.Update(r, map[string]any{"custom_labels": base64.StdEncoding.EncodeToString([]byte("traefik.http.routers.app.rule=Host(`new.shop.example.com`)\ntraefik.http.routers.app.tls=true"))})
	db.Update(db.One("application_settings", "application_id=?", r.ID()), map[string]any{"is_container_label_readonly_enabled": false})
	db.Update(q, map[string]any{"status": "finished"})
	sync()
	g.j.Args["deactivate"] = true
	sync()
	g.j.Args["deactivate"] = false
	sync()
	if created != 1 || strings.Join(states, ",") != "in_progress,in_progress,success,inactive" {
		t.Fatal(created, states)
	}
}

func TestGithubSyncCases(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	Register(a)
	key, _, err := sshkey.Generate(2048)
	if err != nil {
		t.Fatal(err)
	}
	private := db.Create("private_keys", map[string]any{"name": "github-test", "team_id": 0, "private_key": key})
	source := db.Create("github_apps", map[string]any{"name": "test", "team_id": 0, "private_key_id": private.ID(), "is_public": false, "app_id": 1, "installation_id": 2, "api_url": "https://example.org", "html_url": "https://example.org", "deployments": "write"})
	db.Update(r, map[string]any{"source_id": source.ID(), "source_type": app.Class("github_apps"), "git_repository": "org/repo", "fqdn": "https://app.example.org"})
	db.Create("application_previews", map[string]any{"application_id": r.ID(), "pull_request_id": 7, "pull_request_html_url": "https://example.org/7", "fqdn": "https://preview.example.org"})
	head := `{"base":{"repo":{"full_name":"org/repo"}},"head":{"ref":"feature","sha":"abc","repo":{"full_name":"org/repo"}}}`
	for name, tc := range map[string]struct {
		queue      map[string]any
		pull       string
		deployment int
		deactivate bool
		want       string
		state      string
		fails      bool
	}{
		"preview uses the head branch":        {queue: map[string]any{"pull_request_id": 7, "commit": "abc", "status": "in_progress"}, want: "create feature app (preview) transient;in_progress", state: "in_progress"},
		"preview of a fork uses the commit":   {queue: map[string]any{"pull_request_id": 7, "commit": "abc", "status": "in_progress"}, pull: strings.Replace(head, `"abc","repo":{"full_name":"org`, `"abc","repo":{"full_name":"fork`, 1), want: "create abc app (preview) transient;in_progress", state: "in_progress"},
		"preview of a moved head":             {queue: map[string]any{"pull_request_id": 7, "commit": "old", "status": "in_progress"}, want: "create old app (preview) transient;in_progress", state: "in_progress"},
		"preview result links to its domain":  {queue: map[string]any{"pull_request_id": 7, "commit": "abc", "status": "finished", "github_deployment_id": 17}, want: "success https://preview.example.org", state: "success"},
		"unknown commit uses the branch":      {queue: map[string]any{"commit": "HEAD", "status": "in_progress"}, want: "create main app;in_progress", state: "in_progress"},
		"cancelled before the first report":   {queue: map[string]any{"commit": "abc", "status": "cancelled-by-user"}},
		"cancelled later":                     {queue: map[string]any{"commit": "abc", "status": "cancelled-by-user", "github_deployment_id": 17, "github_deployment_state": "in_progress"}, want: "error", state: "error"},
		"never started":                       {queue: map[string]any{"commit": "abc", "status": "failed"}},
		"failed before the first report":      {queue: map[string]any{"commit": "abc", "status": "failed", "horizon_job_worker": "worker"}, want: "create abc app;failure", state: "failure"},
		"still queued":                        {queue: map[string]any{"commit": "abc", "status": "queued"}},
		"additional server":                   {queue: map[string]any{"commit": "abc", "status": "in_progress", "parent_deployment_uuid": "parent"}},
		"closed before the first report":      {queue: map[string]any{"pull_request_id": 7, "commit": "abc", "status": "in_progress"}, deactivate: true, state: "inactive"},
		"no report after the pull was closed": {queue: map[string]any{"pull_request_id": 7, "commit": "abc", "status": "finished", "github_deployment_id": 17, "github_deployment_state": "inactive"}, state: "inactive"},
		"request rejected":                    {queue: map[string]any{"commit": "abc", "status": "in_progress"}, deployment: 403, want: "create abc app", fails: true},
	} {
		q := db.Create(queues, map[string]any{"application_id": r.ID(), "server_id": 0, "deployment_uuid": strings.ReplaceAll(name, " ", "-"), "deployment_url": "/deployment/1", "force_rebuild": false, "pull_request_id": 0})
		db.Update(q, tc.queue)
		var calls []string
		a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
			if strings.HasSuffix(req.URL.Path, "/access_tokens") {
				return 201, `{"token":"test"}`
			}
			if req.URL.Path == "/repos/org/repo/pulls/7" {
				return 200, cmp.Or(tc.pull, head)
			}
			var body map[string]any
			json.NewDecoder(req.Body).Decode(&body)
			if req.URL.Path == "/repos/org/repo/deployments" {
				call := "create " + body["ref"].(string) + " " + body["environment"].(string)
				if body["transient_environment"] == true {
					call += " transient"
				}
				if body["transient_environment"] == body["production_environment"] || body["auto_merge"] != false || len(body["required_contexts"].([]any)) != 0 {
					t.Error(name, body)
				}
				calls = append(calls, call)
				return cmp.Or(tc.deployment, 201), `{"id":17}`
			}
			address, _ := body["environment_url"].(string)
			calls = append(calls, strings.TrimSpace(body["state"].(string)+" "+address))
			return 201, "{}"
		})
		g := github{a: a, s: source, r: r, j: app.Job{Context: t.Context(), Args: map[string]any{"id": q.ID(), "deactivate": tc.deactivate}}, repo: "repos/org/repo"}
		if err := g.sync(); (err != nil) != tc.fails {
			t.Error(name, err)
		}
		after := db.Find(queues, q.ID())
		if got := strings.Join(calls, ";"); got != tc.want || after.Str("github_deployment_state") != tc.state || after.Str("status") != q.Str("status") {
			t.Errorf("%s: %q, state %q, status %q", name, got, after.Str("github_deployment_state"), after.Str("status"))
		}
	}

	// A status change reaches GitHub only with the permission, and only for the main server.
	count := func() any {
		return db.Value("SELECT count(*) FROM jobs WHERE kind='sync_github_deployment'")
	}
	before := count()
	child := db.One(queues, "deployment_uuid='additional-server'")
	db.Update(child, map[string]any{"status": "finished"})
	if count() != before {
		t.Error("an additional server reported to GitHub")
	}
	main := db.One(queues, "deployment_uuid='still-queued'")
	db.Update(main, map[string]any{"status": "cancelled-by-user"})
	if count() != before.(int64)+1 {
		t.Error("the cancellation was not reported")
	}
	db.Update(source, map[string]any{"deployments": "read"})
	db.Update(main, map[string]any{"status": "in_progress"})
	if count() != before.(int64)+1 {
		t.Error("reported without the permission")
	}
}

func TestPreviewComment(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	key, _, err := sshkey.Generate(2048)
	if err != nil {
		t.Fatal(err)
	}
	private := db.Create("private_keys", map[string]any{"name": "test", "team_id": 0, "private_key": key})
	source := db.Create("github_apps", map[string]any{"name": "test", "team_id": 0, "private_key_id": private.ID(), "is_public": false, "app_id": 1, "installation_id": 2, "api_url": "https://example.org", "html_url": "https://example.org"})
	p := db.Create("application_previews", map[string]any{"application_id": r.ID(), "pull_request_id": 7, "pull_request_html_url": "https://example.org/7", "fqdn": "https://preview.example.org"})
	Queue(a, db, r, Options{PullRequestID: 7})
	q := db.One(queues, "")
	g := github{a: a, s: source, r: r, j: app.Job{Context: t.Context(), Args: map[string]any{"id": q.ID()}}, repo: "repos/org/repo"}
	var calls []string
	a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
		if strings.HasSuffix(req.URL.Path, "/access_tokens") {
			return 201, `{"token":"test"}`
		}
		calls = append(calls, req.Method+" "+req.URL.Path)
		if req.Method == "PATCH" {
			var body map[string]string
			json.NewDecoder(req.Body).Decode(&body)
			if !strings.Contains(body["body"], "https://preview.example.org") || !strings.Contains(body["body"], "Image scan: passed.") {
				t.Error(body)
			}
		}
		return 200, `{"id":42}`
	})
	if err := g.comment(); err != nil {
		t.Fatal(err)
	}
	if db.Find("application_previews", p.ID()).Int("pull_request_issue_comment_id") != 42 {
		t.Fatal("missing comment ID")
	}
	db.Update(q, map[string]any{"status": "finished", "scan_gate_result": map[string]any{"scan_ran": true}})
	if err := g.comment(); err != nil {
		t.Fatal(err)
	}
	g.j.Args = map[string]any{"status": "closed", "comment": 42}
	if err := g.comment(); err != nil {
		t.Fatal(err)
	}
	if strings.Join(calls, ";") != "POST /repos/org/repo/issues/7/comments;PATCH /repos/org/repo/issues/comments/42;DELETE /repos/org/repo/issues/comments/42" {
		t.Fatal(calls)
	}
}
