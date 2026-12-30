package deploy

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/git"
	"jangada/internal/sshkey"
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
