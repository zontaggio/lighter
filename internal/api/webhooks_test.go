package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/remote"
	"jangada/internal/session"
	"jangada/internal/sshkey"
)

func TestWatchPaths(t *testing.T) {
	for _, tc := range []struct {
		messages       []any
		all, anyMarker bool
	}{
		{nil, false, false}, {[]any{nil, ""}, false, false}, {[]any{"title [skip cd]"}, true, true}, {[]any{"[SKIP CI]", "[skip cd]", nil, ""}, true, true}, {[]any{"test", "docs [Skip Ci]"}, false, true}, {[]any{"title [skip cd]", "code"}, false, true}, {[]any{"deploy"}, false, false},
	} {
		var commits []any
		anyMarker := false
		for _, msg := range tc.messages {
			text, _ := msg.(string)
			anyMarker = anyMarker || skipMarker(text)
			commits = append(commits, map[string]any{"message": msg})
		}
		if readPush("", commits).skip != tc.all || anyMarker != tc.anyMarker {
			t.Error(tc)
		}
	}
	for _, c := range []struct {
		pattern, file string
		want          bool
	}{
		{"docs/[draft", "docs/[draft", true}, {"docs/#*.md", "docs/#1.md", true}, {"docs/[#].md", "docs/a.md", false}, {"src/app?.js", "src/app1.js", true}, {"**/Dockerfile", "notDockerfile", false}, {"docker-compose/**\n!docker-compose/**", "docker-compose/test.yml", false}, {" /app/**\n !/app/tmp/** ", "app/tmp/test", false}, {"  ", "docs/x", true}, {"src/**/*.go", "src/main.go", true}, {"src/**/*.go", "src/pkg/main.go", true}, {"src/*.go", "src/pkg/main.go", false}, {"!docs/**", "api.go", true}, {"!docs/**", "docs/x", false}, {"**\n!docs/**\ndocs/index.?s", "docs/index.js", true}, {"[!ab].go", "a.go", false}, {"[!ab].go", "x.go", true}, {"[z-a]", "x", false},
	} {
		if watchMatches(c.pattern, []string{c.file}) != c.want {
			t.Error(c)
		}
	}
	if !watchMatches("src/**", nil) || watchMatches("src/**", []string{}) {
		t.Error("unknown vs empty file list")
	}
	skip := map[string]any{"message": "docs [skip ci]", "added": []any{"a", "a"}}
	if p := readPush("", []any{skip, map[string]any{"message": "[skip cd]"}}); !p.skip || len(p.files) != 1 {
		t.Error(p)
	}
	if readPush("", []any{skip, map[string]any{"message": "deploy"}}).skip {
		t.Error("mixed push")
	}
}

func TestPreviewTrustAndStop(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	a.Jobs.Register("application_deployment", app.Kind{})
	p := d.Create("projects", map[string]any{"name": "test", "team_id": 0})
	e := d.One("environments", "project_id=?", p.ID())
	r := d.Create("applications", map[string]any{"name": "test", "destination_type": app.Class("standalone_dockers"), "destination_id": 0, "environment_id": e.ID(), "git_repository": "org/demo", "git_branch": "main", "build_pack": "dockerfile"})
	d.Update(d.One("application_settings", "application_id=?", r.ID()), map[string]any{"is_preview_deployments_enabled": true})
	j := app.Job{Context: t.Context(), Args: map[string]any{"application": r.ID(), "pr": 3, "commit": "abcdef123", "action": "opened", "same": false}}
	if err := githubPullRequest(a, j); err != nil {
		t.Fatal(err)
	}
	if d.Count("application_deployment_queues", "status='skipped'") != 1 || d.Count("application_previews", "") != 0 {
		t.Fatal("fork was trusted")
	}
	skipped := d.One("application_deployment_queues", "status='skipped'")
	if !strings.Contains(skipped.Str("logs"), "comes from a fork") {
		t.Fatal("missing skipped deployment log")
	}
	j.Args["same"] = true
	j.Args["action"] = "synchronize"
	j.Args["source"] = int64(0)
	j.Args["repo"] = "org/repo"
	d.Update(r, map[string]any{"source_type": app.Class("github_apps"), "source_id": 0})
	a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) { return 200, `{"commit":{"message":"docs [skip ci]"}}` })
	if err := githubPullRequest(a, j); err != nil || d.Count("application_previews", "") != 0 || d.Count("application_deployment_queues", "status='skipped'") != 2 {
		t.Fatal("commit skip marker", err)
	}
	delete(j.Args, "source")
	if err := githubPullRequest(a, j); err != nil {
		t.Fatal(err)
	}
	preview := d.One("application_previews", "pull_request_id=3")
	if preview == nil || !preview.Bool("is_same_repository") {
		t.Fatal("missing trusted preview")
	}
	d.Update(preview, map[string]any{"restart_count": 3})
	runner := &apptest.Remote{Reply: func(text string) remote.Result {
		return remote.Result{Stdout: `{"ID":"a","Names":"prod"}
{"ID":"b","Names":"preview","Labels":"coolify.pullRequestId=3"}`}
	}}
	a.Remote = runner
	if err := stopApplication(a, app.Job{Context: t.Context(), Args: map[string]any{"preview": preview.ID(), "reset_restart_count": false, "remove_containers": false}}); err != nil {
		t.Fatal(err)
	}
	calls := strings.Join(runner.Calls(), "\n")
	if strings.Contains(calls, "docker rm") || strings.Contains(calls, "prod") || !strings.Contains(calls, "preview") || d.Find("application_previews", preview.ID()).Int("restart_count") != 3 {
		t.Fatal(calls)
	}
	a.Jobs.Register("delete_resource", app.Kind{})
	j.Args["closed"] = true
	if err := githubPullRequest(a, j); err != nil || d.Find("application_previews", preview.ID()) != nil {
		t.Fatal("closed preview retained", err)
	}
}

func TestSourceCallbacks(t *testing.T) {
	a := apptest.New(t)
	s := New(a)
	defer s.FlushUsage()
	user := a.DB.One("users", "").ID()
	other := a.DB.Create("teams", map[string]any{"name": "other"})
	a.DB.Create("team_user", map[string]any{"user_id": user, "team_id": other.ID(), "role": "owner"})
	key, _, err := sshkey.Generate(2048)
	if err != nil {
		t.Fatal(err)
	}
	member := a.DB.Create("users", map[string]any{"name": "Reader", "email": "reader@example.org", "password": "x"})
	a.DB.Create("team_user", map[string]any{"user_id": member.ID(), "team_id": 0, "role": "member"})
	fail := false
	calls := 0
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		calls++
		switch r.URL.Path {
		case "/oauth/token", "/login/oauth/access_token":
			if fail {
				return 400, `{"error":"invalid_grant"}`
			}
			if r.FormValue("grant_type") != "authorization_code" || r.FormValue("code") != "fixture" {
				t.Error("bad grant")
			}
			return 200, `{"access_token":"access","refresh_token":"refresh","expires_in":7200}`
		case "/app-manifests/fixture/conversions":
			b, _ := json.Marshal(map[string]any{"id": 7, "slug": "demo", "pem": key, "client_id": "id", "client_secret": "fixture", "webhook_secret": "fixture"})
			return 201, string(b)
		case "/app":
			return 200, `{"events":["push"],"permissions":{"contents":"read","actions":"write"}}`
		case "/app/installations/42":
			if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
				t.Error("missing JWT")
			}
			return 200, `{"app_id":7,"account":{"login":"demo"},"permissions":{"deployments":"read"}}`
		}
		t.Fatal(r.URL.Path)
		return 500, ""
	})
	for _, provider := range []string{"gitlab", "gitea", "github"} {
		table := provider + "_apps"
		src := a.DB.Create(table, map[string]any{"name": "test", "team_id": 0, "html_url": "https://example.com", "api_url": "https://api.github.com"})
		action := "oauth"
		if provider == "github" {
			action = "manifest"
		}
		invokeAs := func(state, path string, team, who int64, want int) int {
			req := httptest.NewRequest("GET", "/webhooks/source/"+provider+"/"+path+"?state="+state+"&code=fixture&setup_action=install&installation_id=42", nil)
			w := httptest.NewRecorder()
			login := httptest.NewRecorder()
			if who >= 0 {
				s.Sessions.Start(login, req, session.Session{User: who, Team: team})
				req.AddCookie(login.Result().Cookies()[0])
			}
			s.Webhooks().ServeHTTP(w, req)
			if w.Code != want {
				t.Errorf("%s: %d %s", provider, w.Code, w.Body.String())
			}
			return calls
		}
		invoke := func(state, path string, team int64) int { return invokeAs(state, path, team, user, 302) }
		n := calls
		{
			expired := s.SourceState(user, src, action)
			a.DB.Exec("UPDATE source_states SET expires=0 WHERE digest=?", hash(expired))
			for _, bad := range []string{"", src.UUID(), "unknown", expired} {
				invoke(bad, "redirect", 0)
			}
			if provider != "github" {
				invoke(s.SourceState(member.ID(), src, action), "redirect", 0)
			}
			invokeAs(s.SourceState(member.ID(), src, action), "redirect", 0, member.ID(), 403)
			invokeAs(s.SourceState(user, src, action), "redirect", 0, -1, 401)
			if calls != n {
				t.Fatal("invalid callback reached provider")
			}
			if provider != "github" {
				fail = true
				invoke(s.SourceState(user, src, action), "redirect", 0)
				fail = false
				if calls != n+1 || !a.DB.Find(table, src.ID()).Blank("access_token") {
					t.Fatal("failed exchange")
				}
				n = calls
			}
		}
		if provider != "github" && invoke(s.SourceState(user, src, action), "redirect", other.ID()) != n {
			t.Fatal("wrong team")
		}
		req := httptest.NewRequest("POST", "/api/ui/sources/"+provider+"/"+src.UUID()+"/"+action, strings.NewReader("{}"))
		req.Header.Set("X-Requested-With", "Jangada")
		req.Header.Set("Content-Type", "application/json")
		login := httptest.NewRecorder()
		s.Sessions.Start(login, req, session.Session{User: user, Team: 0})
		req.AddCookie(login.Result().Cookies()[0])
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		var result struct {
			Action, Redirect string
			PostFields       map[string]string
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil {
			t.Fatal(w.Code, w.Body.String())
		}
		address, err := url.Parse(result.Redirect + result.Action)
		if err != nil || address.Host != "example.com" {
			t.Fatal(address, err)
		}
		if provider == "github" && !strings.Contains(result.PostFields["manifest"], "source/github/redirect") {
			t.Fatal("missing manifest")
		}
		state := address.Query().Get("state")
		if invoke(state, "redirect", 0) != n+1 {
			t.Fatal(provider, "state not redeemed")
		}
		if invoke(state, "redirect", 0) != n+1 {
			t.Fatal(provider, "state redemption", calls)
		}
		src = a.DB.Find(table, src.ID())
		if provider == "github" {
			if invokeAs(s.SourceState(user, src, action), "redirect", 0, user, 403) != n+1 {
				t.Fatal("rebound configured source")
			}
			invoke(s.SourceState(user, src, "install"), "install", 0)
			a.Jobs.Push("github_app_permission", map[string]any{"id": src.ID()})
			a.Jobs.Drain()
			installed := a.DB.Find(table, src.ID())
			if installed.Str("contents") != "read" || installed.Str("actions") != "write" || installed.Str("deployments") != "read" {
				t.Error("permissions")
			}
			if installed.Int("installation_id") != 42 {
				t.Error("installation")
			}
			second := a.DB.Create(table, map[string]any{"name": "second", "team_id": 0, "html_url": "https://example.com", "api_url": "https://api.github.com", "private_key_id": installed.Get("private_key_id")})
			a.DB.Delete(installed)
			if a.DB.Find("private_keys", installed.Get("private_key_id")) == nil {
				t.Fatal("shared key removed")
			}
			a.DB.Delete(second)
			if a.DB.Find("private_keys", installed.Get("private_key_id")) != nil {
				t.Fatal("orphaned key")
			}
		} else if src.Str("access_token") != "access" {
			t.Error("access token")
		}
	}
}

func TestGithubCompare(t *testing.T) {
	a := apptest.New(t)
	source := a.DB.New("github_apps", map[string]any{"is_public": true, "api_url": "https://api.github.com"})
	for _, tc := range []struct {
		body     string
		status   int
		expected string
		fallback bool
	}{
		{`{"files":[]}`, 200, "", false},
		{`{"files":[{"filename":"new.txt","previous_filename":"src/old.txt"}]}`, 200, "new.txt,src/old.txt", false},
		{`{}`, 403, "", true},
		{`{"files":[` + strings.Repeat("{},", 299) + "{}]}", 200, "", true},
	} {
		a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
			if r.URL.Path != "/repos/org/demo/compare/abc1234...abc1235" {
				t.Error(r.URL)
			}
			return tc.status, tc.body
		})
		got := githubFiles(t.Context(), a, source, "org/demo", "abc1234", "abc1235", 0)
		if (got == nil) != tc.fallback || strings.Join(got, ",") != tc.expected {
			t.Error(got)
		}
	}
}

func TestPreviewIdentity(t *testing.T) {
	f := commonFixture(t, "applications")
	s := f.DB.One("application_settings", "application_id=?", f.row.ID())
	s.Set("is_preview_deployments_enabled", true)
	for _, tc := range []struct {
		src, dst, target any
		public, allow    bool
	}{
		{int64(55), int64(55), int64(55), false, true}, {int64(999), int64(55), int64(55), false, false}, {int64(999), int64(55), int64(55), true, true}, {nil, int64(55), int64(55), true, false}, {int64(55), nil, int64(55), true, false}, {int64(55), int64(55), nil, true, false}, {"", int64(55), int64(55), true, false}, {int64(55), int64(55), int64(999), true, false},
	} {
		s.Set("is_pr_deployments_public_enabled", tc.public)
		for _, provider := range []string{"gitlab", "gitea", "bitbucket"} {
			type data = map[string]any
			payload := data{
				"action": "opened", "number": int64(2),
				"repository":        data{"id": tc.target, "uuid": tc.target},
				"project":           data{"id": tc.target},
				"object_attributes": data{"action": "opened", "iid": int64(2), "source_project_id": tc.src, "target_project_id": tc.dst},
				"pull_request":      data{"head": data{"repo": data{"id": tc.src}}, "base": data{"repo": data{"id": tc.dst}}},
				"pullrequest":       data{"id": int64(2), "source": data{"repository": data{"uuid": tc.src}}, "destination": data{"repository": data{"uuid": tc.dst}}},
			}
			d := delivery{App: f.App, provider: provider, event: "pullrequest:created", payload: payload}
			if provider == "gitea" && tc.src == tc.dst && tc.src != nil && tc.src != "" {
				head := payload["pull_request"].(data)["head"].(data)
				head["ref"] = "refs/pull/2/head"
				d.readPR()
				if d.pr["same"] == true {
					t.Fatal("trusted AGit pull request")
				}
				delete(head, "ref")
			}
			d.readPR()
			d.pr["skip"] = true
			if (d.pullRequest(f.row, s) != nil) != tc.allow {
				t.Error(provider, tc, d.pr)
			}
		}
	}
}

func TestWebhookSignatures(t *testing.T) {
	for _, provider := range []string{"github", "gitlab", "gitea", "bitbucket"} {
		d := delivery{provider: provider, raw: []byte("fixture")}
		if d.validSignature("") || d.validSignature("secret") {
			t.Fatal(provider, "empty signature")
		}
		d.signature = "secret"
		if provider != "gitlab" {
			mac := hmac.New(sha256.New, []byte("secret"))
			mac.Write(d.raw)
			d.signature = hex.EncodeToString(mac.Sum(nil))
		}
		if !d.validSignature("secret") || d.validSignature("") || d.validSignature("other") {
			t.Fatal(provider, "signature mismatch")
		}
	}
}

func TestComposeEndpoint(t *testing.T) {
	s := New(apptest.New(t))
	for path, want := range map[string]bool{"applications/dockercompose": false, "services": true} {
		r, _, _ := s.routes.find("POST", path)
		if (r != nil) != want {
			t.Error(path)
		}
	}
}

func TestPushDelivery(t *testing.T) {
	f := commonFixture(t, "applications")
	d, r := f.DB, f.row
	f.Jobs.Register("application_deployment", app.Kind{})
	d.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1")
	const secret = "a-local-fixture-webhook-signature"
	src := d.Create("github_apps", card{"team_id": 0, "name": "test", "app_id": 10, "webhook_secret": secret, "is_public": true, "api_url": "https://api.github.com", "html_url": "https://github.com"})
	attrs := card{"source_type": app.Class("github_apps"), "source_id": src.ID(), "repository_project_id": 888, "git_repository": "org/demo", "build_pack": "nixpacks", "git_branch": "main", "manual_webhook_secret_bitbucket": secret}
	d.Update(r, attrs)
	attrs["name"] = "second"
	attrs["destination_type"] = r.Str("destination_type")
	attrs["destination_id"] = r.Get("destination_id")
	attrs["environment_id"] = r.Get("environment_id")
	second := d.Create("applications", attrs)
	d.Exec("UPDATE application_settings SET is_auto_deploy_enabled=1")
	send := func(path, raw string) {
		t.Helper()
		req := httptest.NewRequest("POST", "/webhooks/source/"+path, strings.NewReader(raw))
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(raw))
		sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if strings.HasPrefix(path, "github") {
			req.Header.Set("X-GitHub-Event", "push")
			req.Header.Set("X-GitHub-Hook-Installation-Target-Id", "10")
			req.Header.Set("X-Hub-Signature-256", sig)
		} else {
			req.Header.Set("X-Event-Key", "repo:push")
			req.Header.Set("X-Hub-Signature", sig)
		}
		w := httptest.NewRecorder()
		f.Webhooks().ServeHTTP(w, req)
		if w.Code != 200 {
			t.Error(w.Code, w.Body)
		}
	}
	for _, tc := range []struct {
		before, watch, compare string
		status, calls          int
		match                  bool
	}{
		{"abcdef0", "src/**", `{"files":[]}`, 200, 1, false},
		{"abcdef0", "src/**", `{"files":[{"filename":"README","previous_filename":"src/old"}]}`, 200, 1, true},
		{"abcdef0", "src/**", `{}`, 403, 1, true},
		{"0000000", "src/**", "", 0, 0, true},
		{"abcdef0", "", "", 0, 0, true},
	} {
		d.Update(r, card{"watch_paths": tc.watch})
		calls := 0
		f.App.HTTP = apptest.HTTP(func(req *http.Request) (int, string) { calls++; return tc.status, tc.compare })
		send("github/events", `{"repository":{"id":888,"full_name":"org/demo"},"ref":"refs/heads/main","before":"`+tc.before+`","after":"abcdef1","commits":[{"added":["src/main"]}]}`)
		if calls != tc.calls || d.Exists("application_deployment_queues", "application_id=?", r.ID()) != tc.match || !d.Exists("application_deployment_queues", "application_id=?", second.ID()) {
			t.Error(tc, calls, d.Count("application_deployment_queues", ""))
		}
		d.Exec("DELETE FROM application_deployment_queues")
	}
	d.Update(second, card{"git_branch": "other"})
	const tag = `{"new":{"type":"tag","name":"main","target":{"hash":"abcdef1"}}}`
	const branch = `{"new":{"type":"branch","name":"main","target":{"hash":"abcdef2"}}}`
	for _, changes := range []string{tag, tag + "," + branch, branch + "," + tag} {
		send("bitbucket/events/manual", `{"repository":{"full_name":"org/demo"},"push":{"changes":[`+changes+`]}}`)
		q := d.One("application_deployment_queues", "")
		if (q != nil) != (changes != tag) || q != nil && q.Str("commit") != "abcdef2" {
			t.Error(changes, q != nil)
		}
		d.Exec("DELETE FROM application_deployment_queues")
	}
}
