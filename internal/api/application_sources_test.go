package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/git"
	"jangada/internal/remote"
	"jangada/internal/sshkey"
	"jangada/internal/store"
)

func TestPrivateApplications(t *testing.T) {
	a := apptest.New(t)
	s := New(a)
	defer s.FlushUsage()
	a.UpdateSettings(map[string]any{"is_api_enabled": true})
	a.Jobs.Register("application_deployment", app.Kind{})
	d := a.DB
	d.Exec("UPDATE teams SET show_boarding=0")
	token, _ := CreateToken(d, 0, 0, "root", []string{"root"}, nil)
	project := d.Create("projects", map[string]any{"name": "test", "team_id": 0})
	key, _, err := sshkey.Generate(2048)
	if err != nil {
		t.Fatal(err)
	}
	private := d.Create("private_keys", map[string]any{"name": "fixture", "team_id": 0, "private_key": key})
	source := d.Create("github_apps", map[string]any{"team_id": 0, "name": "demo", "html_url": "https://github.com", "api_url": "https://api.github.com", "app_id": 5, "installation_id": 123, "private_key_id": private.ID(), "webhook_secret": "fixture"})
	tea := d.Create("gitea_apps", map[string]any{"team_id": 0, "name": "tea", "organization": "org", "html_url": "https://git.example.com", "api_url": "https://git.example.com", "access_token": "fixture", "refresh_token": "refresh", "expires_at": store.Now().Unix() + 3600})
	clone := false
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		if r.URL.Path == "/app/installations/123/access_tokens" {
			var body struct{ Permissions map[string]string }
			json.NewDecoder(r.Body).Decode(&body)
			if clone && (len(body.Permissions) != 1 || body.Permissions["contents"] != "read") {
				t.Error("clone token permissions")
			}
			return 201, `{"token":"fixture"}`
		}
		if r.Header.Get("Authorization") != "Bearer fixture" {
			t.Error("provider authorization")
		}
		switch r.URL.Path {
		case "/repos/org/demo", "/api/v1/repos/org/demo":
			return 200, `{"id":888,"owner":{"login":"org"}}`
		case "/api/v1/repos/other/demo":
			return 200, `{"id":999,"owner":{"login":"other"}}`
		case "/installation/repositories":
			if r.URL.Query().Get("page") == "1" {
				return 200, `{"repositories":[{"name":"z"},{"name":"a"}]}`
			}
			return 200, `{"repositories":[]}`
		case "/repos/org/demo/branches":
			return 200, `[{"name":"main"}]`
		}
		t.Error(r.URL.Path)
		return 404, ""
	})
	api := func(method, path string, body map[string]any, status int) string {
		data, _ := json.Marshal(body)
		if body == nil {
			data = nil
		}
		req := httptest.NewRequest(method, "/api/v1/"+path, strings.NewReader(string(data)))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	for provider, src := range map[string]*store.Row{"github": source, "gitea": tea} {
		api("POST", "applications/private-"+provider+"-app", map[string]any{"name": provider, "project_uuid": project.UUID(), "environment_name": "production", "server_uuid": d.Find("servers", 0).UUID(), "git_repository": "org/demo", "git_branch": "main", "build_pack": "nixpacks", provider + "_app_uuid": src.UUID(), "autogenerate_domain": false}, 201)
		r := d.One("applications", "name=?", provider)
		if r.Int("repository_project_id") != 888 || r.Int("source_id") != src.ID() {
			t.Fatal("source was not persisted")
		}
		api("PATCH", "applications/"+r.UUID(), map[string]any{"git_repository": "https://other.example.com/org/demo"}, 422)
		if provider == "gitea" {
			api("PATCH", "applications/"+r.UUID(), map[string]any{"git_repository": "other/demo"}, 404)
		}
	}
	clone = true
	if _, err := git.Token(t.Context(), a, source, true); err != nil {
		t.Fatal(err)
	}
	clone = false
	path := "github-apps/" + source.Str("id") + "/repositories"
	if out := api("GET", path, nil, 200); !strings.Contains(out, `[{"name":"a"},{"name":"z"}]`) {
		t.Error(out)
	}
	api("GET", path+"/org/demo/branches", nil, 200)
	r := d.One("applications", "name='github'")
	d.Update(d.One("application_settings", "application_id=?", r.ID()), map[string]any{"is_auto_deploy_enabled": true})
	raw := `{"installation":{"id":123},"repository":{"id":888,"full_name":"org/demo"},"ref":"refs/heads/main","after":"abcdef123"}`
	for i, secret := range []string{"incorrect", "fixture"} {
		req := httptest.NewRequest("POST", "/webhooks/source/github/events", strings.NewReader(raw))
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(raw))
		req.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		req.Header.Set("X-GitHub-Event", "push")
		req.Header.Set("X-GitHub-Hook-Installation-Target-Id", "5")
		w := httptest.NewRecorder()
		s.Webhooks().ServeHTTP(w, req)
		if d.Count("application_deployment_queues", "application_id=?", r.ID()) != int64(i) {
			t.Fatal(w.Body.String())
		}
	}
	d.Update(r, map[string]any{"git_https_password": "redaction-fixture"})
	host := d.Create("servers", map[string]any{"team_id": 0, "private_key_id": 0, "name": "extra", "ip": "192.0.2.1", "user": "root"})
	dest := d.One("standalone_dockers", "server_id=?", host.ID())
	path = "applications/" + r.UUID() + "/destinations"
	api("POST", path, map[string]any{"destination_uuid": dest.UUID()}, 201)
	api("POST", path, map[string]any{"destination_uuid": dest.UUID()}, 422)
	if out := api("GET", path, nil, 200); !strings.Contains(out, dest.UUID()) {
		t.Error("missing destination")
	}
	api("DELETE", path+"/"+dest.UUID(), nil, 200)
	a.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "docker images") {
			return remote.Result{Stdout: r.UUID() + "#v1#today\n" + r.UUID() + "#pr-2-demo#today\n" + r.UUID() + "#v1#today"}
		}
		if strings.Contains(cmd, "docker logs") {
			return remote.Result{Stdout: "\x1b[31mhello\x1b[0m redaction-fixture"}
		}
		return remote.Result{Stdout: `{"ID":"abc","Names":"prod","State":"running","Image":"` + r.UUID() + `:v1"}`}
	}}
	if out := api("GET", "applications/"+r.UUID()+"/rollback-images", nil, 200); !strings.Contains(out, `"current":"v1"`) || strings.Count(out, `"tag"`) != 1 {
		t.Error(out)
	}
	if out := api("GET", "applications/"+r.UUID()+"/logs", nil, 200); !strings.Contains(out, `"logs":"hello`) || strings.Contains(out, "redaction-fixture") {
		t.Error(out)
	}

	api("POST", "applications/"+r.UUID()+"/rollback", map[string]any{"commit": "missing"}, 422)
	api("POST", "applications/"+r.UUID()+"/rollback", map[string]any{"commit": "v1"}, 200)
	if !d.Exists("application_deployment_queues", `application_id=? AND rollback=1 AND "commit"='v1'`, r.ID()) {
		t.Error("missing rollback")
	}
}
