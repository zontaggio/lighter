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
	providerError := false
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
		if providerError {
			if strings.HasSuffix(r.URL.Path, "/branches") {
				return 404, `{"message":"Missing repository"}`
			}
			return 403, `{}`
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
	target := d.One("applications", "name='github'")
	targetPath := "applications/" + target.UUID()
	for k, v := range map[string]any{"gpu_count": "-1", "gpu_options": "a: [one, two]", "traefik_certificate_resolver": "tls 1", "health_check_host": "bad host", "health_check_response_text": "bad\nvalue", "stop_grace_period": 3601, "rolling_update_drain_seconds": 301, "http_basic_auth_bcrypt_cost": 15, "http_basic_auth_argon2id_memory_cost": 2048, "http_basic_auth_argon2id_time_cost": 13, "custom_container_name_prefix": strings.Repeat("a", 31)} {
		if out := api("PATCH", targetPath, map[string]any{k: v}, 422); !strings.Contains(out, k) {
			t.Errorf("missing error %s: %s", k, out)
		}
	}
	api("PATCH", targetPath, map[string]any{"custom_internal_name": "test", "is_consistent_container_name_enabled": false}, 422)
	api("PATCH", targetPath, map[string]any{"gpu_count": "all", "gpu_options": "mode=fast\npriority=high", "custom_container_name_prefix": "Web Application", "is_git_lfs_enabled": true, "is_git_shallow_clone_enabled": false, "is_gpu_enabled": true, "stop_grace_period": 120}, 200)
	settings := d.One("application_settings", "application_id=?", target.ID())
	if settings.Str("custom_container_name_prefix") != "web-application" || settings.Str("gpu_count") != "all" || !settings.Bool("is_git_lfs_enabled") || settings.Bool("is_git_shallow_clone_enabled") {
		t.Fatal("deployment settings")
	}
	api("PATCH", "applications/"+d.One("applications", "name='gitea'").UUID(), map[string]any{"custom_internal_name": "web-application"}, 422)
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
	providerError = true
	if !strings.Contains(api("GET", path, nil, 403), "Failed to load repositories") || !strings.Contains(api("GET", path+"/org/demo/branches", nil, 404), "Missing repository") {
		t.Error("provider errors")
	}
	providerError = false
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
		if (d.Value("SELECT seen_at FROM transfer_webhooks WHERE kind='github_app' AND uuid=?", source.UUID()) != nil) != (i == 1) {
			t.Error("transfer mark must require a valid signature")
		}
		if d.Count("application_deployment_queues", "application_id=?", r.ID()) != int64(i) {
			t.Fatal(w.Body.String())
		}
	}
	event := d.One("audit_events", "event='webhook.deployment.queued'")
	if event == nil || event.Map("metadata")["mode"] != "app" || event.Map("metadata")["application_name"] != "github" || event.Map("metadata")["github_app_id"] != source.ID() {
		t.Fatal("webhook audit context")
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
		if strings.Contains(cmd, "docker logs") && strings.Contains(cmd, "preview-id") {
			return remote.Result{Stdout: "preview only"}
		}
		if strings.Contains(cmd, "docker logs") {
			return remote.Result{Stdout: "\x1b[31mhello\x1b[0m redaction-fixture"}
		}
		return remote.Result{Stdout: `{"ID":"abc","Names":"prod","State":"running","Image":"` + r.UUID() + `:v1"}
{"ID":"preview-id","Names":"preview","State":"running","Labels":"coolify.pullRequestId=2,com.docker.compose.service=app"}`}
	}}
	if out := api("GET", "applications/"+r.UUID()+"/rollback-images", nil, 200); !strings.Contains(out, `"current":"v1"`) || strings.Count(out, `"tag"`) != 1 {
		t.Error(out)
	}
	if out := api("GET", "applications/"+r.UUID()+"/logs", nil, 200); !strings.Contains(out, `"logs":"hello`) || strings.Contains(out, "redaction-fixture") {
		t.Error(out)
	}

	previewLogs := "applications/" + r.UUID() + "/previews/2/logs"
	api("GET", previewLogs, nil, 404)
	d.Create("application_previews", card{"application_id": r.ID(), "pull_request_id": 2, "pull_request_html_url": "https://example.com/pr/2"})
	if out := api("GET", previewLogs+"?service_name=app", nil, 200); !strings.Contains(out, "preview only") {
		t.Error(out)
	}
	api("GET", previewLogs+"?service_name=unknown", nil, 404)
	api("GET", previewLogs+"?since=invalid", nil, 422)
	api("POST", "applications/"+r.UUID()+"/rollback", map[string]any{"commit": "missing"}, 422)
	api("POST", "applications/"+r.UUID()+"/rollback", map[string]any{"commit": "v1"}, 200)
	if !d.Exists("application_deployment_queues", `application_id=? AND rollback=1 AND "commit"='v1'`, r.ID()) {
		t.Error("missing rollback")
	}
}

func TestSourceTools(t *testing.T) {
	s, invoke := mcpClient(t)
	a := s.App
	d := a.DB
	rsa, _, err := sshkey.Generate(2048)
	if err != nil {
		t.Fatal(err)
	}
	private := d.Create("private_keys", card{"team_id": 0, "name": "App signing key", "private_key": rsa})
	src := d.Create("github_apps", card{"team_id": 0, "name": "Source demo", "html_url": "https://github.com", "api_url": "https://api.github.com", "app_id": 10, "installation_id": 20, "private_key_id": private.ID(), "webhook_secret": "redacted-fixture"})
	a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
		switch req.URL.Path {
		case "/app/installations/20/access_tokens":
			return 201, `{"token":"fixture"}`
		case "/installation/repositories":
			if req.URL.Query().Get("page") == "1" {
				return 200, `{"repositories":[{"name":"team-example"}]}`
			}
			return 200, `{"repositories":[]}`
		case "/repos/team/example/branches":
			return 200, `[{"name":"develop"}]`
		case "/v1/auth/token/lookup-self":
			return 200, `{}`
		}
		t.Error(req.URL.Path)
		return 404, ""
	})
	for _, tc := range []struct {
		name string
		args card
		want string
	}{
		{"list_github_apps", card{}, "Source demo"},
		{"list_github_repositories", card{"github_app_uuid": d.Find("github_apps", 0).UUID()}, "public or missing"},
		{"list_github_branches", card{"github_app_uuid": src.UUID(), "owner": "bad/path", "repo": "test"}, "valid GitHub"},
		{"list_github_branches", card{"github_app_uuid": d.Find("github_apps", 0).UUID(), "owner": "team", "repo": "example"}, "develop"},
		{"list_github_repositories", card{"github_app_uuid": src.UUID()}, "team-example"},
		{"list_github_branches", card{"github_app_uuid": src.UUID(), "owner": "team", "repo": "example"}, "develop"},
	} {
		text := invoke(tc.name, tc.args, 200)
		if !strings.Contains(text, tc.want) || strings.Contains(text, "redacted-fixture") {
			t.Error(tc.name, text)
		}
	}
	key, _, err := sshkey.Generate(0)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, table string
		data        card
	}{
		{"manage_private_key", "private_keys", card{"name": "Fixture", "private_key": key}},
		{"manage_integration_tokens", "integration_tokens", card{"name": "Fixture", "provider": "vault", "token": "redacted-fixture", "metadata": card{"base_url": "https://example.com"}}},
	} {
		check := func(args card) string {
			text := invoke(tc.name, args, 200)
			if strings.Contains(text, "PRIVATE KEY") || strings.Contains(text, "redacted-fixture") {
				t.Fatal("secret in tool result")
			}
			return text
		}
		response := check(card{"action": "create", "data": tc.data})
		row := d.One(tc.table, "name='Fixture'")
		if row == nil {
			t.Fatal(response)
		}
		id := row.UUID()
		check(card{"action": "update", "uuid": id, "data": card{"name": "Renamed"}})
		for _, action := range []string{"list", "get"} {
			if out := check(card{"action": action, "uuid": id}); !strings.Contains(out, "Renamed") {
				t.Error(out)
			}
		}
		out := check(card{"action": "delete", "uuid": id, "confirm": true})
		if d.ByUUID(tc.table, id) != nil {
			t.Error(out)
		}
	}
}

func TestCloudTokenTool(t *testing.T) {
	s, invoke := mcpClient(t)
	a := s.App
	a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
		if req.Header.Get("Authorization") != "Bearer fixture-value" {
			t.Error("missing provider token")
		}
		return 200, "{}"
	})
	create := invoke("cloud_provider", card{"action": "create_token", "data": card{"provider": "hetzner", "name": "Test cloud", "token": "fixture-value"}}, 200)
	token := a.DB.One("cloud_provider_tokens", "name='Test cloud'")
	if token == nil {
		t.Fatal(create)
	}
	for _, action := range []string{"list_tokens", "get_token", "validate_token", "update_token", "delete_token"} {
		args := card{"action": action, "uuid": token.UUID(), "confirm": true}
		if action == "update_token" {
			args["data"] = card{"name": "Renamed"}
		}
		result := invoke("cloud_provider", args, 200)
		if strings.Contains(result, "fixture-value") || !strings.Contains(result, "data") {
			t.Error(action, result)
		}
	}
	if a.DB.Find("cloud_provider_tokens", token.ID()) != nil {
		t.Fatal("delete failed")
	}
}
