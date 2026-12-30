package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/zontaggio/jangada/internal/resource"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/git"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/sshkey"
	"github.com/zontaggio/jangada/internal/store"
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
		case "/repos/org/limited":
			return 403, `{"message":"API Rate Limit exceeded for installation"}`
		case "/repos/org/missing":
			return 404, `{"message":"Missing"}`
		case "/repos/org/demo", "/api/v1/repos/org/demo":
			return 200, `{"id":888,"owner":{"login":"org"}}`
		case "/api/v1/repos/org/updated":
			return 200, `{"id":777,"owner":{"login":"org"}}`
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
	root := token
	team := d.Create("teams", card{"name": "other", "show_boarding": false})
	d.Create("team_user", card{"team_id": team.ID(), "user_id": 0, "role": "owner"})
	other := d.Create("projects", card{"name": "other", "team_id": team.ID()})
	h := d.Create("servers", card{"name": "other", "team_id": team.ID(), "ip": "192.0.2.8", "private_key_id": 0})
	token, _ = CreateToken(d, 0, team.ID(), "other", []string{"root"}, nil)
	api("POST", "applications/public", card{"name": "other", "git_repository": "https://github.com/org/demo.git", "git_branch": "main", "build_pack": "nixpacks", "project_uuid": other.UUID(), "server_uuid": h.UUID(), "environment_name": "production", "autogenerate_domain": false}, 201)
	token = root
	for kind, in := range map[string]card{
		"public":             {"git_repository": "https://github.com/org/demo.git", "git_branch": "main", "build_pack": "nixpacks"},
		"private-deploy-key": {"git_repository": "git@github.com:org/demo.git", "git_branch": "main", "build_pack": "nixpacks", "private_key_uuid": private.UUID()},
		"dockerfile":         {"dockerfile": "RlJPTSBuZ2lueApFWFBPU0UgODA4MAo="},
		"dockerimage":        {"docker_registry_image_name": "nginx", "ports_exposes": "80"},
	} {
		in["project_uuid"], in["server_uuid"], in["environment_name"] = project.UUID(), d.Find("servers", 0).UUID(), "production"
		in["name"], in["autogenerate_domain"], in["is_auto_deploy_enabled"] = kind, false, false
		in["use_build_secrets"] = "invalid"
		api("POST", "applications/"+kind, in, 422)
		in["use_build_secrets"] = true
		api("POST", "applications/"+kind, in, 201)
		settings := d.One("application_settings", "application_id=?", d.One("applications", "name=?", kind).ID())
		if settings.Bool("is_auto_deploy_enabled") || !settings.Bool("use_build_secrets") {
			t.Fatal(kind, "settings")
		}
	}
	for provider, src := range map[string]*store.Row{"github": source, "gitea": tea} {
		api("POST", "applications/private-"+provider+"-app", map[string]any{"name": provider, "use_build_secrets": true, "is_auto_deploy_enabled": false, "project_uuid": project.UUID(), "environment_name": "production", "server_uuid": d.Find("servers", 0).UUID(), "git_repository": "org/demo", "git_branch": "main", "build_pack": "nixpacks", provider + "_app_uuid": src.UUID(), "autogenerate_domain": false}, 201)
		r := d.One("applications", "name=?", provider)
		if flags := d.One("application_settings", "application_id=?", r.ID()); flags.Bool("is_auto_deploy_enabled") || !flags.Bool("use_build_secrets") {
			t.Fatal(provider)
		}
		if r.Int("repository_project_id") != 888 || r.Int("source_id") != src.ID() {
			t.Fatal("source was not persisted")
		}
		api("PATCH", "applications/"+r.UUID(), map[string]any{"git_repository": "https://other.example.com/org/demo"}, 422)
		if provider == "gitea" {
			api("PATCH", "applications/"+r.UUID(), card{"git_repository": "org/updated"}, 200)
			api("PATCH", "applications/"+r.UUID(), map[string]any{"git_repository": "other/demo"}, 404)
			if v := d.Find("applications", r.ID()); v.Int("repository_project_id") != 777 || !strings.Contains(v.Str("git_repository"), "org/updated") {
				t.Error("incorrect source change", v.Str("git_repository"))
			}
		}
	}
	for _, repo := range []string{"org/demo", "demo", "org/sub/demo"} {
		out := api("POST", "applications/public", card{"project_uuid": project.UUID(), "environment_name": "production", "server_uuid": d.Find("servers", 0).UUID(), "git_repository": "https://git.example.com/" + repo, "git_branch": "develop", "build_pack": "railpack", "ports_exposes": "80", "autogenerate_domain": false}, 201)
		var res struct{ UUID string }
		json.Unmarshal([]byte(out), &res)
		if name := d.ByUUID("applications", res.UUID).Str("name"); !strings.HasPrefix(name, "demo:develop-") {
			t.Error(repo, name)
		}
	}
	target := d.One("applications", "name='github'")
	targetPath := "applications/" + target.UUID()
	public := d.One("applications", "name='public'")
	publicPath := "applications/" + public.UUID()
	lab := d.Create("gitlab_apps", card{"name": "public gitlab", "team_id": 0, "api_url": "https://gitlab.com/api/v4", "html_url": "https://gitlab.com", "is_public": true})
	d.Update(public, card{"source_id": lab.ID(), "source_type": app.Class("gitlab_apps"), "repository_project_id": nil})
	api("PATCH", publicPath, card{"git_repository": "https://gitlab.com/org/new.git"}, 200)
	if d.Find("applications", public.ID()).Str("git_repository") != "https://gitlab.com/org/new.git" {
		t.Error("public repository not saved")
	}
	uninstalled := d.Create("github_apps", card{"name": "uninstalled", "team_id": 0, "api_url": "https://api.github.com", "html_url": "https://github.com", "app_id": 6, "private_key_id": private.ID()})
	api("PATCH", publicPath, card{"github_app_uuid": uninstalled.UUID()}, 404)
	d.Update(uninstalled, card{"team_id": team.ID(), "installation_id": 123})
	api("PATCH", publicPath, card{"github_app_uuid": uninstalled.UUID()}, 404)
	for _, kind := range []string{"dockerimage", "dockerfile", "private-deploy-key"} {
		api("PATCH", "applications/"+d.One("applications", "name=?", kind).UUID(), card{"github_app_uuid": source.UUID()}, 422)
	}
	api("PATCH", publicPath, card{"github_app_uuid": source.UUID(), "git_repository": "org/demo"}, 200)
	if got := d.Find("applications", public.ID()); got.Int("source_id") != source.ID() || got.Str("source_type") != app.Class("github_apps") || got.Int("repository_project_id") != 888 || got.Str("git_repository") != "org/demo" {
		t.Fatal("source switch")
	}
	d.Update(public, card{"source_id": nil, "source_type": nil})
	for repo, status := range map[string]int{"org/limited": 429, "org/missing": 404} {
		out := api("POST", "applications/private-github-app", card{"project_uuid": project.UUID(), "environment_name": "production", "server_uuid": d.Find("servers", 0).UUID(), "github_app_uuid": source.UUID(), "git_repository": repo, "git_branch": "main", "build_pack": "nixpacks", "autogenerate_domain": false}, status)
		if !strings.Contains(out, map[int]string{429: "GitHub API rate limit exceeded", 404: "Repository not found"}[status]) {
			t.Error(out)
		}
	}
	for _, repo := range []string{"git@github.com:org/demo.git", "ssh://git@github.com/org/demo.git", "org/demo"} {
		api("PATCH", targetPath, card{"git_repository": repo}, 200)
		if d.Find("applications", target.ID()).Int("repository_project_id") != 888 {
			t.Error("missing project ID", repo)
		}
	}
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

func TestWebhookRouting(t *testing.T) {
	f := commonFixture(t, "applications")
	d := f.DB
	f.Jobs.Register("application_deployment", app.Kind{})
	d.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1")
	d.Update(f.row, map[string]any{"build_pack": "nixpacks", "git_branch": "main", "git_repository": "git@git.example:org/demo.git", "repository_project_id": 888})
	d.Exec("UPDATE application_settings SET is_auto_deploy_enabled=1")
	const secret = "fixture-webhook-value"
	sources := map[string]*store.Row{}
	for _, provider := range []string{"gitea", "gitlab", "github", "github2"} {
		table := strings.TrimSuffix(provider, "2") + "_apps"
		values := map[string]any{"team_id": 0, "name": provider, "html_url": "https://git.example", "api_url": "https://git.example", "webhook_secret": secret}
		if provider == "gitlab" {
			delete(values, "webhook_secret")
			values["webhook_token"] = secret
		}
		if table == "github_apps" {
			values["app_id"] = 5
			values["installation_id"] = len(sources)
		}
		sources[provider] = d.Create(table, values)
	}
	gitlab := sources["gitlab"]
	raw := d.Value("SELECT webhook_token FROM gitlab_apps WHERE id=?", gitlab.ID())
	if raw == secret || raw == nil || d.Find("gitlab_apps", gitlab.ID()).Str("webhook_token") != secret {
		t.Fatal("webhook token encryption")
	}
	legacy := d.Create("gitlab_apps", map[string]any{"team_id": 0, "name": "legacy", "html_url": "https://git.example", "api_url": "https://git.example"})
	d.Exec("UPDATE gitlab_apps SET webhook_token=? WHERE id=?", "old-value", legacy.ID())
	for token, want := range map[string]*store.Row{"old-value": legacy, secret: gitlab, "": nil, "invalid": nil, store.String(raw): nil} {
		delivery := delivery{App: f.App, provider: "gitlab", signature: token}
		if got := delivery.findSource(); (got == nil) != (want == nil) || got != nil && got.ID() != want.ID() {
			t.Error("webhook source mismatch")
		}
	}
	const push = `{"repository":{"id":888,"full_name":"org/demo"},"installation":{"id":2},"ref":"refs/heads/main","after":"abc1234"}`
	const system = `{"event_name":"push","project_id":888,"project":{"path_with_namespace":"org/demo"},"ref":"refs/heads/main","after":"abc1234"}`
	for i, tc := range []struct {
		provider, source, body, header string
		status                         int
		deploy                         bool
	}{
		{"github", "github", strings.Replace(push, `"abc1234"`, `["abc1234"]`, 1), "", 200, false},
		{"github", "github", strings.Replace(push, `"refs/heads/main"`, `42`, 1), "", 200, false},
		{"github", "github", push, "", 200, true},
		{"github", "github2", push, "", 200, false},
		{"github", "github2", strings.Replace(push, "id\":2", "id\":3", 1), "", 200, true},
		{"github", "github", strings.Replace(push, "id\":2", "id\":4", 1), "", 200, true},
		{"github", "gitea", push, "", 200, false},
		{"gitea", "gitea", "payload=" + url.QueryEscape(push), "X-Gitea-Signature", 200, true},
		{"gitea", "gitea", strings.Replace(push, "main", "other", 1), "X-Gitea-Signature", 200, false},
		{"gitea", "gitea", strings.Replace(push, "888", "987", 1), "X-Gitea-Signature", 200, false},
		{"gitea", "gitea", strings.Replace(push, `"abc1234"`, `[]`, 1), "X-Gitea-Signature", 200, false},
		{"gitea", "gitea", strings.Replace(push, `"after"`, `"commits":[{"message":"[skip ci]"}],"after"`, 1), "X-Gitea-Signature", 200, false},
		{"gitea", "gitea", push, "missing", 401, false},
		{"gitea", "gitea", push, "wrong", 401, false},
		{"gitea", "gitea", push, "X-Hub-Signature-256", 200, true},
		{"gitea", "gitea", push, "X-Forgejo-Signature", 200, true},
		{"gitea", "gitea", push, "X-Gitea-Signature", 200, true},
		{"gitlab", "gitlab", system, "", 200, true},
		{"gitlab", "gitlab", strings.Replace(system, "main", "another", 1), "", 200, false},
		{"gitlab", "gitlab", strings.Replace(system, "888", "123", 1), "", 200, false},
		{"gitlab", "gitlab", system, "wrong", 401, false},
		{"gitlab", "gitlab", system, "missing", 401, false},
		{"gitlab", "gitea", system, "", 200, false},
		{"gitlab", "gitlab", strings.Replace(system, "push", "user_create", 1), "", 200, false},
		{"gitlab", "gitlab", system, "project", 200, false},
		{"gitlab", "gitlab", `{"object_kind":"push","project":{"id":888},"ref":"refs/heads/main","after":"abc1234"}`, "project", 200, true},
		{"github", "github", strings.Replace(push, "refs/heads", "refs/tags", 1), "", 200, false},
		{"github", "github", strings.Replace(push, "refs/heads/", "", 1), "", 200, false},
		{"github", "github", strings.Replace(push, "abc1234", "0000000", 1), "", 200, false},
	} {
		src := sources[tc.source]
		d.Update(f.row, map[string]any{"source_type": app.Class(src.T.Name), "source_id": src.ID(), "repository_project_id": 888})
		req := httptest.NewRequest("POST", "/webhooks/source/"+tc.provider+"/events?ref=refs/heads/main&after=abc1234", strings.NewReader(tc.body))
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(tc.body))
		sig := hex.EncodeToString(mac.Sum(nil))
		h := req.Header
		switch tc.provider {
		case "github":
			h.Set("X-GitHub-Event", "push")
			h.Set("X-GitHub-Hook-Installation-Target-Id", "5")
			h.Set("X-Hub-Signature-256", "sha256="+sig)
		case "gitea":
			h.Set("X-Gitea-Event", "push")
			switch tc.header {
			case "missing":
			case "wrong":
				h.Set("X-Gitea-Signature", "bad")
			case "X-Hub-Signature-256":
				h.Set(tc.header, "sha256="+sig)
			default:
				h.Set(tc.header, sig)
			}
		case "gitlab":
			h.Set("X-Gitlab-Event", "System Hook")
			if tc.header == "project" {
				h.Set("X-Gitlab-Event", "Push Hook")
			}
			if tc.header != "missing" {
				h.Set("X-Gitlab-Token", secret)
			}
			if tc.header == "wrong" {
				h.Set("X-Gitlab-Token", "wrong")
			}
		}
		w := httptest.NewRecorder()
		f.Webhooks().ServeHTTP(w, req)
		queued := d.One("application_deployment_queues", "application_id=?", f.row.ID())
		if w.Code != tc.status || (queued != nil) != tc.deploy || queued != nil && queued.Str("commit") != "abc1234" {
			t.Errorf("%d %d: %s", i, w.Code, w.Body)
		}
		if queued != nil {
			d.Delete(queued)
		}
	}
}

func TestPreviewBranchChange(t *testing.T) {
	for _, provider := range []string{"github", "gitlab", "gitea"} {
		t.Run(provider, func(t *testing.T) {
			f := commonFixture(t, "applications")
			d := f.DB
			d.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1")
			d.Exec("UPDATE application_settings SET is_preview_deployments_enabled=1")
			const secret = "fixture-webhook-value"
			values := map[string]any{"team_id": 0, "name": provider, "html_url": "https://git.example", "api_url": "https://git.example", "webhook_secret": secret}
			if provider == "gitlab" {
				delete(values, "webhook_secret")
				values["webhook_token"] = secret
			}
			if provider == "github" {
				values["app_id"] = 5
				values["installation_id"] = 2
			}
			src := d.Create(provider+"_apps", values)
			d.Update(f.row, map[string]any{"build_pack": "nixpacks", "git_branch": "main", "git_repository": "org/demo", "manual_webhook_secret_" + provider: secret, "source_type": app.Class(src.T.Name), "source_id": src.ID(), "repository_project_id": 888})
			other := resource.Clone(f.App, d, f.row, d.Find("standalone_dockers", 0), f.row.Int("environment_id"), "other", false)
			d.Update(other, card{"git_repository": "org/another", "repository_project_id": 999, "manual_webhook_secret_" + provider: secret})
			sibling := d.Create("application_previews", card{"application_id": other.ID(), "pull_request_id": 3, "pull_request_html_url": "https://git.example/another/pull/3"})
			for _, suffix := range []string{"", "/manual"} {
				p := d.Create("application_previews", map[string]any{"application_id": f.row.ID(), "pull_request_id": 3, "pull_request_html_url": "https://git.example/pull/3"})
				for _, act := range []string{"opened", "closed"} {
					raw := `{"repository":{"id":888,"full_name":"org/demo"},"installation":{"id":2},"action":"` + act + `","number":3,"pull_request":{"html_url":"https://git.example/pull/3","base":{"ref":"other","repo":{"id":888}},"head":{"ref":"feature","repo":{"id":888}}}}`
					if provider == "gitlab" {
						raw = `{"object_kind":"merge_request","project":{"id":888,"path_with_namespace":"org/demo"},"object_attributes":{"action":"` + act + `","iid":3,"source_branch":"feature","target_branch":"other","source_project_id":888,"target_project_id":888}}`
					}
					req := httptest.NewRequest("POST", "/webhooks/source/"+provider+"/events"+suffix, strings.NewReader(raw))
					mac := hmac.New(sha256.New, []byte(secret))
					mac.Write([]byte(raw))
					req.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
					req.Header.Set("X-GitHub-Event", "pull_request")
					req.Header.Set("X-GitHub-Hook-Installation-Target-Id", "5")
					req.Header.Set("X-Gitea-Event", "pull_request")
					req.Header.Set("X-Gitlab-Token", secret)
					w := httptest.NewRecorder()
					f.Webhooks().ServeHTTP(w, req)
					f.Jobs.Drain()
					if w.Code != 200 || d.Find("application_previews", sibling.ID()) == nil || (d.Find("application_previews", p.ID()) == nil) != (act == "closed") || d.Count("application_deployment_queues", "") != 0 {
						t.Fatal(suffix, act, w.Code, w.Body)
					}
				}
			}
		})
	}
}

func TestSourceKeyOwnership(t *testing.T) {
	f := commonFixture(t, "applications")
	d := f.DB
	other := d.Create("teams", map[string]any{"name": "other"})
	priv, _, err := sshkey.Generate(0)
	if err != nil {
		t.Fatal(err)
	}
	key := d.Create("private_keys", map[string]any{"name": "external", "team_id": other.ID(), "private_key": priv})
	source := d.Create("github_apps", map[string]any{"name": "hub", "team_id": 0, "private_key_id": key.ID(), "api_url": "https://api.github.com", "html_url": "https://github.com"})
	f.path = "/api/v1/github-apps/" + source.Str("id")
	f.call("PATCH", "", `{"private_key_uuid":"`+key.UUID()+`"}`, 404)
	d.Update(f.row, map[string]any{"source_type": app.Class("gitlab_apps"), "source_id": source.ID()})
	f.call("DELETE", "", "", 200)
	if d.Find("private_keys", key.ID()) == nil {
		t.Fatal("deleted foreign key")
	}
}

func TestManualPushScope(t *testing.T) {
	f := commonFixture(t, "applications")
	d := f.DB
	f.Jobs.Register("application_deployment", app.Kind{})
	d.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1")
	d.Update(f.row, card{"build_pack": "nixpacks", "git_branch": "main", "git_repository": "https://github.com/org/demo.git", "manual_webhook_secret_github": "fixture-webhook-value"})
	clone := resource.Clone(f.App, d, f.row, d.Find("standalone_dockers", 0), f.row.Int("environment_id"), "copy", false)
	d.Exec("UPDATE application_settings SET is_auto_deploy_enabled=1")
	secret := clone.Str("manual_webhook_secret_github")
	send := func(branch, key string) int {
		raw := `{"repository":{"full_name":"org/demo"},"ref":"` + branch + `","after":"abcdef123"}`
		req := httptest.NewRequest("POST", "/webhooks/source/github/events/manual", strings.NewReader(raw))
		mac := hmac.New(sha256.New, []byte(key))
		mac.Write([]byte(raw))
		req.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		req.Header.Set("X-GitHub-Event", "push")
		w := httptest.NewRecorder()
		f.Webhooks().ServeHTTP(w, req)
		return w.Code
	}
	const main = "refs/heads/main"
	for _, ref := range []string{"refs/tags/main", "refs/pull/main", "main", "refs/heads/other", "refs/heads/refs/heads/main"} {
		if send(ref, secret) != 200 || d.Count("application_deployment_queues", "") != 0 {
			t.Error(ref)
		}
	}
	for range 35 {
		if send(main, "0") != 200 {
			t.Fatal("identical redelivery consumed another attempt")
		}
	}
	for i := range 30 {
		if got := send(main, strconv.Itoa(i)); got != 200 {
			t.Fatal(i, got)
		}
	}
	if send(main, "fixture-webhook-value") != 429 {
		t.Fatal("locked secret revealed a correct guess")
	}
	if send(main, "wrong") != 429 {
		t.Fatal("short secret should be throttled")
	}
	if send(main, secret) != 200 || d.Count("application_deployment_queues", "") != 1 || !d.Exists("application_deployment_queues", "application_id=?", clone.ID()) {
		t.Fatal("source lock must not block clone")
	}
	d.Update(f.row, card{"git_branch": "refs/heads/main", "manual_webhook_secret_github": secret})
	if send("refs/heads/refs/heads/main", secret) != 200 || !d.Exists("application_deployment_queues", "application_id=?", f.row.ID()) {
		t.Fatal("branch containing refs/heads")
	}
}

func TestRollbackImages(t *testing.T) {
	f := commonFixture(t, "applications")
	d, r := f.DB, f.row
	d.Update(r, card{"build_pack": "nixpacks", "git_repository": "org/demo", "git_branch": "main", "docker_registry_image_name": "org/example"})
	add := func(commit, status string, pr int) {
		q := d.Create("application_deployment_queues", card{"deployment_uuid": store.NewID(), "application_id": r.ID(), "commit": commit, "status": status, "pull_request_id": pr})
		d.Exec("UPDATE application_deployment_queues SET updated_at=datetime('2026-01-01', '+' || id || ' hours') WHERE id=?", q.ID())
	}
	images := func() []any { return f.call("GET", "/rollback-images", "", 200).(card)["images"].([]any) }
	for _, commit := range []string{"aaaaaaa", "bbbbbbb", "aaaaaaa", "HEAD"} {
		add(commit, "finished", 0)
	}
	add("ccccccc", "failed", 0)
	add("ddddddd", "finished", 1)
	if rows := images(); len(rows) != 2 || rows[0].(card)["tag"] != "aaaaaaa" || rows[1].(card)["tag"] != "bbbbbbb" {
		t.Fatal(rows)
	}
	for i := range 12 {
		add("release"+strconv.Itoa(i), "finished", 0)
	}
	if rows := images(); len(rows) != 10 || rows[0].(card)["tag"] != "release11" {
		t.Fatal(rows)
	}
	for _, pack := range []string{"dockerimage", "dockerfile", "dockercompose"} {
		values := card{"build_pack": pack, "dockerfile": nil}
		if pack == "dockerfile" {
			values["dockerfile"] = "FROM nginx"
		}
		d.Update(r, values)
		if rows := images(); len(rows) > 0 {
			t.Error(pack, rows)
		}
	}
	d.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1")
	d.Update(r, card{"docker_compose_raw": "services:\n  web: {image: nginx}\n  api: {image: alpine}"})
	f.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "docker images") {
			return remote.Result{Stdout: r.UUID() + "_web#abc1234#today\n" + r.UUID() + "_api#abc1234#today\n" + r.UUID() + "_web#pr-5#today"}
		}
		return remote.Result{Stdout: `{"ID":"1","State":"running","Image":"` + r.UUID() + `_web:abc1234"}`}
	}}
	if rows := images(); len(rows) != 1 || rows[0].(card)["is_current"] != true {
		t.Error(rows)
	}
}

func TestManualRepositoryMatch(t *testing.T) {
	f := commonFixture(t, "applications")
	d := f.DB
	f.Jobs.Register("application_deployment", app.Kind{})
	d.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1")
	const secret = "manual-hook-test-fixture-32-chars"
	d.Update(f.row, card{"build_pack": "nixpacks", "git_repository": "git@forge.example:acme/web_app.git", "git_branch": "main"})
	dest := d.Find("standalone_dockers", 0)
	second := resource.Clone(f.App, d, f.row, dest, f.row.Int("environment_id"), "second", false)
	third := resource.Clone(f.App, d, f.row, dest, f.row.Int("environment_id"), "third", false)
	d.Update(second, card{"git_repository": "https://forge.example/acme/web_app.git/"})
	d.Update(third, card{"git_repository": "https://other.example/acme/web_app.git"})
	for _, provider := range []string{"github", "gitlab", "gitea", "bitbucket"} {
		field := "manual_webhook_secret_" + provider
		for _, r := range []*store.Row{f.row, second} {
			generated := r.Str(field)
			if len(generated) != 40 || d.Value("SELECT "+field+" FROM applications WHERE id=?", r.ID()) == generated {
				t.Fatal(provider, "missing or unencrypted webhook secret")
			}
			d.Update(r, card{field: secret})
		}
		d.Update(third, card{field: "other-organization-fixture-secret"})
		send := func(repo, branch, key string, form bool) string {
			raw := `{"repository":{"full_name":"REPO"},"ref":"refs/heads/BRANCH","after":"abcdef1"}`
			if provider == "gitlab" {
				raw = `{"object_kind":"push","project":{"path_with_namespace":"REPO"},"ref":"refs/heads/BRANCH","after":"abcdef1"}`
			}
			if provider == "bitbucket" {
				raw = `{"repository":{"full_name":"REPO"},"push":{"changes":[{"new":{"type":"branch","name":"BRANCH","target":{"hash":"abcdef1"}}}]}}`
			}
			raw = strings.NewReplacer("REPO", repo, "BRANCH", branch).Replace(raw)
			if form {
				raw = "payload=" + url.QueryEscape(raw)
			}
			req := httptest.NewRequest("POST", "/webhooks/source/"+provider+"/events/manual?ref=refs/heads/main&after=abcdef2", strings.NewReader(raw))
			mac := hmac.New(sha256.New, []byte(key))
			mac.Write([]byte(raw))
			sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
			h := req.Header
			if form {
				h.Set("Content-Type", "application/x-www-form-urlencoded")
			}
			h.Set("X-GitHub-Event", "push")
			h.Set("X-Gitea-Event", "push")
			h.Set("X-Hub-Signature-256", sig)
			h.Set("X-Event-Key", "repo:push")
			h.Set("X-Hub-Signature", sig)
			h.Set("X-Gitlab-Token", key)
			w := httptest.NewRecorder()
			f.Webhooks().ServeHTTP(w, req)
			if w.Code != 200 {
				t.Fatal(provider, w.Code, w.Body.String())
			}
			return w.Body.String()
		}
		const repo = "acme/web_app"
		d.Exec("UPDATE application_settings SET is_auto_deploy_enabled=1")
		for _, form := range []bool{true, false} {
			for _, other := range []string{"acme/web", "acme/webXapp", "acme/.git", "acme/web_app_more"} {
				if result := send(other, "main", secret, form); other == "acme/.git" && !strings.Contains(result, "Invalid repository") {
					t.Fatal(result)
				}
			}
			send(repo, "other", secret, form)
			unknown := send("acme/unknown", "main", secret, form)
			if denied := send(repo, "main", "incorrect", form); denied != unknown || !strings.Contains(denied, "No matching application or invalid signature") {
				t.Fatal(provider, denied, unknown)
			}
			send(repo, "main", "", form)
			send("", "main", secret, form)
			if d.Count("application_deployment_queues", "") != 0 {
				t.Fatal(provider, "unmatched delivery")
			}
			result := send(repo, "main", secret, form)
			if d.Count("application_deployment_queues", "") != 2 || d.Exists("application_deployment_queues", "application_id=? OR \"commit\"!='abcdef1'", third.ID()) {
				t.Fatal(provider, form, result)
			}
			d.Exec("DELETE FROM application_deployment_queues")
		}
		d.Exec("UPDATE application_settings SET is_auto_deploy_enabled=0")
		if result := send(repo, "main", secret, false); !strings.Contains(result, "disabled") || d.Exists("application_deployment_queues", "") {
			t.Error(provider, result)
		}
	}
}
func TestSourceDeleteRollback(t *testing.T) {
	a := apptest.New(t)
	New(a)
	d := a.DB
	key, _, err := sshkey.Generate(0)
	if err != nil {
		t.Fatal(err)
	}
	private := d.Create("private_keys", card{"name": "fixture", "team_id": 0, "private_key": key})
	src := d.Create("github_apps", card{"api_url": "https://api.github.com", "html_url": "https://github.com", "team_id": 0, "name": "demo", "private_key_id": private.ID()})
	d.Exec("CREATE TRIGGER refuse_delete BEFORE DELETE ON github_apps BEGIN SELECT RAISE(ABORT,'blocked'); END")
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("expected a rollback")
			}
		}()
		d.Delete(src)
	}()
	if d.Find("private_keys", private.ID()) == nil || d.Find("github_apps", src.ID()) == nil {
		t.Fatal("partial source deletion")
	}
	d.Exec("DROP TRIGGER refuse_delete")
	d.Delete(d.Find("github_apps", src.ID()))
	if d.Find("private_keys", private.ID()) != nil {
		t.Fatal("unused key retained")
	}
}

func TestRepositoryURLs(t *testing.T) {
	for _, value := range []string{"https://github.com/org/demo.git", "https://tangled.sh/@user/demo", "https://git.sr.ht/~user/demo", "git@github.com:org/demo.git", "ssh://git@gitlab.example:2222/org/demo", "git://example.org/project"} {
		if len(repositoryErrors(value)) != 0 {
			t.Error(value)
		}
	}
	for _, value := range []string{"file:///tmp/repo", "https://host/org/repo?private=yes", "https://host/a%0ab", "https://host/a#branch", "git@host:repo;other"} {
		if len(repositoryErrors(value)) == 0 {
			t.Error(value)
		}
	}
}

func TestSourceListVisibility(t *testing.T) {
	f := commonFixture(t, "applications")
	foreign := f.DB.Create("teams", card{"name": "outside"})
	for _, provider := range []string{"github", "gitlab", "gitea"} {
		for _, name := range []string{"own", "shared", "private"} {
			id := foreign.ID()
			if name == "own" {
				id = 0
			}
			f.DB.Create(provider+"_apps", card{"name": name + "-source", "team_id": id, "html_url": "https://git.example.org", "api_url": "https://git.example.org", "client_secret": name + "-credential", "is_system_wide": name == "shared"})
		}
		f.path = "/api/v1/" + provider + "-apps"
		for _, abilities := range [][]string{{"read"}, {"read", "read:sensitive"}, {"root"}} {
			f.token, _ = CreateToken(f.DB, 0, 0, "list", abilities, nil)
			raw := string(store.AppendJSON(nil, f.call("GET", "", "", 200)))
			if !strings.Contains(raw, "own-source") || !strings.Contains(raw, "shared-source") || strings.Contains(raw, "private-source") || strings.Contains(raw, "shared-credential") || strings.Contains(raw, "own-credential") != (len(abilities) > 1 || abilities[0] == "root") {
				t.Error(provider, abilities)
			}
		}
	}
}
