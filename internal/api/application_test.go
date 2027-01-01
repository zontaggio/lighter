package api

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/env"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

func TestApplicationPatch(t *testing.T) {
	f := commonFixture(t, "applications")
	get := func() *store.Row { return f.DB.Find("applications", f.row.ID()) }
	settings := func() *store.Row { return f.DB.One("application_settings", "application_id=?", f.row.ID()) }
	patch := func(k string, v any, status int) {
		data, _ := json.Marshal(map[string]any{k: v})
		f.call("PATCH", "", string(data), status)
	}
	for _, key := range strings.Fields("is_auto_deploy_enabled is_preview_deployments_enabled include_source_commit_in_build use_build_secrets is_static is_git_shallow_clone_enabled is_preserve_repository_enabled is_git_submodules_enabled is_git_lfs_enabled is_pr_deployments_public_enabled") {
		for _, v := range []bool{true, false} {
			patch(key, v, 200)
			patch(key, "invalid", 422)
			if settings().Bool(key) != v {
				t.Error(key, v)
			}
		}
	}
	for key, values := range map[string][]any{
		"ports_mappings":             {"8080:80", "8080:80/udp", "8080:80/sctp", "8000-8010:8000-8010", "127.0.0.1:8080:80", "[::1]::80", "53:53/tcp,53:53/udp", "127.0.0.1:8080:80,10.0.0.1:8080:80", "127.0.0.1::80,127.0.0.1::81", nil},
		"git_branch":                 {"feature/safe-branch_1.2.3"},
		"health_check_type":          {"cmd", "http"},
		"health_check_host":          {"localhost", "127.0.0.1", "::1", "[::1]", "2a01:4f8::1"},
		"health_check_method":        {"GET", "HEAD", "POST", "OPTIONS"},
		"health_check_scheme":        {"http", "https"},
		"health_check_path":          {"/api/health"},
		"health_check_response_text": {"OK", strings.Repeat("z", 255), nil},
		"health_check_return_code":   {int64(100), int64(404), int64(599)},
		"health_check_command":       {"pg_isready", "pg_isready -U postgres", "redis-cli ping", "curl -f http://localhost:8080/health", "wget -q -O- http://localhost/health", "mysqladmin ping -h 127.0.0.1", strings.Repeat("a", 1000), nil},
		"docker_registry_image_name": {"registry.example.com:5000/team/app"},
		"docker_registry_image_tag":  {"v1.2.3"},
	} {
		for _, v := range values {
			patch(key, v, 200)
			if get().Get(key) != v {
				t.Error(key, get().Get(key), v)
			}
		}
	}
	for key, values := range map[string][]string{
		"ports_mappings":      {"8080", "8080:80/icmp", "8080:80;id", "8080:80,8080:81", "8080:80,8080:81/tcp", "127.0.0.1:8080:80,127.0.0.1:8080:81"},
		"git_branch":          {"feature/`id`", "HEAD", "a..b", "bad.lock"},
		"health_check_type":   {"invalid"},
		"health_check_host":   {":::1", "[::1", "localhost; id", "[::1];id", "[127.0.0.1]"},
		"health_check_scheme": {"ftp"}, "health_check_method": {"GET; id"}, "health_check_port": {"80; id"},
		"health_check_path": {"/$(id)"}, "health_check_response_text": {"OK\nvalue", strings.Repeat("a", 256)},
		"health_check_return_code":   {"99", "600", "abc"},
		"health_check_command":       {"pg_isready; id", "redis-cli ping | cat", "curl localhost && id", "echo $(whoami)", "cat file > output", "curl `whoami`", "cmd & background", `echo "hello"`, "echo 'hello'", "cmd\nother", strings.Repeat("a", 1001)},
		"docker_registry_image_name": {"team/image$(id)"},
		"docker_registry_image_tag":  {"latest$(id)"},
		"domains":                    {"https://*.example.com"},
		"git_repository":             {"--upload-pack", "-u/x", "/root/.ssh", "git@github.com:org/repo.git;id"},
		"custom_nginx_configuration": {"not base64"},
		"dockerfile":                 {"invalid", base64.StdEncoding.EncodeToString([]byte("FROM scratch"))},
	} {
		for _, v := range values {
			patch(key, v, 422)
			if get().Has(key) && get().Str(key) == v {
				t.Error(key, v)
			}
		}
	}
	f.call("PATCH", "", `{"custom_internal_name":"test","is_consistent_container_name_enabled":false}`, 422)
	for _, key := range []string{"is_http_basic_auth_enabled", "gpu_driver"} {
		f.call("PATCH", "", `{"is_preview_deployments_enabled":true,"`+key+`":null}`, 422)
		if settings().Bool("is_preview_deployments_enabled") {
			t.Fatal("partial settings update", key)
		}
	}
	for _, key := range []string{"stop_grace_period", "traefik_certificate_resolver"} {
		for _, v := range []any{nil, ""} {
			patch(key, v, 200)
			if !settings().Null(key) {
				t.Error(key, "not cleared")
			}
		}
	}
	for _, v := range []int64{1, 300, 3600} {
		patch("stop_grace_period", v, 200)
		if settings().Int("stop_grace_period") != v {
			t.Error("stop period", v)
		}
	}
	for _, v := range []any{0, -1, 3601, "10abc", 1.9} {
		patch("stop_grace_period", v, 422)
	}
	patch("domains", "https://labels.example.org", 200)
	for _, resolver := range []string{"custom-issuer", "none"} {
		patch("traefik_certificate_resolver", resolver, 200)
		labels, _ := base64.StdEncoding.DecodeString(get().Str("custom_labels"))
		if strings.Contains(string(labels), "certresolver="+resolver) != (resolver != "none") || strings.Contains(string(labels), "certresolver=letsencrypt") {
			t.Error("labels of the old resolver", string(labels))
		}
	}
	patch("traefik_certificate_resolver", "custom-issuer", 200)
	patch("traefik_certificate_resolver", "bad resolver", 422)
	if settings().Str("traefik_certificate_resolver") != "custom-issuer" {
		t.Error("resolver changed")
	}
	patch("git_repository", "git@github.com:org/other-repo.git", 200)
	f.DB.Update(f.row, map[string]any{"git_repository": "legacy value"})
	patch("git_repository", "legacy value", 200)
	patch("custom_internal_name", "test", 200)
	if !settings().Bool("is_consistent_container_name_enabled") {
		t.Error("inconsistent name")
	}
	for _, value := range []any{nil, ""} {
		patch("custom_internal_name", value, 200)
	}
	for _, key := range []string{"dockerfile", "custom_nginx_configuration"} {
		f.DB.Update(f.row, map[string]any{"build_pack": "dockerfile", "dockerfile": "FROM scratch", "custom_healthcheck_found": true, "health_check_interval": 30})
		text := "FROM nginx:alpine\n"
		patch(key, base64.StdEncoding.EncodeToString([]byte(text)), 200)
		if get().Str(key) != text {
			t.Error(key)
		}
		if key == "dockerfile" {
			if get().Bool("custom_healthcheck_found") || get().Int("health_check_interval") != 5 {
				t.Error("stale Dockerfile healthcheck")
			}
			patch(key, text, 422)
		} else {
			patch(key, nil, 200)
			if !get().Null(key) {
				t.Error("not cleared")
			}
		}
	}
}

func TestPublicRepositories(t *testing.T) {
	f := commonFixture(t, "applications")
	f.path = "/api/v1/applications/public"
	e := f.DB.Find("environments", f.row.Get("environment_id"))
	in := map[string]any{"project_uuid": f.DB.Find("projects", e.Get("project_id")).UUID(), "environment_uuid": e.UUID(), "server_uuid": f.DB.Find("servers", 0).UUID(), "build_pack": "railpack", "git_branch": "main", "ports_exposes": "3000", "autogenerate_domain": false, "use_build_secrets": true}
	for repo, want := range map[string]string{
		"custom-user@git.example.com:2222/org/repo.git":       "https://git.example.com/org/repo.git",
		"custom-user@git.example.com:org/repo.git":            "https://git.example.com/org/repo.git",
		"ssh://custom-user@git.example.com:2222/org/repo.git": "https://git.example.com/org/repo.git",
		"https://gitlab.com/org/repo":                         "https://gitlab.com/org/repo",
		"https://github.com/org/repo":                         "org/repo",
	} {
		in["git_repository"] = repo
		data, _ := json.Marshal(in)
		id := f.call("POST", "", string(data), 201).(map[string]any)["uuid"]
		r := f.DB.One("applications", "uuid=?", id)
		if r.Str("git_repository") != want || want == "org/repo" && (r.Str("source_type") != app.Class("github_apps") || r.Int("source_id") != 0) {
			t.Error(repo, r.Str("git_repository"))
		}
		if !f.DB.One("application_settings", "application_id=?", r.ID()).Bool("use_build_secrets") {
			t.Error("secrets off")
		}
	}
	in["git_repository"] = "https://git.example.org/org/demo.git"

	post := func(code int) map[string]any {
		t.Helper()
		raw, _ := json.Marshal(in)
		return f.call("POST", "", string(raw), code).(map[string]any)
	}
	in["domains"] = "https://*.example.org"
	post(422)
	delete(in, "domains")
	in["is_preview_deployments_enabled"] = "yes"
	post(422)
	in["is_preview_deployments_enabled"] = true
	delete(in, "autogenerate_domain")
	in["custom_nginx_configuration"] = base64.StdEncoding.EncodeToString([]byte("server {}"))
	in["custom_internal_name"] = "worker"
	in["is_consistent_container_name_enabled"] = false
	post(422)
	delete(in, "is_consistent_container_name_enabled")
	created := f.DB.ByUUID("applications", post(201)["uuid"].(string))
	if created.Str("custom_nginx_configuration") != "server {}" {
		t.Fatal("nginx configuration not decoded")
	}
	delete(in, "custom_nginx_configuration")
	flags := f.DB.One("application_settings", "application_id=?", created.ID())
	if created.Blank("fqdn") || !flags.Bool("is_preview_deployments_enabled") {
		t.Fatal("missing generated domain or preview setting")
	}
	if flags.Str("custom_internal_name") != "worker" || !flags.Bool("is_consistent_container_name_enabled") {
		t.Fatal("inconsistent name at creation")
	}
	delete(in, "custom_internal_name")
	in["git_https_username"] = "fixture"
	post(422)
	in["git_https_password"] = "fixture-password"
	id := post(201)["uuid"].(string)
	in["git_repository"] = "https://github.com/org/demo"
	post(422)
	f.path = "/api/v1/applications/private-deploy-key"
	post(422)
	f.path = "/api/v1/applications/" + id
	get := func() *store.Row { return f.DB.ByUUID("applications", id) }
	check := func(want string) {
		t.Helper()
		r := get()
		if r.Str("git_https_password") != want || f.DB.Value("SELECT git_https_password FROM applications WHERE id=?", r.ID()) == want {
			t.Fatal("password storage")
		}
		data := f.call("GET", "", "", 200).(map[string]any)
		if _, ok := data["git_https_password"]; ok || data["git_https_username"] != "fixture" {
			t.Fatal("credential visibility")
		}
		_, locked := env.New(f.DB, r).LogSecrets(nil, false)
		if !slices.Contains(locked, want) || !slices.Contains(locked, app.GitBasic(r)) {
			t.Fatal("incomplete log redaction")
		}
	}
	check("fixture-password")
	f.call("PATCH", "", `{"git_https_password":"new-value"}`, 200)
	check("new-value")
	// The stored password stays with its host: another host would receive it with the next clone.
	repository := get().Str("git_repository")
	f.call("PATCH", "", `{"git_repository":"`+strings.TrimSuffix(repository, ".git")+`-two.git"}`, 200)
	check("new-value")
	f.call("PATCH", "", `{"git_repository":"https://elsewhere.example.org/org/demo.git"}`, 200)
	if !get().Null("git_https_username") || !get().Null("git_https_password") {
		t.Error("another host gets the password")
	}
	f.call("PATCH", "", `{"git_repository":"`+repository+`","git_https_username":"fixture","git_https_password":"new-value"}`, 200)
	check("new-value")
	f.call("PATCH", "", `{"git_https_password":null}`, 200)
	if !get().Null("git_https_username") || !get().Null("git_https_password") {
		t.Error("incomplete removal")
	}
	f.DB.Update(get(), card{"private_key_id": 0})
	f.call("PATCH", "", `{"git_https_password":"rejected"}`, 422)
	other := f.DB.Create("teams", card{"name": "other"})
	f.DB.Create("team_user", card{"team_id": other.ID(), "user_id": 0, "role": "owner"})
	f.token, _ = CreateToken(f.DB, 0, other.ID(), "outside", []string{"root"}, nil)
	f.call("PATCH", "", `{"git_https_password":"rejected"}`, 404)
	if !get().Null("git_https_password") {
		t.Fatal("replaced after rejection")
	}
}

func TestGitCredentialVisibility(t *testing.T) {
	f := commonFixture(t, "applications")
	const plain = "https://git.example.org/org/repo"
	const full = "https://user:example@git.example.org/org/repo"
	f.DB.Update(f.row, map[string]any{"build_pack": "railpack", "git_repository": full})
	for _, sensitive := range []bool{false, true} {
		abilities := []string{"read", "write"}
		want := plain
		if sensitive {
			abilities = append(abilities, "read:sensitive")
			want = full
		}
		f.token, _ = CreateToken(f.DB, 0, 0, "test", abilities, nil)
		if got := f.call("GET", "", "", 200).(map[string]any)["git_repository"]; got != want {
			t.Error("visibility", sensitive)
		}
		f.call("PATCH", "", `{"git_repository":"`+plain+`"}`, 200)
		if (f.DB.Find("applications", f.row.ID()).Str("git_repository") == plain) != sensitive {
			t.Error("round trip", sensitive)
		}
	}
}

func TestApplicationDomains(t *testing.T) {
	f := commonFixture(t, "applications")
	const legacy = "https://example.com,https://*.example.com"
	f.DB.Exec("UPDATE applications SET fqdn=? WHERE id=?", legacy, f.row.ID())
	f.call("PATCH", "", `{"start_command":"node scripts/serve-prod.mjs"}`, 200)
	if f.DB.Find("applications", f.row.ID()).Str("fqdn") != legacy {
		t.Fatal("unrelated update changed wildcard domain")
	}
	for _, input := range []string{`"https://one.example.org"`, `""`, `"https://two.example.org"`, "null"} {
		f.call("PATCH", "", `{"domains":`+input+`}`, 200)
		if got := f.DB.Find("applications", f.row.ID()); got.Blank("fqdn") != (input == "null" || input == `""`) {
			t.Error(input)
		}
	}
	f.call("PATCH", "", `{"domains":"https://*.example.org","force_domain_override":true}`, 422)
	f.call("PATCH", "", `{"domains":"https://shared.example.org"}`, 200)
	e := f.DB.Find("environments", f.row.Get("environment_id"))
	f.path = "/api/v1/applications/public"
	in := map[string]any{"project_uuid": f.DB.Find("projects", e.Get("project_id")).UUID(), "environment_uuid": e.UUID(), "server_uuid": f.DB.Find("servers", 0).UUID(), "build_pack": "dockercompose", "git_repository": "https://github.com/org/repo", "git_branch": "main", "ports_exposes": "3000", "autogenerate_domain": false}
	for _, tc := range []struct {
		domain    string
		duplicate bool
		status    int
	}{{"https://shared.example.org", false, 409}, {"https://duplicate.example.org", true, 422}} {
		entries := []map[string]string{{"name": "web", "domain": tc.domain}}
		if tc.duplicate {
			entries = append(entries, map[string]string{"name": "worker", "domain": tc.domain})
		}
		in["docker_compose_domains"] = entries
		for _, force := range []bool{false, true} {
			in["force_domain_override"] = force
			data, _ := json.Marshal(in)
			if force {
				f.call("POST", "", string(data), 201)
			} else {
				f.call("POST", "", string(data), tc.status)
			}
		}
	}
}

func TestManagedLabels(t *testing.T) {
	f := commonFixture(t, "applications")
	labels := func() string {
		raw, err := base64.StdEncoding.DecodeString(f.DB.Find("applications", f.row.ID()).Str("custom_labels"))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	for _, tc := range []struct {
		patch, match string
		present      bool
	}{
		{`{"domains":"https://www.example.org,https://example.org","ports_exposes":"80","is_container_label_readonly_enabled":true,"is_force_https_enabled":true}`, "loadbalancer.server.port=80", true},
		{`{"ports_exposes":"9000"}`, "loadbalancer.server.port=9000", true},
		{`{"redirect":"non-www"}`, "to-non-www.redirectregex", true},
		{`{"is_permanent_redirect_enabled":false}`, "{uri} permanent", false},
		{`{"is_permanent_redirect_enabled":true}`, "{uri} permanent", true},
		{`{"is_permanent_redirect_enabled":true}`, "redirect-to-https-permanent.redirectscheme.permanent=true", true},
		{`{"is_force_https_enabled":false}`, "middlewares=redirect-to-https", false},
	} {
		f.call("PATCH", "", tc.patch, 200)
		if strings.Contains(labels(), tc.match) != tc.present {
			t.Errorf("%s: %s", tc.patch, labels())
		}
	}
	const manual = "label=ação"
	f.call("PATCH", "", `{"is_container_label_readonly_enabled":false,"custom_labels":"`+base64.StdEncoding.EncodeToString([]byte(manual))+`"}`, 200)
	f.call("PATCH", "", `{"redirect":"www","ports_exposes":"85"}`, 200)
	if labels() != manual {
		t.Error("lost manual labels")
	}
	f.call("PATCH", "", `{"is_container_label_readonly_enabled":true}`, 200)
	if strings.Contains(labels(), manual) || !strings.Contains(labels(), "example.org") {
		t.Error("labels not regenerated")
	}
}

func TestRollbackTag(t *testing.T) {
	f := commonFixture(t, "applications")
	const name = "registry.example.org:5000/org/app"
	f.DB.Update(f.row, map[string]any{"docker_registry_image_name": name})
	f.DB.Exec("UPDATE server_settings SET is_usable=1,is_reachable=1")
	for suffix, want := range map[string]any{":release": "release", "@sha256:" + strings.Repeat("a", 64): nil} {
		f.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
			if strings.Contains(cmd, "docker ps") {
				return remote.Result{Stdout: `{"ID":"123","State":"running","Image":"` + name + suffix + `"}`}
			}
			return remote.Result{}
		}}
		if got := f.call("GET", "/rollback-images", "", 200).(map[string]any)["current"]; got != want {
			t.Error(suffix, got)
		}
	}
}

func TestApplicationTransitions(t *testing.T) {
	f := commonFixture(t, "applications")
	pr := f.DB.Create("application_previews", map[string]any{"application_id": f.row.ID(), "pull_request_id": 12, "pull_request_html_url": "https://example.org/pull/12", "is_same_repository": true})
	f.call("PATCH", "", `{"name":"renamed"}`, 200)
	if !f.DB.Find("application_previews", pr.ID()).Bool("is_same_repository") {
		t.Error("name reset trust")
	}
	f.call("PATCH", "", `{"git_repository":"https://github.com/org/new"}`, 200)
	if f.DB.Find("application_previews", pr.ID()).Bool("is_same_repository") {
		t.Error("trust persisted")
	}
	f.DB.Update(f.row, card{"build_pack": "nixpacks"})
	f.DB.Update(f.row, card{"build_pack": "static"})
	if f.row.Str("build_pack") != "static" || !f.row.Null("dockerfile") {
		t.Fatal("unexpected Dockerfile")
	}
	for _, pack := range []string{"nixpacks", "static", "railpack", "dockercompose", "dockerfile"} {
		for from, fields := range map[string]map[string]any{
			"dockerfile":    {"dockerfile": "FROM scratch", "dockerfile_location": "/other", "dockerfile_target_build": "stage", "custom_healthcheck_found": true},
			"dockercompose": {"docker_compose_raw": "services: {}", "docker_compose": "services: {}", "docker_compose_domains": "{}"},
		} {
			if from == pack {
				continue
			}
			fields["build_pack"] = from
			f.DB.Update(f.row, fields)
			delete(fields, "build_pack")
			f.DB.Update(f.row, map[string]any{"build_pack": pack})
			if f.row.Str("build_pack") != pack {
				t.Fatal(pack)
			}
			for k := range fields {
				if !f.row.Null(k) && !(k == "custom_healthcheck_found" && !f.row.Bool(k)) {
					t.Error(from, pack, k)
				}
			}
		}
	}
}

func TestPathIdentifiers(t *testing.T) {
	f := commonFixture(t, "applications")
	db := f.DB
	e := db.Find("environments", f.row.Get("environment_id"))
	p := db.Find("projects", e.Get("project_id"))
	s := db.Find("servers", 0)
	f.path = "/api/v1/"
	for path, r := range map[string]*store.Row{"projects/": p, "servers/": s} {
		f.call("GET", path+"missing?uuid="+r.UUID(), "", 404)
		if got := f.call("GET", path+r.UUID()+"?uuid=unrelated", "", 200).(map[string]any)["uuid"]; got != r.UUID() {
			t.Error(path, got)
		}
	}
	target := db.Create("environments", map[string]any{"name": "staging", "project_id": p.ID()})
	f.call("DELETE", "projects/"+p.UUID()+"/environments/"+target.UUID(), `{"environment_name_or_uuid":"`+e.UUID()+`"}`, 200)
	if db.Find("environments", target.ID()) != nil || db.Find("environments", e.ID()) == nil {
		t.Error("wrong environment deleted")
	}
}

func TestApplicationComposeSubmission(t *testing.T) {
	f := commonFixture(t, "applications")
	e := f.DB.Find("environments", f.row.Get("environment_id"))
	in := map[string]any{"project_uuid": f.DB.Find("projects", e.Get("project_id")).UUID(), "environment_uuid": e.UUID(), "server_uuid": f.DB.Find("servers", 0).UUID(), "build_pack": "dockercompose", "git_repository": "https://github.com/org/repo", "git_branch": "main", "ports_exposes": "3000"}
	f.path = "/api/v1/applications/"
	for _, raw := range []string{"services: {'web;id': {image: nginx}}", "services: {web: {volumes: ['./a;id:/app']}}", "services: {web: {}}\nnetworks: {edge: {name: 'bad$(id)'}}"} {
		in["docker_compose_raw"] = raw
		data, _ := json.Marshal(in)
		f.call("POST", "public", string(data), 422)
	}
	if f.DB.Count("applications", "1") != 1 {
		t.Fatal("unsafe compose stored")
	}
	in["docker_compose_raw"] = "services: {web: {image: nginx}}"
	data, _ := json.Marshal(in)
	id := f.call("POST", "public", string(data), 201).(map[string]any)["uuid"].(string)
	f.call("PATCH", id, `{"docker_compose_raw":"services: {}"}`, 422)
	if r := f.DB.One("applications", "uuid=?", id); !r.Blank("fqdn") || r.Str("docker_compose_raw") != in["docker_compose_raw"] {
		t.Error("unexpected domain or content")
	}
}

func TestPreviewVariables(t *testing.T) {
	f := commonFixture(t, "applications")
	for _, key := range []string{"DEFAULT_FLAGS", "BUILD_ONLY", "RUNTIME_ONLY"} {
		values := map[string]any{"resourceable_type": app.Class("applications"), "resourceable_id": f.row.ID(), "key": key, "value": "ok"}
		if key != "DEFAULT_FLAGS" {
			values["is_runtime"] = key == "RUNTIME_ONLY"
			values["is_buildtime"] = key == "BUILD_ONLY"
		}
		f.DB.Create("environment_variables", values)
		v := f.DB.One("environment_variables", "key=? AND is_preview=1", key)
		if v == nil || v.Bool("is_runtime") != (key != "BUILD_ONLY") || v.Bool("is_buildtime") != (key != "RUNTIME_ONLY") {
			t.Error(key)
		}
	}
}

func TestPreviewContainers(t *testing.T) {
	f := commonFixture(t, "applications")
	f.Remote = &apptest.Remote{Reply: func(string) remote.Result {
		return remote.Result{Stdout: `{"ID":"base","Labels":"coolify.pullRequestId=0"}
{"ID":"legacy"}
{"ID":"one","Labels":"coolify.pullRequestId=1"}
{"ID":"twelve","Labels":"coolify.pullRequestId=12"}
{"ID":"forty","Labels":"a.coolify.pullRequestId=0,a=x,coolify.pullRequestId=0,coolify.pullRequestId=42"}`}
	}}
	for pr, want := range map[int64]string{0: "base legacy", 1: "one", 12: "twelve", 10: "", 42: "forty", -1: "base legacy one twelve forty"} {
		items, err := appContainers(t.Context(), f.App, f.DB.Find("servers", 0), f.row, pr)
		var ids []string
		for _, item := range items {
			ids = append(ids, item.ID)
		}
		if err != nil || strings.Join(ids, " ") != want {
			t.Error(pr, err, ids)
		}
	}
}

func TestDeployPermissions(t *testing.T) {
	f := commonFixture(t, "applications")
	f.token, _ = CreateToken(f.DB, 0, 0, "write", []string{"write"}, nil)
	f.call("PATCH", "", `{"name":"saved"}`, 200)
	for _, flag := range []string{"true", `"false"`, "1"} {
		f.call("PATCH", "", `{"name":"refused","instant_deploy":`+flag+"}", 403)
	}
	f.call("POST", "/start", "", 403)
	if f.DB.Find("applications", f.row.ID()).Str("name") != "saved" || f.DB.Count("application_deployment_queues", "") != 0 {
		t.Fatal("partially applied deployment")
	}
	for _, route := range strings.Fields("applications/public applications/private-github-app applications/private-deploy-key applications/dockerfile applications/dockerimage services databases/postgresql databases/mysql databases/mariadb databases/mongodb databases/redis databases/clickhouse databases/dragonfly databases/keydb databases/sqlite") {
		f.path = "/api/v1/" + route
		f.call("POST", "", `{"instant_deploy":true}`, 403)
	}
}

func TestAdditionalStatus(t *testing.T) {
	f := commonFixture(t, "applications")
	f.row.Set("status", "running:healthy")
	dest := f.DB.Create("additional_destinations", map[string]any{"application_id": f.row.ID(), "server_id": 0, "standalone_docker_id": 0})
	for status, want := range map[string]string{"running": "running:healthy", "running:unhealthy": "running:unhealthy", "exited": "degraded:healthy"} {
		f.DB.Update(dest, map[string]any{"status": status})
		if got := applicationStatus(f.DB, f.row); got != want {
			t.Error(status, got)
		}
	}
}

func TestDomainsByServer(t *testing.T) {
	f := commonFixture(t, "applications")
	d := f.DB
	d.Update(f.row, map[string]any{"fqdn": "https://one.example.org,https://[2001:db8::5]:8080"})
	f.path = "/api/v1/servers/" + d.Find("servers", 0).UUID() + "/domains"
	got, _ := json.Marshal(f.call("GET", "", "", 200))
	if !strings.Contains(string(got), "one.example.org") || !strings.Contains(string(got), "[2001:db8::5]") || strings.Contains(string(got), "8080") {
		t.Error(string(got))
	}
	f.call("GET", "?uuid="+f.row.UUID(), "", 200)
	f.call("GET", "?uuid=missing", "", 404)
	team := d.Create("teams", map[string]any{"name": "other"})
	d.Update(d.One("projects", "name='Project'"), map[string]any{"team_id": team.ID()})
	f.call("GET", "?uuid="+f.row.UUID(), "", 404)
}

func TestTreeLookup(t *testing.T) {
	for _, tc := range []struct {
		path, branch, dir string
		status, n         int
	}{
		{"feature/x/apps/web", "feature/x", "/apps/web", 404, 3}, {"main/1/2/3/4/5/6/7/8/9", "main", "/1/2/3/4/5/6/7/8/9", 404, 10},
		{"feature/testing", "feature/testing", "/", 404, 1}, {"release/v2.0", "release/v2.0", "/", 404, 1}, {strings.Repeat("a/", 2000) + "a", "", "/", 404, 10}, {"feature/x/web", "", "/", 403, 1}, {"feature/x/web", "", "/", 500, 1},
	} {
		calls := 0
		branch, dir := gitHubTree(tc.path, func(s string) int {
			calls++
			if s == tc.branch {
				return 200
			}
			return tc.status
		})
		if calls != tc.n || dir != tc.dir || tc.branch != "" && branch != tc.branch {
			t.Error(calls, branch, dir)
		}
	}
}

func TestDeploymentActions(t *testing.T) {
	for _, action := range []string{"/start", "/restart"} {
		f := commonFixture(t, "applications")
		if !f.Jobs.Has("application_deployment") {
			f.Jobs.Register("application_deployment", app.Kind{})
		}
		f.DB.Exec("UPDATE server_settings SET is_usable=1,is_reachable=1,concurrent_builds=1,deployment_queue_limit=1")
		detail := f.call("GET", "", "", 200).(map[string]any)
		settings := detail["settings"].(map[string]any)
		for _, key := range []string{"id", "application_id", "created_at", "updated_at"} {
			if _, ok := settings[key]; ok {
				t.Fatal(key)
			}
		}
		first := f.call("POST", action, "{}", 200).(map[string]any)["deployment_uuid"].(string)
		if first == "" || !f.DB.Exists("application_deployment_queues", "deployment_uuid=?", first) {
			t.Fatal("missing uuid")
		}
		if action == "/start" {
			again := f.call("POST", action, "{}", 200).(map[string]any)
			if again["deployment_uuid"] != first {
				t.Fatal(again)
			}
		}
		f.call("POST", "/start", `{"force":true}`, 200)
		if out := f.call("POST", action, `{"force":true}`, 429).(map[string]any); out["deployment_uuid"] != nil {
			t.Fatal(out)
		}
	}
}

func TestRailpackSwitch(t *testing.T) {
	f := commonFixture(t, "applications")
	f.call("PATCH", "", `{"build_pack":"unsupported"}`, 422)
	for _, pack := range []string{"dockercompose", "dockerfile"} {
		fields := card{"build_pack": pack, "git_repository": "https://example.org/project", "git_branch": "main"}
		if pack == "dockercompose" {
			fields["docker_compose_raw"] = "services: {}"
			for _, key := range []string{"SERVICE_FQDN_APP", "SERVICE_URL_APP", "REGULAR_VAR"} {
				f.call("POST", "/envs", `{"key":"`+key+`","value":"example.org"}`, 201)
			}
		} else {
			fields["dockerfile"] = "FROM scratch"
			fields["dockerfile_location"] = "/docker/Dockerfile"
			fields["dockerfile_target_build"] = "worker"
		}
		f.DB.Update(f.DB.Find("applications", f.row.ID()), fields)
		f.call("PATCH", "", `{"build_pack":"railpack","install_command":"npm ci","build_command":"npm run build","start_command":"npm start"}`, 200)
		r := f.DB.Find("applications", f.row.ID())
		for _, k := range []string{"docker_compose_raw", "docker_compose", "docker_compose_domains", "dockerfile", "dockerfile_location", "dockerfile_target_build"} {
			if !r.Blank(k) {
				t.Error(pack, k, r.Get(k))
			}
		}
		if r.Str("build_pack") != "railpack" || r.Str("install_command") != "npm ci" || r.Str("build_command") != "npm run build" || r.Str("start_command") != "npm start" || !f.DB.Exists("environment_variables", "key='REGULAR_VAR'") || f.DB.Exists("environment_variables", "key IN ('SERVICE_URL_APP','SERVICE_FQDN_APP')") {
			t.Fatal(pack)
		}
	}
	for _, key := range []string{"RAILPACK_NODE_VERSION", "COOLIFY_FQDN", "LITERAL"} {
		f.call("POST", "/envs", `{"key":"`+key+`","value":"explicit","is_buildtime":true,"is_runtime":false,"is_literal":true}`, 201)
	}
	f.call("PATCH", "/envs", `{"key":"LITERAL","value":"explicit","is_buildtime":false,"is_runtime":true}`, 201)
	for _, k := range []string{"RAILPACK_NODE_VERSION", "COOLIFY_FQDN", "LITERAL"} {
		v := f.DB.One("environment_variables", "key=? AND is_preview=0", k)
		if v == nil || v.Str("value") != "explicit" || v.Bool("is_buildtime") != (k != "LITERAL") || v.Bool("is_runtime") != (k == "LITERAL") || !v.Bool("is_literal") || f.DB.Count("environment_variables", "key=? AND is_preview=1", k) != 1 {
			t.Error(k)
		}
	}
}

func TestDockerImageReferences(t *testing.T) {
	f := commonFixture(t, "applications")
	f.path = "/api/v1/applications"
	d := f.DB
	hash := strings.Repeat("a1", 32)
	for _, tc := range []struct{ raw, tag, name, want string }{
		{"nginx:latest", "", "nginx", "latest"},
		{"ghcr.io/user/api:${API_VERSION:-latest}", "", "ghcr.io/user/api", "${API_VERSION:-latest}"},
		{"[2a01:4f8::1]:5000/app:v2", "", "[2a01:4f8::1]:5000/app", "v2"},
		{"example.com:5000/team/app@sha256:" + hash, "", "example.com:5000/team/app@sha256", hash},
		{"nginx:stable", hash, "nginx@sha256", hash},
		{"nginx:sha256:" + hash, "", "", ""}, {"nginx:latest\nid", "", "", ""}, {"nginx:latest$(id)", "", "", ""}, {"nginx@sha256:abc", "", "", ""},
	} {
		data := card{"project_uuid": d.One("projects", "").UUID(), "environment_name": "production", "server_uuid": d.Find("servers", 0).UUID(), "docker_registry_image_name": tc.raw, "ports_exposes": "80"}
		if tc.tag != "" {
			data["docker_registry_image_tag"] = tc.tag
		}
		raw, _ := json.Marshal(data)
		if tc.name == "" {
			f.call("POST", "/dockerimage", string(raw), 422)
			continue
		}
		created := f.call("POST", "/dockerimage", string(raw), 201).(card)
		r := d.ByUUID("applications", created["uuid"].(string))
		if r.Str("docker_registry_image_name") != tc.name || r.Str("docker_registry_image_tag") != tc.want {
			t.Error(tc.raw, r.Str("docker_registry_image_name"), r.Str("docker_registry_image_tag"))
		}
	}
}

func TestApplicationCommandFields(t *testing.T) {
	f := commonFixture(t, "applications")
	for _, field := range strings.Fields("dockerfile_location docker_compose_location base_directory dockerfile_target_build git_branch install_command build_command start_command docker_compose_custom_start_command docker_compose_custom_build_command custom_docker_run_options") {
		for _, suffix := range []string{";bad", " & bad", " | bad", "$(bad)", "`bad`", "\nbad", "\\bad"} {
			value := "build"
			if strings.Contains(field, "location") || field == "base_directory" {
				value = "/src"
			}
			raw, _ := json.Marshal(map[string]string{field: value + suffix})
			f.call("PATCH", "", string(raw), 422)
		}
	}
}

func TestPopulatedServerRole(t *testing.T) {
	f := commonFixture(t, "applications")
	h := f.DB.Find("servers", 0)
	f.path = "/api/v1/servers/" + h.UUID()
	f.call("PATCH", "", `{"server_role":"build"}`, 422)
	f.DB.Update(app.SettingsOf(f.DB, h), card{"server_role": "build", "is_build_server": true})
	f.call("PATCH", "", `{"server_role":"build"}`, 201)
	f.call("PATCH", "", `{"server_role":"both"}`, 201)
	if app.BuildOnly(app.SettingsOf(f.DB, h)) {
		t.Error("still build only")
	}
}

func TestServerEndpoints(t *testing.T) {
	f := commonFixture(t, "applications")
	d := f.DB
	other := d.Create("teams", card{"name": "Other"})
	d.Create("servers", card{"name": "Other server", "ip": "2001:db8::1", "team_id": other.ID(), "private_key_id": 0, "port": 22})
	f.path = "/api/v1/servers"
	body := card{"name": "Remote", "ip": "[2001:0DB8::1]", "private_key_uuid": d.Find("private_keys", 0).UUID()}
	raw, _ := json.Marshal(body)
	f.call("POST", "", string(raw), 400)
	body["port"] = 2222
	raw, _ = json.Marshal(body)
	id := f.call("POST", "", string(raw), 201).(card)["uuid"]
	h := d.ByUUID("servers", id)
	if h.Str("ip") != "2001:db8::1" {
		t.Error(h.Str("ip"))
	}
	f.path += "/" + h.UUID()
	f.call("PATCH", "", `{"port":22}`, 400)
	f.call("PATCH", "", `{"ip":"[2001:db8:0::1]","name":"New name"}`, 201)
	for _, bad := range []string{"0", "301", "1.5"} {
		f.call("PATCH", "", `{"connection_timeout":`+bad+`}`, 422)
	}
	f.call("PATCH", "", `{"connection_timeout":300}`, 201)
	if app.SettingsOf(d, h).Int("connection_timeout") != 300 || d.Find("servers", h.ID()).Int("port") != 2222 {
		t.Error("endpoint or timeout")
	}
}

func TestServerUpdateValidation(t *testing.T) {
	f := commonFixture(t, "applications")
	d := f.DB
	h := d.Create("servers", card{"ip": "192.0.2.50", "port": 22, "user": "root", "team_id": 0, "private_key_id": 0, "name": "Original", "proxy": card{"type": "TRAEFIK"}, "detected_traefik_version": "3.6.23", "traefik_outdated_info": card{"latest": "3.7.8"}})
	f.path = "/api/v1/servers/" + h.UUID()
	f.call("PATCH", "", `{"name":"Renamed","server_role":"build","proxy_type":"none","server_disk_usage_check_frequency":"not a valid schedule"}`, 422)
	f.call("PATCH", "", `{"private_key_uuid":"missing"}`, 404)
	team := d.Create("teams", card{"name": "Other"})
	key := d.Create("private_keys", card{"team_id": team.ID(), "name": "Foreign", "private_key": d.Find("private_keys", 0).Str("private_key")})
	f.call("PATCH", "", `{"private_key_uuid":"`+key.UUID()+`"}`, 404)
	for _, raw := range []string{`{"server_disk_usage_notification_interval_hours":0}`, `{"server_disk_usage_notification_interval_hours":721}`, `{"server_role":"invalid"}`, `{"user":"-option"}`, `{"user":"a b"}`} {
		f.call("PATCH", "", raw, 422)
	}
	h = d.Find("servers", h.ID())
	if h.Str("name") != "Original" || h.Map("proxy")["type"] != "TRAEFIK" || h.Int("private_key_id") != 0 || app.BuildOnly(app.SettingsOf(d, h)) {
		t.Fatal("invalid edit partially saved")
	}
	f.call("PATCH", "", `{"server_disk_usage_notification_interval_hours":12,"server_role":"deployment","is_build_server":false,"user":"0","proxy_type":"caddy"}`, 201)
	h = d.Find("servers", h.ID())
	st := app.SettingsOf(d, h)
	if h.Str("user") != "0" || st.Str("server_role") != "deployment" || st.Int("server_disk_usage_notification_interval_hours") != 12 || !h.Null("detected_traefik_version") || !h.Null("traefik_outdated_info") {
		t.Error("role, user, interval or stale proxy version")
	}
}

func TestInvalidServiceDomainMap(t *testing.T) {
	f := commonFixture(t, "applications")
	f.DB.Update(f.row, card{"build_pack": "dockercompose", "docker_compose_raw": "services: {web: {image: nginx}}"})
	f.call("PATCH", "", `{"docker_compose_domains":[{"name":"web","domain":["not a string"]}]}`, 422)
	if !f.DB.Find("applications", f.row.ID()).Blank("docker_compose_domains") {
		t.Fatal("invalid domain stored")
	}
	f.DB.Update(f.row, card{"docker_compose_domains": `{"web":{"domain":["not a string"]}}`})
	e := f.DB.Find("environments", f.row.Get("environment_id"))
	f.path = "/api/v1/applications/public"
	data, _ := json.Marshal(card{"project_uuid": f.DB.Find("projects", e.Get("project_id")).UUID(), "environment_uuid": e.UUID(), "server_uuid": f.DB.Find("servers", 0).UUID(), "build_pack": "railpack", "git_repository": "https://github.com/org/repo", "git_branch": "main", "ports_exposes": "3000", "domains": "https://other.example.com"})
	f.call("POST", "", string(data), 201)
}
