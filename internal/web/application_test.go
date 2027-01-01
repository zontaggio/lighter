package web

import (
	"encoding/base64"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/deploy"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/sshkey"
	"github.com/zontaggio/lighter/internal/store"
)

func TestNewResource(t *testing.T) {
	x := start(t)
	x.app.Remote = &apptest.Remote{}
	b := x.root()
	path := strings.Split(x.resources()["application"], "/application/")[0] + "/new"
	db := x.app.DB
	db.Exec("UPDATE server_settings SET is_usable=1,is_reachable=1")
	db.Exec("UPDATE servers SET ip='10.1.1.1'")
	if svg, err := files.ReadFile("assets/zammad.svg"); err != nil || !strings.Contains(string(svg), `viewBox="0 0 42 38"`) {
		t.Fatal("missing Zammad icon")
	}
	b.sees(path, "Configure Docker Image", "Search services", "/assets/zammad.svg", "/assets/livekit.svg", "Updated 2026-11-16", "template=wordpress-with-mysql", "Configure PostgreSQL", "Configure SQLite")
	for kind, label := range map[string]string{"dockerimage": "Image name", "dockerfile": "Dockerfile", "public": "Repository", "compose": "Docker Compose", "service&template=wordpress-with-mysql": "Wordpress", "private-gitlab-app": "No credentials"} {
		b.sees(path+"?type="+kind, label)
	}
	before := db.Count("standalone_postgresqls", "1")
	for _, image := range []string{"postgres:18-alpine", "example.org/other:18"} {
		b.sees(path+"?type=postgresql&database_image="+image, "Database image", image, "Create")
	}
	if db.Count("standalone_postgresqls", "1") != before {
		t.Fatal("opening a create link provisioned a database")
	}
	b.sees(path+"?type=public", "/docker-compose.yaml", "build_pack=dockercompose", "dockerfile_location")
	for _, name := range databaseNames {
		b.sees(path+"?type="+strings.ToLower(name), "/api/v1/databases/"+strings.ToLower(name))
	}
	for _, kind := range []string{"postgresql", "public", "dockerimage"} {
		for _, field := range []string{"server", "destination"} {
			if status, _ := b.open(path + "?type=" + kind + "&" + field + "=unknown"); status != 404 {
				t.Error(kind, field, status)
			}
		}
	}
	srv := db.Create("servers", body{"team_id": 0, "name": "second", "ip": "10.1.1.2", "private_key_id": 0})
	db.Update(app.SettingsOf(db, srv), body{"is_reachable": true, "is_usable": true})
	b.sees(path+"?type=dockerimage", "Select a server", ">second</button>")
	url := path + "?type=dockerimage&server=" + srv.UUID()
	dest := db.Create("standalone_dockers", body{"server_id": srv.ID(), "name": "additional", "network": "extra"})
	b.sees(url, "Select a destination", ">additional</button>", "destination="+dest.UUID())
	b.sees(url+"&destination="+dest.UUID(), "Image name")
	if status, _ := b.open(url + "&destination=" + db.Find("standalone_dockers", 0).UUID()); status != 404 {
		t.Error("other server destination", status)
	}
}

func TestApplicationConfiguration(t *testing.T) {
	x := start(t)
	x.app.Remote = &apptest.Remote{}
	b := x.root()
	path := x.resources()["application"]
	db := x.app.DB
	r := db.One("applications", "1")
	apiPath := "/v1/applications/" + r.UUID()
	ui := "/ui/applications/" + r.UUID()
	for _, tc := range []struct{ pack, field string }{{"nixpacks", "Install command"}, {"railpack", "Build command"}, {"static", "Publish directory"}, {"dockerfile", "Dockerfile location"}, {"dockercompose", "Load compose"}} {
		b.must("PATCH", apiPath, body{"build_pack": tc.pack})
		b.sees(path, tc.field)
		if tc.pack == "nixpacks" {
			b.sees(path, "Nixpacks is deprecated", "Switch to Railpack")
		} else if _, html := b.open(path); strings.Contains(html, "Nixpacks is deprecated") {
			t.Error(tc.pack)
		}

		if tc.pack == "dockerfile" {
			b.sees(path, "/Dockerfile")
		}
	}
	remoteCalls := x.app.Remote.(*apptest.Remote)
	remoteCalls.Calls()
	b.refused(422, "Invalid Docker Compose", "PATCH", ui+"/compose", body{"docker_compose_raw": "foo: bar"})
	b.must("PATCH", ui+"/compose", body{"docker_compose_raw": "services:\n  api.test:\n    image: nginx\n  db:\n    image: postgres"})
	b.must("PATCH", apiPath, body{"description": "compose project"})
	if calls := strings.Join(remoteCalls.Calls(), " "); strings.Contains(calls, "git clone") || strings.Contains(calls, "ls-remote") {
		t.Error("unexpected repository access")
	}
	b.sees(path+"/domains", "api.test redirect")
	b.must("PATCH", apiPath, body{"docker_compose_domains": []any{body{"name": "api.test", "domain": "https://app.example.org", "redirect": "www"}}})
	b.sees(path+"/domains", "https://app.example.org")
	b.must("PATCH", apiPath, body{"build_pack": "railpack"})
	for _, enabled := range []bool{true, false} {
		b.must("PATCH", apiPath, body{"is_static": enabled, "is_spa": enabled})
		st := db.One("application_settings", "application_id=?", r.ID())
		if st.Bool("is_static") != enabled || st.Bool("is_spa") != enabled {
			t.Fatal("site type")
		}
		b.sees(path, "is_static=true", "Site type", "Single-page application")
		want := "try_files $uri $uri.html $uri/ =404"
		if enabled {
			want = "try_files $uri $uri/ /index.html"
		}
		if !strings.Contains(db.Find("applications", r.ID()).Str("custom_nginx_configuration"), want) {
			t.Fatal("nginx site type", enabled)
		}
	}
	b.must("PATCH", apiPath, body{"domains": "https://sea.example.org:6789/path"})
	b.sees(path+"/domains", "https://sea.example.org:6789/path,", "Generate Domain")
	b.must("PATCH", apiPath, body{"domains": "https://sea.example.org/path"})
	if len(db.Find("applications", r.ID()).Map("domain_port_overrides")) != 0 {
		t.Fatal("port override remained")
	}
	for from, to := range map[string]string{"example.org": "www.example.org", "example.org/www.example.org": "www.example.org/www.example.org", "app.www.example.org": "www.app.www.example.org"} {
		b.must("PATCH", apiPath, body{"domains": "https://" + from, "redirect": "www"})
		if got := db.Find("applications", r.ID()).Str("fqdn"); got != "https://"+from+",https://"+to {
			t.Error(got)
		}
	}
	b.refused(422, "", "PATCH", apiPath, body{"domains": "https://localhost"})
	b.must("PATCH", apiPath, body{"ports_exposes": "8082,8083"})
	b.sees(path, "8082,8083")
	password := strings.Repeat("p", 64)
	b.must("PATCH", apiPath, body{"is_http_basic_auth_enabled": true, "http_basic_auth_username": "user", "http_basic_auth_password": password, "http_basic_auth_bcrypt_cost": 6})
	b.sees(path+"/domains", "Argon2id requires", "user")
	if db.Find("applications", r.ID()).Str("http_basic_auth_password") != password {
		t.Fatal("basic auth password")
	}
	b.must("PATCH", apiPath, body{"is_http_basic_auth_enabled": false})
	b.must("POST", ui+"/dns", nil)
	b.must("PATCH", ui+"/maintenance", body{"maintenance_page": "custom503"})
	b.sees(path+"/maintenance", "custom503")
	b.refused(422, "1024 KB", "PATCH", ui+"/maintenance", body{"maintenance_page": strings.Repeat("x", 1048577)})
	b.refused(422, "Swarm", "PATCH", ui+"/swarm", body{"swarm_replicas": 3})
	b.must("PATCH", apiPath, body{"is_preview_deployments_enabled": !db.One("application_settings", "application_id=?", r.ID()).Bool("is_preview_deployments_enabled")})
	st := db.One("application_settings", "application_id=?", r.ID())
	b.must("PATCH", apiPath, body{"is_preview_deployments_enabled": st.Bool("is_preview_deployments_enabled")})
	if db.Count("audit_events", "event='ui.application.settings_updated' AND metadata LIKE '%is_preview_deployments_enabled%'") != 1 {
		t.Fatal("settings audit")
	}
	b.sees(path+"/preview-deployments", "Reset to default")
	for _, enabled := range []bool{false, true} {
		b.must("PATCH", apiPath, body{"is_preview_deployments_enabled": enabled})
		count := db.Count("audit_events", "event='ui.application.updated'")
		b.must("PATCH", apiPath, body{"is_preview_deployments_enabled": enabled})
		if db.Count("audit_events", "event='ui.application.updated'") != count {
			t.Fatal("audited unchanged settings")
		}
	}
	b.must("PATCH", apiPath, body{"preview_url_template": " pr-{{pr_id}}. {{domain}}"})
	b.sees(path+"/preview-deployments", "pr-{{pr_id}}.{{domain}}")
	b.must("POST", apiPath+"/previews", body{"pull_request_id": 17, "git_type": "github", "instant_deploy": false})
	for _, key := range []string{"domainRows", "domainRows.0.needs_force_add", "forceAddSuggestedIndex", "dnsValidationEnabled"} {
		b.refused(422, key, "PATCH", apiPath, body{key: false})
	}
	b.refused(422, "domainRows", "PATCH", apiPath+"/previews/17", body{"domainRows.0.dns_status": "ok", "domains": "https://invalid.example.org"})
	b.must("PATCH", apiPath+"/previews/17", body{"domains": "https://pr.example.org:8000"})
	b.sees(path+"/preview-deployments", "Preview #17", "https://pr.example.org:8000,")
	preview := db.One("application_previews", "application_id=? AND pull_request_id=17", r.ID())
	if preview.Str("fqdn") != "https://pr.example.org" || store.ToInt(preview.Map("domain_port_overrides")["https://pr.example.org"]) != 8000 {
		t.Fatal("port was not split")
	}
	b.must("DELETE", apiPath+"/previews/17", nil)
	for _, event := range []string{"preview_created", "preview_updated", "preview_deleted"} {
		if !db.Exists("audit_events", "team_id=0 AND event=?", "ui.application."+event) {
			t.Error(event)
		}
	}
	db.Exec("UPDATE applications SET restart_limit_reached=1,status='exited'")
	b.sees(path, "Retry deployment", "Restart limit reached")
	swarm := db.Create("swarm_dockers", body{"server_id": 0, "name": "swarm", "network": "edge"})
	db.Update(r, body{"destination_id": swarm.ID(), "destination_type": app.Class("swarm_dockers")})
	b.must("PATCH", ui+"/swarm", body{"swarm_replicas": 3})
	if db.Find("applications", r.ID()).Int("swarm_replicas") != 3 {
		t.Fatal("swarm replicas")
	}
}

func TestApplicationReaders(t *testing.T) {
	x := start(t)
	x.app.Remote = &apptest.Remote{}
	root := x.root()
	path := x.resources()["application"]
	db := x.app.DB
	r := db.One("applications", "1")
	db.Create(deploymentTable, body{"application_id": r.ID(), "server_id": 0, "status": "finished", "deployment_uuid": "before", "configuration_snapshot": deploy.Snapshot(x.app, db, r)})
	db.Update(r, body{"build_pack": "railpack", "git_repository": "https://a:secret-value@example.org/repo", "git_https_password": "secret-value", "custom_labels": "secret-value", "build_command": "secret-value", "maintenance_page": "secret-value", "health_check_command": "secret-value"})
	db.Update(r, body{"build_command": "secret-value<script>unsafe()</script>"})
	root.sees(path, "Configuration changes", "secret-value&lt;script&gt;unsafe()&lt;/script&gt;")
	if _, html := root.open(path); strings.Contains(html, "<script>unsafe()") {
		t.Fatal("unescaped configuration diff")
	}
	root.sees(path+"/source", "https://a:secret-value@example.org/repo")
	u := x.user("viewer@example.org")
	db.Exec("INSERT INTO team_user(team_id,user_id,role,access) VALUES(0,?,'member',?)", u.ID(), `[{"scope":"team","levels":["read"]}]`)
	reader := x.login(u.Str("email"), rootPassword)
	reader.must("POST", "/ui/team/switch", body{"team": 0})
	reader.sees(path, "Configuration changes", "Hidden")
	root.sees(path+"/environment-variables", "include_coolify_default_variables")
	root.must("PATCH", "/v1/applications/"+r.UUID(), body{"include_coolify_default_variables": false})
	reader.refused(403, "", "PATCH", "/v1/applications/"+r.UUID(), body{"include_coolify_default_variables": true})
	if db.One("application_settings", "application_id=?", r.ID()).Bool("include_coolify_default_variables") {
		t.Fatal("member changed default variables")
	}
	ui := "/ui/applications/" + r.UUID()
	for _, suffix := range []string{"", "/source", "/domains", "/healthcheck", "/advanced", "/maintenance", "/preview-deployments", "/deployment"} {
		if status, page := reader.open(path + suffix); status != 200 || strings.Contains(page, "secret-value") || strings.Contains(page, "/start\"") {
			t.Errorf("reader on %s: %d or private data", suffix, status)
		}
	}
	for _, action := range []string{"maintenance", "swarm", "compose"} {
		reader.refused(403, "", "PATCH", ui+"/"+action, body{})
	}
	reader.refused(403, "", "POST", ui+"/dns", nil)
	job := root.must("POST", "/v1/applications/"+r.UUID()+"/start", body{})
	id := text(job["deployment_uuid"])
	q := db.One(deploymentTable, "deployment_uuid=?", id)
	reader.refused(403, "", "POST", "/v1/deployments/"+id+"/cancel", nil)
	db.Update(q, body{"status": "queued"})
	detail := path + "/deployment/" + id
	action := ui + "/deployment/" + id
	root.sees(detail, "Force start", "Cancel", "Deploying", "Enable debug logging")
	for _, suffix := range []string{"/debug", "/start"} {
		reader.refused(403, "", "POST", action+suffix, nil)
	}
	root.must("POST", action+"/debug", nil)
	root.sees(detail, "Disable debug logging", "debug=true")
	root.must("POST", action+"/debug", nil)
	root.must("POST", action+"/start", nil)
	root.refused(409, "no longer queued", "POST", action+"/start", nil)
	if db.Find(deploymentTable, q.ID()).Str("status") != "in_progress" {
		t.Fatal("not started")
	}
	db.Update(q, body{"status": "finished", "logs": `[{"output":"ordinary line","timestamp":"12:34:56"},{"output":"debug-only secret-value","hidden":true}]`, "configuration_diff": body{"changes": []any{body{"label": "secret-value", "key": "environment.it's_a_key<script>", "expandable": true}}}, "scan_gate_result": body{"blocked": true}})
	root.refused(400, "", "POST", "/v1/deployments/"+id+"/cancel", nil)
	if db.Find(deploymentTable, q.ID()).Str("status") != "finished" {
		t.Fatal("cancelled a finished deployment")
	}
	stream := "/deployment-log/" + r.UUID() + "/" + id
	if status, page := reader.open(stream); status != 403 || strings.Contains(page, "secret-value") {
		t.Fatal(status)
	}
	if status, page := reader.open(path + "/deployment/" + id); status != 200 || strings.Contains(page, "secret-value") {
		t.Fatal(status)
	}
	if _, html := root.open(path + "/deployment/" + id); strings.Contains(html, "environment.it") {
		t.Error("raw configuration key in page")
	}
	root.sees(path+"/deployment/"+id, "Configuration changes", "Blocked", "Show hidden lines", "Hide timestamps", "Fullscreen")
	root.sees(path+"/deployment?status=finished", id)
	if status, page := root.open(stream); status != 200 || !strings.Contains(page, "ordinary line") || strings.Contains(page, "secret-value") {
		t.Fatal(status, page)
	}
	root.sees(stream+"?debug=true", "12:34:56 ordinary line", "debug-only", "event: complete")
	if _, out := root.open(stream + "?debug=true"); strings.Contains(out, "secret-value") {
		t.Error("debug logs exposed a stored credential")
	}
	if status, page := root.open(stream + "?hide_times=true"); status != 200 || strings.Contains(page, "12:34:56") || !strings.Contains(page, "ordinary line") {
		t.Fatal(status, page)
	}
	retry := ui + "/deployment/" + id + "/retry"
	reader.refused(403, "", "POST", retry, nil)
	db.Update(q, body{"status": "failed", "scan_gate_result": body{"blocked": true, "headline_plain": "blocked image", "action": body{"sentence": "Update to 1.29."}}})
	root.sees(path+"/deployment/"+id, "Deploy anyway", "blocked image", "Update to 1.29.")
	out := root.must("POST", retry, nil)
	root.sees(path+"/deployment/"+text(out["deployment_uuid"]), "Bypassed")
	root.refused(409, "newer deployment", "POST", retry, nil)
}

func TestCreateFromNewResource(t *testing.T) {
	x := start(t)
	x.app.Remote = &apptest.Remote{}
	b := x.root()
	d := x.app.DB
	base := strings.Split(x.resources()["application"], "/application/")[0]
	d.Exec("UPDATE server_settings SET is_usable=1,is_reachable=1")
	d.Exec("UPDATE servers SET ip='10.1.1.1'")
	b.sees(base, "New resource")
	b.sees(base+"/new", "Configure Docker Image")
	enc := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	key, _, err := sshkey.Generate(2048)
	if err != nil {
		t.Fatal(err)
	}
	private := d.Create("private_keys", body{"name": "deploy", "team_id": 0, "private_key": key})
	hub := d.Create("github_apps", body{"name": "hub", "team_id": 0, "html_url": "https://github.com", "api_url": "https://api.github.com", "app_id": 5, "installation_id": 123, "private_key_id": private.ID(), "webhook_secret": "fixture"})
	tea := d.Create("gitea_apps", body{"name": "tea", "team_id": 0, "organization": "org", "html_url": "https://tea.example.org", "api_url": "https://tea.example.org", "access_token": "token", "refresh_token": "refresh", "expires_at": store.Now().Unix() + 3600})
	lab := d.Create("gitlab_apps", body{"name": "lab", "team_id": 0, "group_name": "org", "html_url": "https://git.example.org", "api_url": "https://git.example.org/api/v4", "access_token": "token", "refresh_token": "refresh", "expires_at": store.Now().Unix() + 3600})
	x.app.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		switch r.URL.Path {
		case "/app/installations/123/access_tokens":
			return 201, `{"token":"fixture"}`
		case "/repos/org/demo", "/api/v1/repos/org/demo":
			return 200, `{"id":108,"owner":{"login":"org"}}`
		}
		if r.URL.Path == "/api/v4/projects" {
			return 200, `[{"path_with_namespace":"org/demo","namespace":{"full_path":"org"}}]`
		}
		if strings.HasSuffix(r.URL.Path, "/repository/branches") {
			return 200, `[{"name":"staging"}]`
		}
		if r.URL.Path == "/api/v4/projects/org/demo" {
			return 200, `{"id":105,"namespace":{"full_path":"org"}}`
		}
		return 404, ""
	})
	browse := base + "/new?type=private-gitlab-app&source=" + lab.UUID()
	b.sees(browse, "org/demo")
	b.sees(browse+"&repository=org/demo", "staging")
	for _, tc := range []struct {
		kind, endpoint string
		input          body
	}{
		{"public", "/v1/applications/public", body{"git_repository": "https://github.com/org/demo", "git_branch": "main", "build_pack": "railpack", "ports_exposes": "3000"}},
		{"private-github-app", "/v1/applications/private-github-app", body{"github_app_uuid": hub.UUID(), "git_repository": "org/demo", "git_branch": "main", "build_pack": "railpack", "ports_exposes": "3000"}},
		{"private-gitea-app", "/v1/applications/private-gitea-app", body{"gitea_app_uuid": tea.UUID(), "git_repository": "org/demo", "git_branch": "main", "build_pack": "railpack", "ports_exposes": "3000"}},
		{"private-deploy-key", "/v1/applications/private-deploy-key", body{"private_key_uuid": private.UUID(), "git_repository": "git@example.org:org/demo", "git_branch": "main", "build_pack": "railpack", "ports_exposes": "3000"}},
		{"private-gitlab-app", "/ui/applications/private-gitlab-app", body{"gitlab_app_uuid": lab.UUID(), "git_repository": "org/demo", "git_branch": "main", "build_pack": "dockerfile", "ports_exposes": "3000"}},
		{"dockerimage", "/v1/applications/dockerimage", body{"docker_registry_image_name": "nginx:alpine", "ports_exposes": "80"}},
		{"dockerfile", "/v1/applications/dockerfile", body{"dockerfile": enc("FROM nginx\nEXPOSE 9876")}},
		{"compose", "/v1/services", body{"docker_compose_raw": enc("services:\n  web:\n    image: nginx")}},
		{"service&template=wordpress-with-mysql", "/v1/services", body{"type": "wordpress-with-mysql"}},
	} {
		b.sees(base+"/new?type="+tc.kind, "/api"+tc.endpoint)
		if tc.input["git_repository"] != nil {
			_, html := b.open(base + "/new?type=" + tc.kind)
			if !strings.Contains(html, `data-value="railpack" aria-selected="true"`) || strings.Index(html, `data-value="nixpacks"`) < strings.Index(html, `data-value="railpack"`) {
				t.Error(tc.kind, "unexpected default build pack")
			}
		}
		tc.input["project_uuid"] = d.One("projects", "name='sea'").UUID()
		tc.input["environment_uuid"] = d.One("environments", "1").UUID()
		tc.input["server_uuid"] = d.Find("servers", 0).UUID()
		if tc.kind == "public" {
			tc.input["static_image"] = "nginx:1.27-alpine"
			b.refused(422, "static_image", "POST", tc.endpoint, tc.input)
			tc.input["static_image"] = "nginx:alpine"
			existing := d.One("applications", "name='web'")
			d.Update(existing, body{"build_pack": "dockerfile", "docker_registry_image_name": "ghcr.io/example/web"})
			tc.input["docker_registry_image_name"] = "ghcr.io/example/web"
			b.refused(422, "also builds", "POST", tc.endpoint, tc.input)
			tc.input["docker_registry_image_name"] = "ghcr.io/example/other"
		}
		if tc.input["git_repository"] != nil {
			b.sees(base+"/new?type="+tc.kind, "Base Directory", "Publish Directory", "Smart Scan")
			x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
				return remote.Result{Stdout: `{"dockerfiles":["Dockerfile"],"dockerfilePorts":{"Dockerfile":8080}}`}
			}}
			if scan := b.must("POST", "/ui/smart-scan/"+tc.kind, tc.input); scan["build_pack"] != "dockerfile" {
				t.Error(tc.kind, scan)
			}
			x.app.Remote = &apptest.Remote{}
			for _, key := range []string{"base_directory", "publish_directory"} {
				for _, bad := range []string{"/dist; true", "/dist\nRUN true #"} {
					tc.input[key] = bad
					b.refused(422, key, "POST", tc.endpoint, tc.input)
				}
				tc.input[key] = map[string]string{"base_directory": "/apps/web", "publish_directory": "/dist/web"}[key]
			}
			d.Exec("UPDATE server_settings SET server_role='build' WHERE server_id=0")
			b.refused(422, "build server", "POST", tc.endpoint, tc.input)
			d.Exec("UPDATE server_settings SET server_role='both' WHERE server_id=0")
		}
		if tc.kind == "private-deploy-key" {
			for dir, want := range map[string]string{"apps/api": "/apps/api", " /apps/api/ ": "/apps/api", "": "/"} {
				tc.input["base_directory"] = dir
				tc.input["git_repository"] = "ssh://git@example.org:2222/org/demo.git"
				if dir == "" {
					tc.input["git_repository"] = "custom-user@example.org:org/demo.git"
				}
				result := b.must("POST", tc.endpoint, tc.input)
				row := d.ByUUID("applications", result["uuid"])
				if row.Str("git_repository") != tc.input["git_repository"] || row.Str("base_directory") != want {
					t.Fatal(dir, row.Str("git_repository"), row.Str("base_directory"))
				}
			}
			tc.input["base_directory"] = "/apps/web"
		}
		out := b.must("POST", tc.endpoint, tc.input)
		if strings.Contains(tc.endpoint, "applications") {
			r := d.ByUUID("applications", out["uuid"].(string))
			b.sees(base+"/application/"+r.UUID(), "General")
			if tc.kind == "private-gitea-app" {
				source := base + "/application/" + r.UUID() + "/source"
				b.sees(source, hub.UUID())
				b.must("PATCH", "/v1/applications/"+r.UUID(), body{"github_app_uuid": hub.UUID()})
				b.sees(source, tea.UUID())
				if _, page := b.open(source); strings.Contains(page, `data-value="`+hub.UUID()+`"`) {
					t.Fatal("current source offered again")
				}
			}
			if tc.kind == "private-github-app" {
				url := "/v1/applications/" + r.UUID()
				other := d.Create("teams", body{"name": "other"})
				foreign := d.Create("github_apps", body{"name": "private", "team_id": other.ID(), "is_public": false, "app_id": 1, "installation_id": 44, "html_url": "https://example.org", "api_url": "https://example.org/api"})
				b.refused(404, "", "PATCH", url, body{"github_app_uuid": foreign.UUID()})
				b.refused(422, "", "PATCH", url, body{"github_app_uuid": hub.UUID(), "gitlab_app_uuid": lab.UUID()})
				b.must("PATCH", url, body{"gitlab_app_uuid": lab.UUID()})
				if got := d.Find("applications", r.ID()); got.Str("source_type") != app.Class("gitlab_apps") || got.Int("repository_project_id") != 105 {
					t.Fatal("switch did not replace webhook id")
				}
				b.sees(base+"/application/"+r.UUID()+"/source", hub.UUID())
				b.must("PATCH", url, body{"github_app_uuid": hub.UUID()})
				if d.Find("applications", r.ID()).Int("repository_project_id") != 108 {
					t.Fatal("old webhook id")
				}
			}
			if tc.kind == "public" {
				compose := body{"build_pack": "dockercompose", "base_directory": "/apps/api", "docker_compose_location": "/compose.yaml"}
				for _, k := range []string{"project_uuid", "environment_uuid", "server_uuid", "git_repository", "git_branch", "ports_exposes"} {
					compose[k] = tc.input[k]
				}
				created := b.must("POST", tc.endpoint, compose)
				row := d.ByUUID("applications", created["uuid"].(string))
				if row.Str("base_directory") != "/apps/api" || row.Str("docker_compose_location") != "/compose.yaml" {
					t.Fatal("compose file path")
				}
				path := "/v1/applications/" + r.UUID()
				b.refused(422, "static_image", "PATCH", path, body{"static_image": "nginx:other"})
				if d.Find("applications", r.ID()).Str("static_image") != "nginx:alpine" {
					t.Fatal("invalid image saved")
				}
				b.must("PATCH", path, body{"static_image": "nginx:alpine"})
				b.refused(422, "also builds", "PATCH", path, body{"docker_registry_image_name": "ghcr.io/example/web"})
				d.Update(r, body{"docker_registry_image_name": "ghcr.io/example/web"})
				b.must("PATCH", path, body{"description": "Other change"})
			}
			if tc.input["git_repository"] != nil && (r.Str("base_directory") != "/apps/web" || r.Str("publish_directory") != "/dist/web") {
				t.Error(tc.kind, r.Str("base_directory"), r.Str("publish_directory"))
			}
			if tc.kind == "dockerfile" && r.Str("ports_exposes") != "9876" {
				t.Fatal("EXPOSE was ignored")
			}
			if tc.kind == "private-gitlab-app" && r.Int("repository_project_id") != 105 {
				t.Fatal("GitLab project not saved")
			}
		}
	}
	for _, name := range databaseNames {
		kind := strings.ToLower(name)
		b.sees(base+"/new?type="+kind, "/api/v1/databases/"+kind)
		b.must("POST", "/v1/databases/"+kind, body{"project_uuid": d.One("projects", "name='sea'").UUID(), "environment_uuid": d.One("environments", "1").UUID(), "server_uuid": d.Find("servers", 0).UUID()})
	}
}

func TestApplicationControls(t *testing.T) {
	x := start(t)
	x.app.Remote = &apptest.Remote{}
	b := x.root()
	d := x.app.DB
	path := x.resources()["application"]
	r := d.One("applications", "1")
	endpoint := "/v1/applications/" + r.UUID()
	runScript(t, "confirm")
	b.sees(path, "Run Docker cleanup.")
	for _, cleanup := range []bool{false, true} {
		b.must("POST", endpoint+"/stop", body{"docker_cleanup": cleanup})
		if got := d.Value("SELECT json_extract(args,'$.docker_cleanup') FROM jobs WHERE kind='stop_application' ORDER BY id DESC LIMIT 1"); got == nil || store.ToBool(got) != cleanup {
			t.Fatal("stop option", got)
		}
	}
	b.must("PATCH", endpoint, body{"build_pack": "railpack"})
	b.sees(path+"/advanced", "rolling_update_drain_seconds")
	b.must("PATCH", endpoint, body{"rolling_update_drain_seconds": 17})
	if d.One("application_settings", "application_id=?", r.ID()).Int("rolling_update_drain_seconds") != 17 {
		t.Fatal("drain time lost")
	}
	for _, tc := range []struct {
		tab, key string
		value    any
	}{{"source", "git_branch", "staging"}, {"advanced", "max_restart_count", 12}, {"healthcheck", "health_check_path", "/ready"}} {
		b.sees(path+"/"+tc.tab, tc.key)
		b.must("PATCH", endpoint, body{tc.key: tc.value})
		if d.Find("applications", r.ID()).Str(tc.key) != text(tc.value) {
			t.Fatal(tc.key)
		}
	}
	for key, value := range (body{"health_check_host": "host;bad", "health_check_response_text": "one\ntwo", "health_check_timeout": 0, "health_check_interval": 0, "health_check_retries": 0}) {
		b.refused(422, key, "PATCH", endpoint, body{key: value})
	}
	job := b.must("POST", endpoint+"/start", body{})
	id := text(job["deployment_uuid"])
	b.sees(path+"/deployment/"+id, "Cancel")
	b.must("POST", "/v1/deployments/"+id+"/cancel", nil)
	b.sees(path+"/deployment?status=cancelled-by-user", id)
	d.Exec("UPDATE server_settings SET is_swarm_manager=1")
	dest := d.Create("swarm_dockers", body{"name": "cluster", "network": "cluster", "server_id": 0})
	d.Update(r, body{"destination_type": app.Class("swarm_dockers"), "destination_id": dest.ID()})
	b.sees(path+"/swarm", "Replicas", "Update Service")
	b.must("PATCH", "/ui/applications/"+r.UUID()+"/swarm", body{"swarm_replicas": 3, "swarm_placement_constraints": "node.role == worker", "is_swarm_only_worker_nodes": true})
	b.sees(path+"/swarm", "node.role == worker")
}

func TestApplicationDestinationsAndRollback(t *testing.T) {
	x := start(t)
	x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "docker images") {
			return remote.Result{Stdout: "nginx#alpine#today\nnginx#release#yesterday\nnginx#pr-55#today"}
		}
		return remote.Result{}
	}}
	b := x.root()
	d := x.app.DB
	path := x.resources()["application"]
	r := d.One("applications", "1")
	endpoint := "/v1/applications/" + r.UUID()
	h := d.Create("servers", body{"team_id": 0, "name": "second", "ip": "10.0.0.2", "private_key_id": 0})
	d.Exec("UPDATE servers SET ip='10.0.0.1' WHERE id=0")
	d.Exec("UPDATE server_settings SET is_usable=1,is_reachable=1")
	dest := d.One("standalone_dockers", "server_id=?", h.ID())
	if dest == nil {
		dest = d.Create("standalone_dockers", body{"server_id": h.ID(), "network": "test", "name": "test"})
	}
	b.sees(path+"/servers", "Add second")
	b.must("POST", endpoint+"/destinations", body{"destination_uuid": dest.UUID()})
	b.sees(path+"/servers", "Remove")
	b.must("DELETE", endpoint+"/destinations/"+dest.UUID(), nil)
	b.sees(path+"/rollback", "release", "yesterday")
	b.refused(422, "not a rollback image", "POST", endpoint+"/rollback", body{"commit": "pr-55"})
	out := b.must("POST", endpoint+"/rollback", body{"commit": "release"})
	b.sees(path+"/deployment/"+text(out["deployment_uuid"]), "release")
	b.must("PATCH", "/ui/applications/"+r.UUID()+"/maintenance", body{"is_maintenance_enabled": true, "maintenance_page": "down for maintenance"})
	if calls := strings.Join(x.app.Remote.(*apptest.Remote).Calls(), "\n"); !strings.Contains(calls, "down for maintenance") || !strings.Contains(calls, "coolify-maintenance.yaml") {
		t.Fatal("no proxy configuration")
	}
}

func TestApplicationFormValues(t *testing.T) {
	x := start(t)
	x.app.Remote = &apptest.Remote{}
	b := x.root()
	path := x.resources()["application"]
	db := x.app.DB
	r := db.One("applications", "1")
	db.Update(r, body{"build_pack": "railpack", "git_repository": "https://git.example.org/org/app", "source_id": nil, "private_key_id": nil})
	api := "/v1/applications/" + r.UUID()
	b.must("PATCH", api, body{"git_https_username": "user", "git_https_password": "private-value"})
	if status, page := b.open(path + "/source"); status != 200 || strings.Contains(page, "private-value") || db.Find("applications", r.ID()).Str("git_https_password") != "private-value" {
		t.Error("HTTPS password")
	}
	if _, page := b.open(path + "/source"); strings.Contains(page, "Deploy key") {
		t.Error("missing deploy key shown")
	}
	b.must("PATCH", api, body{"domains": "https://app.example.org"})
	b.must("PATCH", api, body{"build_pack": "dockercompose"})
	if db.Find("applications", r.ID()).Str("fqdn") != "https://app.example.org" {
		t.Error("lost domains when switching to Compose")
	}
	b.must("PATCH", api, body{"build_pack": "railpack"})
	const manual = "label=ação"
	b.must("PATCH", api, body{"is_container_label_readonly_enabled": false, "custom_labels": base64.StdEncoding.EncodeToString([]byte(manual)), "custom_network_aliases": "api.internal,api.local"})
	b.sees(path, manual, "api.internal,api.local", "Watch paths")
	db.Update(r, body{"source_id": 0, "source_type": app.Class("github_apps")})
	if _, page := b.open(path); strings.Contains(page, "Watch paths") {
		t.Error("public source has watch paths")
	}
	db.Update(r, body{"source_id": nil, "source_type": nil, "private_key_id": 0})
	b.sees(path, "Watch paths")
	b.sees(path+"/source", "Deploy key", "localhost")
	b.must("PATCH", api, body{"git_branch": "next"})
	if db.Find("applications", r.ID()).Str("git_branch") != "next" {
		t.Error("branch")
	}
	b.sees(path+"/domains", `data-when="http_basic_auth_hash_algorithm=bcrypt"`, `data-when="http_basic_auth_hash_algorithm=argon2id"`)
	b.sees(path+"/advanced", "Stop grace period")
	for _, key := range []string{"install_command", "build_command", "start_command"} {
		db.Update(r, body{key: "legacy; command"})
		b.must("PATCH", api, body{key: "legacy; command", "build_pack": "nixpacks"})
		b.refused(422, "", "PATCH", api, body{key: "changed; command"})
		if db.Find("applications", r.ID()).Str(key) != "legacy; command" {
			t.Error(key)
		}
	}
	b.must("PATCH", api, body{"domains": "https://one.example.org,https://two.example.org"})
	b.sees(path+"/domains", "Prevent search engine indexing")
	b.must("PATCH", api, body{"noindex_domains": []string{"https://ONE.example.org", "https://unrelated.example.org"}})
	b.must("PATCH", api, body{"name": "Other"})
	if got := db.Find("applications", r.ID()).List("noindex_domains"); len(got) != 1 || got[0] != "https://one.example.org" {
		t.Error(got)
	}
	b.must("PATCH", api, body{"domains": "https://two.example.org"})
	if len(db.Find("applications", r.ID()).List("noindex_domains")) != 0 {
		t.Error("stale indexing flags")
	}
}

func TestApplicationNotices(t *testing.T) {
	x := start(t)
	b := x.root()
	path := x.resources()["application"]
	db := x.app.DB
	r := db.One("applications", "1")
	db.Update(r, body{"build_pack": "railpack", "ports_exposes": "8080"})
	settings := db.One("application_settings", "application_id=?", r.ID())
	if environmentPort(db, r, false) != 0 {
		t.Error("missing port")
	}
	for preview, value := range map[bool]string{true: "9000", false: " 3000 "} {
		data := body{"resourceable_type": app.Class("applications"), "resourceable_id": r.ID(), "key": "PORT", "value": value, "is_preview": preview}
		if old := db.One("environment_variables", "resourceable_id=? AND key='PORT' AND is_preview=?", r.ID(), preview); old != nil {
			db.Update(old, data)
		} else {
			db.Create("environment_variables", data)
		}
	}
	if environmentPort(db, r, false) != 3000 || environmentPort(db, r, true) != 9000 {
		t.Fatal("preview port")
	}
	for _, managed := range []bool{true, false} {
		db.Update(settings, body{"is_container_label_readonly_enabled": managed})
		if _, html := b.open(path); strings.Contains(html, "PORT mismatch detected") != managed {
			t.Error(managed)
		}
	}
	db.Update(db.One("environment_variables", "key='PORT' AND is_preview=0"), body{"value": "not a port"})
	if environmentPort(db, r, false) != 0 {
		t.Error("invalid port")
	}
	x.app.UpdateSettings(body{"is_api_enabled": false})
	for _, p := range []string{"/security/api-tokens", path + "/webhooks"} {
		b.sees(p, "API access is turned off", "Enable API access", "/settings/advanced")
	}
	b.must("POST", "/ui/tokens", body{"description": "MCP", "permissions": []any{"read"}, "scope_mode": "team", "expires_in": "7"})
	u := x.user("reader@example.org")
	member := x.login(u.Str("email"), rootPassword)
	member.sees("/security/api-tokens", "Ask an instance admin to enable API access.")
	x.app.UpdateSettings(body{"is_api_enabled": true})
	if _, html := b.open(path + "/webhooks"); strings.Contains(html, "API access is turned off") {
		t.Error("notice remained")
	}
}

func TestComposeEditor(t *testing.T) {
	x := start(t)
	b := x.root()
	page := x.resources()["application"]
	db := x.app.DB
	r := db.One("applications", "1")
	db.Update(r, body{"build_pack": "dockercompose", "docker_compose_raw": nil, "git_repository": "https://example.org/org/app", "git_branch": "main"})
	path := "/ui/applications/" + r.UUID() + "/compose"
	const good = "services: {web: {image: nginx}}\nvolumes: {data: {external: true, name: '${DATA:-files}'}}"
	raw := good
	fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "cat-file blob") {
			if strings.Contains(cmd, "missing.yaml") {
				return remote.Result{Code: 1}
			}
			return remote.Result{Stdout: raw}
		}
		return remote.Result{}
	}}
	x.app.Remote = fake
	b.sees(page, "data-load-form")
	if _, html := b.open(page + "/advanced"); strings.Contains(html, "data-load-form") {
		t.Fatal("auto load outside General")
	}
	raw = `services: {web: {image: nginx, environment: {VALUE: "\u007b\u007bteam.TEAM_KEY\u007d\u007d"}}}`
	b.refused(422, "team.TEAM_KEY", "POST", path, body{"automatic": true})
	if !db.Find("applications", r.ID()).Blank("docker_compose_raw") {
		t.Fatal("page load granted access")
	}
	b.must("POST", path, body{})
	if !strings.Contains(db.Find("applications", r.ID()).Str("docker_compose_raw"), "TEAM_KEY") {
		t.Fatal("manual load failed")
	}
	fake.Calls()
	raw = good
	b.must("POST", path, body{"automatic": true})
	if len(fake.Calls()) != 0 || !strings.Contains(db.Find("applications", r.ID()).Str("docker_compose_raw"), "TEAM_KEY") {
		t.Fatal("automatic reload replaced an existing file")
	}
	b.must("POST", path, body{"docker_compose_location": "deploy/stack.yaml", "automatic": true})
	b.sees(page, "/deploy/stack.yaml", "image: nginx")
	if _, html := b.open(page); strings.Contains(html, "data-load-form") {
		t.Fatal("repeat load")
	}
	if !strings.Contains(strings.Join(fake.Calls(), " "), "--filter=blob:none") {
		t.Error("missing partial clone")
	}
	for _, v := range []string{"missing.yaml", "../outside", "invalid.yaml"} {
		raw = "services: {'bad;name': {image: nginx}}"
		b.refused(422, "", "POST", path, body{"docker_compose_location": v})
		b.refused(422, "", "PATCH", path, body{"docker_compose_raw": raw})
		saved := db.Find("applications", r.ID())
		if saved.Str("docker_compose_location") != "/deploy/stack.yaml" || !strings.Contains(saved.Str("docker_compose_raw"), "image: nginx") {
			t.Fatal("changed stored compose", v)
		}
	}
}

func TestApplicationRefresh(t *testing.T) {
	x := start(t)
	b := x.root()
	page := x.resources()["application"]
	db := x.app.DB
	r := db.One("applications", "1")
	apiPath := "/v1/applications/" + r.UUID()
	for _, change := range []body{{"health_check_host": "[::1]", "health_check_enabled": true}, {"use_build_secrets": true, "is_env_sorting_enabled": true}} {
		db.Create(deploymentTable, body{"application_id": r.ID(), "server_id": 0, "status": "finished", "deployment_uuid": store.NewID(), "configuration_snapshot": deploy.Snapshot(x.app, db, r)})
		b.must("PATCH", apiPath, change)
		b.sees(page, "Configuration changes")
		r = db.Find("applications", r.ID())
	}
	b.refused(422, "health_check_host", "PATCH", apiPath, body{"health_check_host": "[::1];id"})
	if r.Str("health_check_host") != "[::1]" || !db.One("application_settings", "application_id=?", r.ID()).Bool("is_env_sorting_enabled") {
		t.Error("settings not persisted")
	}
	db.Update(r, body{"status": "running", "ports_exposes": "3000"})
	b.sees(page, "data-live", "Running", `value="3000"`)
	db.Update(r, body{"status": "exited", "ports_exposes": "8080"})
	b.sees(page, "Stopped", `value="8080"`)
	if _, html := b.open(page); strings.Contains(html, `value="3000"`) || strings.Contains(html, ">Running<") {
		t.Error("stale status or port")
	}
}

func TestSourceChoice(t *testing.T) {
	x := start(t)
	b := x.root()
	page := x.resources()["application"]
	db := x.app.DB
	r := db.One("applications", "1")
	create := func(provider string) *store.Row {
		return db.Create(provider+"_apps", body{"name": provider + "-source", "team_id": 0, "is_public": false, "html_url": "https://example.org", "api_url": "https://example.org/api"})
	}
	gh, gl := create("github"), create("gitlab")
	if gh.ID() != gl.ID() {
		t.Fatal("expected matching ids")
	}
	db.Update(r, body{"source_type": app.Class("github_apps"), "source_id": gh.ID(), "build_pack": "nixpacks", "git_repository": "org/project", "private_key_id": nil})
	b.sees(page+"/source", "gitlab-source", gl.UUID())
	if _, html := b.open(page + "/source"); strings.Contains(html, `value="`+gh.UUID()+`"`) {
		t.Error("listed active source")
	}
}

func TestPublicProjectOwner(t *testing.T) {
	x := start(t)
	d := x.app.DB
	user := x.user("owner@example.org")
	team := api.StoredTeam(d, user)
	ids := x.estate(team, user.ID())
	d.Exec("UPDATE server_settings SET is_usable=1,is_reachable=1")
	b := x.login(user.Str("email"), rootPassword)
	x.app.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		if r.URL.Path == "/repos/org/project/branches/feature/x" {
			return 200, "{}"
		}
		return 404, "{}"
	})
	for _, tc := range []struct{ repo, branch, dir string }{
		{"https://github.com/org/project", "main", "/"},
		{"https://github.com/org/project/tree/feature/x/apps/web", "feature/x", "/apps/web"},
		{"https://gitlab.com/org/project/tree/hotfix/critical-bug", "hotfix/critical-bug", "/"},
	} {
		in := body{"project_uuid": ids["project"], "environment_uuid": ids["{environment}"], "destination_uuid": ids["destination"], "server_uuid": ids["server"], "git_repository": tc.repo, "git_branch": "main", "build_pack": "railpack", "ports_exposes": "3000", "autogenerate_domain": false}
		out := b.must("POST", "/v1/applications/public", in)
		r := d.ByUUID("applications", out["uuid"].(string))
		if r.Str("git_branch") != tc.branch || r.Str("base_directory") != tc.dir {
			t.Error(tc.repo, r.Str("git_branch"), r.Str("base_directory"))
		}
		if strings.Contains(tc.repo, "github.com") && (r.Int("source_id") != 0 || r.Str("source_type") != app.Class("github_apps")) {
			t.Fatal("missing public source")
		}
		d.Exec("UPDATE servers SET team_id=0 WHERE uuid=?", ids["server"])
		b.refused(404, "", "POST", "/v1/applications/public", in)
		d.Exec("UPDATE servers SET team_id=? WHERE uuid=?", team, ids["server"])
	}
}

func TestProxySettings(t *testing.T) {
	x := start(t)
	b := x.root()
	path := x.resources()["application"]
	db := x.app.DB
	r := db.One("applications", "1")
	apiPath := "/v1/applications/" + r.UUID()
	password := strings.Repeat("p", 64)
	b.must("PATCH", apiPath, body{"domains": "https://web.example.org", "ports_exposes": "8080", "is_container_label_readonly_enabled": true, "is_http_basic_auth_enabled": true, "http_basic_auth_username": "editor", "http_basic_auth_password": password, "http_basic_auth_bcrypt_cost": 5, "traefik_certificate_resolver": "issuer-test"})
	labels := func() string {
		b, _ := base64.StdEncoding.DecodeString(db.Find("applications", r.ID()).Str("custom_labels"))
		return string(b)
	}
	if got := labels(); !strings.Contains(got, "issuer-test") || !strings.Contains(got, "editor:") || strings.Contains(got, password) {
		t.Fatal("proxy credentials or resolver")
	}
	b.sees(path+"/domains", "issuer-test", "editor")
	b.refused(422, "", "PATCH", apiPath, body{"traefik_certificate_resolver": "bad resolver"})
	b.must("PATCH", apiPath, body{"is_http_basic_auth_enabled": false})
	if strings.Contains(labels(), "editor:") {
		t.Fatal("basic auth retained")
	}
	b.must("PATCH", apiPath, body{"is_container_label_readonly_enabled": false, "is_consistent_container_name_enabled": true, "custom_internal_name": "web-app", "custom_container_name_prefix": "My Project!"})
	s := db.One("application_settings", "application_id=?", r.ID())
	if s.Str("custom_internal_name") != "web-app" || s.Str("custom_container_name_prefix") != "my-project" {
		t.Error("container naming")
	}
	b.must("PATCH", apiPath, body{"gpu_device_ids": "0"})
	b.refused(422, "", "PATCH", apiPath, body{"gpu_count": "1"})
	if db.Find("application_settings", s.ID()).Str("gpu_device_ids") != "0" {
		t.Fatal("lost device selection")
	}
}

func TestStaleApplicationTeam(t *testing.T) {
	x := start(t)
	b := x.root()
	x.resources()
	db := x.app.DB
	r := db.One("applications", "1")
	target := "/v1/applications/" + r.UUID() + "/start"
	team := db.Create("teams", body{"name": "alternate", "show_boarding": false})
	db.Create("team_user", body{"user_id": 0, "team_id": team.ID(), "role": "owner"})
	b.must("POST", "/ui/team/switch", body{"team": team.ID()})
	b.refused(404, "", "POST", target, body{})
	if db.Exists("audit_events", "event='ui.application.deployed' AND team_id=?", team.ID()) {
		t.Fatal("misattributed deploy")
	}
	b.must("POST", "/ui/team/switch", body{"team": 0})
	b.must("POST", target, body{})
	if !db.Exists("audit_events", "event='ui.application.deployed' AND team_id=0") {
		t.Fatal("missing deploy audit")
	}
}

func TestSmartScan(t *testing.T) {
	for _, tool := range []string{"git", "jq", "sh"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool)
		}
	}
	dir := t.TempDir()
	run := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatal(err, string(out))
		}
	}
	run("init", "-b", "sample")
	if err := os.MkdirAll(filepath.Join(dir, "backend", "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"Dockerfile": "EXPOSE 80", "backend/Dockerfile": "FROM scratch\nEXPOSE 8765/tcp", "backend/nested/compose.yaml": "services: {}", "backend/.env.example": "COLOR=blue\n# comment\nBAD-KEY=no", "backend/.env": "SECRET=value"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	run("add", ".")
	run("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "fixture")
	x := start(t)
	x.resources()
	b := x.root()
	d := x.app.DB
	const repo = "https://git.example.invalid/sample"
	in := body{"project_uuid": d.One("projects", "name='sea'").UUID(), "environment_uuid": d.One("environments", "1").UUID(), "server_uuid": d.Find("servers", 0).UUID(), "git_repository": repo, "git_branch": "sample", "base_directory": "/backend", "build_pack": "railpack", "ports_exposes": "3000"}
	const url = "/ui/smart-scan/public"
	d.Exec("UPDATE server_settings SET is_reachable=0")
	b.refused(422, "reachable", "POST", url, in)
	d.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1")
	x.app.Remote = &apptest.Remote{Reply: func(script string) remote.Result {
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = append(os.Environ(), "GIT_ALLOW_PROTOCOL=file", "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=url.file://"+dir+".insteadOf", "GIT_CONFIG_VALUE_0="+repo)
		out, err := cmd.Output()
		if err != nil {
			t.Error(err)
			return remote.Result{Code: 1}
		}
		return remote.Result{Stdout: string(out)}
	}}
	count := d.Count("applications", "1")
	data := b.must("POST", url, in)
	if d.Count("applications", "1") != count || data["build_pack"] != "dockerfile" || store.ToInt(data["ports"].(body)["Dockerfile"]) != 8765 || data["compose"].([]any)[0] != "nested/compose.yaml" || len(data["examples"].(body)) != 1 {
		t.Fatal(data)
	}
	in["env_example"] = data["examples"].(body)[".env.example"]
	in["build_pack"], in["dockerfile_location"], in["ports_exposes"] = "dockerfile", "/Dockerfile", "8765"
	result := b.must("POST", "/v1/applications/public", in)
	r := d.ByUUID("applications", result["uuid"])
	if r.Str("dockerfile_location") != "/Dockerfile" || d.One("environment_variables", "resourceable_id=? AND key='COLOR' AND is_preview=0", r.ID()).Str("value") != "blue" {
		t.Fatal("import failed")
	}
}

func TestScanPlacement(t *testing.T) {
	x := start(t)
	x.resources()
	d := x.app.DB
	project := d.One("projects", "name='sea'")
	e := d.One("environments", "project_id=?", project.ID())
	user := x.user("scans@example.test")
	team := d.One("team_user", "user_id=?", user.ID()).Int("team_id")
	outside := d.Create("servers", body{"name": "foreign", "ip": "192.0.2.54", "private_key_id": 0, "team_id": team})
	h := d.Create("servers", body{"name": "remote", "ip": "192.0.2.55", "private_key_id": 0, "team_id": 0})
	d.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1")
	d.Update(d.One("applications", "name='web'"), body{"destination_id": d.One("standalone_dockers", "server_id=?", h.ID()).ID()})
	grant := d.Create("team_user", body{"team_id": 0, "user_id": user.ID(), "role": "member", "access": []any{body{"scope": "project", "uuid": project.UUID(), "levels": []any{"read", "write"}}}})
	b := x.login(user.Str("email"), rootPassword)
	b.must("POST", "/ui/team/switch", body{"team": 0})
	root := x.root()
	fake := &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Stdout: `{"dockerfiles":["Dockerfile"]}`} }}
	x.app.Remote = fake
	const url = "/ui/smart-scan/public"
	v := body{"project_uuid": project.UUID(), "environment_uuid": e.UUID(), "server_uuid": h.UUID(), "git_branch": "main", "git_repository": "https://example.org/repo", "ports_exposes": "3000", "build_pack": "railpack"}
	for key, bad := range (body{"server_uuid": outside.UUID(), "base_directory": "../outside"}) {
		original := v[key]
		v[key] = bad
		status := 422
		if key == "server_uuid" {
			status = 404
		}
		root.refused(status, "", "POST", url, v)
		delete(v, key)
		if original != nil {
			v[key] = original
		}
	}
	if len(fake.Calls()) != 0 {
		t.Fatal("ran a rejected scan")
	}
	b.must("POST", url, v)
	serviceCount := d.Count("services", "1")
	v["build_pack"] = "dockercompose"
	v["env_example"] = "GOOD=first\nBAD KEY=ignored\nGOOD=second\n"
	res := root.must("POST", "/v1/applications/public", v)
	r := d.ByUUID("applications", res["uuid"])
	if r == nil || r.Str("build_pack") != "dockercompose" || d.Count("services", "1") != serviceCount {
		t.Fatal("public compose was not created as an application")
	}
	if d.Count("environment_variables", "resourceable_id=? AND key='GOOD' AND is_preview=0", r.ID()) != 1 || d.Exists("environment_variables", "key='BAD KEY'") {
		t.Fatal("malformed or duplicate import")
	}
	delete(v, "env_example")
	v["build_pack"] = "railpack"
	v["private_key_uuid"] = d.Find("private_keys", 0).UUID()
	v["git_repository"] = "git@example.org:org/repo.git"
	const deploy = "/ui/smart-scan/private-deploy-key"
	b.refused(403, "", "POST", deploy, v)
	d.Update(grant, body{"access": []any{body{"scope": "team", "levels": []any{"read", "write"}}}})
	b.refused(403, "", "POST", deploy, v)
	pem, _, err := sshkey.Generate(2048)
	if err != nil {
		t.Fatal(err)
	}
	key := d.Create("private_keys", body{"name": "deploy", "private_key": pem, "team_id": 0})
	v["private_key_uuid"] = key.UUID()
	b.must("POST", deploy, v)
	v["server_uuid"] = d.Find("servers", 0).UUID()
	b.refused(403, "", "POST", deploy, v)
}

func TestDeploymentLogTeam(t *testing.T) {
	x := start(t)
	x.resources()
	d := x.app.DB
	r := d.One("applications", "name='web'")
	d.Create(deploymentTable, body{"deployment_uuid": "history", "server_id": 0, "application_id": r.ID(), "status": "finished", "logs": `[{"output":"visible-line deploy-export-canary"},{"output":"command detail","admin_only":true},{"command":"private-command","output":"hidden-line","hidden":true}]`})
	u := x.user("observer@example.org")
	team := d.One("team_user", "user_id=?", u.ID()).Int("team_id")
	member := d.Create("team_user", body{"team_id": 0, "user_id": u.ID(), "role": "member", "access": []body{{"scope": "team", "levels": []string{"read:sensitive"}}}})
	b := x.login(u.Str("email"), rootPassword)
	b.must("POST", "/ui/team/switch", body{"team": team})
	d.Create("environment_variables", body{"key": "EXPORT_CANARY", "value": "deploy-export-canary", "resourceable_id": r.ID(), "resourceable_type": app.Class("applications")})
	path := "/deployment-log/" + r.UUID() + "/history?debug=true"
	for _, suffix := range []string{"", "&download=1"} {
		if code, out := b.open(path + suffix); code != 200 || strings.Contains(out, "deploy-export-canary") || strings.Contains(out, "command detail") || strings.Contains(out, "hidden-line") || !strings.Contains(out, "visible-line") {
			t.Error(code, out)
		}
	}
	if status, raw := b.open(path); status != 200 || !strings.Contains(raw, "visible-line") || strings.Contains(raw, "hidden-line") || strings.Contains(raw, "private-command") || strings.Contains(raw, "command detail") {
		t.Fatal(status)
	}
	d.Update(member, body{"role": "admin"})
	b.sees(path, "private-command", "hidden-line", "visible-line", "command detail")
	b.sees(strings.Split(path, "?")[0], "command detail", "visible-line")
	if code, out := b.open(strings.Split(path, "?")[0] + "?download=1"); code != 200 || strings.Contains(out, "deploy-export-canary") || !strings.Contains(out, "[DEBUG] hidden-line") || !strings.Contains(out, "command detail") {
		t.Error(code, out)
	}
	d.Exec("UPDATE teams SET is_two_factor_required=1 WHERE id=0")
	if status, _ := b.open(path); status != 403 {
		t.Fatal(status)
	}
	d.Delete(member)
	if status, _ := b.open(path); status != 404 {
		t.Fatal(status)
	}
}

func TestCancelFromPage(t *testing.T) {
	x := start(t)
	x.resources()
	d := x.app.DB
	b := x.root()
	r := d.One("applications", "name='web'")
	builder := d.Create("servers", body{"name": "builder", "ip": "builder", "team_id": 0, "private_key_id": 0})
	d.Create(deploymentTable, body{"deployment_uuid": "deploying", "server_id": 0, "build_server_id": builder.ID(), "application_id": r.ID(), "status": "in_progress", "current_process_id": 4321})
	next := d.Create(deploymentTable, body{"deployment_uuid": "waiting", "server_id": 0, "application_id": r.ID(), "status": "queued", "commit": "HEAD"})
	fake := &apptest.Remote{Reply: func(cmd string) remote.Result { return remote.Result{Stdout: "deploying"} }}
	x.app.Remote = fake
	b.must("POST", "/v1/deployments/deploying/cancel", nil)
	calls := strings.Join(fake.Calls(), "\n")
	if !strings.Contains(calls, "docker rm -f deploying") || strings.Contains(calls, "4321") || d.Find(deploymentTable, next.ID()).Str("status") != "in_progress" {
		t.Fatal(calls)
	}
}

func TestHostKeyCallout(t *testing.T) {
	x := start(t)
	path := x.resources()["application"] + "/deployment/gitstep"
	b := x.root()
	d := x.app.DB
	q := d.Create(deploymentTable, body{"deployment_uuid": "gitstep", "server_id": 0, "application_id": d.One("applications", "name='web'").ID(), "status": "in_progress", "logs": []body{{"output": deploy.GitHostHint}}})
	for i := range 3 {
		if i == 1 {
			d.Update(q, body{"status": "failed"})
		}
		if i == 2 {
			d.Update(q, body{"logs": []body{{"output": "RUN git clone: Host key verification failed."}}})
		}
		if code, page := b.open(path); code != 200 || strings.Contains(page, "Review SSH host keys") != (i == 1) {
			t.Error(i, code)
		}
	}
}

func TestRestartPlan(t *testing.T) {
	x := start(t)
	b := x.root()
	path := x.resources()["application"]
	d := x.app.DB
	r := d.One("applications", "name='web'")
	d.Update(r, body{"git_repository": "https://github.com/example/repo.git", "git_branch": "main", "build_pack": "dockerfile", "status": "running:healthy"})
	d.Create(deploymentTable, body{"deployment_uuid": "last", "application_id": r.ID(), "server_id": 0, "status": "finished", "commit": "abc12345", "commit_message": "Last successful revision", "configuration_snapshot": deploy.Snapshot(x.app, d, r)})
	d.Update(r, body{"git_branch": "next"})
	b.sees(path+"/deployment", "Last successful revision", "/restart-plan")
	if _, html := b.open(path + "/deployment"); strings.Contains(html, "This restart builds") {
		t.Fatal("restart plan loaded before confirmation")
	}
	if got := b.must("GET", "/ui/applications/"+r.UUID()+"/restart-plan", nil); !strings.Contains(text(got["message"]), "Branch") {
		t.Fatal(got)
	}
}

func TestDockerfileHealthPage(t *testing.T) {
	x := start(t)
	b := x.root()
	page := x.resources()["application"] + "/healthcheck"
	d := x.app.DB
	r := d.One("applications", "1")
	for _, tc := range []struct {
		found, enabled bool
		label          string
	}{{true, false, "Docker uses"}, {true, true, "Lighter replaces"}, {false, true, ""}, {false, false, ""}} {
		d.Update(r, body{"build_pack": "dockerfile", "custom_healthcheck_found": tc.found, "health_check_enabled": tc.enabled})
		code, html := b.open(page)
		if code != 200 || !strings.Contains(html, tc.label) || strings.Contains(html, "HEALTHCHECK from your Dockerfile") != tc.found {
			t.Fatal(tc, code)
		}
	}
}

func TestMaintenancePages(t *testing.T) {
	x := start(t)
	b := x.root()
	d := x.app.DB
	page := x.resources()["application"] + "/maintenance"
	r := d.One("applications", "1")
	d.Update(r, body{"fqdn": "https://example.org,https://example.org/api"})
	d.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1")
	path := "/ui/applications/" + r.UUID() + "/maintenance"
	for _, kind := range []string{"TRAEFIK", "CADDY"} {
		d.Update(d.Find("servers", 0), body{"proxy": body{"type": kind, "status": "running"}})
		f := &apptest.Remote{}
		x.app.Remote = f
		b.must("PATCH", path, body{"is_maintenance_enabled": true, "maintenance_page": "Scheduled outage"})
		b.sees(page, "Scheduled outage")
		calls := strings.Join(f.Calls(), " ")
		if !strings.Contains(calls, "example.org") || !strings.Contains(calls, "/api") || kind == "TRAEFIK" && !strings.Contains(calls, "priority:") {
			t.Error(kind)
		}
		b.refused(422, "1024", "PATCH", path, body{"maintenance_page": strings.Repeat("x", 1048577)})
		if d.Find("applications", r.ID()).Str("maintenance_page") != "Scheduled outage" {
			t.Fatal("invalid update saved")
		}
		b.must("PATCH", path, body{"is_maintenance_enabled": false, "maintenance_page": nil})
	}
}

func TestManagedDomainEdit(t *testing.T) {
	x := start(t)
	b := x.root()
	x.resources()
	d := x.app.DB
	r := d.One("applications", "1")
	x.app.UpdateSettings(body{"public_ipv4": "8.8.8.8"})
	d.Update(r, body{"fqdn": "https://one.example.test"})
	token := d.Create("integration_tokens", body{"team_id": 0, "name": "fixture", "provider": "cloudflare", "token": "fixture", "capabilities": []string{"dns"}})
	d.Create("dns_provider_zones", body{"integration_token_id": token.ID(), "name": "example.test", "provider_zone_id": "zone"})
	records, deleted := map[string]string{}, 0 // a second record can come before the first one is released
	x.app.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
		switch req.Method {
		case "GET":
			if req.URL.Query().Get("name") != "" {
				return 200, `{"result":[]}`
			}
			return 200, `{"result":` + records[path.Base(req.URL.Path)] + "}"
		case "POST":
			data, _ := io.ReadAll(req.Body)
			id := strconv.Itoa(len(records))
			records[id] = string(data)
			return 200, `{"result":{"id":"` + id + `"}}`
		case "DELETE":
			deleted++
			return 200, "{}"
		}
		return 400, "{}"
	})
	at := "/v1/applications/" + r.UUID()
	b.must("POST", at+"/dns", body{"hostname": "one.example.test"})
	b.must("PATCH", at, body{"domains": "https://one.example.test/path"})
	x.app.Jobs.Drain()
	if deleted != 0 || d.Count("managed_dns_records", "") != 1 {
		t.Fatal("path edit released hostname")
	}
	team := d.Create("teams", body{"name": "another", "show_boarding": false})
	d.Create("team_user", body{"user_id": 0, "team_id": team.ID(), "role": "owner"})
	b.must("POST", "/ui/team/switch", body{"team": team.ID()})
	b.refused(404, "", "PATCH", at, body{"domains": nil})
	b.must("POST", "/ui/team/switch", body{"team": 0})
	if d.Find("applications", r.ID()).Str("fqdn") != "https://one.example.test/path" || deleted != 0 {
		t.Fatal("foreign edit")
	}
	b.must("PATCH", at, body{"domains": "https://two.example.test"})
	x.app.Jobs.Drain()
	if deleted != 1 || d.Exists("managed_dns_records", "name=?", "one.example.test") {
		t.Fatal("hostname edit did not release owned record", deleted)
	}
}

func TestComposeNamesWithoutSync(t *testing.T) {
	x := start(t)
	b := x.root()
	page := x.resources()["application"] + "/domains"
	d := x.app.DB
	r := d.One("applications", "name='web'")
	d.Update(r, body{"build_pack": "dockercompose", "docker_compose_raw": "services: {alpha: {image: nginx, volumes: ['./data:/one']}, beta: {image: nginx, volumes: ['state:/two']}}"})
	b.sees(page, "alpha redirect", "beta redirect")
	if d.Count("local_persistent_volumes", "mount_path='/two'")+d.Count("local_file_volumes", "mount_path='/one'") != 0 {
		t.Fatal("reading domains parsed volumes")
	}
	d.Update(r, body{"docker_compose_raw": "services: ["})
	b.sees(page, "Load the Compose file first.")
}

func TestApplicationHashSettings(t *testing.T) {
	x := start(t)
	b := x.root()
	page := x.resources()["application"] + "/domains"
	d := x.app.DB
	r := d.One("applications", "name='web'")
	d.Update(d.Find("servers", 0), body{"proxy": body{"type": "CADDY", "status": "running", "last_saved_proxy_configuration": "services: {caddy: {image: 'lucaslorentz/caddy-docker-proxy:2.13-alpine'}}"}})
	d.Update(r, body{"is_http_basic_auth_enabled": true, "http_basic_auth_username": "admin", "http_basic_auth_password": "secret"})
	b.sees(page, `data-value="bcrypt" aria-selected="true"`, "Cost factor", "64 MiB", `name="http_basic_auth_argon2id_memory_cost" value="65536"`, `name="http_basic_auth_argon2id_time_cost" value="4"`)
	_, html := b.open(page)
	_, settings, ok := strings.Cut(html, `data-all data-auto novalidate>`+"\n<h2>Password hashing</h2>")
	settings, _, _ = strings.Cut(settings, "</form>")
	if !ok || !strings.Contains(settings, "http_basic_auth_hash_algorithm") || strings.Contains(settings, "http_basic_auth_password") {
		t.Fatal("hash settings must save separately from credentials")
	}
	runScript(t, "hash")
	for _, algorithm := range []string{"argon2id", "bcrypt"} {
		b.must("PATCH", "/v1/applications/"+r.UUID(), body{"http_basic_auth_hash_algorithm": algorithm, "http_basic_auth_argon2id_memory_cost": 65536, "http_basic_auth_argon2id_time_cost": 4, "http_basic_auth_bcrypt_cost": 10})
		b.sees(page, `data-value="`+algorithm+`" aria-selected="true"`)
		if d.Find("applications", r.ID()).Str("http_basic_auth_password") != "secret" {
			t.Fatal("lost credentials")
		}
	}
}

func TestAdditionalServerActions(t *testing.T) {
	x := start(t)
	b := x.root()
	path := x.resources()["application"]
	d := x.app.DB
	r := d.One("applications", "name='web'")
	d.Update(r, body{"docker_registry_image_name": "org/web"})
	server := d.Create("servers", body{"team_id": 0, "ip": "192.0.2.3", "name": "second", "user": "deploy", "private_key_id": 0})
	dest := d.One("standalone_dockers", "server_id=?", server.ID())
	settings := app.SettingsOf(d, server)
	base := "/applications/" + r.UUID() + "/destinations"
	action := "/ui" + base + "/" + dest.UUID() + "/"
	add := body{"destination_uuid": dest.UUID()}
	d.Update(settings, body{"is_reachable": false, "is_usable": true})
	b.refused(422, "not available", "POST", base, add)
	d.Update(settings, body{"is_reachable": true})
	b.must("POST", base, add)
	b.refused(422, "already attached", "POST", base, add)
	b.sees(path+"/servers", "Make primary", "Redeploy", action+"remove")
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	for _, op := range []string{"stop", "remove", "redeploy", "promote"} {
		b.refused(404, "Destination not found", "POST", "/ui"+base+"/"+d.Find("standalone_dockers", 0).UUID()+"/"+op, nil)
	}
	other := d.Create("teams", body{"name": "other"})
	foreign := d.Create("servers", body{"name": "foreign", "team_id": other.ID(), "ip": "192.0.2.4", "private_key_id": 0})
	network := d.One("standalone_dockers", "server_id=?", foreign.ID())
	bad := d.Create("additional_destinations", body{"application_id": r.ID(), "server_id": foreign.ID(), "standalone_docker_id": network.ID()})
	for _, op := range []string{"stop", "remove", "redeploy", "promote"} {
		b.refused(404, "Destination not found", "POST", "/ui"+base+"/"+network.UUID()+"/"+op, nil)
	}
	if _, html := b.open(path + "/servers"); strings.Contains(html, network.UUID()) {
		t.Fatal("foreign network listed")
	}
	d.Update(bad, body{"standalone_docker_id": dest.ID()})
	d.Update(settings, body{"is_usable": false})
	for _, op := range []string{"redeploy", "promote"} {
		b.refused(422, "not available", "POST", action+op, nil)
	}
	if d.Exists(deploymentTable, "application_id=?", r.ID()) || d.Find("applications", r.ID()).Int("destination_id") != r.Int("destination_id") {
		t.Fatal("unusable destination")
	}
	fail := false
	fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "docker ps") {
			return remote.Result{Stdout: `{"ID":"one","Names":"web-one","Labels":"coolify.applicationUuid=` + r.UUID() + `"}` + "\n" + `{"ID":"two","Names":"other","Labels":"coolify.applicationId=999"}`}
		}
		if fail && strings.Contains(cmd, "docker stop") {
			return remote.Result{Code: 1, Stderr: "failed"}
		}
		return remote.Result{}
	}}
	x.app.Remote = fake
	b.must("POST", action+"stop", nil)
	if calls := strings.Join(fake.Calls(), " "); !strings.Contains(calls, "'web-one' && sudo docker rm -f 'web-one'") || strings.Contains(calls, "'other'") {
		t.Fatal(calls)
	}
	d.Update(settings, body{"is_usable": true})
	fail = true
	b.refused(502, "Could not stop", "POST", action+"remove", nil)
	if !d.Exists("additional_destinations", "application_id=? AND server_id=?", r.ID(), server.ID()) {
		t.Fatal("detached on failed stop")
	}
	d.Update(settings, body{"is_reachable": false})
	if out := b.must("POST", action+"remove", nil); !strings.Contains(text(out["toast"]), "may still be running") || d.Exists("additional_destinations", "application_id=? AND server_id=?", r.ID(), server.ID()) || d.Find("additional_destinations", bad.ID()) == nil {
		t.Fatal("offline removal", out)
	}
	d.Update(settings, body{"is_reachable": true})
	b.must("POST", base, add)
	b.must("POST", action+"redeploy", nil)
	if !d.Exists(deploymentTable, "application_id=? AND server_id=? AND destination_id=? AND only_this_server=1", r.ID(), server.ID(), dest.ID()) {
		t.Fatal("wrong deployment target")
	}
	b.must("POST", action+"promote", nil)
	if d.Find("applications", r.ID()).Int("destination_id") != dest.ID() || !d.Exists("additional_destinations", "application_id=? AND server_id=0 AND standalone_docker_id=?", r.ID(), r.Int("destination_id")) {
		t.Fatal("lost primary")
	}
	if d.Find("additional_destinations", bad.ID()) == nil {
		t.Fatal("promotion changed another server's link")
	}
}

func TestSourceAndComposeAccess(t *testing.T) {
	x := start(t)
	root := x.root()
	page := x.resources()["application"]
	db := x.app.DB
	r := db.One("applications", "1")
	db.Update(r, body{"build_pack": "dockercompose", "docker_compose_raw": nil, "git_repository": "legacy value", "git_branch": "main"})
	path := "/v1/applications/" + r.UUID()
	root.must("PATCH", path, body{"git_repository": "legacy value"})
	root.refused(422, "git_repository", "PATCH", path, body{"git_repository": "--upload-pack"})
	if db.Find("applications", r.ID()).Str("git_repository") != "legacy value" {
		t.Fatal("repository changed")
	}
	root.must("PATCH", path, body{"git_repository": "https://example.org/org/app"})
	u := x.user("reader@example.org")
	db.Exec("INSERT INTO team_user(team_id,user_id,role,access) VALUES(0,?,'member',?)", u.ID(), `[{"scope":"team","levels":["read"]}]`)
	member := x.login(u.Str("email"), rootPassword)
	member.must("POST", "/ui/team/switch", body{"team": 0})
	member.refused(403, "", "POST", "/ui/applications/"+r.UUID()+"/compose", body{"automatic": true})
	if status, html := member.open(page); status != 200 || strings.Contains(html, "data-load-form") {
		t.Error("reader triggered load")
	}
}

func TestPrivateWatchPaths(t *testing.T) {
	x := start(t)
	b := x.root()
	page := x.resources()["application"]
	db := x.app.DB
	r := db.One("applications", "1")
	gh := db.Create("github_apps", body{"team_id": 0, "name": "private", "is_public": false, "api_url": "https://api.github.com", "html_url": "https://github.com"})
	db.Update(r, body{"source_type": app.Class("github_apps"), "source_id": gh.ID(), "git_repository": "org/project", "build_pack": "nixpacks"})
	b.sees(page, "Watch paths")
	db.Update(r, body{"build_pack": "dockerfile", "dockerfile": "FROM nginx:alpine"})
	if code, html := b.open(page); code != 200 || strings.Contains(html, "Watch paths") {
		t.Error("watch paths shown for inline Dockerfile")
	}
}

func TestTemplateHints(t *testing.T) {
	for raw, want := range map[string]string{
		"https://github.com/louislam/uptime-kuma?tab=readme":         "https://github.com/louislam/uptime-kuma",
		"https://www.github.com/Smaug6739/Alexandrie/tree/main/docs": "https://www.github.com/Smaug6739/Alexandrie",
		"https://hub.docker.com/r/linuxserver/radarr?utm_source=old": "https://hub.docker.com/r/linuxserver/radarr",
		"https://n8n.io/docs": "https://n8n.io", "not a url": "", "javascript:alert(1)": ""} {
		if got := templateSite(raw); got != want {
			t.Error(raw, got)
		}
	}
	x := start(t)
	page := strings.Split(x.resources()["service"], "/service/")[0] + "/new"
	x.root().sees(page, "Templates updated", "Documentation", "Website", string(tile("svgs/default.webp", "")), "template=deno-kv")
	for _, k := range databaseNames {
		if tile("svgs/resources/"+mapDatabaseIcon(strings.ToLower(k))+".svg", "") == "" {
			t.Fatal(k)
		}
	}
}

func TestDomainPortWarning(t *testing.T) {
	x := start(t)
	b, d := x.root(), x.app.DB
	pages := x.resources()
	r := d.One("applications", "name='web'")
	page := pages["application"] + "/domains"
	path := "/applications/" + r.UUID()
	b.must("PATCH", path, body{"domains": "https://a.example.test:80,https://b.example.test:9000"})
	_, html := b.open(page)
	if !strings.Contains(html, "Port 9000 of https://b.example.test is not listed in the exposed ports (80).") || strings.Contains(html, "Port 80 of") {
		t.Error("port warning")
	}
	d.Update(d.Find("applications", r.ID()), body{"ports_exposes": "80, 9000"})
	if _, html = b.open(page); strings.Contains(html, "is not listed in the exposed ports") {
		t.Error("warns about an exposed port")
	}
	d.Update(d.Find("applications", r.ID()), body{"build_pack": "dockercompose", "docker_compose_raw": "services:\n  api:\n    image: x/api\n    expose: [3000]\n", "domain_port_overrides": body{"https://c.example.test": 4000}, "docker_compose_domains": `{"api":{"domain":"https://c.example.test"}}`})
	b.sees(page, "Port 4000 of https://c.example.test is not listed in the exposed ports (3000).")
}
