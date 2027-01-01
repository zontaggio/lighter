package api

import (
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/session"
	"github.com/zontaggio/lighter/internal/store"
)

// Exercise the real router and middleware. Stop at handler entry so this
// also covers destructive methods without running a single mutation.
func TestRouteAbilities(t *testing.T) {
	a := apptest.New(t)
	s := New(a)
	a.UpdateSettings(card{"is_api_enabled": true, "is_mcp_server_enabled": true})
	a.Answered = nil // Middleware checks do not count as parity for the handlers.
	a.RateLimit, a.FailedLimit = 0, 0
	tokens := map[string]string{}
	for _, level := range strings.Fields("read read:sensitive deploy write write:sensitive delete root") {
		tokens[level], _ = CreateToken(a.DB, 0, 0, level, []string{level}, nil)
	}
	w := httptest.NewRecorder()
	s.Sessions.Start(w, httptest.NewRequest("GET", "/", nil), session.Session{User: 0, Team: 0})
	cookie := w.Result().Cookies()[0]
	check := func(method, path, level string, want int) {
		t.Helper()
		req := httptest.NewRequest(method, path, nil)
		switch level {
		case "guest":
		case "cookie":
			req.AddCookie(cookie)
		case "anonymous page":
			req.Header.Set("X-Requested-With", "Lighter")
		default:
			req.Header.Set("Authorization", "Bearer "+tokens[level])
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		if w.Code != want {
			t.Errorf("%s %s as %s: got %d, want %d", method, path, level, w.Code, want)
		}
	}
	check("POST", "/mcp", "guest", 401)
	for _, group := range s.routes.groups {
		for _, rt := range group {
			parts := slices.Clone(rt.parts)
			for i, p := range parts {
				if strings.HasPrefix(p, "{") {
					parts[i] = apptest.PathSample(p)
				}
			}
			path := "/" + strings.Join(parts, "/")
			if rt.ui {
				continue
			}
			if found, _, _ := s.routes.find(rt.method, path); found != rt {
				t.Errorf("route does not resolve to its registration: %s %s", rt.method, path)
			}
			switch path {
			case "/feedback", "/sentinel/push":
				continue // public feedback and agent authentication
			}
			if rt.noAuth || len(rt.ability) == 0 {
				t.Errorf("missing ability on %s", path)
				continue
			}
			rt.run = func(*Ctx) (int, any) { return 200, card{} }
			url := "/api/v1" + path
			for _, level := range []string{"guest", "cookie", "anonymous page"} {
				check(rt.method, url, level, 401)
			}
			for level := range tokens {
				want := 403
				if level == "root" || slices.Contains(rt.ability, level) {
					want = 200
				}
				check(rt.method, url, level, want)
			}
		}
	}
}

func TestScopedResourceReads(t *testing.T) {
	f := commonFixture(t, "applications")
	d := f.DB
	e := d.Find("environments", f.row.Int("environment_id"))
	p := d.Find("projects", e.Int("project_id"))
	d.Update(f.row, card{"git_https_password": "private-column-fixture", "manual_webhook_secret_github": "private-column-fixture"})
	for scope, id := range map[string]string{"resource": f.row.UUID(), "environment": e.UUID(), "project": p.UUID()} {
		for _, allowed := range []bool{true, false} {
			uuid, want := id, 200
			if !allowed {
				uuid, want = "other", 404
			}
			f.token, _ = CreateToken(d, 0, 0, scope+uuid, []string{"read"}, card{"scopes": []any{card{"scope": scope, "uuid": uuid}}})
			data := f.call("GET", "", "", want)
			if strings.Contains(string(store.AppendJSON(nil, data)), "private-column-fixture") {
				t.Fatal(scope)
			}
		}
	}
}

func TestCanvasPermissions(t *testing.T) {
	f := commonFixture(t, "applications")
	e := f.DB.Find("environments", f.row.Int("environment_id"))
	p := f.DB.Find("projects", e.Int("project_id"))
	w := httptest.NewRecorder()
	f.Sessions.Start(w, httptest.NewRequest("GET", "/", nil), session.Session{User: 0, Team: 0})
	cookie := w.Result().Cookies()[0]
	other := f.DB.Create("teams", card{"name": "Other", "show_boarding": false})
	f.DB.Create("team_user", card{"team_id": other.ID(), "user_id": 0, "role": "owner"})
	login := httptest.NewRecorder()
	f.Sessions.Start(login, httptest.NewRequest("GET", "/", nil), session.Session{User: 0, Team: other.ID()})
	stranger := login.Result().Cookies()[0]
	target := f.DB.Create("services", card{"name": "Stack", "environment_id": e.ID(), "server_id": 0, "docker_compose_raw": "services: {}"})
	link := f.DB.Create("resource_links", card{"environment_id": e.ID(), "source_type": app.Class("applications"), "source_id": f.row.ID(), "target_type": app.Class("services"), "target_id": target.ID()})
	for kind, group := range canvasRoutes.groups {
		for _, rt := range group {
			id := p.UUID()
			if kind == "servers" {
				id = f.DB.Find("servers", 0).UUID()
			}
			path := "/canvas/api/" + strings.NewReplacer("{uuid}", id, "{environment}", e.UUID(), "{link}", link.UUID(), "{scope}", "project").Replace(strings.Join(rt.parts, "/"))
			if found, _, _ := canvasRoutes.find(rt.method, strings.TrimPrefix(path, "/canvas/api")); found != rt {
				t.Errorf("canvas registration mismatch: %s %s", rt.method, path)
			}
			if strings.Contains(path, "{") {
				t.Fatal("need a canvas fixture for", path)
			}
			if slices.Contains(rt.parts, "{uuid}") {
				req := httptest.NewRequest(rt.method, path, strings.NewReader("{}"))
				req.AddCookie(stranger)
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("X-Requested-With", "Lighter")
				rec := httptest.NewRecorder()
				f.ServeCanvas(rec, req)
				if rec.Code != 404 && rec.Code != 403 {
					t.Errorf("other team %s %s = %d", rt.method, path, rec.Code)
				}
			}
			req := httptest.NewRequest(rt.method, path, nil)
			req.Header.Set("X-Requested-With", "Lighter")
			rec := httptest.NewRecorder()
			f.ServeCanvas(rec, req)
			if rec.Code != 401 {
				t.Errorf("guest %s %s = %d", rt.method, path, rec.Code)
			}
			if rt.method != "GET" {
				req.Header.Del("X-Requested-With")
				req.AddCookie(cookie)
				rec = httptest.NewRecorder()
				f.ServeCanvas(rec, req)
				if rec.Code != 403 {
					t.Errorf("missing header %s %s = %d", rt.method, path, rec.Code)
				}
			}
		}
	}
}

// The bearer ability and the user's grants are independent. Exercise the
// same resource through both layers, including a scoped token of the owner.
func TestResourceHandlerPermissions(t *testing.T) {
	for table, field := range map[string]string{"applications": "manual_webhook_secret_github", "standalone_postgresqls": "postgres_password", "services": "docker_compose_raw"} {
		t.Run(table, func(t *testing.T) {
			f := commonFixture(t, table)
			db := f.DB
			marker := "fixture_" + table + "_" + field
			db.Update(f.row, card{field: marker})
			other := db.Create("teams", card{"name": "Another"})
			db.Create("team_user", card{"team_id": other.ID(), "user_id": 0, "role": "owner"})
			sibling := db.Create("applications", card{"name": "Sibling", "environment_id": f.row.Get("environment_id"), "destination_id": 0, "destination_type": f.row.Get("destination_type"), "build_pack": "dockerimage", "git_repository": "", "git_branch": ""})
			grant := card{"scope": "resource", "uuid": sibling.UUID(), "levels": []string{"read"}}
			member := func(name string, access any) int64 {
				u := db.Create("users", card{"name": name, "email": name + "@example.org", "password": "x"})
				db.Create("team_user", card{"team_id": 0, "user_id": u.ID(), "role": "member", "access": access})
				return u.ID()
			}
			for _, tc := range []struct {
				name       string
				user, team int64
				abilities  []string
				extra      card
				get, write int
				secret     bool
			}{
				{"another team", 0, other.ID(), []string{"root"}, nil, 404, 404, false},
				{"another resource", member("viewer", []card{grant}), 0, []string{"read"}, card{"scopes": []card{grant}}, 404, 403, false},
				{"scoped token", 0, 0, []string{"read", "write", "delete"}, card{"scopes": []card{grant}}, 404, 404, false},
				{"member", member("reader", nil), 0, []string{"read"}, nil, 200, 403, false},
				{"read", 0, 0, []string{"read"}, nil, 200, 403, false},
				{"sensitive", 0, 0, []string{"read", "read:sensitive"}, nil, 200, 403, true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					fixture := *f
					fixture.t = t
					fixture.token, _ = CreateToken(db, tc.user, tc.team, tc.name, tc.abilities, tc.extra)
					data := fixture.call("GET", "", "", tc.get)
					if strings.Contains(string(store.AppendJSON(nil, data)), marker) != tc.secret {
						t.Error("unexpected visibility of", field)
					}
					fixture.call("PATCH", "", `{"name":"Changed"}`, tc.write)
					fixture.call("DELETE", "", "", tc.write)
					if r := db.Find(table, f.row.ID()); r == nil || r.Str("name") != "Sample" || r.Str(field) != marker {
						t.Fatal("resource changed")
					}
				})
			}
		})
	}
}

// An explicit destination must belong to the chosen server even when it
// has a single network. Never substitute a default for another team's UUID.
func TestApplicationPlacementReferences(t *testing.T) {
	f := commonFixture(t, "applications")
	d := f.DB
	team := d.Create("teams", card{"name": "Other"})
	p := d.Create("projects", card{"name": "Other", "team_id": team.ID()})
	e := d.One("environments", "project_id=?", p.ID())
	key := d.Create("private_keys", card{"team_id": team.ID(), "name": "Other", "private_key": d.Find("private_keys", 0).Str("private_key")})
	host := d.Create("servers", card{"team_id": team.ID(), "name": "Other", "ip": "192.0.2.1", "private_key_id": key.ID()})
	dest := d.Create("standalone_dockers", card{"server_id": host.ID(), "name": "Other", "network": "other"})
	here := d.Find("environments", f.row.Int("environment_id"))
	f.path = "/api/v1/applications"
	for key, row := range map[string]*store.Row{"project_uuid": p, "environment_uuid": e, "server_uuid": host, "destination_uuid": dest} {
		input := card{"project_uuid": d.Find("projects", here.Int("project_id")).UUID(), "environment_uuid": here.UUID(), "server_uuid": d.Find("servers", 0).UUID(), "docker_registry_image_name": "nginx", "ports_exposes": "80"}
		input[key] = row.UUID()
		want := 404
		if key == "destination_uuid" {
			want = 422
		}
		f.call("POST", "/dockerimage", string(store.AppendJSON(nil, input)), want)
		if d.Count("applications", "") != 1 {
			t.Fatal("application created with foreign", key)
		}
	}

	for kind, field := range map[string]string{"private-github-app": "github_app_uuid", "private-gitlab-app": "gitlab_app_uuid", "private-gitea-app": "gitea_app_uuid", "private-deploy-key": "private_key_uuid"} {
		row := key
		if field != "private_key_uuid" {
			table := strings.TrimSuffix(field, "_uuid") + "s"
			row = d.Create(table, card{"team_id": team.ID(), "name": "Private", "html_url": "https://example.org", "api_url": "https://example.org", "is_system_wide": false})
		}
		input := card{"project_uuid": d.Find("projects", here.Int("project_id")).UUID(), "environment_uuid": here.UUID(), "server_uuid": d.Find("servers", 0).UUID(), "git_repository": "org/project", "git_branch": "main", "build_pack": "dockerfile", field: row.UUID()}
		f.call("POST", "/"+kind, string(store.AppendJSON(nil, input)), 404)
		if d.Count("applications", "") != 1 {
			t.Fatal("application created with foreign", field)
		}
	}
}

func TestScopedBackup(t *testing.T) {
	f := commonFixture(t, "standalone_postgresqls")
	d := f.DB
	storage := d.Create("s3_storages", card{"team_id": 0, "name": "s3", "key": "example", "secret": "secret", "bucket": "archive", "region": "us-east-1", "endpoint": "https://example.org", "is_usable": true})
	created := f.call("POST", "/backups", `{"frequency":"daily","save_s3":false,"s3_storage_uuid":"`+storage.UUID()+`"}`, 201).(map[string]any)
	path := "/backups/" + created["uuid"].(string)
	root := f.token
	f.token, _ = CreateToken(d, 0, 0, "scoped", []string{"write", "read", "deploy"}, card{"scopes": []card{{"scope": "resource", "uuid": f.row.UUID()}}})
	for range 2 {
		f.call("PATCH", path, `{"frequency":"weekly"}`, 200)
	}
	if d.Count("audit_events", "event='api.database.backup_schedule_updated' AND metadata LIKE '%frequency%'") != 1 {
		t.Fatal("schedule audit")
	}
	f.call("PATCH", path, `{"save_s3":true}`, 403)
	f.call("PATCH", path, `{"save_s3":true,"s3_storage_uuid":"`+storage.UUID()+`"}`, 403)
	if d.One("scheduled_database_backups", "database_id=?", f.row.ID()).Bool("save_s3") {
		t.Fatal("saved unauthorized S3 destination")
	}
	scoped := f.token
	f.call("POST", "/backups", `{"frequency":"daily","save_s3":true,"s3_storage_uuid":"`+storage.UUID()+`"}`, 403)
	f.token = root
	f.call("PATCH", path, `{"save_s3":true,"disable_local_backup":true}`, 200)
	other := d.Create("s3_storages", card{"team_id": 0, "name": "other", "key": "example", "secret": "secret", "bucket": "other", "region": "us-east-1", "endpoint": "https://example.org", "is_usable": true})
	f.token = scoped
	f.call("PATCH", path, `{"s3_storage_uuids":["`+storage.UUID()+`"]}`, 200)
	f.call("PATCH", path, `{"s3_storage_uuids":["`+storage.UUID()+`","`+other.UUID()+`"]}`, 403)
	if d.Value("SELECT count(*) FROM scheduled_database_backup_s3_storage") != int64(1) {
		t.Fatal("added storage")
	}
	f.call("PATCH", path, `{"save_s3":false}`, 200)
	if d.ByUUID("scheduled_database_backups", created["uuid"].(string)).Bool("disable_local_backup") {
		t.Fatal("local backup still disabled")
	}
	f.call("PATCH", path, `{"disable_local_backup":true}`, 422)
}

func TestBackupStorageReferences(t *testing.T) {
	f := commonFixture(t, "standalone_postgresqls")
	f.call("GET", "", "", 200)
	missing := *f
	missing.path = strings.ReplaceAll(f.path, f.row.UUID(), "unknown")
	missing.call("GET", "", "", 404)
	team := f.DB.Create("teams", card{"name": "Other"})
	storage := f.DB.Create("s3_storages", card{"team_id": team.ID(), "name": "Other", "key": "key", "secret": "secret", "bucket": "example", "region": "us-east-1", "endpoint": "https://example.org"})
	for _, v := range []card{{"s3_storage_uuid": storage.UUID()}, {"s3_storage_uuids": []any{storage.UUID()}}} {
		v["frequency"] = "daily"
		v["save_s3"] = true
		f.call("POST", "/backups", string(store.AppendJSON(nil, v)), 422)
		if f.DB.Count("scheduled_database_backups", "") != 0 {
			t.Fatal("backup created with foreign S3 storage")
		}
	}
}

func TestAccessDenied(t *testing.T) {
	f := commonFixture(t, "applications")
	f.UpdateSettings(card{"is_api_enabled": false})
	check := func(method, path string, want int) {
		t.Helper()
		client := *f
		client.path = "/api/v1" + path
		body := "{}"
		if path == "/mcp" {
			client.path = path
			body = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
		}
		result := client.call(method, "", body, want)
		if want == 403 && result.(map[string]any)["success"] != false {
			t.Error(path, result)
		}
	}
	check("GET", "/projects", 403)
	check("POST", "/mcp/enable", 200)
	check("POST", "/mcp", 200)
	f.UpdateSettings(card{"is_api_enabled": true, "allowed_ips": "0.0.0.0/invalid,198.51.100.0/24"})
	check("GET", "/projects", 403)
	check("POST", "/mcp/disable", 403)
	check("POST", "/mcp", 403)
	f.UpdateSettings(card{"allowed_ips": "0.0.0.0/invalid,192.0.2.0/24"})
	check("GET", "/projects", 200)
}

func TestRepositoryCredentials(t *testing.T) {
	f := commonFixture(t, "applications")
	const full = "https://a:secret-value@example.org/repo"
	const public = "https://example.org/repo"
	f.DB.Update(f.row, card{"build_pack": "nixpacks", "git_repository": full})
	for _, sensitive := range []bool{false, true} {
		abilities := []string{"read", "write"}
		want, stored := public, full
		if sensitive {
			abilities = append(abilities, "read:sensitive")
			want, stored = full, public
		}
		f.token, _ = CreateToken(f.DB, 0, 0, "repo", abilities, nil)
		if got := f.call("GET", "", "", 200).(map[string]any)["git_repository"]; got != want {
			t.Error("repository visibility")
		}
		f.call("PATCH", "", `{"git_repository":"`+public+`"}`, 200)
		if f.DB.Find("applications", f.row.ID()).Str("git_repository") != stored {
			t.Error("unexpected credential change")
		}
	}
}

func TestServerSecretFields(t *testing.T) {
	f := commonFixture(t, "applications")
	server := f.DB.Find("servers", 0)
	st := app.SettingsOf(f.DB, server)
	fields := strings.Fields("sentinel_token sentinel_custom_url logdrain_axiom_api_key logdrain_newrelic_license_key logdrain_custom_config logdrain_custom_config_parser")
	for _, key := range fields {
		st.Set(key, "synthetic-test-"+key)
	}
	f.DB.Save(st)
	f.DB.Update(server, card{"proxy": card{"type": "TRAEFIK", "last_saved_proxy_configuration": "private-proxy-test"}})
	for _, abilities := range [][]string{{"read"}, {"read", "read:sensitive"}, {"root"}} {
		f.token, _ = CreateToken(f.DB, 0, 0, "fixture", abilities, nil)
		want := abilities[0] == "root" || len(abilities) > 1
		for _, suffix := range []string{"", "/" + server.UUID()} {
			f.path = "/api/v1/servers" + suffix
			raw := string(store.AppendJSON(nil, f.call("GET", "", "", 200)))
			for _, key := range fields {
				if strings.Contains(raw, "\""+key+"\"") != want {
					t.Error(abilities, suffix, key)
				}
			}
			if suffix != "" && strings.Contains(raw, "private-proxy-test") != want {
				t.Error(abilities, "saved proxy config")
			}
		}
	}
}

func TestApplicationFlags(t *testing.T) {
	f := commonFixture(t, "applications")
	d := f.DB
	settings := func() *store.Row { return d.One("application_settings", "application_id=?", f.row.ID()) }
	for _, k := range []string{"traefik_certificate_resolver", "gpu_options", "gpu_count", "http_basic_auth_hash_algorithm"} {
		f.call("PATCH", "", `{"`+k+`":"bad value"}`, 422)
	}
	f.call("PATCH", "", `{"gpu_count":"all","gpu_options":"foo=bar","traefik_certificate_resolver":"le-1","custom_container_name_prefix":"My API"}`, 200)
	if settings().Str("custom_container_name_prefix") != "my-api" {
		t.Fatal("container prefix")
	}
	f.call("PATCH", "", `{"custom_container_name_prefix":["bad"]}`, 422)
	f.call("PATCH", "", `{"gpu_device_ids":"0"}`, 422)
	f.call("PATCH", "", `{"gpu_count":null,"gpu_device_ids":"0"}`, 200)
	for _, k := range strings.Fields("use_build_secrets include_source_commit_in_build is_auto_deploy_enabled is_preview_deployments_enabled redact_all_env_values_in_logs include_coolify_default_variables") {
		f.call("PATCH", "", `{"`+k+`":"invalid"}`, 422)
		for _, v := range []string{"true", "false"} {
			f.call("PATCH", "", `{"`+k+`":`+v+`}`, 200)
			f.call("PATCH", "", `{"description":"changed"}`, 200)
			if settings().Bool(k) != (v == "true") {
				t.Fatal(k, v)
			}
		}
	}
	root := f.token
	e := d.Find("environments", f.row.Int("environment_id"))
	p := d.Find("projects", e.Int("project_id"))
	limited, _ := CreateToken(d, 0, 0, "limited", []string{"write", "read"}, card{"scopes": []any{card{"scope": "project", "uuid": p.UUID()}}})
	f.token = limited
	f.call("PATCH", "", `{"use_build_server":true}`, 403)
	f.token = root
	f.call("PATCH", "", `{"use_build_server":true}`, 200)
	f.token = limited
	f.call("PATCH", "", `{"description":"unchanged","use_build_server":true}`, 200)
	if !settings().Bool("is_build_server_enabled") {
		t.Fatal("lost build server")
	}
	f.call("PATCH", "", `{"use_build_server":false}`, 200)
	if settings().Bool("is_build_server_enabled") {
		t.Fatal("still enabled")
	}
}

func TestFileDeployPermission(t *testing.T) {
	f := commonFixture(t, "applications")
	d := f.DB
	f.Remote = &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Stdout: "OK"} }}
	f.token, _ = CreateToken(d, 0, 0, "writer", []string{"write"}, nil)
	f.call("POST", "/storages", `{"type":"file","mount_path":"/app/conf","content":"hello"}`, 403)
	f.call("POST", "/storages", `{"type":"file","mount_path":"/mnt/data","is_directory":true,"fs_path":"./sub"}`, 201)
	f.token, _ = CreateToken(d, 0, 0, "deployer", []string{"write", "deploy"}, nil)
	f.call("POST", "/storages", `{"type":"file","mount_path":"/app/conf","content":"hello"}`, 201)
	file := d.One("local_file_volumes", "mount_path='/app/conf'")
	before := store.ToInt(d.Value("SELECT count(*) FROM jobs WHERE kind='server_storage_save'"))
	deployer := f.token
	f.token, _ = CreateToken(d, 0, 0, "editor", []string{"write"}, nil)
	patch := `{"uuid":"` + file.UUID() + `","type":"file","content":"`
	f.call("PATCH", "/storages", patch+`hello"}`, 200)
	f.call("PATCH", "/storages", patch+`new"}`, 403)
	if d.Value("SELECT count(*) FROM jobs WHERE kind='server_storage_save'") != before {
		t.Fatal("unchanged or refused content queued a write")
	}
	f.token = deployer
	f.call("PATCH", "/storages", patch+`new"}`, 200)
	if d.Value("SELECT count(*) FROM jobs WHERE kind='server_storage_save'") != before+1 {
		t.Fatal("missing file write")
	}
	f.call("PATCH", "", `{"instant_deploy":true}`, 200)
	if d.Count("application_deployment_queues", "") != 1 {
		t.Fatal("missing deployment")
	}
}

func TestSharedDatabasePassword(t *testing.T) {
	f := commonFixture(t, "applications")
	d := f.DB
	r := d.Create("standalone_redis", card{"environment_id": f.row.Int("environment_id"), "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "name": "redis"})
	d.Create("shared_environment_variables", card{"type": "team", "team_id": 0, "key": "REDIS_SECRET", "value": "private-team-secret"})
	d.Create("environment_variables", card{"resourceable_id": r.ID(), "resourceable_type": app.Class(r.T.Name), "key": "REDIS_PASSWORD", "value": "{{team.REDIS_SECRET}}", "is_runtime": true})
	f.path = "/api/v1/databases/" + r.UUID()
	for _, limited := range []bool{false, true} {
		if limited {
			f.token, _ = CreateToken(d, 0, 0, "limited", []string{"read", "read:sensitive"}, card{"scopes": []card{{"scope": "resource", "uuid": r.UUID()}}})
		}
		result := f.call("GET", "", "", 200)
		if strings.Contains(string(store.AppendJSON(nil, result)), "private-team-secret") == limited {
			t.Fatal("unexpected shared password visibility", limited)
		}
	}
}

func TestImageScope(t *testing.T) {
	f := commonFixture(t, "applications")
	d := f.DB
	d.Update(f.row, card{"build_pack": "dockerfile", "docker_registry_image_name": "acme/shop"})
	other := d.Create("projects", card{"name": "other", "team_id": 0})
	e := d.One("environments", "project_id=?", other.ID())
	d.Create("applications", card{"environment_id": e.ID(), "name": "other-app", "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "build_pack": "dockerimage", "docker_registry_image_name": "acme/blog", "git_repository": "", "git_branch": ""})
	d.Create("standalone_postgresqls", card{"environment_id": e.ID(), "name": "db", "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "image": "registry.example.org:5000/blog:16", "postgres_password": "test"})
	d.Create("services", card{"environment_id": e.ID(), "server_id": 0, "name": "stack", "docker_compose_raw": "services:\n  web:\n    image: nginx:latest"})
	root := f.token
	f.token, _ = CreateToken(d, 0, 0, "writer", []string{"write", "read"}, card{"scopes": []card{{"scope": "resource", "uuid": f.row.UUID()}}})
	for _, name := range []string{"acme/blog", "index.docker.io/acme/blog", "registry.example.org:5000/blog", "docker.io/library/nginx"} {
		f.call("PATCH", "", `{"docker_registry_image_name":"`+name+`"}`, 403)
	}
	f.call("PATCH", "", `{"docker_registry_image_name":"acme/demo"}`, 200)
	f.token = root
	f.call("PATCH", "", `{"docker_registry_image_name":"acme/blog"}`, 200)
}

func TestActionMethods(t *testing.T) {
	f := commonFixture(t, "applications")
	f.path = "/api/v1/"
	paths := []string{"disable", "deploy", "servers/example/validate"}
	for _, kind := range []string{"applications/example", "databases/example", "services/example", "services/example/applications/part"} {
		for _, action := range []string{"start", "restart", "stop"} {
			paths = append(paths, kind+"/"+action)
		}
	}
	for _, path := range paths {
		got := f.call("GET", path, "", 405)
		if !strings.Contains(string(store.AppendJSON(nil, got)), "POST") {
			t.Error(path, got)
		}
	}
}

func TestScopedVariableReferences(t *testing.T) {
	f := commonFixture(t, "applications")
	d := f.DB
	e := d.Find("environments", f.row.Get("environment_id"))
	p := d.Find("projects", e.Get("project_id"))
	d.Create("environments", card{"project_id": p.ID(), "name": e.UUID()})
	resource := f.path
	f.path = "/api/v1/projects/" + p.UUID() + "/environments/" + e.UUID() + "/envs"
	f.call("POST", "", `{"key":"LOCAL","value":"local-value"}`, 201)
	if d.One("shared_environment_variables", "key='LOCAL'").Int("environment_id") != e.ID() {
		t.Fatal("environment name shadowed UUID")
	}
	f.path = resource
	d.Create("shared_environment_variables", card{"team_id": 0, "type": "team", "key": "PRIVATE", "value": "secret-example"})
	f.call("POST", "/envs", `{"key":"FROM_TEAM","value":"{{team.PRIVATE}}"}`, 201)
	f.call("POST", "/envs", `{"key":"WITH_NUL","value":"a\u0000b"}`, 422)
	f.token, _ = CreateToken(d, 0, 0, "scoped", []string{"write", "read", "read:sensitive"}, card{"scopes": []card{{"scope": "environment", "uuid": e.UUID()}}})
	for _, scope := range []string{"team", "server"} {
		f.call("POST", "/envs", `{"key":"DENIED","value":"{{`+scope+`.PRIVATE}}"}`, 422)
	}
	f.call("POST", "/envs", `{"key":"FROM_ENV","value":"{{environment.LOCAL}}"}`, 201)
	out := string(store.AppendJSON(nil, f.call("GET", "/envs", "", 200)))
	if strings.Contains(out, "secret-example") || !strings.Contains(out, `"real_value":"{{team.PRIVATE}}"`) || !strings.Contains(out, `"real_value":"local-value"`) {
		t.Fatal(out)
	}
}

func TestMoveReferences(t *testing.T) {
	f := commonFixture(t, "applications")
	d := f.DB
	p := d.Create("projects", card{"team_id": 0, "name": "new"})
	target := d.One("environments", "project_id=?", p.ID())
	d.Create("environment_variables", card{"key": "TEST", "value": "{{project.X}}", "resourceable_type": app.Class("applications"), "resourceable_id": f.row.ID()})
	root := f.token
	f.token, _ = CreateToken(d, 0, 0, "limited", []string{"write", "read"}, card{"scopes": []card{{"scope": "resource", "uuid": f.row.UUID()}, {"scope": "environment", "uuid": target.UUID()}}})
	body := `{"environment_uuid":"` + target.UUID() + `"}`
	f.call("POST", "/move", body, 422)
	f.token = root
	f.call("POST", "/move", body, 200)
	if !d.Exists("audit_events", "event='api.application.moved'") || !d.Exists("environment_variables", "resourceable_id=? AND key='TEST'", f.row.ID()) {
		t.Error("missing audit or lost resource variable")
	}
}

func TestMassAssignment(t *testing.T) {
	for _, table := range []string{"applications", "services"} {
		f := commonFixture(t, table)
		f.call("PATCH", "", `{"id":999,"name":"unexpected"}`, 422)
		if table == "applications" {
			f.call("PATCH", "", `{"team_id":999,"name":"unexpected"}`, 422)
		}
		if f.DB.Find(table, f.row.ID()).Str("name") != "Sample" {
			t.Error(table)
		}
	}
	f := commonFixture(t, "applications")
	f.path = "/api/v1/servers/" + f.DB.Find("servers", 0).UUID()
	for _, key := range []string{"id", "uuid", "created_at"} {
		f.call("PATCH", "", `{"`+key+`":"999"}`, 422)
	}
	f.path = "/api/v1/team"
	for _, key := range []string{"id", "use_instance_email_settings", "resend_api_key"} {
		f.call("PATCH", "", `{"scan_images_on_new_servers":true,"`+key+`":"999"}`, 422)
	}
}

func TestResourceSettings(t *testing.T) {
	f := commonFixture(t, "standalone_postgresqls")
	d := f.DB
	host := d.Find("servers", 0)
	f.call("PATCH", "", `{"is_log_drain_enabled":true}`, 422)
	d.Update(app.SettingsOf(d, host), card{"is_logdrain_newrelic_enabled": true})
	f.call("PATCH", "", `{"is_log_drain_enabled":true,"include_coolify_default_variables":false}`, 200)
	if db := d.Find(f.row.T.Name, f.row.ID()); !db.Bool("is_log_drain_enabled") || db.Bool("include_coolify_default_variables") {
		t.Fatal("database settings")
	}
	f.call("POST", "/backups", `{"frequency":"daily","disable_local_backup":true}`, 422)
	f.path = "/api/v1/servers/" + host.UUID()
	for _, body := range []string{`{"wildcard_domain":"not a url"}`, `{"server_timezone":null}`, `{"server_timezone":""}`, `{"server_timezone":["Europe/Berlin"]}`, `{"server_timezone":"Mars/Olympus"}`, `{"backup_compression_cpu_percentage":30}`} {
		f.call("PATCH", "", body, 422)
	}
	f.call("PATCH", "", `{"wildcard_domain":"https://apps.example.com","server_timezone":"Europe/Berlin","backup_compression_cpu_percentage":50}`, 201)
	if st := app.SettingsOf(d, host); st.Str("wildcard_domain") != "https://apps.example.com" || st.Str("server_timezone") != "Europe/Berlin" || st.Int("backup_compression_cpu_percentage") != 50 {
		t.Fatal("server settings")
	}
	f.call("PATCH", "", `{"wildcard_domain":null}`, 201)
	if !app.SettingsOf(d, host).Null("wildcard_domain") {
		t.Fatal("wildcard")
	}
	for _, page := range []any{"<h1>Not here</h1>", nil} {
		if f.call("PATCH", "/proxy", string(store.AppendJSON(nil, card{"proxy_error_page": page})), 200).(card)["proxy_error_page"] != page || d.Find("servers", 0).Get("proxy_error_page") != page {
			t.Fatal(page)
		}
	}
	f.path = "/api/v1/applications/public"
	body := card{"project_uuid": d.One("projects", "1").UUID(), "environment_uuid": d.One("environments", "1").UUID(), "server_uuid": host.UUID(), "git_repository": "https://gitlab.com/acme/example", "git_branch": "main", "build_pack": "dockerfile", "ports_exposes": "3000", "dockerfile_target_build": "production"}
	created := f.call("POST", "", string(store.AppendJSON(nil, body)), 201).(card)
	if d.One("applications", "uuid=?", created["uuid"]).Str("dockerfile_target_build") != "production" {
		t.Fatal("target")
	}
	svc := commonFixture(t, "services")
	svc.call("PATCH", "", `{"include_coolify_default_variables":false}`, 200)
	if svc.DB.Find("services", svc.row.ID()).Bool("include_coolify_default_variables") {
		t.Fatal("service settings")
	}
	part := svc.DB.Create("service_applications", card{"service_id": svc.row.ID(), "name": "web", "image": "nginx", "fqdn": "https://example.com"})
	path := "/applications/" + part.UUID()
	svc.call("PATCH", path, `{"redirect":"sometimes"}`, 422)
	svc.call("PATCH", path, `{"redirect":"www"}`, 422)
	svc.call("PATCH", path, `{"url":"https://example.com,https://www.example.com","redirect":"www"}`, 200)
	if svc.DB.Find(part.T.Name, part.ID()).Str("redirect") != "www" {
		t.Fatal("redirect")
	}
}

func TestPlacementDestinations(t *testing.T) {
	f := commonFixture(t, "applications")
	d := f.DB
	host := d.Create("servers", card{"name": "second", "ip": "192.0.2.77", "team_id": 0, "private_key_id": 0})
	dest := d.Create("standalone_dockers", card{"name": "second", "network": "second", "server_id": host.ID()})
	input := `{"destination_uuid":"` + dest.UUID() + `"}`
	root := f.token
	f.token, _ = CreateToken(d, 0, 0, "scoped", []string{"read", "write", "deploy"}, card{"scopes": []card{{"scope": "project", "uuid": d.One("projects", "1").UUID()}}})
	f.call("POST", "/destinations", input, 403)
	f.call("POST", "/clone", input, 403)
	f.token = root
	d.Update(f.row, card{"build_pack": "dockercompose"})
	f.call("POST", "/destinations", input, 422)
	d.Update(f.row, card{"build_pack": "dockerimage"})
	volume := `{"type":"persistent","name":"data","mount_path":"/data"}`
	f.call("POST", "/storages", volume, 201)
	f.call("POST", "/destinations", input, 422)
	d.Delete(d.One("local_persistent_volumes", "1"))
	f.call("POST", "/destinations", input, 201)
	f.call("POST", "/storages", volume, 422)
	rows := f.call("GET", "/destinations", "", 200).([]any)
	if len(rows) != 2 || rows[0].(card)["is_primary"] != true || rows[1].(card)["uuid"] != dest.UUID() || d.Count("local_persistent_volumes", "1") != 0 {
		t.Fatal(rows)
	}
}
