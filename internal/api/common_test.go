package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"jangada/internal/access"
	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/compose"
	"jangada/internal/deploy"
	"jangada/internal/remote"
	"jangada/internal/resource"
	"jangada/internal/sshkey"
	"jangada/internal/store"
	"net/http"
)

type resourceFixture struct {
	*Server
	t     *testing.T
	row   *store.Row
	token string
	path  string
}

func commonFixture(t *testing.T, table string) *resourceFixture {
	a := apptest.New(t)
	s := New(a)
	t.Cleanup(s.FlushUsage)
	a.Remote = &apptest.Remote{}
	a.UpdateSettings(map[string]any{"is_api_enabled": true})
	token, _ := CreateToken(a.DB, 0, 0, "test", []string{"root"}, nil)
	p := a.DB.Create("projects", map[string]any{"team_id": 0, "name": "Project"})
	e := a.DB.One("environments", "project_id = ?", p.ID())
	data := map[string]any{"name": "Sample", "environment_id": e.ID(), "destination_id": 0, "destination_type": app.Class("standalone_dockers")}
	switch table {
	case "applications":
		data["build_pack"] = "dockerimage"
		data["git_repository"], data["git_branch"] = "", ""
	case "services":
		data["server_id"] = 0
		data["docker_compose_raw"] = "services: {}"
	default:
		data["postgres_password"] = "sample"
	}
	r := a.DB.Create(table, data)
	return &resourceFixture{s, t, r, token, "/api/v1/" + resourceKind(r) + "s/" + r.UUID()}
}

func (f *resourceFixture) call(method, path, body string, status int) any {
	f.t.Helper()
	req := httptest.NewRequest(method, f.path+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+f.token)
	w := httptest.NewRecorder()
	f.ServeHTTP(w, req)
	var out any
	if w.Code != status || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		f.t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
	}
	return out
}

func TestResourceVariables(t *testing.T) {
	for _, table := range []string{"applications", "services", "standalone_postgresqls"} {
		t.Run(table, func(t *testing.T) {
			f := commonFixture(t, table)
			v := f.call("POST", "/envs", `{"key":"SERVICE_TEST","value":"hello","is_shown_once":true}`, 201).(map[string]any)
			f.call("POST", "/envs", `{"key":"SERVICE_TEST"}`, 409)
			f.call("PATCH", "/envs", `{"key":"SERVICE_TEST","is_shown_once":false}`, 201)
			list := f.call("GET", "/envs", "", 200).([]any)
			if (len(list) == 2) != (table == "applications") {
				t.Fatal(list)
			}
			for _, item := range list {
				m := item.(map[string]any)
				if m["is_coolify"] != true || m["is_shown_once"] != true || m["value"] != nil || m["real_value"] != nil {
					t.Fatal(m)
				}
			}
			vars := f.call("PATCH", "/envs/bulk", `{"data":[{"key":"RAILPACK_SAMPLE","value":"abc"}]}`, 201).([]any)
			if vars[0].(map[string]any)["is_buildpack_control"] != true {
				t.Fatal(vars)
			}
			f.call("DELETE", "/envs/"+v["uuid"].(string), "", 200)
			tags := f.call("POST", "/tags", `{"tag_names":["Test","test"]}`, 201).([]any)
			if len(tags) != 1 {
				t.Fatal(tags)
			}
			f.call("DELETE", "/tags/"+tags[0].(map[string]any)["uuid"].(string), "", 200)
		})
	}
}

func TestSecretSource(t *testing.T) {
	f := commonFixture(t, "applications")
	token := f.DB.Create("integration_tokens", map[string]any{"team_id": 0, "provider": "vault", "name": "test", "token": "example", "capabilities": []any{"secrets"}})
	f.DB.Update(token, map[string]any{"metadata": map[string]any{"base_url": "https://example.com"}})
	f.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		if r.URL.Path != "/v1/kv/data/demo" || r.Header.Get("X-Vault-Token") != "example" {
			t.Fatal("wrong token or endpoint")
		}
		return 200, `{"data":{"data":{"A":"sample","B":"sample","invalid-key":"sample"}}}`
	})
	f.call("PATCH", "/secret-manager", `{"integration_token_uuid":"`+token.UUID()+`"}`, 422)
	f.call("PATCH", "/secret-manager", `{"integration_token_uuid":"`+token.UUID()+`","settings":{"mount":"kv","path":"demo"}}`, 200)
	f.call("GET", "/secret-manager/keys", "", 200)
	f.call("POST", "/secret-manager/references", `{"key":"B"}`, 201)
	f.call("POST", "/secret-manager/references", `{"key":"B"}`, 422)
	m := f.call("POST", "/secret-manager/import", "", 200).(map[string]any)
	if m["imported"].([]any)[0] != "A" || m["skipped"].([]any)[0] != "invalid-key" {
		t.Fatal(m)
	}
	f.call("DELETE", "/secret-manager", "", 200)
	if f.DB.One("environment_variables", "key = 'A'").Str("value") != "{{vault.A}}" {
		t.Fatal("reference lost")
	}
}

func TestScheduledTask(t *testing.T) {
	f := commonFixture(t, "services")
	f.Jobs.Register("scheduled_task", app.Kind{Run: func(app.Job) error { return nil }})
	f.call("POST", "/scheduled-tasks", `{"name":"job","frequency":"70 * * * *","command":"true"}`, 422)
	task := f.call("POST", "/scheduled-tasks", `{"name":"job","frequency":"daily","command":"true","enabled":false}`, 201).(map[string]any)
	path := "/scheduled-tasks/" + task["uuid"].(string)
	f.call("PATCH", path, `{"enabled":true,"frequency":"*/10 * * * *"}`, 200)
	f.call("GET", path+"/executions", "", 200)
	f.call("POST", path+"/execute", "", 200)
	if f.DB.Value("SELECT kind FROM jobs WHERE kind = 'scheduled_task'") == nil {
		t.Fatal("no job")
	}
	f.call("DELETE", path, "", 200)
}

func TestCloneApplication(t *testing.T) {
	f := commonFixture(t, "applications")
	f.call("POST", "/envs", `{"key":"VAR","value":"one"}`, 201)
	f.call("PATCH", "/envs", `{"key":"VAR","value":"two","is_preview":true}`, 201)
	dest := f.DB.Find("standalone_dockers", 0)
	out := f.call("POST", "/clone", `{"destination_uuid":"`+dest.UUID()+`"}`, 201).(map[string]any)
	clone := f.DB.ByUUID("applications", out["uuid"])
	labels, err := base64.StdEncoding.DecodeString(clone.Str("custom_labels"))
	if err != nil || !strings.Contains(string(labels), clone.UUID()) || strings.Contains(string(labels), f.row.UUID()) {
		t.Fatal("clone lacks its own routing labels")
	}
	if clone.Str("manual_webhook_secret_github") == f.row.Str("manual_webhook_secret_github") {
		t.Fatal("shared webhook")
	}
	if n := f.DB.Count("environment_variables", variableScope, app.Class("applications"), clone.ID()); n != 2 {
		t.Fatal(n)
	}
}

func TestMigrationChain(t *testing.T) {
	f := commonFixture(t, "standalone_postgresqls")
	server := f.DB.Create("servers", map[string]any{"team_id": 0, "name": "target", "ip": "target.example.test", "private_key_id": 0})
	dest := f.DB.One("standalone_dockers", "server_id = ?", server.ID())
	for _, id := range []int64{0, server.ID()} {
		f.DB.Update(f.DB.One("server_settings", "server_id = ?", id), map[string]any{"is_reachable": true, "is_usable": true})
	}
	var steps []string
	for _, kind := range []string{"database_stop", "volume_clone"} {
		f.Jobs.Register(kind, app.Kind{Run: func(j app.Job) error { steps = append(steps, kind); return nil }})
	}
	n, err := resource.Migrate(t.Context(), f.App, f.row, dest, true)
	if n != 1 || err != nil {
		t.Fatalf("%d %v", n, err)
	}
	if f.DB.Find(f.row.T.Name, f.row.ID()).Int("destination_id") != 0 {
		t.Fatal("destination changed before copy")
	}
	f.Jobs.Drain()
	if strings.Join(steps, ",") != "database_stop,volume_clone" || f.DB.Find(f.row.T.Name, f.row.ID()).Int("destination_id") != dest.ID() {
		t.Fatal(steps)
	}
}

func TestDeleteResource(t *testing.T) {
	for _, table := range []string{"applications", "services", "standalone_postgresqls"} {
		t.Run(table, func(t *testing.T) {
			f := commonFixture(t, table)
			if table == "services" {
				f.DB.Create("service_applications", map[string]any{"name": "web", "service_id": f.row.ID()})
			}
			f.call("POST", "/envs", `{"key":"SAMPLE","value":"item"}`, 201)
			f.DB.Delete(f.row)
			f.Jobs.Push("delete_resource", map[string]any{"table": table, "id": f.row.ID(), "delete_from_coolify_only": true})
			f.Jobs.Drain()
			if resource.WithDeleted(f.DB, table, f.row.ID()) != nil || f.DB.Count("environment_variables", variableScope, app.Class(table), f.row.ID()) != 0 || f.DB.Count("service_applications", "") != 0 {
				t.Fatal("records left after deletion")
			}
			if calls := f.Remote.(*apptest.Remote).Calls(); len(calls) != 0 {
				t.Fatal(calls)
			}
		})
	}
}

func TestDeletePreview(t *testing.T) {
	for _, pr := range []int{0, 27} {
		f := commonFixture(t, "applications")
		f.DB.Update(f.DB.One("server_settings", "server_id = 0"), map[string]any{"is_reachable": true, "is_usable": true})
		p := f.DB.Create("application_previews", map[string]any{"application_id": f.row.ID(), "pull_request_id": pr, "pull_request_html_url": "https://example.test"})
		f.DB.Delete(p)
		f.Jobs.Push("delete_resource", map[string]any{"table": "application_previews", "id": p.ID()})
		f.Jobs.Drain()
		calls := strings.Join(f.Remote.(*apptest.Remote).Calls(), "\n")
		if pr == 0 && calls != "" || pr > 0 && !strings.Contains(calls, "-pr-27") || resource.WithDeleted(f.DB, "application_previews", p.ID()) != nil || f.DB.Find("applications", f.row.ID()) == nil {
			t.Fatal(pr, calls)
		}
	}
}

func TestDeleteBackupFiles(t *testing.T) {
	for _, remove := range []bool{true, false} {
		f := commonFixture(t, "standalone_postgresqls")
		f.DB.Update(f.DB.One("server_settings", "server_id = 0"), map[string]any{"is_reachable": true, "is_usable": true})
		backup := f.DB.Create("scheduled_database_backups", map[string]any{"database_id": f.row.ID(), "database_type": app.Class(f.row.T.Name), "team_id": 0, "frequency": "daily"})
		f.DB.Create("scheduled_database_backup_executions", map[string]any{"scheduled_database_backup_id": backup.ID(), "filename": "/data/coolify/backups/example.sql"})
		f.DB.Delete(f.row)
		f.Jobs.Push("delete_resource", map[string]any{"table": f.row.T.Name, "id": f.row.ID(), "delete_backups": remove})
		f.Jobs.Drain()
		calls := strings.Join(f.Remote.(*apptest.Remote).Calls(), "\n")
		if strings.Contains(calls, "example.sql") != remove || f.DB.Find("scheduled_database_backups", backup.ID()) != nil || resource.WithDeleted(f.DB, f.row.T.Name, f.row.ID()) != nil {
			t.Fatal(remove, calls)
		}
	}
}

func TestStuckCleanup(t *testing.T) {
	f := commonFixture(t, "applications")
	d := f.DB
	d.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1")
	for i, id := range []int64{f.row.ID(), 99999} {
		d.Create("scheduled_tasks", card{"team_id": 0, "name": "daily", "command": "true", "frequency": "daily", "application_id": id})
		d.Create("application_deployment_queues", card{"application_id": id, "deployment_uuid": []string{"valid", "orphan"}[i], "logs": "[]"})
	}
	resource.CleanupStuckedResources(f.App)
	if d.Count("scheduled_tasks", "1") != 1 || d.Count("application_deployment_queues", "1") != 1 || d.One("scheduled_tasks", "1").Int("application_id") != f.row.ID() || d.One("application_deployment_queues", "1").Str("deployment_uuid") != "valid" {
		t.Fatal("incorrect orphan cleanup")
	}
	f.DB.Delete(f.row)
	resource.CleanupStuckedResources(f.App)
	resource.CleanupStuckedResources(f.App)
	if d.Value("SELECT COUNT(*) FROM jobs WHERE kind='cleanup_helper_containers'") != int64(1) {
		t.Fatal("expected one cleanup per server")
	}
	if f.DB.Value("SELECT COUNT(*) FROM jobs WHERE kind = 'delete_resource'") != int64(1) {
		t.Fatal("duplicate job")
	}
	f.Jobs.Drain()
	if resource.WithDeleted(f.DB, "applications", f.row.ID()) != nil {
		t.Fatal("not removed")
	}
}

func TestDevelopmentMigration(t *testing.T) {
	t.Setenv("APP_ENV", "local")
	for _, table := range []string{"standalone_postgresqls", "applications", "services"} {
		f := commonFixture(t, table)
		f.call("POST", "/migrate", `{}`, 422)
		f.call("POST", "/migrate", `{"destination_uuid":"missing"}`, 404)
		server := f.DB.Create("servers", map[string]any{"team_id": 0, "name": "target", "ip": "target.example.test", "private_key_id": 0})
		dest := f.DB.One("standalone_dockers", "server_id = ?", server.ID())
		body := `{"destination_uuid":"` + dest.UUID() + `","migrate_volumes":false}`
		f.call("POST", "/migrate", body, 422)
		for _, id := range []int64{0, server.ID()} {
			f.DB.Update(f.DB.One("server_settings", "server_id = ?", id), map[string]any{"is_reachable": true, "is_usable": true})
		}
		f.call("POST", "/migrate", body, 200)
		if f.DB.Find(f.row.T.Name, f.row.ID()).Int("destination_id") != dest.ID() {
			t.Fatal("wrong destination")
		}
	}
}

func TestCloneRecovery(t *testing.T) {
	for _, running := range []bool{true, false} {
		f := commonFixture(t, "standalone_postgresqls")
		if running {
			f.DB.Update(f.row, map[string]any{"status": "running:healthy"})
		}
		var steps []string
		for _, kind := range []string{"database_start", "database_stop", "volume_clone", "notify"} {
			f.Jobs.Register(kind, app.Kind{Run: func(j app.Job) error {
				steps = append(steps, kind)
				if kind == "volume_clone" {
					return errors.New("copy failed")
				}
				return nil
			}})
		}
		err := f.Jobs.RunStep(t.Context(), "clone_volume_data_with_source_stopped", map[string]any{"id": f.row.ID(), "table": f.row.T.Name, "copies": []any{map[string]any{}}})
		f.Jobs.Drain()
		want := "volume_clone notify"
		if running {
			want = "database_stop volume_clone database_start notify"
		}
		if err == nil || strings.Join(steps, " ") != want {
			t.Fatalf("%v %v", steps, err)
		}
	}
}

func TestReadOnlyComposeFiles(t *testing.T) {
	f := commonFixture(t, "services")
	part := f.DB.Create("service_applications", map[string]any{"name": "web", "service_id": f.row.ID()})
	f.DB.Update(f.row, map[string]any{"docker_compose_raw": `services:
  web:
    image: nginx
    volumes:
      - ./site:/srv/site:ro,z
      - type: bind
        source: ./conf
        target: /srv/conf
        read_only: true
      - ${FOLDER:-./assets}:/srv/assets:ro
`})
	base := resource.Directory(f.BasePath, f.DB, f.row)
	for _, path := range []string{"site", "conf", "assets"} {
		v := f.DB.Create(resource.Files, map[string]any{"resource_id": part.ID(), "resource_type": app.Class(part.T.Name), "fs_path": base + "/" + path, "mount_path": "/srv/" + path})
		f.call("PATCH", "/storages", `{"uuid":"`+v.UUID()+`","type":"file","content":"test"}`, 422)
		f.call("DELETE", "/storages/"+v.UUID(), "", 422)
	}
}

func TestLockClearsRenderedCompose(t *testing.T) {
	f := commonFixture(t, "services")
	f.call("POST", "/envs", `{"key":"TOKEN","value":"secret"}`, 201)
	f.DB.Update(f.row, map[string]any{"docker_compose": "previous value"})
	f.call("PATCH", "/envs", `{"key":"TOKEN","is_shown_once":true}`, 201)
	if !f.DB.Find("services", f.row.ID()).Null("docker_compose") {
		t.Fatal("previous value still in generated compose")
	}
}

func TestInterruptedCopy(t *testing.T) {
	f := commonFixture(t, "standalone_postgresqls")
	var steps []string
	for _, k := range []string{"database_stop", "database_start", "volume_clone"} {
		f.Jobs.Register(k, app.Kind{Run: func(j app.Job) error { steps = append(steps, k); return nil }})
	}
	args := card{"table": f.row.T.Name, "id": f.row.ID(), "was_running": true, "copies": []any{card{}}}
	if err := f.Jobs.RunStep(t.Context(), "clone_volume_data_with_source_stopped", args); err != nil || strings.Join(steps, ",") != "database_stop,volume_clone,database_start" {
		t.Fatal(steps, err)
	}
	steps = nil
	args["destination_table"] = "standalone_dockers"
	args["source_destination_id"] = f.row.Int("destination_id")
	args["source_destination_type"] = f.row.Str("destination_type")
	f.Remote = &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Stdout: "still-active"} }}
	if err := f.Jobs.RunStep(t.Context(), "clone_volume_data_with_source_stopped", args); err == nil || len(steps) > 0 {
		t.Fatal("copied from running source")
	}
}

func TestContainerAndHostCopy(t *testing.T) {
	f := commonFixture(t, "applications")
	for _, name := range []string{"", "bad;cmd", "-option"} {
		if err := f.Jobs.RunStep(t.Context(), "remove_container", card{"server_id": 0, "container_name": name}); err == nil {
			t.Error(name)
		}
	}
	if err := f.Jobs.RunStep(t.Context(), "remove_container", card{"server_id": 0, "container_name": "worker-1"}); err != nil {
		t.Fatal(err)
	}
	for _, src := range []string{"/", "../other", "/data/../root", "/data:x", "/data/src"} {
		err := f.Jobs.RunStep(t.Context(), "host_path_clone", card{"source_server_id": 0, "target_server_id": 0, "source_volume": src, "target_volume": "/data/dst"})
		if (err == nil) != (src == "/data/src") {
			t.Error(src, err)
		}
	}
	calls := strings.Join(f.Remote.(*apptest.Remote).Calls(), "\n")
	for _, part := range []string{"worker-1", "timeout", "cp -a", "/data/src", "/data/dst"} {
		if !strings.Contains(calls, part) {
			t.Error(part, calls)
		}
	}
}

func TestDeleteRunningApplication(t *testing.T) {
	f := commonFixture(t, "applications")
	f.DB.Update(f.DB.One("server_settings", "server_id=0"), card{"is_usable": true, "is_reachable": true})
	f.DB.Update(f.DB.One("application_settings", "application_id=?", f.row.ID()), card{"stop_grace_period": 47})
	fake := &apptest.Remote{Reply: func(command string) remote.Result {
		if strings.Contains(command, "docker ps") {
			return remote.Result{Stdout: `{"ID":"abc","Labels":"coolify.pullRequestId=4"}`}
		}
		return remote.Result{}
	}}
	f.Remote = fake
	f.DB.Delete(f.row)
	if err := f.Jobs.RunStep(t.Context(), "delete_resource", card{"table": "applications", "id": f.row.ID(), "delete_configurations": false}); err != nil {
		t.Fatal(err)
	}
	calls := strings.Join(fake.Calls(), "\n")
	if !strings.Contains(calls, "--time=47") || !strings.Contains(calls, "abc") || strings.Contains(calls, "rm -rf") {
		t.Fatal(calls)
	}
}

func TestTeamAndHealthRoutes(t *testing.T) {
	f := commonFixture(t, "applications")
	f.path = "/api/v1"
	for _, path := range []string{"/projects", "/teams/current/members", "/teams/0/members"} {
		if rows := f.call("GET", path, "", 200).([]any); len(rows) != 1 {
			t.Error(path, len(rows))
		}
	}
	f.DB.Create("notification_throttles", card{"notifiable_type": app.Class("servers"), "notifiable_id": 0, "notification": `App\Notifications\Server\Unreachable`, "sent_at": store.Now()})
	if f.call("GET", "/servers/"+f.DB.Find("servers", 0).UUID(), "", 200).(card)["unreachable_notification_sent"] != true {
		t.Error("missing unreachable notice")
	}
	f.call("POST", "/disable", "", 200)
	if f.Settings().Bool("is_api_enabled") {
		t.Fatal("API remains enabled")
	}
	for _, path := range []string{"/api/health", "/api/v1/health"} {
		w := httptest.NewRecorder()
		f.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 || w.Body.String() != "OK" || w.Header().Get("X-Coolify-Version") != "" {
			t.Error(path, w.Code, w.Body)
		}
	}
}

func TestServiceLogsAndStop(t *testing.T) {
	f := commonFixture(t, "services")
	f.DB.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1")
	f.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		switch {
		case strings.Contains(cmd, "docker inspect"):
			return remote.Result{Stdout: `{"Running":true}`}
		case strings.Contains(cmd, "docker logs"):
			return remote.Result{Stdout: "service output"}
		default:
			return remote.Result{Stdout: "abc123"}
		}
	}}
	f.call("GET", "/logs", "", 400)
	f.call("GET", "/logs?sub_service_name=web", "", 200)
	for _, kind := range []string{"applications", "databases"} {
		part := f.DB.Create("service_"+kind, card{"service_id": f.row.ID(), "name": "web", "image": "nginx", "status": "running:healthy"})
		path := "/" + kind + "/" + part.UUID()
		f.call("GET", path+"/logs", "", 200)
		if kind == "applications" {
			f.call("POST", path+"/logs", "{}", 200)
		}
		f.call("POST", path+"/stop", "", 200)
	}
	f.call("POST", "/stop", "", 200)
}

func TestClientIP(t *testing.T) {
	for _, tc := range []struct{ peer, hops, want string }{
		{"198.51.100.7", "203.0.113.50", "198.51.100.7"},
		{"2001:db8::7", "203.0.113.50", "2001:db8::7"},
		{"::ffff:10.123.45.67", "203.0.113.50", "10.123.45.67"},
		{"127.0.0.1", "104.16.0.1, 198.51.100.7", "198.51.100.7"},
		{"127.0.0.1", "203.0.113.50, 162.158.79.140", "203.0.113.50"},
		{"162.158.79.140", "", "203.0.113.50"},
		{"::ffff:127.0.0.1", "198.51.100.7", "198.51.100.7"},
		{"::1", "2001:db8::2", "2001:db8::2"},
	} {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = tc.peer
		req.Header.Set("X-Forwarded-For", tc.hops)
		req.Header.Set("CF-Connecting-IP", "203.0.113.50")
		if got := ClientIP(req); got != tc.want {
			t.Error(tc, got)
		}
	}
}

func TestWriteWebhookSecrets(t *testing.T) {
	f := commonFixture(t, "applications")
	f.token, _ = CreateToken(f.DB, 0, 0, "write", []string{"write"}, nil)
	for _, provider := range []string{"github", "gitlab", "bitbucket", "gitea"} {
		key := "manual_webhook_secret_" + provider
		f.call("PATCH", "", `{"`+key+`":"test-fixture-0123456789"}`, 200)
		if f.DB.Find("applications", f.row.ID()).Str(key) != "test-fixture-0123456789" {
			t.Error(key)
		}
	}
	f.path = "/api/v1/applications"
	data, _ := json.Marshal(map[string]any{"project_uuid": f.DB.One("projects", "").UUID(), "environment_name": "production", "server_uuid": f.DB.Find("servers", 0).UUID(), "docker_registry_image_name": "nginx", "ports_exposes": "80", "manual_webhook_secret_github": "another-fixture-0123456789"})
	result := f.call("POST", "/dockerimage", string(data), 201).(map[string]any)
	if f.DB.ByUUID("applications", result["uuid"].(string)).Str("manual_webhook_secret_github") != "another-fixture-0123456789" {
		t.Error("create")
	}
}

func TestCloneDependencies(t *testing.T) {
	for _, table := range []string{"applications", "services", "standalone_postgresqls"} {
		t.Run(table, func(t *testing.T) {
			f := commonFixture(t, table)
			d, r := f.DB, f.row
			class := app.Class(table)
			if table == "applications" {
				d.Update(r, map[string]any{"build_pack": "nixpacks", "git_repository": "org/repo", "git_branch": "main"})
				f.call("POST", "/envs", `{"key":"NIXPACKS_NODE_VERSION","value":"20"}`, 201)
				d.Create("application_previews", map[string]any{"application_id": r.ID(), "pull_request_id": 3, "pull_request_html_url": "https://git.example/pull/3"})
				f.call("POST", "/scheduled-tasks", `{"name":"clone-task","frequency":"daily","command":"true","enabled":false}`, 201)
				for _, name := range []string{"data", "cache"} {
					d.Create(resource.Volumes, map[string]any{"resource_type": class, "resource_id": r.ID(), "name": r.UUID() + "-" + name, "mount_path": "/" + name, "ignores_compose_driver_options": true})
				}
			}
			token := d.Create("integration_tokens", map[string]any{"team_id": 0, "provider": "vault", "name": "v", "token": "fixture", "capabilities": []any{}})
			d.Create("secret_manager_links", map[string]any{"resourceable_type": class, "resourceable_id": r.ID(), "integration_token_id": token.ID()})
			dir := resource.Directory(f.BasePath, d, r)
			for _, path := range []string{dir + "/app.conf", "/external/file"} {
				d.Create(resource.Files, map[string]any{"resource_type": class, "resource_id": r.ID(), "fs_path": path, "mount_path": path, "content": "hello"})
			}
			dest := d.Find("standalone_dockers", 0)
			out := f.call("POST", "/clone", `{"destination_uuid":"`+dest.UUID()+`"}`, 201).(map[string]any)
			clone := d.ByUUID(table, out["uuid"])
			if !d.Exists("secret_manager_links", "resourceable_type=? AND resourceable_id=? AND integration_token_id=?", class, clone.ID(), token.ID()) {
				t.Error("missing vault link")
			}
			foreign := d.Create("teams", map[string]any{"name": "outside"})
			d.Update(token, map[string]any{"team_id": foreign.ID()})
			another := resource.Clone(f.App, d, r, dest, "another", false)
			if d.Exists("secret_manager_links", variableScope, class, another.ID()) {
				t.Fatal("copied a foreign credential")
			}
			for _, path := range []string{resource.Directory(f.BasePath, d, clone) + "/app.conf", "/external/file"} {
				if !d.Exists(resource.Files, resource.Scope+" AND fs_path=?", class, clone.ID(), path) {
					t.Error("missing", path)
				}
			}
			if table == "applications" {
				if d.Count("environment_variables", variableScope+" AND key='NIXPACKS_NODE_VERSION' AND is_preview=0", class, clone.ID()) != 1 || d.Count("application_previews", "application_id=?", clone.ID()) != 0 || d.Count("application_settings", "application_id=?", clone.ID()) != 1 || d.Count("scheduled_tasks", "application_id=?", clone.ID()) != 1 {
					t.Error("clone children")
				}
				volumes := d.All(resource.Volumes, resource.Scope, class, clone.ID())
				if len(volumes) != 2 {
					t.Fatal(len(volumes))
				}
				for _, v := range volumes {
					if v.UUID() == "" || v.Bool("ignores_compose_driver_options") || !strings.HasPrefix(v.Str("name"), clone.UUID()) {
						t.Error("volume identity")
					}
				}
			}
		})
	}
}

func TestCloneAbilities(t *testing.T) {
	for _, table := range []string{"applications", "services", "standalone_postgresqls"} {
		f := commonFixture(t, table)
		d := f.DB
		dest := d.Find("standalone_dockers", 0)
		f.token, _ = CreateToken(d, 0, 0, "write", []string{"write"}, nil)
		before := d.Count(table, "")
		body := `{"destination_uuid":"` + dest.UUID() + `","clone_volumes":true}`
		if out := f.call("POST", "/clone", body, 403); !strings.Contains(out.(map[string]any)["message"].(string), "deploy") || d.Count(table, "") != before {
			t.Fatal(table, out)
		}
		f.call("POST", "/clone", strings.Replace(body, "true", "false", 1), 201)
		if d.Count(table, "") != before+1 {
			t.Error(table)
		}
		f.token, _ = CreateToken(d, 0, 0, "deploy", []string{"write", "deploy"}, nil)
		f.call("POST", "/clone", strings.Replace(body, dest.UUID(), "missing", 1), 404)
	}
}

func TestCloneNames(t *testing.T) {
	f := commonFixture(t, "services")
	dest := f.DB.Find("standalone_dockers", 0)
	for name, want := range map[string]string{"Gitea Runner": "Gitea Runner", "Gitea Runner-clone-sy2cojnseswr8szrpj1omsgw-clone-ab12cd3": "Gitea Runner", "my-clone-db": "my-clone-db", strings.Repeat("a", 255): strings.Repeat("a", 224)} {
		f.DB.Update(f.row, map[string]any{"name": name})
		c := resource.Clone(f.App, f.DB, f.row, dest, "", false)
		if c.Str("name") != want+"-clone-"+c.UUID() {
			t.Error(c.Str("name"))
		}
	}
}

func TestTaskAccessAndAudit(t *testing.T) {
	for _, table := range []string{"applications", "services"} {
		f := commonFixture(t, table)
		f.token, _ = CreateToken(f.DB, 0, 0, "writer", []string{"read", "write"}, nil)
		f.call("POST", "/scheduled-tasks", `{"name":"job","frequency":"daily","command":"sample command"}`, 403)
		task := f.call("POST", "/scheduled-tasks", `{"name":"job","frequency":"daily","command":"sample command","enabled":false}`, 201).(map[string]any)
		path := "/scheduled-tasks/" + task["uuid"].(string)
		f.call("PATCH", path, `{"enabled":true}`, 403)
		f.call("POST", path+"/execute", "", 403)
		f.token, _ = CreateToken(f.DB, 0, 0, "all", []string{"root"}, nil)
		f.call("PATCH", path, `{"enabled":true}`, 200)
		f.call("DELETE", path, "", 200)
		if f.DB.Count("audit_events", "event LIKE 'api.scheduled_task.%'") != 3 || f.DB.Exists("audit_events", "metadata LIKE '%sample command%'") {
			t.Fatal("schedule audit")
		}
	}
}

func TestPreviewNumbers(t *testing.T) {
	f := commonFixture(t, "applications")
	path := f.path
	f.path = "/api/v1/deploy"
	for _, field := range []string{"pr", "pull_request_id"} {
		f.call("POST", "", `{"uuid":"`+f.row.UUID()+`","`+field+`":2147483648}`, 400)
	}
	out := f.call("POST", "", `{"uuid":"`+f.row.UUID()+`","pr":2147483647}`, 200)
	raw, _ := json.Marshal(out)
	if !strings.Contains(string(raw), "Pull request 2147483647 not found") {
		t.Error(out)
	}
	f.path = path + "/previews"
	f.call("GET", "/2147483648", "", 422)
	f.call("POST", "", `{"pull_request_id":2147483648}`, 422)
	f.call("POST", "", `{"pull_request_id":2147483647,"docker_tag":"latest","instant_deploy":false}`, 201)
	f.call("GET", "/2147483647", "", 200)
}

func TestTokenValidity(t *testing.T) {
	f := commonFixture(t, "applications")
	for _, tc := range []struct {
		fields map[string]any
		status int
	}{
		{map[string]any{"paused_at": store.Now()}, 401},
		{map[string]any{"expires_at": store.Now().AddDate(0, 0, -1)}, 401},
		{map[string]any{"expires_at": store.Now().AddDate(0, 0, 1)}, 200},
		{map[string]any{"tokenable_type": app.Class("teams")}, 401},
	} {
		f.token, _ = CreateToken(f.DB, 0, 0, "check", []string{"read"}, tc.fields)
		f.call("GET", "", "", tc.status)
	}
}

func TestKeyUpdates(t *testing.T) {
	f := commonFixture(t, "applications")
	f.path = "/api/v1/security/keys"
	team := f.DB.Create("teams", map[string]any{"name": "other"})
	key, _, err := sshkey.Generate(0)
	if err != nil {
		t.Fatal(err)
	}
	other := f.DB.Create("private_keys", map[string]any{"team_id": team.ID(), "name": "other", "private_key": key})
	f.call("PATCH", "/"+other.UUID(), `{"name":"wrong"}`, 404)
	data, _ := json.Marshal(map[string]string{"private_key": key})
	id := f.call("POST", "", string(data), 201).(map[string]any)["uuid"].(string)
	f.call("POST", "", string(data), 422)
	f.call("PATCH", "/"+id, string(data), 201)
	f.call("PATCH", "/"+id, `{"name":"renamed"}`, 201)
	f.call("PATCH", "/"+id, `{"private_key":"invalid"}`, 422)
	saved := f.DB.One("private_keys", "uuid=?", id)
	if saved.Str("name") != "renamed" || saved.Str("fingerprint") != other.Str("fingerprint") {
		t.Error("key or name changed")
	}
	next, _, err := sshkey.Generate(0)
	if err != nil {
		t.Fatal(err)
	}
	data, _ = json.Marshal(map[string]string{"private_key": next})
	f.call("PATCH", "/"+id, string(data), 201)
	if f.DB.Find("private_keys", saved.ID()).Str("fingerprint") != sshkey.Fingerprint(next) {
		t.Error("key not updated")
	}
}

func TestAPIDenied(t *testing.T) {
	f := commonFixture(t, "applications")
	f.path = "/api/v1/"
	for _, tc := range []struct {
		enabled   bool
		ips, path string
	}{
		{false, "", "version"}, {true, "203.0.113.0/", "version"}, {true, "203.0.113.0/abc", "version"}, {true, "198.51.100.1", "disable"},
	} {
		f.UpdateSettings(map[string]any{"is_api_enabled": tc.enabled, "allowed_ips": tc.ips})
		out := f.call("GET", tc.path, "", 403).(map[string]any)
		if out["success"] != false {
			t.Error(out)
		}
	}
	f.UpdateSettings(map[string]any{"allowed_ips": "203.0.113.0/,192.0.2.0/24"})
	f.call("GET", "projects", "", 200)
}

func TestProjectDatabases(t *testing.T) {
	f := commonFixture(t, "applications")
	db := f.DB
	env := db.Find("environments", f.row.Get("environment_id"))
	if env.Str("name") != "production" || db.Count("environments", "project_id=?", env.Get("project_id")) != 1 {
		t.Fatal("default environments")
	}
	other := db.Create("teams", map[string]any{"name": "other"})
	db.Create("team_user", map[string]any{"user_id": 0, "team_id": other.ID(), "role": "owner"})
	ours := f.token
	theirs, _ := CreateToken(db, 0, other.ID(), "other", []string{"root"}, nil)
	f.path = "/api/v1/databases"
	f.call("GET", "/unknown", "", 404)
	seen := map[string]bool{}
	for _, table := range access.DatabaseTables {
		data := map[string]any{"name": table, "environment_id": env.ID(), "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "image": "fixture"}
		for _, key := range strings.Fields(DatabaseFields[strings.TrimPrefix(app.Snake(table), "standalone_")]) {
			if strings.HasSuffix(key, "password") && key != "redis_password" {
				data[key] = "fixture"
			}
		}
		r := db.Create(table, data)
		seen[r.UUID()] = true
		f.token = theirs
		f.call("GET", "/"+r.UUID(), "", 404)
		f.token = ours
		if f.call("GET", "/"+r.UUID(), "", 200).(map[string]any)["uuid"] != r.UUID() {
			t.Fatal(table)
		}
	}
	for _, item := range f.call("GET", "", "", 200).([]any) {
		delete(seen, item.(map[string]any)["uuid"].(string))
	}
	if len(seen) != 0 {
		t.Fatal("databases lost across tables", len(seen))
	}
}

func TestTokenRoleChanges(t *testing.T) {
	f := commonFixture(t, "applications")
	d := f.DB
	user := d.Create("users", map[string]any{"name": "member", "email": "reader@example.org", "password": "x"})
	d.Create("team_user", map[string]any{"user_id": user.ID(), "team_id": 0, "role": "admin"})
	f.path = "/api/v1/projects"
	for _, ability := range []string{"", "root", "*", "write", "deploy", "read:sensitive"} {
		var permissions []string
		if ability != "" {
			permissions = []string{ability}
		}
		f.token, _ = CreateToken(d, user.ID(), 0, "test", permissions, nil)
		d.Exec("UPDATE team_user SET role='member' WHERE user_id=?", user.ID())
		if ability == "" {
			f.call("GET", "", "", 200)
		} else {
			f.call("GET", "", "", 403)
		}
		f.call("POST", "", `{"name":"refused"}`, 403)
	}
	d.Exec("DELETE FROM team_user WHERE user_id=?", user.ID())
	f.call("GET", "", "", 401)
	f.call("POST", "", `{"name":"removed"}`, 401)
}

func TestPreviewCleanupResources(t *testing.T) {
	f := commonFixture(t, "applications")
	r, s := f.row, f.DB.Find("servers", 0)
	f.DB.Update(s, map[string]any{"user": "deploy"})
	f.DB.Update(r, map[string]any{"build_pack": "dockercompose", "compose_parsing_version": "5", "docker_compose_raw": `services:
  web:
    image: nginx
    volumes: [app-data:/data, shared-data:/shared]
volumes:
  app-data: {}
  shared-data: {external: true}
  unused: {}
`})
	for _, pr := range []int64{0, 42, 43} {
		if _, err := compose.Parse(f.DB, r, pr); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		snapshot string
		remove   bool
	}{
		{`{"a":{"Name":"coolify-proxy"}}`, true}, {`{"a":{"Name":"other"}}`, false}, {"", false}, {"{}", true},
	} {
		fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
			if strings.Contains(cmd, "network inspect") {
				return remote.Result{Stdout: tc.snapshot}
			}
			return remote.Result{}
		}}
		f.Remote = fake
		if err := f.removePreviewStorage(t.Context(), s, r, 42, true, true); err != nil {
			t.Fatal(err)
		}
		calls := strings.Join(fake.Calls(), "\n")
		if strings.Contains(calls, "network rm") != tc.remove || strings.Count(calls, "sudo docker volume rm -f") != 2 || !strings.Contains(calls, r.UUID()+"_shared-data-pr-42") || strings.Contains(calls, "unused") || strings.Contains(calls, "pr-43") {
			t.Error(calls)
		}
		if f.DB.Count(resource.Volumes, "name LIKE '%-pr-42'") != 0 || f.DB.Count(resource.Volumes, "name LIKE '%-pr-43'") != 2 {
			t.Fatal("lost sibling volumes")
		}
	}
	f.DB.Update(f.DB.Find("standalone_dockers", 0), map[string]any{"network": r.UUID() + "-42"})
	fake := &apptest.Remote{}
	f.Remote = fake
	if err := f.removePreviewStorage(t.Context(), s, r, 42, false, true); err != nil || len(fake.Calls()) != 0 {
		t.Error(err, fake.Calls())
	}
}

func TestPreviewRemoval(t *testing.T) {
	f := commonFixture(t, "applications")
	db, r := f.DB, f.row
	db.Update(app.SettingsOf(db, db.Find("servers", 0)), map[string]any{"is_reachable": true, "is_usable": true})
	p := db.Create("application_previews", map[string]any{"application_id": r.ID(), "pull_request_id": 42, "pull_request_html_url": "https://example.org/42"})
	for _, name := range []string{"already-gone", "data", "shared", "bind"} {
		v := map[string]any{"resource_type": app.Class("applications"), "resource_id": r.ID(), "name": name, "mount_path": "/" + name, "is_preview_suffix_enabled": name != "shared"}
		if name == "bind" {
			v["host_path"] = "/srv/data"
		}
		db.Create(resource.Volumes, v)
	}
	for _, fail := range []bool{true, false} {
		fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
			if strings.Contains(cmd, "already-gone-pr-42") {
				return remote.Result{Code: 1, Stderr: "no such volume"}
			}
			if fail && strings.Contains(cmd, "data-pr-42") {
				return remote.Result{Code: 1, Stderr: "volume in use"}
			}
			return remote.Result{}
		}}
		f.Remote = fake
		err := f.removeRemote(app.Job{Context: t.Context()}, p)
		calls := strings.Join(fake.Calls(), "\n")
		if (err != nil) != fail || strings.Count(calls, "docker volume rm") != 2 || strings.Contains(calls, "shared-pr-42") || strings.Contains(calls, "bind-pr-42") {
			t.Error(err, calls)
		}
	}
	db.Delete(p)
	fake := &apptest.Remote{}
	f.Remote = fake
	if err := f.removeRemote(app.Job{Context: t.Context()}, r); err != nil || !strings.Contains(strings.Join(fake.Calls(), " "), r.UUID()+"-pr-42") {
		t.Fatal(err, fake.Calls())
	}
	for _, id := range []string{"..", ".", "", "abc/..", "abc def"} {
		r.Set("uuid", id)
		fake = &apptest.Remote{}
		f.Remote = fake
		f.removeRemote(app.Job{Context: t.Context()}, r)
		if strings.Contains(strings.Join(fake.Calls(), " "), "rm -rf") {
			t.Error(id)
		}
	}
}

func TestPreviewQueue(t *testing.T) {
	for _, direct := range []bool{true, false} {
		f := commonFixture(t, "applications")
		db, r := f.DB, f.row
		if !f.Jobs.Has("application_deployment") {
			f.Jobs.Register("application_deployment", app.Kind{})
		}
		db.Update(app.SettingsOf(db, db.Find("servers", 0)), map[string]any{"is_reachable": true, "is_usable": true, "concurrent_builds": 1})
		p := db.Create("application_previews", map[string]any{"application_id": r.ID(), "pull_request_id": 7, "pull_request_html_url": "https://example.org/7"})
		deploy.Queue(f.App, db, r, deploy.Options{PullRequestID: 7, DeploymentUUID: "active"})
		deploy.Queue(f.App, db, r, deploy.Options{DeploymentUUID: "next"})
		status := func(id string) string {
			return db.One("application_deployment_queues", "deployment_uuid=?", id).Str("status")
		}
		if status("next") != "queued" {
			t.Fatal(status("next"))
		}
		if direct {
			cleanupPreview(t.Context(), f.App, db, r, p)
		} else {
			db.Delete(p)
			if err := f.removeRemote(app.Job{Context: t.Context()}, p); err != nil {
				t.Fatal(err)
			}
		}
		if status("active") != "cancelled-by-user" || status("next") != "in_progress" {
			t.Error(direct, status("active"), status("next"))
		}
	}
}
