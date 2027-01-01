package api

import (
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/compose"
	"github.com/zontaggio/lighter/internal/deploy"
	"github.com/zontaggio/lighter/internal/env"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/resource"
	"github.com/zontaggio/lighter/internal/sshkey"
	"github.com/zontaggio/lighter/internal/store"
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
	case "standalone_keydbs":
		data["keydb_password"] = "sample"
	case "standalone_dragonflies":
		data["dragonfly_password"] = "sample"
	case "standalone_redis":
		data["image"] = "redis:7"
	default:
		data["postgres_password"] = "sample"
	}
	r := a.DB.Create(table, data)
	if r.Int("environment_id") != e.ID() || r.Int("destination_id") != 0 || r.Str("destination_type") != app.Class("standalone_dockers") || table == "services" && r.Int("server_id") != 0 || table == "applications" && !a.DB.Exists("application_settings", "application_id=?", r.ID()) {
		t.Fatal("resource links or settings missing")
	}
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
				_, value := m["value"]
				_, real := m["real_value"]
				if m["is_coolify"] != true || m["is_shown_once"] != true || value || real {
					t.Fatal(m)
				}
			}
			vars := f.call("PATCH", "/envs/bulk", `{"data":[{"key":"RAILPACK_SAMPLE","value":"abc"}]}`, 201).([]any)
			if vars[0].(map[string]any)["is_buildpack_control"] != true {
				t.Fatal(vars)
			}
			f.call("DELETE", "/envs/"+v["uuid"].(string), "", 200)
			if table == "standalone_postgresqls" {
				ordinary := f.call("GET", "/envs", "", 200).([]any)
				if len(ordinary) != 1 || ordinary[0].(card)["value"] != "abc" {
					t.Fatal("ordinary variable missing")
				}
			}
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
	f.call("PATCH", path, `{"use_shell":false}`, 200)
	job := f.DB.ByUUID("scheduled_tasks", task["uuid"])
	if job.Bool("use_shell") {
		t.Fatal("shell option ignored")
	}
	f.DB.Create("scheduled_task_executions", card{"scheduled_task_id": job.ID(), "message": "private-output"})
	root := f.token
	for _, sensitive := range []bool{true, false} {
		levels := []string{"read"}
		if sensitive {
			levels = append(levels, "read:sensitive")
		}
		f.token, _ = CreateToken(f.DB, 0, 0, "reader", levels, nil)
		for url, field := range map[string]string{"/scheduled-tasks": "command", path + "/executions": "message"} {
			rows := f.call("GET", url, "", 200).([]any)
			if (rows[0].(map[string]any)[field] != nil) != sensitive {
				t.Error(url, field, sensitive)
			}
		}
		f.call("PATCH", path, `{"enabled":false}`, 403)
		f.call("POST", "/scheduled-tasks", `{"name":"blocked","command":"true","frequency":"daily"}`, 403)
	}
	f.token = root
	f.call("POST", path+"/execute", "", 200)
	if f.DB.Value("SELECT kind FROM jobs WHERE kind = 'scheduled_task'") == nil {
		t.Fatal("no job")
	}
	f.call("DELETE", path, "", 200)
	f.call("GET", path+"/executions", "", 404)
	if tasks := f.call("GET", "/scheduled-tasks", "", 200); len(tasks.([]any)) != 0 {
		t.Fatal("task still listed")
	}
}

func TestCloneApplication(t *testing.T) {
	f := commonFixture(t, "applications")
	f.call("PATCH", "", `{"is_consistent_container_name_enabled":true,"custom_internal_name":"taken-name"}`, 200)
	f.call("POST", "/envs", `{"key":"VAR","value":"one"}`, 201)
	f.call("PATCH", "/envs", `{"key":"VAR","value":"two","is_preview":true}`, 201)
	dest := f.DB.Find("standalone_dockers", 0)
	out := f.call("POST", "/clone", `{"destination_uuid":"`+dest.UUID()+`"}`, 201).(map[string]any)
	clone := f.DB.ByUUID("applications", out["uuid"])
	settings := func(id int64) string {
		return f.DB.One("application_settings", "application_id=?", id).Str("custom_internal_name")
	}
	f.path = "/api/v1/applications/" + clone.UUID()
	for _, scope := range []card{nil, {"scopes": []card{{"scope": "resource", "uuid": clone.UUID()}}}} {
		f.token, _ = CreateToken(f.DB, 0, 0, "writer", []string{"write", "read"}, scope)
		result := f.call("PATCH", "", `{"custom_internal_name":"taken-name"}`, 422)
		if !strings.Contains(fmt.Sprint(result), "already in use") || settings(clone.ID()) != "" || settings(f.row.ID()) != "taken-name" {
			t.Fatal(result)
		}
	}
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
				part := f.DB.Create("service_applications", map[string]any{"name": "web", "service_id": f.row.ID()})
				v := f.DB.Create("local_persistent_volumes", map[string]any{"resource_id": part.ID(), "resource_type": app.Class(part.T.Name), "mount_path": "/data", "name": "data"})
				f.DB.Create("scheduled_volume_backups", map[string]any{"team_id": 0, "frequency": "daily", "backupable_id": v.ID(), "backupable_type": app.Class(v.T.Name)})
			}
			f.call("POST", "/envs", `{"key":"SAMPLE","value":"item"}`, 201)
			f.DB.Delete(f.row)
			f.Jobs.Push("delete_resource", map[string]any{"table": table, "id": f.row.ID(), "delete_from_coolify_only": true})
			f.Jobs.Drain()
			if f.DB.Count("scheduled_volume_backups", "") != 0 || resource.WithDeleted(f.DB, table, f.row.ID()) != nil || f.DB.Count("environment_variables", variableScope, app.Class(table), f.row.ID()) != 0 || f.DB.Count("service_applications", "") != 0 {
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
	for _, tc := range []struct {
		table        string
		remove, fail bool
	}{
		{"standalone_postgresqls", true, false}, {"standalone_postgresqls", false, false}, {"services", true, false}, {"standalone_postgresqls", true, true},
	} {
		f := commonFixture(t, tc.table)
		f.DB.Update(f.DB.One("server_settings", "server_id=0"), map[string]any{"is_reachable": true, "is_usable": true})
		owner := f.row
		if tc.table == "services" {
			owner = f.DB.Create("service_databases", map[string]any{"service_id": owner.ID(), "name": "db", "image": "postgres:16"})
		}
		bucket := f.DB.Create("s3_storages", map[string]any{"team_id": 0, "name": "copy", "type": "s3", "bucket": "example", "endpoint": "https://s3.amazonaws.com", "region": "us-east-1", "key": "test", "secret": "example"})
		backup := f.DB.Create("scheduled_database_backups", map[string]any{"database_id": owner.ID(), "database_type": app.Class(owner.T.Name), "team_id": 0, "frequency": "daily", "s3_storage_id": bucket.ID()})
		f.DB.Create("scheduled_database_backup_executions", map[string]any{"scheduled_database_backup_id": backup.ID(), "filename": "/data/coolify/backups/example.sql", "s3_uploaded": true})
		var deleted, notified atomic.Bool
		f.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
			if req.Method == "DELETE" && strings.HasSuffix(req.URL.Path, "/example.sql") {
				deleted.Store(true)
			}
			if tc.fail {
				return 403, "access denied"
			}
			return 204, ""
		})
		f.Jobs.Register("notify", app.Kind{Run: func(j app.Job) error {
			if j.Int("team") == 0 && strings.Contains(j.Str("message"), "backup files") {
				notified.Store(true)
			}
			return nil
		}})
		f.DB.Delete(f.row)
		f.Jobs.Push("delete_resource", map[string]any{"table": f.row.T.Name, "id": f.row.ID(), "delete_backups": tc.remove})
		orphan := f.DB.Create("scheduled_database_backups", card{"database_id": 9999, "database_type": app.Class(f.row.T.Name), "team_id": 0, "frequency": "daily"})
		resource.CleanupStuckedResources(f.App)
		if f.DB.Find("scheduled_database_backups", backup.ID()) == nil || f.DB.Find("scheduled_database_backups", orphan.ID()) != nil {
			t.Fatal("cleanup raced database deletion")
		}
		f.Jobs.Drain()
		calls := strings.Join(f.Remote.(*apptest.Remote).Calls(), "\n")
		if strings.Contains(calls, "example.sql") != tc.remove || deleted.Load() != tc.remove || notified.Load() != tc.fail || f.DB.Find("scheduled_database_backups", backup.ID()) != nil || resource.WithDeleted(f.DB, f.row.T.Name, f.row.ID()) != nil {
			t.Errorf("%v remote=%v notified=%v retained=%v calls=%s", tc, deleted.Load(), notified.Load(), f.DB.Find("scheduled_database_backups", backup.ID()) != nil, calls)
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
      - ./writable:/srv/writable
      - {type: bind, source: ./rw, target: /srv/rw, read_only: false}
      - {type: bind, source: ./auto, target: /srv/auto}
      - {type: volume, source: cache, target: /srv/cache, read_only: true}
  worker:
    image: nginx
    volumes: [./site:/srv/site]
  empty:
    image: nginx
`})
	base := resource.Directory(f.BasePath, f.DB, f.row)
	for _, tc := range []struct {
		owner, path string
		ro          bool
	}{{"web", "rw", false}, {"web", "writable", false}, {"web", "auto", false}, {"worker", "site", false}, {"empty", "site", false}, {"missing", "site", false}, {"web", "other", false}, {"web", "cache", true}} {
		owner := f.DB.New("service_applications", card{"name": tc.owner})
		v := f.DB.New(resource.Files, card{"fs_path": tc.path, "mount_path": "/srv/" + tc.path})
		if resource.ReadOnly(f.DB, f.BasePath, f.row, owner, v) != tc.ro {
			t.Error(tc)
		}
	}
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

func TestVariableComments(t *testing.T) {
	for _, table := range []string{"applications", "services", "standalone_postgresqls"} {
		f := commonFixture(t, table)
		bulk := func(values string, status int) any {
			return f.call("PATCH", "/envs/bulk", `{"data":[`+values+`]}`, status)
		}
		bulk(`{"key":"DB_HOST","value":"localhost","comment":"initial"},{"key":"PLAIN","value":"one"}`, 201)
		for _, row := range f.DB.All("environment_variables", "key IN ('DB_HOST','PLAIN')") {
			if row.Str("key") == "DB_HOST" && row.Str("comment") != "initial" || row.Str("key") == "PLAIN" && !row.Null("comment") {
				t.Fatal("incorrect comment")
			}
		}
		bulk(`{"key":"DB_HOST","value":"two","comment":"updated"},{"key":"DB_HOST","value":"three"}`, 201)
		rows := f.DB.All("environment_variables", "key='DB_HOST' AND is_preview=0")
		if len(rows) != 1 || rows[0].Str("value") != "three" || rows[0].Str("comment") != "updated" {
			t.Fatal(table)
		}
		limit := strings.Repeat("é", 256)
		bulk(`{"key":"DB_HOST","value":"boundary","comment":"`+limit+`"}`, 201)
		bulk(`{"key":"DB_HOST","value":"other","comment":"`+strings.Repeat("x", 257)+`"}`, 422)
		if saved := f.DB.Find("environment_variables", rows[0].ID()); saved.Str("comment") != limit || saved.Str("value") != "boundary" {
			t.Fatal(table, "comment length boundary or failed update changed the row")
		}
		if table == "applications" {
			bulk(`{"key":"DB_HOST","value":"preview","is_preview":true}`, 201)
			if f.DB.Count("environment_variables", "key='DB_HOST'") != 2 || f.DB.One("environment_variables", "key='DB_HOST' AND is_preview=1").Str("value") != "preview" {
				t.Fatal("preview scope")
			}
		}
		for _, key := range []string{"APP_ENV", "node.name", "XPACK.SECURITY.ENABLED", "NIXPACKS_TEST", "RAILPACK_TEST"} {
			item := bulk(`{"key":"`+key+`","value":"x"}`, 201).([]any)[0].(map[string]any)
			if item["is_buildpack_control"] != strings.HasSuffix(key, "_TEST") || item["is_nixpacks"] != nil {
				t.Error(key)
			}
		}
	}
}

func TestStoppedLogs(t *testing.T) {
	for table, missing := range map[string]int{"services": 404, "applications": 400, "standalone_postgresqls": 400} {
		f := commonFixture(t, table)
		path := "/logs?"
		if table == "services" {
			path += "sub_service_name=web_api&"
		}
		f.call("GET", path, "", missing)
		used := ""
		f.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
			switch {
			case strings.Contains(cmd, "docker ps -a"):
				if table == "applications" {
					return remote.Result{Stdout: `{"ID":"old","State":"exited"}
{"ID":"active","State":"running"}`}
				}
				if table == "services" {
					return remote.Result{Stdout: `old web_api-` + f.row.UUID() + ` "web-api-` + f.row.UUID() + `"`}
				}
				return remote.Result{Stdout: "old"}
			case strings.Contains(cmd, "docker logs"):
				used = cmd
				return remote.Result{Stdout: "sample"}
			}
			return remote.Result{}
		}}
		f.call("GET", path+"since=invalid", "", 422)
		f.call("GET", path+"since=2h&until=1h", "", 200)
		want := "old"
		if table == "applications" {
			want = "active"
		}
		if !strings.Contains(used, "--since '2h' --until '1h' '"+want+"'") {
			t.Error(table, used)
		}
	}
}
func TestServiceDeletion(t *testing.T) {
	for _, reachable := range []bool{false, true} {
		f := commonFixture(t, "services")
		f.DB.Update(app.SettingsOf(f.DB, f.DB.Find("servers", 0)), card{"is_reachable": reachable})
		f.call("DELETE", "?delete_from_coolify_only=true", "", 422)
		if len(f.DB.Rows("SELECT id FROM jobs WHERE kind='delete_resource'")) != 0 || f.DB.Find("services", f.row.ID()) == nil {
			t.Fatal("deleted")
		}
		got := f.call("DELETE", "", "", 200).(map[string]any)
		if got["message"] != "Service deletion request queued." || len(f.DB.Rows("SELECT id FROM jobs WHERE kind='delete_resource'")) != 1 {
			t.Fatal(got)
		}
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
		case strings.Contains(cmd, "docker ps"):
			if strings.Contains(cmd, "web-") || !strings.Contains(cmd, `.Label "coolify.name"`) {
				t.Fatal(cmd)
			}
			return remote.Result{Stdout: "ignored other \"unrelated\"\n" + `abc123 renamed "web-` + f.row.UUID() + `"`}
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
		f.DB.Update(f.row, card{key: "existing"})
		f.call("PATCH", "", `{"`+key+`":"existing"}`, 200)
		f.call("PATCH", "", `{"`+key+`":"123456789012345"}`, 422)
		f.call("PATCH", "", `{"`+key+`":null}`, 200)
		if !f.DB.Find("applications", f.row.ID()).Blank(key) {
			t.Fatal("failed to clear", key)
		}
		f.call("PATCH", "", `{"`+key+`":"test-fixture-123"}`, 200)
		if f.DB.Find("applications", f.row.ID()).Str(key) != "test-fixture-123" {
			t.Error(key)
		}
	}
	f.path = "/api/v1/applications"
	data, _ := json.Marshal(map[string]any{"project_uuid": f.DB.One("projects", "").UUID(), "environment_name": "production", "server_uuid": f.DB.Find("servers", 0).UUID(), "docker_registry_image_name": "nginx", "ports_exposes": "80", "manual_webhook_secret_github": "more-fixture-123"})
	f.call("POST", "/dockerimage", strings.Replace(string(data), "more-fixture-123", "short", 1), 422)
	result := f.call("POST", "/dockerimage", string(data), 201).(map[string]any)
	if f.DB.ByUUID("applications", result["uuid"].(string)).Str("manual_webhook_secret_github") != "more-fixture-123" {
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
			source := d.Find("environments", r.Int("environment_id"))
			target := d.Create("environments", card{"name": "staging", "project_id": source.Int("project_id")})
			for _, e := range []*store.Row{source, target} {
				d.Create("shared_environment_variables", card{"team_id": 0, "type": "environment", "key": "API_TOKEN", "value": e.Str("name"), "environment_id": e.ID()})
			}
			d.Create("environment_variables", card{"resourceable_type": class, "resourceable_id": r.ID(), "key": "TOKEN", "value": "{{environment.API_TOKEN}}"})
			another := resource.Clone(f.App, d, r, dest, target.ID(), "another", false)
			for _, row := range []*store.Row{r, another} {
				v := d.One("environment_variables", variableScope+" AND key='TOKEN'", class, row.ID())
				if value, ok := env.New(d, row).Local(v); !ok || value != d.Find("environments", row.Int("environment_id")).Str("name") {
					t.Error("wrong variable scope", table, value)
				}
			}
			if another.Int("environment_id") != target.ID() {
				t.Fatal("wrong environment")
			}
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
					if v.UUID() == "" || d.Count(resource.Volumes, "uuid=?", v.UUID()) != 1 || v.Bool("ignores_compose_driver_options") || !strings.HasPrefix(v.Str("name"), clone.UUID()) {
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
		c := resource.Clone(f.App, f.DB, f.row, dest, f.row.Int("environment_id"), "", false)
		if c.Str("name") != want+"-clone-"+c.UUID() {
			t.Error(c.Str("name"))
		}
	}
}

func TestResourceSecrets(t *testing.T) {
	for _, table := range []string{"standalone_redis", "standalone_keydbs", "standalone_dragonflies"} {
		db := commonFixture(t, table)
		db.DB.Update(db.row, card{"legacy_password_quoting": true})
		single := db.call("GET", "", "", 200)
		db.path = "/api/v1/databases"
		list := db.call("GET", "", "", 200).([]any)
		if len(list) != 1 {
			t.Fatal(table, len(list))
		}
		for _, result := range []any{single, list[0]} {
			if _, ok := result.(card)["legacy_password_quoting"]; ok {
				t.Fatal(table, "internal quoting flag returned")
			}
		}
	}
	f := commonFixture(t, "applications")
	for key, want := range map[string]string{"LOCKED": "{{team.LOCKED}}", "PLAIN": "sample"} {
		f.DB.Create("shared_environment_variables", map[string]any{"team_id": 0, "type": "team", "key": key, "value": "sample", "is_shown_once": key == "LOCKED"})
		f.call("POST", "/envs", `{"key":"`+key+`","value":"{{team.`+key+`}}"}`, 201)
		found := false
		for _, row := range f.call("GET", "/envs", "", 200).([]any) {
			v := row.(map[string]any)
			if v["key"] == key {
				found = true
				if v["real_value"] != want {
					t.Fatal(key, "resolution")
				}
			}
		}
		if !found {
			t.Fatal(key)
		}
	}
}

func TestTokenTeam(t *testing.T) {
	f := commonFixture(t, "applications")
	f.path = "/api/v1"
	d := f.DB
	u := d.Create("users", map[string]any{"email": "member@example.test", "name": "member", "password": "x", "two_factor_confirmed_at": store.Now()})
	other := d.One("team_user", "user_id=?", u.ID()).Str("team_id")
	m := d.Create("team_user", map[string]any{"team_id": 0, "user_id": u.ID(), "role": "member"})
	if len(f.call("GET", "/teams", "", 200).([]any)) != 1 {
		t.Fatal("other team listed")
	}
	for _, suffix := range []string{"", "/members"} {
		f.call("GET", "/teams/"+other+suffix, "", 404)
	}
	for _, path := range []string{"/teams/current", "/team", "/teams/0"} {
		if f.call("GET", path, "", 200).(map[string]any)["id"] != float64(0) {
			t.Fatal(path)
		}
	}
	for key, payload := range map[string]string{"name": `{"name":"other"}`, "is_build_server_fallback_enabled": `{"is_build_server_fallback_enabled":"invalid"}`} {
		v := f.call("PATCH", "/team", payload, 422).(map[string]any)
		if v["message"] != "Validation failed." || v["errors"].(map[string]any)[key] == nil {
			t.Error(v)
		}
	}
	const change = `{"is_build_server_fallback_enabled":false}`
	f.call("PATCH", "/team", change, 200)
	if !d.Exists("audit_events", "event='api.team.updated' AND team_id=0 AND json_extract(metadata,'$.changed_fields[0]')='is_build_server_fallback_enabled'") {
		t.Error("missing update audit")
	}
	for _, role := range []string{"member", "admin", "owner"} {
		d.Update(m, map[string]any{"role": role})
		f.token, _ = CreateToken(d, u.ID(), 0, "read", []string{"read"}, nil)
		f.call("PATCH", "/team", change, 403)
		for _, path := range []string{"/teams/current/members", "/team/members", "/teams/0/members"} {
			rows := f.call("GET", path, "", 200).([]any)
			if len(rows) != 2 {
				t.Fatal(path)
			}
			for _, row := range rows {
				v := row.(map[string]any)
				_, security := v["two_factor_confirmed_at"]
				if security != (role != "member") || len(v) != map[bool]int{true: 9, false: 7}[security] {
					t.Fatal(role, path)
				}
			}
		}
		if role == "member" {
			f.token, _ = CreateToken(d, u.ID(), 0, "writer", []string{"read", "write"}, nil)
			f.call("PATCH", "/team", change, 403)
		}
	}
}

func TestSharedComposeInvalidation(t *testing.T) {
	for _, table := range []string{"applications", "services"} {
		f := commonFixture(t, table)
		d := f.DB
		r := f.row
		ids := env.New(d, r).IDs()
		const saved = "services:\n  web:\n    image: nginx\n    labels: [traefik.http.services.web.loadbalancer.server.port=3000]\n"
		d.Update(r, map[string]any{"docker_compose_raw": "services:\n  web:\n    image: nginx\n    environment: [SERVICE_URL_WEB]\n"})
		if table == "services" {
			d.Create("service_applications", map[string]any{"service_id": r.ID(), "name": "web", "fqdn": "https://legacy.example.com", "image": "nginx"})
		}
		for _, scope := range []string{"team", "project", "environment", "server"} {
			values := map[string]any{"team_id": 0, "type": scope, "key": "KEY", "value": "first"}
			values[scope+"_id"] = ids[scope]
			v := d.Create("shared_environment_variables", values)
			for i, change := range []map[string]any{{"value": "plain"}, {"is_shown_once": true}, {"value": "changed"}, {"key": "NEW"}, nil} {
				d.Update(d.Find(table, r.ID()), map[string]any{"docker_compose": saved})
				if change == nil {
					d.Delete(v)
				} else {
					d.Update(v, change)
				}
				if d.Find(table, r.ID()).Null("docker_compose") != (i != 0) {
					t.Fatal(table, scope, i)
				}
			}
		}
		if table == "services" && store.ToInt(d.One("service_applications", "name='web'").Map("domain_port_overrides")["https://legacy.example.com"]) != 3000 {
			t.Fatal("lost legacy port")
		}
		p := d.Create("projects", map[string]any{"team_id": 0, "name": "other"})
		d.Update(d.Find(table, r.ID()), map[string]any{"docker_compose": saved})
		d.Update(d.Find(table, r.ID()), map[string]any{"environment_id": d.One("environments", "project_id=?", p.ID()).ID()})
		if !d.Find(table, r.ID()).Null("docker_compose") {
			t.Fatal("old environment persisted")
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
		f.call("PATCH", path, `{"command":"edited","use_shell":false}`, 200)
		writer := f.token
		f.call("POST", path+"/execute", "", 403)
		f.token, _ = CreateToken(f.DB, 0, 0, "all", []string{"root"}, nil)
		f.call("PATCH", path, `{"enabled":true}`, 200)
		root := f.token
		f.token = writer
		f.call("PATCH", path, `{"command":"blocked"}`, 403)
		f.call("PATCH", path, `{"enabled":false}`, 200)
		f.token = root
		f.call("DELETE", path, "", 200)
		if f.DB.Count("audit_events", "event LIKE 'api.scheduled_task.%'") != 5 || f.DB.Exists("audit_events", "metadata LIKE '%sample command%'") {
			t.Fatal("schedule audit")
		}
	}
}

func TestComposeDisplay(t *testing.T) {
	for _, table := range []string{"applications", "services"} {
		f := commonFixture(t, table)
		d := f.DB
		const source = "services:\n  web:\n    image: nginx\n"
		const saved = "TEAM: shared-value\nsecret-value\nvisible-value"
		d.Update(f.row, map[string]any{"docker_compose_raw": source, "docker_compose": saved})
		d.Create("shared_environment_variables", map[string]any{"type": "team", "team_id": 0, "key": "TEAM", "value": "shared-value", "is_shown_once": true})
		for key, val := range map[string]string{"TOKEN": "secret-value", "PREFIX": "TEAM: shared"} {
			d.Create("environment_variables", map[string]any{"resourceable_type": app.Class(table), "resourceable_id": f.row.ID(), "key": key, "value": val, "is_shown_once": true})
		}
		e := d.Find("environments", f.row.Get("environment_id"))
		p := d.Find("projects", e.Get("project_id"))
		for _, path := range []string{f.path, "/api/v1/resources", "/api/v1/projects/" + p.UUID() + "/" + e.UUID()} {
			f.path = path
			out := f.call("GET", "", "", 200)
			if strings.HasPrefix(path, "/api/v1/projects/") {
				out = out.(map[string]any)[table]
			}
			if rows, ok := out.([]any); ok {
				out = rows[0]
			}
			row := out.(map[string]any)
			if row["docker_compose"] != "<locked>\n<locked>\nvisible-value" || row["docker_compose_raw"] != source {
				t.Fatalf("incorrect Compose display on %s", path)
			}
		}
		if d.Find(table, f.row.ID()).Str("docker_compose") != saved {
			t.Fatal("changed deployment copy")
		}
	}
}

func TestMigrationOwnership(t *testing.T) {
	f := commonFixture(t, "standalone_postgresqls")
	d := f.DB
	target := d.Create("servers", card{"name": "target", "team_id": 0, "private_key_id": 0, "ip": "target.example.test"})
	dest := d.One("standalone_dockers", "server_id=?", target.ID())
	args := card{"table": f.row.T.Name, "id": f.row.ID(), "source_destination_type": f.row.Str("destination_type"), "source_destination_id": 0, "destination_table": dest.T.Name, "destination_id": dest.ID(), "source_server_id": 0, "target_server_id": target.ID(), "team_id": 0}
	other := d.Create("teams", card{"name": "other"})
	d.Update(target, card{"team_id": other.ID()})
	for _, step := range []string{"clone_volume_data_with_source_stopped", "finalize_resource_migration"} {
		if f.Jobs.RunStep(t.Context(), step, args) == nil || d.Find(f.row.T.Name, f.row.ID()).Int("destination_id") != 0 {
			t.Fatal(step)
		}
	}
}

func TestResourceValues(t *testing.T) {
	db := commonFixture(t, "standalone_postgresqls")
	for _, cpu := range []string{"abc", "1.5.2", "-1", "2 cpus", "0", "0.5", "2"} {
		status := 422
		if cpu == "0" || cpu == "0.5" || cpu == "2" {
			status = 200
		}
		db.call("PATCH", "", `{"limits_cpus":"`+cpu+`"}`, status)
		want := "0"
		if status == 200 {
			want = cpu
		}
		if db.DB.Find(db.row.T.Name, db.row.ID()).Str("limits_cpus") != want {
			t.Fatal(cpu)
		}
	}
	v := db.DB.One(resource.Volumes, "resource_id=?", db.row.ID())
	db.call("PATCH", "/storages", `{"uuid":"`+v.UUID()+`","type":"persistent","mount_path":"/data/../etc"}`, 422)
	f := commonFixture(t, "applications")
	for _, mount := range []string{"relative/path", "/data/../etc", "..", "/data/..", "/var/lib/app..data"} {
		code := 422
		if mount == "/var/lib/app..data" {
			code = 201
		}
		f.call("POST", "/storages", `{"type":"persistent","name":"data","mount_path":"`+mount+`"}`, code)
	}
	f.call("PATCH", "", `{"ports_exposes":"3000,70000"}`, 422)
	f.path = "/api/v1/applications/dockerimage"
	for _, ports := range []string{"99999", "0", "80,65536"} {
		payload, _ := json.Marshal(card{"project_uuid": f.DB.One("projects", "1").UUID(), "environment_uuid": f.DB.One("environments", "1").UUID(), "server_uuid": f.DB.Find("servers", 0).UUID(), "docker_registry_image_name": "nginx", "ports_exposes": ports})
		if f.call("POST", "", string(payload), 422).(map[string]any)["errors"].(map[string]any)["ports_exposes"] == nil {
			t.Error(ports)
		}
	}
}

func TestResourceNames(t *testing.T) {
	const invalid = "{[ > : < ]}"
	for _, table := range []string{"applications", "services", "standalone_postgresqls", "servers", "private_keys"} {
		t.Run(table, func(t *testing.T) {
			kind := table
			if table == "servers" || table == "private_keys" {
				kind = "applications"
			}
			f := commonFixture(t, kind)
			status := 200
			if kind != table {
				status = 201
				f.row = f.DB.Find(table, 0)
				f.path = "/api/v1/" + map[string]string{"servers": "servers", "private_keys": "security/keys"}[table] + "/" + f.row.UUID()
			}
			for _, bad := range []card{{"description": invalid}, {"name": nil}, {"name": "ab"}, {"name": "{[ > < ]}"}} {
				payload, _ := json.Marshal(bad)
				f.call("PATCH", "", string(payload), 422)
			}
			good := card{"name": "owner/repo:main (prod) #2 & co, ünï @ v1.0+", "description": `Main API (prod) - v2.0, owner "ops" & admin@example.com! Ünïcode 日本`}
			data, _ := json.Marshal(good)
			f.call("PATCH", "", string(data), status)
			row := f.DB.Find(table, f.row.ID())
			for k, v := range good {
				if row.Str(k) != v {
					t.Error(k)
				}
			}
			if table == "standalone_postgresqls" || table == "private_keys" {
				f.path = "/api/v1/" + map[string]string{"standalone_postgresqls": "databases/postgresql", "private_keys": "security/keys"}[table]
				payload, _ := json.Marshal(card{"server_uuid": f.DB.Find("servers", 0).UUID(), "project_uuid": f.DB.One("projects", "1").UUID(), "environment_uuid": f.DB.One("environments", "1").UUID(), "name": "example", "description": invalid})
				if f.call("POST", "", string(payload), 422).(map[string]any)["errors"].(map[string]any)["description"] == nil {
					t.Error("missing validation")
				}
			}
		})
	}
}

func TestLogRedactionPermissions(t *testing.T) {
	for _, table := range []string{"applications", "services", "standalone_postgresqls"} {
		t.Run(table, func(t *testing.T) {
			f := commonFixture(t, table)
			db := f.DB
			other := db.Create("teams", card{"name": "Other"})
			setting := func() bool {
				r := db.Find(table, f.row.ID())
				if table == "applications" {
					r = db.One("application_settings", "application_id=?", r.ID())
				}
				return r.Bool("redact_all_env_values_in_logs")
			}
			for _, tc := range []struct {
				role, ability string
				team          int64
				status        int
			}{{"admin", "read", 0, 403}, {"member", "write", 0, 403}, {"admin", "write", other.ID(), 404}, {"admin", "write", 0, 200}} {
				name := tc.role + tc.ability + store.String(tc.team)
				u := db.Create("users", card{"name": name, "email": name + "@example.test", "password": "x"})
				db.Create("team_user", card{"team_id": tc.team, "user_id": u.ID(), "role": tc.role})
				f.token, _ = CreateToken(db, u.ID(), tc.team, name, []string{tc.ability}, nil)
				if tc.status == 200 {
					f.call("PATCH", "", `{"redact_all_env_values_in_logs":"nope"}`, 422)
				}
				if !setting() {
					t.Fatal("default redaction disabled")
				}
				f.call("PATCH", "", `{"redact_all_env_values_in_logs":false}`, tc.status)
				if setting() != (tc.status != 200) {
					t.Error(tc)
				}
			}
		})
	}
}

func TestTaskVisibility(t *testing.T) {
	for _, table := range []string{"applications", "services"} {
		f := commonFixture(t, table)
		f.call("POST", "/scheduled-tasks", `{"name":"job","frequency":"daily","command":"private-command"}`, 201)
		task := f.DB.One("scheduled_tasks", "name='job'")
		f.DB.Create("scheduled_task_executions", card{"scheduled_task_id": task.ID(), "message": "private-message", "status": "success"})
		for _, sensitive := range []bool{false, true} {
			abilities := []string{"read"}
			if sensitive {
				abilities = append(abilities, "read:sensitive")
			}
			f.token, _ = CreateToken(f.DB, 0, 0, "reader", abilities, nil)
			for _, path := range []string{"/scheduled-tasks", "/scheduled-tasks/" + task.UUID() + "/executions"} {
				data := f.call("GET", path, "", 200)
				if strings.Contains(string(store.AppendJSON(nil, data)), "private-") != sensitive {
					t.Error(table, path, sensitive)
				}
			}
			if !sensitive {
				f.call("GET", "/logs", "", 403)
			}
		}
	}
}

func TestInstanceEmail(t *testing.T) {
	f := commonFixture(t, "applications")
	f.path = "/api/v1/settings/email"
	d := f.DB
	other := d.Create("teams", card{"name": "other"})
	d.Create("team_user", card{"user_id": 0, "team_id": other.ID(), "role": "owner"})
	user := func(role string) int64 {
		u := d.Create("users", card{"name": role, "email": role + "@example.test", "password": "x"})
		d.Create("team_user", card{"user_id": u.ID(), "team_id": 0, "role": role})
		return u.ID()
	}
	admin := user("admin")
	for _, tc := range []struct {
		uid, team   int64
		level       string
		read, write int
	}{
		{admin, 0, "read read:sensitive write:sensitive", 200, 200},
		{0, 0, "read write", 200, 403},
		{user("member"), 0, "read", 403, 403},
		{0, other.ID(), "root", 403, 403},
	} {
		f.token, _ = CreateToken(d, tc.uid, tc.team, "email", strings.Fields(tc.level), nil)
		if tc.write == 200 {
			f.call("PATCH", "", `{"smtp_ehlo_domain":"not a hostname"}`, 422)
		}
		f.call("PATCH", "", `{"smtp_ehlo_domain":"mx.example.test","smtp_password":"masked-sample","notification_from_name":"Example Sender"}`, tc.write)
		settings := f.call("GET", "", "", tc.read).(map[string]any)
		if tc.read == 200 && (settings["smtp_ehlo_domain"] != "mx.example.test" || (settings["smtp_password"] == "masked-sample") != strings.Contains(tc.level, "read:sensitive")) {
			t.Error(tc)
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

func TestFileContentFlags(t *testing.T) {
	f := commonFixture(t, "applications")
	for i, content := range []string{resource.Large, resource.Binary, "normal", ""} {
		v := f.DB.Create(resource.Files, map[string]any{"fs_path": "file" + store.String(i), "mount_path": "/file" + store.String(i), "resource_type": app.Class("applications"), "resource_id": f.row.ID(), "content": content})
		items := f.call("GET", "/storages", "", 200).(map[string]any)["file_storages"].([]any)
		got := items[i].(map[string]any)
		if got["uuid"] != v.UUID() || got["is_binary"] != (content == resource.Binary) || got["is_too_large"] != (content == resource.Large) {
			t.Fatal(i)
		}
	}
}

func TestRelocationTeams(t *testing.T) {
	for _, table := range []string{"applications", "services", "standalone_postgresqls"} {
		f := commonFixture(t, table)
		d := f.DB
		team := d.Create("teams", card{"name": "outside"})
		server := d.Create("servers", card{"team_id": team.ID(), "name": "outside", "ip": "192.0.2.47", "private_key_id": 0})
		foreign := d.Create("standalone_dockers", card{"name": "outside", "server_id": server.ID(), "network": "outside"})
		own := d.Find("standalone_dockers", 0)
		actor := access.Actor{DB: d, User: d.Find("users", 0)}
		if actor.Allow("update", foreign) || !actor.Allow("update", own) {
			t.Fatal("destination policy")
		}
		env := func(team int64) *store.Row {
			p := d.Create("projects", card{"name": "target", "team_id": team})
			return d.One("environments", "project_id=?", p.ID())
		}
		inside, outside := env(0), env(team.ID())
		f.call("POST", "/clone", `{"destination_uuid":"`+foreign.UUID()+`"}`, 404)
		f.call("POST", "/move", `{"environment_uuid":"`+outside.UUID()+`"}`, 404)
		for _, pair := range [][2]*store.Row{{foreign, inside}, {own, outside}} {
			func() {
				defer func() {
					e, ok := recover().(*app.Problem)
					if !ok || e.Status != 404 {
						t.Fatal("accepted unowned target", table)
					}
				}()
				resource.Clone(f.App, d, f.row, pair[0], pair[1].ID(), "denied", false)
			}()
		}
		if d.Count(table, "1") != 1 {
			t.Fatal("partial copy")
		}
		copy := resource.Clone(f.App, d, f.row, own, inside.ID(), "allowed", false)
		if copy.Int("environment_id") != inside.ID() {
			t.Fatal("wrong copy environment")
		}
		f.call("POST", "/move", `{"environment_uuid":"`+inside.UUID()+`"}`, 200)
		if d.Find(table, f.row.ID()).Int("environment_id") != inside.ID() {
			t.Fatal("wrong move environment")
		}
	}
}

func TestApplicationStopFailure(t *testing.T) {
	f := commonFixture(t, "applications")
	f.DB.Update(f.row, card{"status": "running:healthy"})
	for _, state := range []string{"unreachable", "denied", "success"} {
		f.DB.Update(f.DB.One("server_settings", "server_id=0"), card{"is_usable": true, "is_reachable": state != "unreachable"})
		fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
			if strings.Contains(cmd, "docker ps") {
				return remote.Result{Stdout: `{"ID":"abc","Names":"app"}`}
			}
			if state == "denied" {
				return remote.Result{Code: 1, Stderr: "denied"}
			}
			return remote.Result{}
		}}
		f.Remote = fake
		err := f.Jobs.RunStep(t.Context(), "stop_application", card{"id": f.row.ID()})
		running := strings.HasPrefix(f.DB.Find("applications", f.row.ID()).Str("status"), "running")
		if (err != nil) != running || running == (state == "success") || state == "unreachable" && len(fake.Calls()) > 0 {
			t.Fatal(state, err, running)
		}
	}
}

func TestStoredTeam(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	u := d.Find("users", 0)
	if StoredTeam(d, u) != 0 {
		t.Fatal("only team")
	}
	team := d.Create("teams", card{"name": "Other"})
	d.Create("team_user", card{"team_id": team.ID(), "user_id": u.ID(), "role": "member"})
	for _, v := range []struct {
		last any
		want int64
	}{{nil, -1}, {999, -1}, {team.ID(), team.ID()}, {0, 0}} {
		d.Update(u, card{"current_team_id": v.last})
		if got := StoredTeam(d, u); got != v.want {
			t.Error(v, got)
		}
	}
}

func TestTeamTags(t *testing.T) {
	f := commonFixture(t, "applications")
	resource := f.path
	f.path = "/api/v1/tags"
	team := f.DB.Create("teams", card{"name": "other"})
	other := f.DB.Create("tags", card{"team_id": team.ID(), "name": "blue"})
	if len(f.call("GET", "", "", 200).([]any)) != 0 {
		t.Fatal("foreign tag")
	}
	f.call("POST", "", `{"name":"blue","other":true}`, 422)
	f.call("POST", "", `{"name":"<b>x</b>"}`, 422)
	id := f.call("POST", "", `{"name":"<b>Blue</b>"}`, 201).(map[string]any)["uuid"].(string)
	f.call("POST", "", `{"name":"blue"}`, 409)
	f.call("PATCH", "/"+other.UUID(), `{"name":"new"}`, 404)
	f.call("DELETE", "/"+other.UUID(), "", 404)
	f.call("PATCH", "/"+id, `{"name":"green"}`, 200)
	f.path = resource + "/tags"
	f.call("POST", "", `{"tag_name":"g"}`, 422)
	f.call("POST", "", `{"tag_name":"green","tag_names":["green"]}`, 422)
	for range 2 {
		if len(f.call("POST", "", `{"tag_name":"green"}`, 201).([]any)) != 1 {
			t.Fatal("duplicate tag")
		}
	}
	f.call("DELETE", "/"+id, "", 200)
	f.call("DELETE", "/"+id, "", 404)
	f.path = "/api/v1/tags"
	if len(f.call("GET", "", "", 200).([]any)) != 1 {
		t.Fatal("tag deleted with attachment")
	}
	f.call("POST", "", `{"name":"red"}`, 201)
	f.call("PATCH", "/"+id, `{"name":"RED"}`, 409)
	f.path = resource + "/tags"
	f.call("POST", "", `{"tag_name":"green"}`, 201)
	f.path = "/api/v1/tags"
	f.call("DELETE", "/"+id, "", 200)
	if f.DB.Count("taggables", "1") != 0 {
		t.Fatal("dangling tag")
	}
}

func TestLifecycleClones(t *testing.T) {
	clone := func(f *resourceFixture, volumes bool) *store.Row {
		t.Helper()
		out := f.call("POST", "/clone", `{"destination_uuid":"`+f.DB.Find("standalone_dockers", 0).UUID()+`","clone_volumes":`+strconv.FormatBool(volumes)+`}`, 201).(map[string]any)
		return f.DB.ByUUID(f.row.T.Name, out["uuid"])
	}
	for _, pack := range []string{"dockercompose", "dockerimage"} {
		f := commonFixture(t, "applications")
		d, r := f.DB, f.row
		h := d.Find("servers", 0)
		d.Update(h, card{"proxy": card{"type": "TRAEFIK"}})
		d.Update(app.SettingsOf(d, h), card{"wildcard_domain": "https://apps.example.com"})
		d.Update(d.One("application_settings", "application_id=?", r.ID()), card{"is_container_label_readonly_enabled": true})
		if pack == "dockercompose" {
			d.Update(r, card{"build_pack": pack, "fqdn": nil, "docker_compose_domains": `{"web":{"domain":"https://app.example.com"}}`, "domain_port_overrides": card{"https://app.example.com": 8443}})
			c := clone(f, false)
			if !c.Null("fqdn") || c.Str("docker_compose_domains") != r.Str("docker_compose_domains") || store.ToInt(c.Map("domain_port_overrides")["https://app.example.com"]) != 8443 {
				t.Error("lost compose ports or rewrote domain")
			}
		} else {
			d.Update(r, card{"fqdn": "https://source.example.com"})
			c := clone(f, false)
			if c.Str("fqdn") != "https://"+c.UUID()+".apps.example.com" {
				t.Error("wrong generated domain", c.Str("fqdn"))
			}
		}
	}
	f := commonFixture(t, "standalone_redis")
	for _, key := range []string{"REDIS_USERNAME", "REDIS_PASSWORD"} {
		if !f.DB.Exists("environment_variables", variableScope+" AND key=?", app.Class(f.row.T.Name), f.row.ID(), key) {
			f.DB.Create("environment_variables", card{"resourceable_type": app.Class(f.row.T.Name), "resourceable_id": f.row.ID(), "key": key, "value": "test", "is_runtime": true})
		}
	}
	c := clone(f, false)
	for _, key := range []string{"REDIS_USERNAME", "REDIS_PASSWORD"} {
		if f.DB.Count("environment_variables", variableScope+" AND key=? AND is_runtime=1", app.Class(c.T.Name), c.ID(), key) != 1 {
			t.Error(key)
		}
	}
	f = commonFixture(t, "standalone_postgresqls")
	f.call("PATCH", "", `{"health_check_enabled":false,"health_check_interval":30,"health_check_timeout":10,"health_check_retries":3,"health_check_start_period":20}`, 200)
	f.DB.Create("scheduled_database_backups", card{"team_id": 0, "database_type": app.Class(f.row.T.Name), "database_id": f.row.ID(), "frequency": "daily", "last_execution_at": store.Now()})
	c = clone(f, true)
	b := f.DB.One("scheduled_database_backups", "database_id=? AND database_type=?", c.ID(), app.Class(c.T.Name))
	if b == nil || !b.Null("last_execution_at") || c.Bool("health_check_enabled") || c.Int("health_check_interval") != 30 || c.Int("health_check_timeout") != 10 || c.Int("health_check_retries") != 3 || c.Int("health_check_start_period") != 20 {
		t.Error("backup schedule or health settings")
	}
	v := f.DB.One(resource.Volumes, resource.Scope, app.Class(c.T.Name), c.ID())
	if v == nil || !strings.Contains(v.Str("name"), c.UUID()) {
		t.Error("volume identity")
	}
}

func TestDeleteWhenOffline(t *testing.T) {
	for _, table := range []string{"applications", "services", "standalone_postgresqls"} {
		f := commonFixture(t, table)
		d := f.DB
		d.Update(app.SettingsOf(d, d.Find("servers", 0)), card{"is_reachable": true, "is_usable": true})
		if table == "services" {
			d.Create("service_applications", card{"name": "web", "service_id": f.row.ID(), "image": "nginx"})
		}
		f.Remote.(*apptest.Remote).Reply = func(string) remote.Result { return remote.Result{Code: 255, Stderr: "unreachable"} }
		f.Jobs.Register("notify", app.Kind{})
		d.Delete(f.row)
		err := f.Jobs.Kind("delete_resource").Run(app.Job{Context: t.Context(), Args: card{"table": table, "id": f.row.ID()}})
		if err != nil || resource.WithDeleted(d, table, f.row.ID()) != nil || d.Value("SELECT count(*) FROM jobs WHERE kind='notify' AND json_extract(args,'$.event')='general_notification' AND json_extract(args,'$.team')=0") != int64(1) {
			t.Error(table, err)
		}
	}
}

func TestServicePurgeRollback(t *testing.T) {
	f := commonFixture(t, "services")
	d := f.DB
	part := d.Create("service_databases", card{"name": "data", "service_id": f.row.ID(), "image": "postgres"})
	v := d.Create("local_persistent_volumes", card{"name": "test", "mount_path": "/data", "resource_type": app.Class(part.T.Name), "resource_id": part.ID()})
	b := d.Create("scheduled_volume_backups", card{"team_id": 0, "frequency": "daily", "backupable_type": app.Class(v.T.Name), "backupable_id": v.ID()})
	d.Exec("CREATE TRIGGER reject_purge BEFORE DELETE ON services BEGIN SELECT RAISE(ABORT,'failed'); END")
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("missing purge error")
			}
		}()
		resource.Purge(d, f.row)
	}()
	for _, r := range []*store.Row{f.row, part, v, b} {
		if d.Find(r.T.Name, r.ID()) == nil {
			t.Error("partial purge", r.T.Name)
		}
	}
}

func TestDeleteWithoutDestination(t *testing.T) {
	for _, table := range []string{"services", "applications"} {
		f := commonFixture(t, table)
		d, r := f.DB, f.row
		if table == "applications" {
			d.Update(r, card{"destination_id": 999999})
			r = d.Create("application_previews", card{"application_id": r.ID(), "pull_request_id": 45, "pull_request_html_url": "https://example.org/45"})
		} else {
			d.Exec("UPDATE services SET server_id=999999 WHERE id=?", r.ID())
			r = d.Find("services", r.ID())
		}
		v := d.Create("local_persistent_volumes", card{"resource_id": r.ID(), "resource_type": app.Class(r.T.Name), "mount_path": "/data", "name": "sample"})
		d.Delete(r)
		err := f.Jobs.Kind("delete_resource").Run(app.Job{Context: t.Context(), Args: card{"table": r.T.Name, "id": r.ID()}})
		if err != nil || resource.WithDeleted(d, r.T.Name, r.ID()) != nil || d.Find(v.T.Name, v.ID()) != nil || len(f.Remote.(*apptest.Remote).Calls()) != 0 {
			t.Error(table, err)
		}
	}
}

// Deleting a server with its resources also cleans the host, which is still there.
func TestDeleteServerResources(t *testing.T) {
	f := commonFixture(t, "applications")
	d := f.DB
	h := d.Create("servers", card{"team_id": 0, "name": "second", "ip": "192.0.2.7", "private_key_id": 0})
	d.Update(app.SettingsOf(d, h), card{"is_reachable": true, "is_usable": true})
	d.Update(f.row, card{"destination_id": d.One("standalone_dockers", "server_id=?", h.ID()).ID()})
	fake := &apptest.Remote{Reply: func(command string) remote.Result {
		if strings.Contains(command, "docker ps") {
			return remote.Result{Stdout: `{"ID":"abc","Labels":""}`}
		}
		return remote.Result{}
	}}
	f.Remote = fake
	f.path = "/api/v1/servers/" + h.UUID()
	f.call("DELETE", "?force=true", "", 200)
	f.Jobs.Drain() // the server waits for its resources
	if err := f.Jobs.RunStep(t.Context(), "delete_server", card{"server": h.ID()}); err != nil {
		t.Fatal(err)
	}
	calls := strings.Join(fake.Calls(), "\n")
	if resource.WithDeleted(d, "applications", f.row.ID()) != nil || d.Exists("servers", "id=? AND deleted_at IS NULL", h.ID()) {
		t.Error("rows are left")
	}
	for _, want := range []string{"abc", "docker rm -f coolify-sentinel"} {
		if !strings.Contains(calls, want) {
			t.Errorf("no %q in\n%s", want, calls)
		}
	}
}

func TestScheduledTaskLimits(t *testing.T) {
	for _, table := range []string{"applications", "services"} {
		f := commonFixture(t, table)
		const path = "/scheduled-tasks"
		const fields = `"name":"job","command":"true","frequency":"daily"`
		for _, raw := range []string{`{"command":"true","frequency":"daily"}`, "{" + fields + `,"extra":1}`, "{" + fields + `,"timeout":36001}`} {
			f.call("POST", path, raw, 422)
		}
		for _, extra := range []string{"", `,"timeout":36000`} {
			task := f.call("POST", path, "{"+fields+extra+"}", 201).(card)
			want := 300
			if extra != "" {
				want = 36000
			}
			if task["enabled"] != true || task["timeout"] != float64(want) {
				t.Fatal(task)
			}
			url := path + "/" + task["uuid"].(string)
			f.call("PATCH", url, `{"timeout":36001}`, 422)
			updated := f.call("PATCH", url, `{"timeout":36000}`, 200).(card)
			if updated["timeout"] != float64(36000) {
				t.Fatal(updated)
			}
			for _, row := range []card{task, updated, f.call("GET", path, "", 200).([]any)[0].(card)} {
				for _, key := range strings.Fields("application service team_id application_id service_id id") {
					if _, ok := row[key]; ok {
						t.Fatal(key, row)
					}
				}
			}
			f.call("DELETE", url, "", 200)
			f.call("DELETE", url, "", 404)
			f.call("PATCH", url, `{"name":"other"}`, 404)
		}
	}
}

func TestStorageUpdates(t *testing.T) {
	f := commonFixture(t, "services")
	f.path = "/api/v1/s3-storages"
	s := f.DB.Create("s3_storages", card{"team_id": 0, "name": "storage", "type": "sftp", "key": "backup", "secret": "saved", "endpoint": "sftp://1.1.1.1/archive"})
	path := "/" + s.UUID()
	for _, value := range []string{"null", `""`, `"   "`} {
		f.call("PATCH", path, `{"secret":`+value+"}", 200)
		if f.DB.Find("s3_storages", s.ID()).Str("secret") != "saved" {
			t.Fatal("lost password", value)
		}
	}
	for _, part := range []string{"%00", "%0A", "%7F"} {
		f.call("PATCH", path, `{"endpoint":"sftp://1.1.1.1/a`+part+`b"}`, 422)
	}
	f.call("POST", "", `{"type":["sftp"]}`, 422)
}

func TestExternalVolumeCleanup(t *testing.T) {
	const raw = `services:
  web:
    image: nginx
    volumes: [shared:/shared, data:/data]
volumes:
  shared: {external: true, name: live}
`
	for _, table := range []string{"applications", "services"} {
		f := commonFixture(t, table)
		r := f.row
		f.DB.Update(f.DB.One("server_settings", "server_id=0"), card{"is_usable": true, "is_reachable": true})
		f.DB.Update(r, card{"docker_compose_raw": raw})
		if table == "applications" {
			f.DB.Update(r, card{"build_pack": "dockercompose", "compose_parsing_version": 2})
			dest := f.DB.Find("standalone_dockers", 0)
			out := f.call("POST", "/clone", `{"destination_uuid":"`+dest.UUID()+`"}`, 201).(map[string]any)
			r = f.DB.ByUUID(table, out["uuid"])
			if r.Int("compose_parsing_version") != 5 {
				t.Fatal("legacy clone")
			}
		}
		m, err := compose.Parse(f.DB, r, 0)
		if err != nil || m.Map("services").Map("web").List("volumes")[0] != "shared:/shared" {
			t.Fatal(table, err)
		}
		owner := r
		if table == "services" {
			part := f.DB.One("service_applications", "service_id=? AND name='web'", r.ID())
			owner = part
			f.DB.Create(resource.Volumes, card{"resource_type": app.Class(part.T.Name), "resource_id": part.ID(), "name": r.UUID() + "_shared", "mount_path": "/shared"})
		}
		f.DB.Create(resource.Volumes, card{"resource_type": app.Class(owner.T.Name), "resource_id": owner.ID(), "name": "live", "mount_path": "/stale"})
		f.DB.Delete(r)
		if err := f.Jobs.RunStep(t.Context(), "delete_resource", card{"table": table, "id": r.ID(), "delete_configurations": false}); err != nil {
			t.Fatal(err)
		}
		calls := strings.Join(f.Remote.(*apptest.Remote).Calls(), "\n")
		if strings.Contains(calls, "'live'") || strings.Contains(calls, "'shared'") || !strings.Contains(calls, "docker volume rm -f '"+r.UUID()+"_data'") || strings.Contains(calls, "docker volume rm -f '"+r.UUID()+"_shared'") != (table == "services") || table == "applications" && strings.Contains(calls, "docker compose") {
			t.Fatal(table, calls)
		}
	}
}

func TestKeyFormatsAndDescriptions(t *testing.T) {
	f := commonFixture(t, "applications")
	f.path = "/api/v1/security/keys"
	if msg := f.call("POST", "", `{"private_key":"PuTTY-User-Key-File-3: ssh-ed25519"}`, 422).(card)["message"]; !strings.Contains(msg.(string), "PuTTY") {
		t.Error(msg)
	}
	for _, bits := range []int{0, 2048} {
		key, _, err := sshkey.Generate(bits)
		if err != nil {
			t.Fatal(err)
		}
		desc, want := "0", "0"
		if bits == 0 {
			desc, want = "", "Created by Lighter via API"
			key = base64.StdEncoding.EncodeToString([]byte(key))
		}
		raw, _ := json.Marshal(card{"private_key": key, "description": desc})
		id := f.call("POST", "", string(raw), 201).(card)["uuid"].(string)
		if row := f.DB.ByUUID("private_keys", id); row.Str("description") != want || row.Int("team_id") != 0 {
			t.Error("description or team", bits)
		}
		if bits == 0 {
			f.DB.Exec("UPDATE private_keys SET private_key=? WHERE uuid=?", f.DB.Crypt().Encrypt("  legacy material  "), id)
			f.call("PATCH", "/"+id, `{"name":"renamed"}`, 201)
			if row := f.DB.ByUUID("private_keys", id); row.Str("private_key") != "legacy material\n" || row.Str("name") != "renamed" {
				t.Error("legacy rename")
			}
			f.call("PATCH", "/"+id, `{"private_key":"changed material"}`, 422)
		}
	}
}

func TestPreviewRequiresNumber(t *testing.T) {
	f := commonFixture(t, "applications")
	for _, raw := range []string{`{}`, `{"pull_request_id":0}`, `{"pull_request_id":-1}`} {
		f.call("POST", "/previews", raw, 422)
	}
	if f.DB.Count("application_previews", "") != 0 || f.DB.Count("application_deployment_queues", "") != 0 {
		t.Error("invalid preview queued")
	}
}

func TestServicePartAPI(t *testing.T) {
	f := commonFixture(t, "services")
	d, r := f.DB, f.row
	root := f.token
	read, _ := CreateToken(d, 0, 0, "reader", []string{"read"}, nil)
	write, _ := CreateToken(d, 0, 0, "writer", []string{"write"}, nil)
	for _, group := range []string{"/applications", "/databases"} {
		if len(f.call("GET", group, "", 200).([]any)) != 0 {
			t.Fatal("nonempty service")
		}
	}
	raw := "services:\n  api.test:\n    image: nginx:1.25\n    environment: {KEEP: original}\n  api:\n    image: redis:7\n"
	d.Update(r, map[string]any{"docker_compose_raw": raw})
	if _, err := compose.Parse(d, r, 0); err != nil {
		t.Fatal(err)
	}
	d.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1")
	for _, kind := range []string{"application", "database"} {
		group := "/" + kind + "s"
		table := "service_" + kind + "s"
		row := d.One(table, "service_id=?", r.ID())
		at := group + "/" + row.UUID()
		list := f.call("GET", group, "", 200).([]any)
		if len(list) != 1 || list[0].(map[string]any)["uuid"] != row.UUID() || f.call("GET", at, "", 200).(map[string]any)["name"] != row.Str("name") {
			t.Fatal(kind, list)
		}
		if f.call("GET", group+"/missing", "", 404).(map[string]any)["message"] != "Service "+kind+" not found." {
			t.Error(kind)
		}
		f.token = "invalid"
		f.call("PATCH", at, `{"human_name":"changed"}`, 401)
		f.call("POST", at+"/restart", "{}", 401)
		f.token = read
		f.call("PATCH", at, `{"human_name":"changed"}`, 403)
		f.token = write
		f.call("POST", at+"/start", "{}", 403)
		f.token = root
		f.call("PATCH", at, `{"unsupported":true}`, 422)
		for action, job := range map[string]string{"start": "deploy", "restart": "restart", "stop": "stop"} {
			out := f.call("POST", at+"/"+action, "{}", 200).(map[string]any)
			if out["message"] != "Service "+kind+" "+job+" request queued." || d.Value("SELECT 1 FROM jobs WHERE kind=? AND json_extract(args,'$.table')=? AND json_extract(args,'$.id')=?", job+"_service_application", table, row.ID()) == nil {
				t.Error(kind, action, out)
			}
		}
		d.Exec("UPDATE server_settings SET is_reachable=0")
		if f.call("GET", at+"/logs", "", 400).(map[string]any)["message"] != "Server is not functional." {
			t.Error(kind)
		}
		d.Exec("UPDATE server_settings SET is_reachable=1")
		if kind == "database" {
			f.call("PATCH", at, `{"human_name":"Primary database","description":"sample","public_port_timeout":1800,"exclude_from_status":true}`, 200)
			events := d.Count("audit_events", "event='api.service_database.updated'")
			e := d.One("audit_events", "event='api.service_database.updated' ORDER BY id DESC")
			if e == nil || len(e.Map("metadata")["changed_fields"].([]any)) != 4 || e.Map("metadata")["service_database_uuid"] != row.UUID() {
				t.Error("audit of a changed part", e)
			}
			f.call("PATCH", at, `{"human_name":"Primary database"}`, 200)
			if d.Count("audit_events", "event='api.service_database.updated'") != events {
				t.Error("an unchanged save is an event")
			}
			if got := d.Find(table, row.ID()); got.Str("human_name") != "Primary database" || got.Int("public_port_timeout") != 1800 || !got.Bool("exclude_from_status") {
				t.Fatal(kind)
			}
			continue
		}
		d.Update(row, map[string]any{"restart_count": 8, "restart_limit_reached": true})
		f.call("PATCH", at, `{"image":"nginx:1.27","human_name":"Web UI","max_restart_count":0,"is_force_https_enabled":false,"traefik_certificate_resolver":"cloudflare"}`, 200)
		saved := d.Find(table, row.ID())
		parsed := d.Find("services", r.ID()).Str("docker_compose_raw")
		if saved.Str("human_name") != "Web UI" || saved.Bool("is_force_https_enabled") || saved.Int("max_restart_count") != 0 || saved.Bool("restart_limit_reached") || saved.Int("restart_count") != 0 || saved.Str("traefik_certificate_resolver") != "cloudflare" || !strings.Contains(parsed, "nginx:1.27") || !strings.Contains(parsed, "original") || !strings.Contains(parsed, "redis:7") || d.One("service_databases", "service_id=?", r.ID()).Str("image") != "redis:7" {
			t.Fatal(parsed)
		}
		for _, bad := range []string{`{"max_restart_count":-1}`, `{"traefik_certificate_resolver":"bad resolver"}`, `{"url":"ftp://example.org"}`, `{"url":"https://example.org:65536"}`, `{"is_log_drain_enabled":true}`} {
			f.call("PATCH", at, bad, 422)
		}
		for _, host := range []string{"old", "new"} {
			u := "https://" + host + ".example.org"
			f.call("PATCH", at, `{"url":"`+u+`:8080"}`, 200)
			got := f.call("GET", at, "", 200).(map[string]any)
			if _, leak := got["domain_port_overrides"]; leak || got["url"] != u+":8080" || d.Find(table, row.ID()).Str("fqdn") != u {
				t.Fatal(got)
			}
		}
		for _, url := range []string{"https://*.example.org", "https://example.org/" + strings.Repeat("a", 2048)} {
			f.call("PATCH", at, `{"url":"`+url+`"}`, 422)
			f.call("PATCH", "", `{"urls":[{"name":"api.test","url":"`+url+`"}]}`, 422)
			if d.Find(table, row.ID()).Str("fqdn") != "https://new.example.org" {
				t.Fatal("invalid domain saved")
			}
		}
	}
}

func TestSQLiteVolumeRemoval(t *testing.T) {
	for _, tc := range []string{"free", "shared", "application", "compose", "internal"} {
		f := commonFixture(t, "applications")
		d, a := f.DB, f.row
		d.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1")
		r := d.Create("standalone_sqlites", card{"name": "test", "image": "sqlite", "sqlite_databases": "data.db", "environment_id": a.Int("environment_id"), "destination_id": 0, "destination_type": app.Class("standalone_dockers")})
		v := d.One("local_persistent_volumes", "resource_type=? AND resource_id=?", app.Class(r.T.Name), r.ID())
		name := v.Str("name")
		target := r
		switch tc {
		case "application", "shared":
			d.Create(v.T.Name, card{"name": name, "resource_id": a.ID(), "resource_type": app.Class(a.T.Name), "mount_path": "/data", "standalone_sqlite_id": r.ID()})
			if tc == "application" {
				target = a
			}
		case "compose", "internal":
			d.Update(a, card{"build_pack": "dockercompose", "docker_compose_raw": "services: {web: {image: nginx, volumes: [data:/db]}}\nvolumes: {data: {name: " + name + ", external: " + map[bool]string{true: "true", false: "false"}[tc == "compose"] + "}}"})
		}
		d.Delete(target)
		if err := f.removeRemote(app.Job{Context: t.Context()}, target); err != nil {
			t.Fatal(tc, err)
		}
		commands := strings.Join(f.Remote.(*apptest.Remote).Calls(), "\n")
		if strings.Contains(commands, "docker volume rm -f '"+name+"'") != (tc == "free" || tc == "internal") {
			t.Fatal(tc, commands)
		}
	}
}

func TestCompressedAnswer(t *testing.T) {
	f := commonFixture(t, "applications")
	for _, tc := range []struct{ path, accept, encoding string }{
		{"/api/v1/applications", "gzip, br", "gzip"}, {"/api/v1/applications", "", ""}, {"/api/v1/projects", "gzip", ""},
	} {
		req := httptest.NewRequest("GET", tc.path, nil)
		req.Header.Set("Authorization", "Bearer "+f.token)
		req.Header.Set("Accept-Encoding", tc.accept)
		w := httptest.NewRecorder()
		f.ServeHTTP(w, req)
		body, length := w.Body.Bytes(), w.Header().Get("Content-Length")
		if tc.encoding == "gzip" {
			z, err := gzip.NewReader(w.Body)
			if err != nil {
				t.Fatal(err)
			}
			body, _ = io.ReadAll(z)
		}
		if w.Header().Get("Content-Encoding") != tc.encoding || (length != "") != (tc.encoding == "") || !strings.Contains(string(body), "Sample") && tc.path != "/api/v1/projects" {
			t.Error(tc, w.Header(), len(body))
		}
	}
}
