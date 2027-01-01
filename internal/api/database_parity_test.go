package api

import (
	"encoding/json"
	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/store"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func TestDatabaseWrites(t *testing.T) {
	f := commonFixture(t, "standalone_postgresqls")
	f.path = "/api/v1/databases"
	d := f.DB
	e := d.Find("environments", f.row.Get("environment_id"))
	type data = map[string]any
	create := func(kind string, v data, status int) data {
		t.Helper()
		v["server_uuid"] = d.Find("servers", 0).UUID()
		v["environment_uuid"] = e.UUID()
		v["project_uuid"] = d.Find("projects", e.Get("project_id")).UUID()
		raw, _ := json.Marshal(v)
		return f.call("POST", "/"+kind, string(raw), status).(data)
	}
	pg := "/" + f.row.UUID()
	root := f.token
	write, _ := CreateToken(d, 0, 0, "write", []string{"write"}, nil)
	deploy, _ := CreateToken(d, 0, 0, "deploy", []string{"write", "deploy"}, nil)
	sensitive, _ := CreateToken(d, 0, 0, "sensitive", []string{"write", "read:sensitive"}, nil)
	f.token = write
	d.Update(f.row, data{"postgres_password": "old$value", "postgres_db": "legacy-name", "config_hash": "previous"})
	f.call("PATCH", pg, `{"health_check_enabled":false}`, 200)
	f.token, _ = CreateToken(d, 0, 0, "reader", []string{"read"}, nil)
	f.call("PATCH", pg, `{"health_check_enabled":true}`, 403)
	if row := d.Find(f.row.T.Name, f.row.ID()); row.Bool("health_check_enabled") || row.Str("config_hash") != "previous" || row.Str("postgres_password") != "old$value" || row.Str("postgres_db") != "legacy-name" {
		t.Fatal("unexpected configuration update")
	}
	f.token = write
	for _, input := range []string{`{"postgres_user":"bad; id"}`, `{"postgres_user":"user$(id)"}`, `{"postgres_password":"old$value"}`, `{"postgres_db":"legacy-name"}`} {
		f.call("PATCH", pg, input, 422)
	}
	f.call("PATCH", pg, `{"health_check_enabled":true,"postgres_user":"Valid_2","postgres_password":"Test!123","postgres_db":"db"}`, 200)
	for _, bad := range []data{{"limits_cpus": true}, {"limits_cpus": []float64{1.5}}, {"limits_memory": []string{"512m"}}, {"limits_memory_swap": data{"value": 1}}, {"instant_deploy": "false"}, {"instant_deploy": "abc"}, {"is_public": "abc", "public_port": 15432}, {"limits_cpu_shares": "abc"}} {
		reply := create("postgresql", bad, 422)
		for key := range bad {
			if (strings.HasPrefix(key, "limits_") || key == "instant_deploy" || key == "is_public") && reply["errors"].(data)[key] == nil {
				t.Fatal(key, reply)
			}
		}
	}
	create("postgresql", data{"instant_deploy": true}, 403)
	f.call("PATCH", pg, `{"name":"renamed","instant_deploy":true}`, 403)
	f.call("PATCH", pg, `{"instant_deploy":"abc"}`, 422)
	if d.Count(f.row.T.Name, "1=1") != 1 || d.Find(f.row.T.Name, f.row.ID()).Str("name") == "renamed" {
		t.Fatal("invalid write persisted")
	}
	f.call("PATCH", pg, `{"name":"edited","instant_deploy":false}`, 200)
	for _, image := range []string{"postgres:${VERSION:-latest}", "not a valid image name!!", "postgres:17-alpine; echo x", "foo && bar", "", "postgres:16-alpine", "registry.example.com:5000/team/postgres:16", "postgres@sha256:" + strings.Repeat("a", 64)} {
		before := d.Find(f.row.T.Name, f.row.ID())
		if !before.Bool("health_check_enabled") {
			t.Fatal("health check toggle lost")
		}
		status := 200
		if image == "" || strings.ContainsAny(image, " $") {
			status = 422
			if reply := create("postgresql", data{"image": image}, 422); reply["errors"].(data)["image"] == nil || d.Count(f.row.T.Name, "1") != 1 {
				t.Fatal("invalid image created", image)
			}
		}
		reply := f.call("PATCH", pg, `{"image":"`+image+`"}`, status).(data)
		if status == 422 && (reply["errors"].(data)["image"] == nil || d.Find(f.row.T.Name, f.row.ID()).Str("image") != before.Str("image")) {
			t.Fatal("invalid image updated", image)
		}
		if status == 200 && d.Find(f.row.T.Name, f.row.ID()).Str("image") != image {
			t.Error(image)
		}
	}
	for _, tc := range []struct{ image, user, want string }{{"supabase/postgres:15", "", "supabase_admin"}, {"supabase/postgres:15", "custom", "custom"}, {"postgres:17", "", "postgres"}} {
		fields := data{"image": tc.image}
		if tc.user != "" {
			fields["postgres_user"] = tc.user
		}
		id := create("postgresql", fields, 201)["uuid"].(string)
		if d.ByUUID("standalone_postgresqls", id).Str("postgres_user") != tc.want {
			t.Error(tc)
		}
	}
	port := 15432
	for _, table := range access.DatabaseTables {
		kind := strings.TrimPrefix(app.Snake(table), "standalone_")
		limits := data{"limits_memory": 0, "limits_memory_swap": 1024, "limits_memory_reservation": 512, "limits_cpus": 1.5, "limits_cpuset": 1}
		create(kind, data{"id": 999}, 422)
		id := create(kind, limits, 201)["uuid"].(string)
		r := d.ByUUID(table, id)
		for key, value := range limits {
			if strings.HasPrefix(key, "limits_") && r.Get(key) != store.String(value) {
				t.Error(kind, key, r.Get(key))
			}
		}
		if kind == "redis" {
			f.call("PATCH", "/"+id, `{"redis_password":"Example456","public_port_timeout":60}`, 200)
			vars := d.All("environment_variables", "resourceable_type=? AND resourceable_id=? AND key='REDIS_PASSWORD'", app.Class(table), r.ID())
			if len(vars) != 1 || vars[0].Str("value") != "Example456" || d.ByUUID(table, id).Int("public_port_timeout") != 60 {
				t.Fatal("redis update")
			}
		}
		if kind == "sqlite" || kind == "dragonfly" {
			continue
		}
		for _, token := range []string{write, sensitive, root} {
			f.token = token
			port++
			result := create(kind, data{"is_public": true, "public_port": port}, 201)
			if d.ByUUID(table, result["uuid"]) == nil {
				t.Fatal(kind, "missing created UUID")
			}
			for _, key := range []string{"internal_db_url", "external_db_url"} {
				if _, ok := result[key]; ok != (token != write) {
					t.Error(kind, key, "visibility")
				}
			}
		}
		f.token = write
	}
	result := create("postgresql", data{"limits_memory": "512m", "limits_cpus": "0.5", "instant_deploy": false, "public_port_timeout": 45}, 201)
	r := d.ByUUID(f.row.T.Name, result["uuid"].(string))
	if r.Str("limits_memory") != "512m" || r.Str("limits_cpus") != "0.5" || r.Int("public_port_timeout") != 45 || len(d.Rows("SELECT id FROM jobs WHERE kind IN ('database_start','database_restart')")) != 0 {
		t.Fatal("unexpected limits or deployment")
	}
	f.call("PATCH", pg, `{"public_port_timeout":0}`, 422)
	f.call("PATCH", pg, `{"public_port_timeout":12}`, 200)
	f.call("PATCH", pg, `{"public_port_timeout":null}`, 200)
	f.token = deploy
	for i, value := range []any{true, "1"} {
		create("postgresql", data{"instant_deploy": value}, 201)
		if len(d.Rows("SELECT id FROM jobs WHERE kind='database_start'")) != i+1 {
			t.Fatal(value, "wrong number of starts")
		}
	}
	f.call("PATCH", pg, `{"name":"renamed","instant_deploy":true}`, 200)
	if len(d.Rows("SELECT id FROM jobs WHERE kind='database_start'")) != 2 || len(d.Rows("SELECT id FROM jobs WHERE kind='database_restart'")) != 1 {
		t.Fatal("missing deployments")
	}
}
func TestBackupTypeScope(t *testing.T) {
	f := commonFixture(t, "standalone_postgresqls")
	d := f.DB
	other := d.Create("standalone_mysqls", map[string]any{"name": "mysql", "id": f.row.ID(), "mysql_password": "example", "mysql_root_password": "example", "environment_id": f.row.Get("environment_id"), "destination_type": app.Class("standalone_dockers"), "destination_id": 0})
	b := d.Create("scheduled_database_backups", map[string]any{"team_id": 0, "frequency": "daily", "database_type": app.Class(f.row.T.Name), "database_id": f.row.ID()})
	f.path = "/api/v1/databases"
	for _, item := range f.call("GET", "", "", 200).([]any) {
		m := item.(map[string]any)
		configs := m["backup_configs"].([]any)
		if m["uuid"] == other.UUID() && len(configs) != 0 || m["uuid"] == f.row.UUID() && (len(configs) != 1 || configs[0].(map[string]any)["uuid"] != b.UUID()) {
			t.Fatal("wrong backup type")
		}
	}
	path := "/" + other.UUID() + "/backups"
	if len(f.call("GET", path, "", 200).([]any)) != 0 || len(f.call("GET", "/"+f.row.UUID()+"/backups", "", 200).([]any)) != 1 {
		t.Fatal("wrong list")
	}
	x := d.Create("scheduled_database_backup_executions", map[string]any{"scheduled_database_backup_id": b.ID(), "status": "success"})
	f.call("GET", path+"/"+b.UUID()+"/executions", "", 404)
	f.call("DELETE", path+"/"+b.UUID()+"/executions/"+x.UUID(), "", 404)
	f.call("PATCH", path+"/"+b.UUID(), `{"backup_now":true}`, 404)
	f.call("PATCH", path+"/"+b.UUID(), `{"frequency":"weekly"}`, 404)
	f.call("DELETE", path+"/"+b.UUID(), "", 404)
	if d.Find(b.T.Name, b.ID()).Str("frequency") != "daily" || d.Find(x.T.Name, x.ID()) == nil || d.Value("SELECT 1 FROM jobs WHERE kind='database_backup'") != nil {
		t.Fatal("other backup changed")
	}
}

func TestBackupDeletion(t *testing.T) {
	for _, reachable := range []bool{true, false} {
		for _, schedule := range []bool{true, false} {
			f := commonFixture(t, "standalone_postgresqls")
			d := f.DB
			d.Update(app.SettingsOf(d, d.Find("servers", 0)), map[string]any{"is_reachable": reachable, "is_usable": reachable})
			b := d.Create("scheduled_database_backups", map[string]any{"team_id": 0, "frequency": "daily", "database_type": app.Class(f.row.T.Name), "database_id": f.row.ID()})
			x := d.Create("scheduled_database_backup_executions", map[string]any{"scheduled_database_backup_id": b.ID(), "filename": f.BasePath + "/backups/sample.dmp", "status": "success"})
			other := d.Create(x.T.Name, map[string]any{"scheduled_database_backup_id": b.ID(), "status": "failed"})
			path := "/backups/" + b.UUID()
			if !schedule {
				path += "/executions/" + x.UUID()
			}
			f.call("DELETE", path, "", 200)
			calls := f.Remote.(*apptest.Remote).Calls()
			if d.Find(x.T.Name, x.ID()) != nil || (d.Find(other.T.Name, other.ID()) == nil) != schedule || len(calls) != map[bool]int{true: 1, false: 0}[reachable] || reachable && !strings.Contains(calls[0], "rm -f -- '"+x.Str("filename")+"'") {
				t.Fatal("incorrect remote cleanup")
			}
		}
	}
}

func TestBackupSchedules(t *testing.T) {
	type data = map[string]any
	f := commonFixture(t, "standalone_postgresqls")
	d := f.DB
	vol := d.One("local_persistent_volumes", "resource_type=? AND resource_id=?", app.Class(f.row.T.Name), f.row.ID())
	path := "/storages/" + vol.UUID() + "/backups"
	other := d.Create("teams", data{"name": "other"})
	storage := func(name string, team int64) string {
		return d.Create("s3_storages", data{"name": name, "team_id": team, "key": "example", "secret": "sample", "bucket": "archive", "endpoint": "https://example.test", "is_usable": true}).UUID()
	}
	a, b, c, foreign := storage("A", 0), storage("B", 0), storage("C", 0), storage("foreign", other.ID())
	both := []any{a, b}
	send := func(method, url string, in data, status int) data {
		t.Helper()
		raw, _ := json.Marshal(in)
		return f.call(method, url, string(raw), status).(data)
	}
	assertDestinations := func(m data, want ...any) {
		t.Helper()
		got, _ := m["s3_storage_uuids"].([]any)
		_, hasS3 := m["s3"]
		_, hasStorages := m["s3_storages"]
		if !slices.Equal(got, want) || m["s3_storage_uuid"] != want[0] || hasS3 || hasStorages {
			t.Error("unexpected destinations", got, want)
		}
	}
	multi := data{"frequency": "daily", "save_s3": true, "s3_storage_uuids": both, "s3_storage_uuid": b}
	id := send("POST", "/backups", multi, 201)["uuid"].(string)
	edit := "/backups/" + id
	list := func() data { return f.call("GET", "/backups", "", 200).([]any)[0].(data) }
	assertDestinations(list(), b, a)

	for _, bad := range []data{{"s3_storage_uuid": foreign}, {"s3_storage_uuids": []string{a, foreign}}, {"s3_storage_uuids": both, "s3_storage_uuid": c}, {"s3_storage_uuids": []string{}}} {
		bad["frequency"] = "daily"
		bad["save_s3"] = true
		for method, url := range map[string]string{"PATCH": edit, "POST": "/backups", "PUT": path} {
			reply := send(method, url, bad, 422)
			field := "s3_storage_uuid"
			if ids, ok := bad["s3_storage_uuids"].([]string); ok && (len(ids) > 0 || method == "PUT") {
				field += "s"
			}
			raw, _ := json.Marshal(reply)
			if reply["errors"].(data)[field] == nil || strings.Contains(string(raw), "foreign") {
				t.Error(method, reply)
			}
			if d.Value("SELECT count(*) FROM scheduled_database_backups") != int64(1) || d.Exists("scheduled_volume_backups", "1=1") {
				t.Fatal("invalid destination created a schedule")
			}
		}
		assertDestinations(list(), b, a)
	}
	send("PATCH", edit, data{"s3_storage_uuids": []string{}}, 422)
	assertDestinations(list(), b, a)
	assertDestinations(send("PUT", path, multi, 201), b, a)
	single := data{"frequency": "daily", "save_s3": true, "s3_storage_uuid": a}
	assertDestinations(send("PUT", path, single, 200), a)
	send("PATCH", edit, single, 200)
	assertDestinations(list(), a, b)
	send("PATCH", edit, data{"s3_storage_uuid": c}, 200)
	assertDestinations(list(), c)
	send("PATCH", edit, data{"save_s3": false}, 200)
	send("PATCH", edit, data{"save_s3": true, "s3_storage_uuids": both}, 200)
	if list()["save_s3"] != true {
		t.Fatal("S3 disabled")
	}
	assertDestinations(list(), a, b)
	first := send("POST", "/backups", data{"frequency": "daily", "save_s3": true, "s3_storage_uuids": []string{b, a}}, 201)
	if d.ByUUID("scheduled_database_backups", first["uuid"].(string)).Int("s3_storage_id") != d.ByUUID("s3_storages", b).ID() {
		t.Fatal("wrong default primary")
	}
	for _, bad := range []data{{"enabled": true}, {"frequency": "invalid-frequency"}, {"frequency": "daily", "extra": 1}, {"frequency": "daily", "save_s3": true}, {"frequency": "daily", "database_backup_retention_amount_locally": -1}, {"frequency": "daily", "database_backup_retention_days_s3": "bad"}} {
		reply := send("POST", "/backups", bad, 422)
		if bad["frequency"] == nil && reply["errors"].(data)["frequency"] == nil {
			t.Fatal(reply)
		}
	}
	remote := send("POST", "/backups", single, 201)
	saved := d.ByUUID("scheduled_database_backups", remote["uuid"].(string))
	if remote["message"] == nil || !saved.Bool("save_s3") || saved.Int("s3_storage_id") != d.ByUUID("s3_storages", a).ID() || saved.Int("team_id") != 0 {
		t.Fatal(remote)
	}
	for _, frequency := range []string{"every_minute", "hourly", "daily", "weekly", "monthly", "yearly", "0 2 * * *"} {
		created := send("POST", "/backups", data{"frequency": frequency}, 201)
		if created["message"] != "Backup configuration created successfully." {
			t.Fatal(created)
		}
		b := d.ByUUID("scheduled_database_backups", created["uuid"].(string))
		if b.Bool("save_s3") || !b.Null("s3_storage_id") {
			t.Fatal("unexpected S3")
		}
	}
	for key, value := range map[string]any{"missing_backup_notification_days": 366, "retention_amount_locally": 10001, "retention_days_s3": 2147483648, "retention_max_storage_locally": 10000000000, "timeout": 36001, "disable_local_backup": true} {
		send("PUT", path, data{"frequency": "daily", key: value}, 422)
	}
	base := f.path
	for _, tc := range []struct {
		table          string
		fields         data
		selected, want string
		status         int
	}{
		{"standalone_redis", data{}, "", "", 422},
		{"standalone_clickhouses", data{"clickhouse_admin_password": "example", "clickhouse_db": "reports"}, "", "reports", 201},
		{"standalone_sqlites", data{"image": "sqlite", "sqlite_databases": "one.db,two.db"}, "", "", 201},
		{"standalone_sqlites", data{"image": "sqlite", "sqlite_databases": "one.db,two.db"}, "one.db", "one.db", 201},
	} {
		fields := tc.fields
		fields["name"] = "example"
		fields["environment_id"] = f.row.Get("environment_id")
		fields["destination_id"] = 0
		fields["destination_type"] = app.Class("standalone_dockers")
		r := d.Create(tc.table, fields)
		f.path = "/api/v1/databases/" + r.UUID()
		input := data{"frequency": "daily"}
		if tc.selected != "" {
			input["databases_to_backup"] = tc.selected
		}
		result := send("POST", "/backups", input, tc.status)
		if tc.status == 422 {
			if result["message"] != "Scheduled backups are not supported for this database type." || d.Exists("scheduled_database_backups", "database_type=?", app.Class(tc.table)) {
				t.Fatal(result)
			}
			continue
		}
		backup := d.ByUUID("scheduled_database_backups", result["uuid"].(string))
		if backup.Str("database_type") != app.Class(tc.table) || backup.Null("databases_to_backup") != (tc.want == "") || backup.Str("databases_to_backup") != tc.want {
			t.Error(tc.table, tc.want)
		}
	}
	f.path = "/api/v1/databases/missing"
	if reply := send("POST", "/backups", single, 404); reply["message"] != "Database not found." {
		t.Fatal(reply)
	}
	f.path = base
	f.token = ""
	send("POST", "/backups", single, 401)
}

func TestDirectoryBackup(t *testing.T) {
	f := commonFixture(t, "applications")
	d := f.DB
	dir := d.Create("local_file_volumes", card{"resource_type": app.Class(f.row.T.Name), "resource_id": f.row.ID(), "fs_path": "./uploads", "mount_path": "/app/uploads"})
	storage := "/storages/" + dir.UUID()
	path := storage + "/backups"
	const daily = `{"frequency":"daily"}`
	root := f.token
	f.token = ""
	f.call("PUT", path, daily, 401)
	f.call("GET", path+"/executions", "", 401)
	other := d.Create("teams", card{"name": "other"})
	d.Create("team_user", card{"team_id": other.ID(), "user_id": 0, "role": "owner"})
	f.token, _ = CreateToken(d, 0, other.ID(), "other", []string{"root"}, nil)
	f.call("PUT", path, daily, 404)
	f.token = root
	for _, pair := range [][2]bool{{false, false}, {true, true}, {true, false}} {
		d.Update(dir, card{"is_directory": pair[0], "is_host_file": pair[1]})
		if !pair[0] || pair[1] {
			f.call("PUT", path, daily, 422)
		}
	}
	d.Update(dir, card{"resource_id": f.row.ID() + 1})
	f.call("PUT", path, daily, 404)
	d.Update(dir, card{"resource_id": f.row.ID()})
	reply := f.call("PUT", path, daily, 201).(card)
	if reply["storage_type"] != "directory" || reply["storage_uuid"] != dir.UUID() {
		t.Fatal(reply)
	}
	b := d.ByUUID("scheduled_volume_backups", reply["uuid"].(string))
	if f.call("PUT", path, `{"frequency":"weekly"}`, 200).(card)["uuid"] != b.UUID() {
		t.Fatal("duplicate schedule")
	}
	f.call("PUT", path, `{"frequency":"weekly"}`, 200)
	if d.Count("audit_events", "event='api.volume_backup.schedule_set'") != 2 || !d.Exists("audit_events", "event='api.volume_backup.schedule_set' AND json_extract(metadata,'$.changed_fields')='[\"frequency\"]' AND json_extract(metadata,'$.storage_uuid')=?", dir.UUID()) {
		t.Fatal(d.Rows("SELECT metadata FROM audit_events WHERE event='api.volume_backup.schedule_set'"))
	}
	f.call("DELETE", storage, "", 422)
	job := f.call("POST", path+"/run", "{}", 200).(card)
	if job["execution_uuid"] == "" || d.Value("SELECT json_extract(args,'$.execution_uuid') FROM jobs WHERE kind='volume_backup'") != job["execution_uuid"] {
		t.Fatal(job)
	}
	for _, name := range []string{"first", "second"} {
		d.Create("scheduled_volume_backup_executions", card{"scheduled_volume_backup_id": b.ID(), "uuid": name, "status": "failed", "message": "upload failed password=volumesecret01", "local_storage_deleted": true})
	}
	read, _ := CreateToken(d, 0, 0, "read", []string{"read"}, nil)
	for _, token := range []string{read, root} {
		f.token = token
		out := f.call("GET", path+"/executions", "", 200).(card)
		rows := out["executions"].([]any)
		if len(rows) != 2 || rows[0].(card)["uuid"] != "second" || out["message_included"] != (token == root) {
			t.Fatal(out)
		}
		msg, ok := rows[0].(card)["message"].(string)
		if ok != (token == root) || ok && (!strings.Contains(msg, "upload failed") || strings.Contains(msg, "volumesecret01")) {
			t.Fatal("message visibility")
		}
	}
	f.call("DELETE", path, "", 200)
	if !d.Exists("audit_events", "event='api.volume_backup.schedule_deleted' AND json_extract(metadata,'$.backup_uuid')=?", b.UUID()) {
		t.Fatal("missing volume schedule deletion")
	}
	f.call("GET", path+"/executions", "", 404)
}

func TestDatabasePublicPort(t *testing.T) {
	f := commonFixture(t, "standalone_postgresqls")
	f.call("PATCH", "", `{"is_public":true}`, 422)
	f.DB.Update(f.row, card{"is_public": true, "public_port": nil})
	f.call("PATCH", "", `{"description":"updated"}`, 200)
	f.call("PATCH", "", `{"is_public":true,"public_port":15432}`, 200)
	f.call("PATCH", "", `{"public_port":null}`, 422)
	if f.DB.Find(f.row.T.Name, f.row.ID()).Int("public_port") != 15432 {
		t.Fatal("lost public port")
	}
	f.call("PATCH", "", `{"is_public":false,"public_port":null}`, 200)
	if r := f.DB.Find(f.row.T.Name, f.row.ID()); r.Bool("is_public") || !r.Null("public_port") {
		t.Fatal("port not cleared")
	}
}
func TestDatabaseStartConflict(t *testing.T) {
	for _, first := range []string{"start", "restart"} {
		f := commonFixture(t, "standalone_postgresqls")
		f.call("POST", "/"+first, "{}", 200)
		for _, path := range []string{"/start", "/restart"} {
			f.call("POST", path, "{}", 409)
		}
		root := f.token
		other := f.DB.Create("teams", card{"name": "other"})
		f.DB.Create("team_user", card{"team_id": other.ID(), "user_id": 0, "role": "owner"})
		f.token, _ = CreateToken(f.DB, 0, other.ID(), "other", []string{"root"}, nil)
		f.call("POST", "/start", "{}", 404)
		f.token = root
		f.path = "/api/v1/deploy"
		res := f.call("POST", "", `{"uuid":"`+f.row.UUID()+`"}`, 200).(card)["deployments"].([]any)
		if len(res) != 1 || res[0].(card)["message"] != "Another start, restart or import of this database is already in progress." {
			t.Fatal(res)
		}
		if len(f.DB.Rows("SELECT id FROM jobs WHERE kind IN ('database_start','database_restart','database_stop')")) != 1 {
			t.Fatal("duplicate start")
		}
	}
}

func TestDatabaseResponseSchema(t *testing.T) {
	// Coolify 4.7.13 openapi.json, components.schemas.Database.properties.
	allowed := strings.Fields(`uuid name description database_type image status server_status environment_id environment
destination_id destination_type destination is_public public_port public_port_timeout ports_mappings
enable_ssl ssl_mode internal_db_url external_db_url init_scripts custom_docker_run_options
is_log_drain_enabled is_include_timestamps include_coolify_default_variables
redact_all_env_values_in_logs health_check_enabled health_check_interval health_check_timeout
health_check_retries health_check_start_period limits_memory limits_memory_swap
limits_memory_swappiness limits_memory_reservation limits_cpus limits_cpuset limits_cpu_shares
config_hash restart_count last_restart_at last_restart_type last_online_at started_at backup_configs
postgres_user postgres_password postgres_db postgres_initdb_args postgres_host_auth_method
postgres_conf redis_password redis_conf mongo_initdb_root_username mongo_initdb_root_password
mongo_initdb_database mongo_conf mysql_user mysql_password mysql_root_password mysql_database
mysql_conf mariadb_user mariadb_password mariadb_root_password mariadb_database mariadb_conf
keydb_password keydb_conf dragonfly_password clickhouse_admin_user clickhouse_admin_password
clickhouse_db sqlite_databases created_at updated_at deleted_at`)
	f := commonFixture(t, "standalone_postgresqls")
	f.path = "/api/v1/databases"
	types := map[string]string{f.row.UUID(): "standalone-postgresql"}
	for _, table := range access.DatabaseTables {
		if table == f.row.T.Name {
			continue
		}
		e := f.DB.Find("environments", f.row.Get("environment_id"))
		body, _ := json.Marshal(card{"project_uuid": f.DB.Find("projects", e.Get("project_id")).UUID(), "server_uuid": f.DB.Find("servers", 0).UUID(), "environment_uuid": e.UUID()})
		created := f.call("POST", "/"+strings.TrimPrefix(app.Snake(table), "standalone_"), string(body), 201).(card)
		types[created["uuid"].(string)] = strings.ReplaceAll(app.Snake(table), "_", "-")
	}
	rows := f.call("GET", "", "", 200).([]any)
	if len(rows) != len(access.DatabaseTables) {
		t.Fatal("missing database type")
	}
	for _, row := range rows {
		item := row.(card)
		detail := f.call("GET", "/"+item["uuid"].(string), "", 200).(card)
		if detail["database_type"] != item["database_type"] || detail["database_type"] != types[item["uuid"].(string)] {
			t.Error("type mismatch")
		}
		for _, v := range []card{item, detail} {
			for k := range v {
				if !slices.Contains(allowed, k) {
					t.Errorf("%v: undocumented field %s", v["database_type"], k)
				}
			}
		}
	}
	f.path = "/api/v1/resources"
	resources := f.call("GET", "", "", 200).([]any)
	if len(resources) != len(rows) {
		t.Fatal("incomplete resources")
	}
	for _, v := range resources {
		for _, key := range strings.Fields("uuid name description type status environment_id created_at updated_at") {
			if _, ok := v.(card)[key]; !ok {
				t.Error("resource missing", key)
			}
		}
	}
}

func TestDatabaseDeployAbility(t *testing.T) {
	for _, deploy := range []bool{false, true} {
		f := commonFixture(t, "standalone_postgresqls")
		d := f.DB
		abilities := []string{"write"}
		change, create := 403, 403
		if deploy {
			abilities = append(abilities, "deploy")
			change, create = 200, 201
		}
		f.token, _ = CreateToken(d, 0, 0, "test", abilities, nil)
		f.call("PATCH", "", `{"is_public":false}`, 200)
		for _, bad := range []string{`{"public_port":1023}`, `{"public_port":65536}`} {
			f.call("PATCH", "", bad, 422)
		}
		f.call("PATCH", "", `{"is_public":true,"public_port":45431}`, change)
		if d.Find(f.row.T.Name, f.row.ID()).Bool("is_public") != deploy {
			t.Error("public flag")
		}
		backup := f.call("POST", "/backups", `{"frequency":"daily"}`, 201).(map[string]any)
		now := `{"frequency":"hourly","backup_now":true}`
		f.call("PATCH", "/backups/"+backup["uuid"].(string), now, change)
		f.call("POST", "/backups", now, create)
		vol := d.One("local_persistent_volumes", "resource_type=? AND resource_id=?", app.Class(f.row.T.Name), f.row.ID())
		path := "/storages/" + vol.UUID() + "/backups"
		f.call("PUT", path, `{"frequency":"daily","stop_during_backup":true}`, create)
		if !deploy {
			f.call("PUT", path, `{"frequency":"daily","stop_during_backup":false}`, 201)
			f.call("POST", path+"/run", "{}", 403)
		}
	}
}

func TestBackupExecutionMessages(t *testing.T) {
	f := commonFixture(t, "standalone_postgresqls")
	d := f.DB
	d.Update(f.row, card{"postgres_password": "private-backup-password"})
	b := d.Create("scheduled_database_backups", card{"team_id": 0, "frequency": "daily", "database_type": app.Class(f.row.T.Name), "database_id": f.row.ID()})
	d.Create("scheduled_database_backup_executions", card{"scheduled_database_backup_id": b.ID(), "status": "failed", "message": "pg_dump failed: password private-backup-password rejected"})
	f.path = "/api/v1/databases"
	path := "/" + f.row.UUID() + "/backups"
	for _, sensitive := range []bool{false, true} {
		abilities := []string{"read"}
		var want any
		if sensitive {
			abilities = append(abilities, "read:sensitive")
			want = "pg_dump failed: password " + app.Redacted + " rejected"
		}
		f.token, _ = CreateToken(d, 0, 0, "reader", abilities, nil)
		first := func(v any) card { return v.([]any)[0].(card) }
		config := first(first(f.call("GET", "", "", 200))["backup_configs"])
		schedule := first(f.call("GET", path, "", 200))
		history := f.call("GET", path+"/"+b.UUID()+"/executions", "", 200).(card)
		for _, row := range []card{config["latest_log"].(card), first(schedule["executions"]), first(history["executions"])} {
			if row["message"] != want {
				t.Errorf("sensitive=%t: message %v, want %v", sensitive, row["message"], want)
			}
		}
	}
}

func TestNamedUserDatabaseListed(t *testing.T) {
	f := commonFixture(t, "standalone_postgresqls")
	f.DB.Update(f.row, map[string]any{"name": "coolify-db"})
	f.path = "/api/v1/servers/" + f.DB.Find("servers", 0).UUID() + "/resources"
	for _, row := range f.call("GET", "", "", 200).([]any) {
		if row.(map[string]any)["uuid"] == f.row.UUID() {
			return
		}
	}
	t.Fatal("user database omitted")
}

func TestBackupReplicaScope(t *testing.T) {
	f := commonFixture(t, "standalone_postgresqls")
	d := f.DB
	d.Update(app.SettingsOf(d, d.Find("servers", 0)), card{"is_usable": true, "is_reachable": true})
	b := d.Create("scheduled_database_backups", card{"database_type": app.Class(f.row.T.Name), "database_id": f.row.ID(), "team_id": 0, "frequency": "daily", "save_s3": true})
	x := d.Create("scheduled_database_backup_executions", card{"scheduled_database_backup_id": b.ID(), "filename": f.BasePath + "/backups/api.dmp", "status": "success", "s3_uploaded": true})
	other := d.Create("teams", card{"name": "other"})
	for _, bucket := range []string{"first", "second", "foreign"} {
		team := int64(0)
		if bucket == "foreign" {
			team = other.ID()
		}
		s := d.Create("s3_storages", card{"team_id": team, "name": bucket, "key": "example", "secret": "test", "endpoint": "https://s3.amazonaws.com", "region": "us-east-1", "bucket": bucket})
		d.Create("scheduled_database_backup_s3_storage", card{"scheduled_database_backup_id": b.ID(), "s3_storage_id": s.ID()})
		if team == 0 {
			d.Create("database_backup_s3_replicas", card{"execution_id": x.ID(), "s3_storage_id": s.ID(), "s3_uploaded": true})
		}
	}
	deleted := map[string]bool{}
	f.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
		if req.Method != "DELETE" || !strings.HasSuffix(req.URL.Path, "/api.dmp") {
			t.Error(req.Method, req.URL.Path)
		}
		deleted[strings.Split(strings.TrimLeft(req.URL.Path, "/"), "/")[0]] = true
		return 204, ""
	})
	f.call("DELETE", "/backups/"+b.UUID()+"/executions/"+x.UUID()+"?delete_s3=true", "", 200)
	if d.Find(x.T.Name, x.ID()) != nil || len(deleted) != 2 || !deleted["first"] || !deleted["second"] || d.Exists("database_backup_s3_replicas", "execution_id=?", x.ID()) {
		t.Fatal("incorrect deletion", deleted)
	}
	out := f.call("POST", "/clone", `{"destination_uuid":"`+d.Find("standalone_dockers", 0).UUID()+`"}`, 201).(card)
	cloned := d.ByUUID(f.row.T.Name, out["uuid"])
	next := d.One(b.T.Name, "database_id=?", cloned.ID())
	if next == nil || d.Count("scheduled_database_backup_s3_storage", "scheduled_database_backup_id=? AND s3_storage_id IN (SELECT id FROM s3_storages WHERE team_id=0)", next.ID()) != 2 || d.Count("scheduled_database_backup_s3_storage", "scheduled_database_backup_id=?", next.ID()) != 2 {
		t.Fatal("incorrect cloned destinations")
	}
}
