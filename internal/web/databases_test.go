package web

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/remote"
	"jangada/internal/store"
)

func TestDatabasePages(t *testing.T) {
	x := start(t)
	p := x.resources()["database"]
	b := x.root()
	r := x.app.DB.One("standalone_postgresqls", "name='pg'")
	api := "/v1/databases/" + r.UUID()
	b.sees(p, "secret-word", "Internal URL")
	b.must("PATCH", api, body{"description": "updated"})
	for _, name := range []string{"../other.sql", "a\\b.sql", "a..b.sql", "a b.sql", "a*.sql", "a;id.sql", "a|id.sql", "a&b.sql", "a>b.sql", "$(id).sql", "`id`.sql", "a\x00.sql"} {
		data, _ := json.Marshal([]body{{"filename": name, "content": "SELECT 1;"}})
		b.refused(422, "Invalid script filename", "PATCH", "/ui/databases/"+r.UUID()+"/settings", body{"init_scripts": string(data)})
	}
	b.must("PATCH", "/ui/databases/"+r.UUID()+"/settings", body{"init_scripts": `[{"filename":"01_schema.sql","content":"SELECT 1;"},{"filename":"init-script.sh","content":"true"}]`})
	b.must("PATCH", "/ui/databases/"+r.UUID()+"/settings", body{"postgres_conf": "work_mem = '8MB'", "init_scripts": `[{"filename":"init.sql","content":"SELECT 1;"}]`, "enable_ssl": true})
	b.sees(p, "work_mem", "init.sql", "Regenerate SSL certificate")
	b.sees(p+"/healthcheck", "health_check_interval")
	b.must("PATCH", api, body{"health_check_interval": 12})
	b.sees(p+"/import", "Restore from S3", "Upload a backup")
	b.refused(422, "path", "POST", api+"/imports", body{"source": "server"})
	b.sees(p+"/backups", "New Backup")
	id := b.must("POST", api+"/backups", body{"frequency": "daily", "enabled": true})["uuid"].(string)
	b.sees(p+"/backups", "daily", "Backup Now")
	path := api + "/backups/" + id
	b.must("PATCH", path, body{"frequency": "hourly", "backup_now": true})
	b.sees(p+"/backups", "hourly")
	config := x.app.DB.ByUUID("scheduled_database_backups", id)
	e := x.app.DB.Create("scheduled_database_backup_executions", body{"scheduled_database_backup_id": config.ID(), "filename": x.app.BasePath + "/backups/sample.sql", "status": "success"})
	b.sees(p+"/backups", "sample.sql", "Download")
	x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result { return remote.Result{Stdout: "archive"} }}
	if b.must("GET", api+"/logs", nil)["logs"] != "archive" {
		t.Fatal("missing logs")
	}
	b.must("POST", api+"/stop", body{})
	if status, raw := b.open("/backups/database/" + r.UUID() + "/" + id + "/" + e.UUID()); status != 200 || raw != "archive" {
		t.Fatal(status)
	}
	b.refused(423, "password", "DELETE", path+"/executions/"+e.UUID(), nil)
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	b.must("DELETE", path, nil)
	v := x.app.DB.One("local_persistent_volumes", "resource_id=? AND resource_type LIKE '%StandalonePostgresql'", r.ID())
	path = api + "/storages/" + v.UUID() + "/backups"
	b.sees(p+"/volume-backups", v.Str("mount_path"))
	b.must("PUT", path, body{"frequency": "daily", "enabled": true})
	b.sees(p+"/volume-backups", "Backup Now")
	b.must("POST", path+"/run", body{})
}
func TestBackupStoragePages(t *testing.T) {
	x := start(t)
	b := x.root()
	b.sees("/storages", "New S3")
	b.refused(422, "must not contain", "POST", "/v1/s3-storages", body{"name": "bad", "type": "sftp", "endpoint": "sftp://user:secret@1.1.1.1", "key": "test", "secret": "example"})
	legacy := x.app.DB.Create("s3_storages", body{"team_id": 0, "name": "old", "endpoint": "https://user:hidden-credential@1.1.1.1", "key": "example", "secret": "test", "bucket": "archive", "region": "us-east-1"})
	for _, p := range []string{"/storages", "/storages/" + legacy.UUID()} {
		if status, html := b.open(p); status != 200 || strings.Contains(html, "hidden-credential") {
			t.Fatal("legacy credentials", status)
		}
	}
	b.must("PATCH", "/v1/s3-storages/"+legacy.UUID(), body{"name": "new"})
	for _, bucket := range []string{"", "no", "a..b", "127.0.0.1", "bad-.name"} {
		b.refused(422, "bucket", "PATCH", "/v1/s3-storages/"+legacy.UUID(), body{"bucket": bucket})
		b.refused(422, "bucket", "POST", "/v1/s3-storages", body{"name": "bad", "type": "s3", "endpoint": "https://1.1.1.1", "key": "key", "secret": "secret", "region": "test", "bucket": bucket})
	}
	x.app.HTTP = apptest.HTTP(func(r *http.Request) (int, string) { return 200, "<ListBucketResult/>" })
	id := store.String(b.must("POST", "/v1/s3-storages", body{"name": "Archive", "type": "s3", "endpoint": "https://s3.amazonaws.com", "bucket": "archive", "region": "us-east-1", "key": "example", "secret": "example"})["uuid"])
	p := "/storages/" + id
	path := "/v1/s3-storages/" + id
	b.sees(p, "Archive", "Validate")
	b.must("PATCH", path, body{"name": "Edited"})
	var target string
	x.app.HTTP = apptest.HTTP(func(r *http.Request) (int, string) { target = r.URL.String(); return 200, "<ListBucketResult/>" })
	b.must("POST", path+"/validate", body{"bucket": "unsaved", "key": "new-key", "secret": "new-secret"})
	if !strings.Contains(target, "unsaved") || x.app.DB.ByUUID("s3_storages", id).Str("bucket") != "archive" {
		t.Fatal("unsaved test", target)
	}
	b.must("POST", path+"/validate", body{})
	b.sees(p, "Edited", "Usable")
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	b.must("DELETE", path, nil)
	if status, _ := b.open(p); status != 404 {
		t.Fatal(status)
	}
}

func TestInstanceBackupPage(t *testing.T) {
	x := start(t)
	b := x.root()
	b.sees("/settings/backup", "Restore the instance")
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	b.must("PATCH", "/ui/settings/backup", body{"frequency": "hourly", "enabled": true})
	b.sees("/settings/backup", "hourly")
	b.must("POST", "/ui/settings/backup", body{})
	x.app.Jobs.Drain()
	b.sees("/settings/backup", ".tar.gz", "success")
}

func TestServiceBackupPage(t *testing.T) {
	x := start(t)
	p := x.resources()["service"]
	b := x.root()
	db := x.app.DB
	s := db.One("services", "name='blog'")
	r := db.Create("service_databases", body{"name": "data", "service_id": s.ID(), "image": "postgres:16"})
	p += "/database-backups"
	b.sees(p, "data", "New Backup", "Restore from S3")
	path := "/ui/services/" + s.UUID() + "/databases/" + r.UUID() + "/backups"
	id := b.must("POST", path, body{"frequency": "daily"})["uuid"].(string)
	b.must("PATCH", path+"/"+id, body{"frequency": "hourly", "backup_now": true})
	b.sees(p, "hourly", "Backup Now")
}

func TestEnginePages(t *testing.T) {
	x := start(t)
	x.resources()
	b := x.root()
	db := x.app.DB
	project := db.One("projects", "name='sea'")
	env := db.One("environments", "project_id=?", project.ID())
	for _, kind := range []string{"postgresql", "mysql", "mariadb", "mongodb", "clickhouse", "redis", "keydb", "dragonfly", "sqlite"} {
		id := b.must("POST", "/v1/databases/"+kind, body{"project_uuid": project.UUID(), "environment_name": env.Str("name"), "server_uuid": db.Find("servers", 0).UUID(), "name": "sample-" + kind})["uuid"].(string)
		p := environmentURL(project, env) + "/database/" + id
		b.sees(p, "sample-"+kind, "Image")
		b.must("PATCH", "/v1/databases/"+id, body{"description": "Changed"})
		b.sees(p, "Changed")
		if kind == "sqlite" {
			a := db.One("applications", "name='web'")
			path := "/ui/databases/" + id + "/connections"
			b.sees(p+"/connections", "Connect Application")
			b.refused(422, "volume", "POST", path, body{"application_uuid": a.UUID(), "mount_path": "/data", "volume_name": "other"})
			b.must("POST", path, body{"application_uuid": a.UUID(), "mount_path": "/data"})
			b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
			b.refused(422, "mounted by web", "DELETE", "/v1/databases/"+id, nil)
			b.sees(p+"/connections", "Unlink")
			b.must("DELETE", path+"/"+a.UUID(), nil)
			db.Update(a, body{"build_pack": "dockercompose"})
			in := body{"application_uuid": a.UUID(), "mount_path": "/data"}
			snippet := b.must("POST", path, in)["show"].(body)["value"].(string)
			if !strings.Contains(snippet, "external: true") || !strings.Contains(snippet, "sqlite-data-"+id+":/data") {
				t.Fatal(snippet)
			}
			if db.Exists("local_persistent_volumes", "standalone_sqlite_id IS NOT NULL") {
				t.Fatal("compose mount persisted")
			}
			for _, name := range []string{"sqlite-data-" + id, "data"} {
				raw := "services:\n  web:\n    image: nginx\n    volumes: [" + name + ":/data]\nvolumes:\n  " + name + ":\n    external: true\n    name: sqlite-data-" + id
				db.Update(a, body{"docker_compose_raw": raw})
				b.sees(p+"/connections", "Edit the Compose file to unlink.")
				b.refused(422, "already declared", "POST", path, in)
				b.refused(422, "mounted by web", "DELETE", "/v1/databases/"+id, nil)
			}
			member := x.user("database-member@example.org")
			m := x.login(member.Str("email"), rootPassword)
			if code, _ := m.open(p + "/connections"); code != 404 {
				t.Fatal(code)
			}
			db.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", member.ID())
			m.must("POST", "/ui/team/switch", body{"team": 0})
			m.refused(403, "", "POST", path, in)
		}
	}
}

func TestVolumeBackupPages(t *testing.T) {
	x := start(t)
	pages := x.resources()
	b := x.root()
	db := x.app.DB
	for _, kind := range []string{"application", "service"} {
		owner := db.One(kind+"s", "1=1")
		v := db.Create("local_persistent_volumes", body{"name": "example", "mount_path": "/example", "resource_id": owner.ID(), "resource_type": app.Class(owner.T.Name)})
		p := pages[kind] + "/volume-backups"
		b.sees(p, "/example", "Retention locally")
		path := "/v1/" + kind + "s/" + owner.UUID() + "/storages/" + v.UUID() + "/backups"
		b.must("PUT", path, body{"frequency": "weekly", "enabled": true})
		b.sees(p, "weekly", "Backup Now")
		b.must("POST", path+"/run", body{})
		b.must("GET", path+"/executions", nil)
		b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
		b.must("DELETE", path, nil)
	}
}

func TestDatabaseProxyOwner(t *testing.T) {
	x := start(t)
	x.resources()
	r := x.app.DB.One("standalone_postgresqls", "name='pg'")
	x.app.DB.Update(r, body{"is_public": true, "public_port": 5433})
	host := app.ServerOf(x.app.DB, r)
	version := "3"
	x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result { return remote.Result{Stdout: version} }}
	owner := func() *store.Row { return x.web.ownerOf(t.Context(), host, r.UUID()+"-proxy") }
	if o := owner(); o == nil || o.UUID() != r.UUID() {
		t.Fatal("missing proxy owner")
	}
	version = "<no value>"
	if owner() != nil {
		t.Fatal("trusted an unlabeled container")
	}
}

func TestGeneralPersistence(t *testing.T) {
	x := start(t)
	paths := x.resources()
	d := x.app.DB
	b := x.root()
	for kind, table := range map[string]string{"database": "standalone_postgresqls", "application": "applications"} {
		r := d.One(table, "1")
		opts := "--hostname=persist-" + kind + " --read-only"
		b.must("PATCH", "/v1/"+kind+"s/"+r.UUID(), body{"name": "saved-" + kind, "description": "Updated description", "custom_docker_run_options": opts})
		b.sees(paths[kind], "saved-"+kind, "Updated description", opts)
	}
	r := d.One("standalone_postgresqls", "1")
	for engine, key := range map[string]string{"keydb": "keydb_password", "dragonfly": "dragonfly_password", "clickhouse": "clickhouse_admin_password"} {
		table := strings.Replace("standalone_"+engine+"s", "dragonflys", "dragonflies", 1)
		db := d.Create(table, body{"name": engine, "environment_id": r.Int("environment_id"), "destination_id": 0, "destination_type": app.Class("standalone_dockers"), key: "test-value"})
		path := "/v1/databases/" + db.UUID()
		b.must("PATCH", path, body{key: "initial-value"})
		d.Update(db, body{"started_at": store.Now()})
		b.must("PATCH", path, body{key: "unwanted-value", "description": "Updated"})
		if saved := d.Find(table, db.ID()); saved.Str(key) != "initial-value" || saved.Str("description") != "Updated" {
			t.Error(table)
		}
	}
}

func TestActivityMonitor(t *testing.T) {
	x := start(t)
	path := x.resources()["database"]
	b := x.root()
	d := x.app.DB
	r := d.One("standalone_postgresqls", "1")
	p := body{"operation": "database-start", "type_uuid": r.UUID(), "status": "queued", "team_id": 0}
	a := d.Create("activity_log", body{"description": "[]", "subject_type": app.Class(r.T.Name), "subject_id": r.ID(), "properties": p, "event": "inline"})
	b.sees(path, "Waiting for output.", `data-poll="2"`)
	p["status"] = "in_progress"
	d.Update(a, body{"properties": p, "description": `[{"output":"activity-marker"},{"output":"<script>alert(1)</script>"}]`})
	b.sees(path, "activity-marker", "&lt;script&gt;")
	p["status"], p["exitCode"] = "finished", 0
	d.Update(a, body{"properties": p})
	if _, html := b.open(path); strings.Contains(html, `data-poll="2"`) || !strings.Contains(html, "activity-marker") {
		t.Error("polling after completion")
	}
	for _, team := range []any{nil, 1, "invalid"} {
		p["team_id"] = team
		d.Update(a, body{"properties": p})
		if _, html := b.open(path); strings.Contains(html, "activity-marker") {
			t.Error("orphan activity shown", team)
		}
	}
}

func TestBackupDestinations(t *testing.T) {
	x := start(t)
	d := x.app.DB
	b := x.root()
	makeStorage := func(team int64, name string) *store.Row {
		return d.Create("s3_storages", body{"name": name, "team_id": team, "endpoint": "https://s3.amazonaws.com", "key": "test", "secret": "sample", "bucket": "backup", "is_usable": true})
	}
	one, two := makeStorage(0, "First target"), makeStorage(0, "Second target")
	foreign := makeStorage(d.Create("teams", body{"name": "Other"}).ID(), "Other target")
	b.sees("/settings/backup", "First target", "Second target")
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	const action = "/ui/settings/backup"
	b.must("PATCH", action, body{"frequency": "daily", "s3_storage_uuids": []string{one.UUID(), foreign.UUID(), two.UUID(), two.UUID()}})
	schedule := d.One("scheduled_database_backups", "database_type='instance'")
	if !schedule.Bool("save_s3") || d.Count("scheduled_database_backup_s3_storage", "scheduled_database_backup_id=?", schedule.ID()) != 2 || d.Exists("scheduled_database_backup_s3_storage", "s3_storage_id=?", foreign.ID()) {
		t.Fatal("wrong destinations")
	}
	b.sees("/storages/"+two.UUID(), "/settings/backup", "Instance Backup")
	file := filepath.Join(x.app.DataDir, "backups", "jangada-20260301T000000Z-abc12345.tar.gz")
	if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("archive"), 0600); err != nil {
		t.Fatal(err)
	}
	e := d.Create("scheduled_database_backup_executions", body{"scheduled_database_backup_id": schedule.ID(), "status": "success", "filename": file, "size": 7})
	path := "/settings/backup/" + e.UUID()
	b.sees("/settings/backup", path)
	b.sees(path, "archive")
	u := x.user("member@example.test")
	membership := d.Create("team_user", body{"team_id": 0, "user_id": u.ID(), "role": "member"})
	member := x.login(u.Str("email"), rootPassword)
	member.must("POST", "/ui/team/switch", body{"team": 0})
	if status, _ := member.open(path); status != 403 {
		t.Fatal(status)
	}
	member.refused(403, "admins", "PATCH", action, body{"frequency": "daily", "s3_storage_uuids": []string{one.UUID()}})
	d.Update(membership, body{"role": "admin"})
	member.sees(path, "archive")
	d.Update(e, body{"filename": filepath.Join(x.app.DataDir, "jangada.db")})
	if status, _ := b.open(path); status != 404 {
		t.Fatal(status)
	}
	b.refused(422, "HTTPS", "PATCH", action, body{"frequency": "daily", "s3_storage_uuids": []string{foreign.UUID()}})
	b.must("PATCH", action, body{"frequency": "daily", "s3_storage_uuids": []string{}})
	if d.Find(schedule.T.Name, schedule.ID()).Bool("save_s3") || d.Count("scheduled_database_backup_s3_storage", "scheduled_database_backup_id=?", schedule.ID()) != 0 {
		t.Fatal("destinations retained")
	}
}

func TestStorageSchedules(t *testing.T) {
	x := start(t)
	x.resources()
	d, b := x.app.DB, x.root()
	team := d.Create("teams", body{"name": "other"})
	makeStorage := func(name string, team int64) *store.Row {
		return d.Create("s3_storages", body{"team_id": team, "name": name, "endpoint": "https://s3.amazonaws.com", "key": "test", "secret": "test", "bucket": "backup", "is_usable": true})
	}
	first, second, outside := makeStorage("First", 0), makeStorage("Second", 0), makeStorage("Foreign", team.ID())
	r := d.One("standalone_postgresqls", "1")
	vol := d.Create("local_persistent_volumes", body{"resource_type": app.Class(r.T.Name), "resource_id": r.ID(), "name": "data", "mount_path": "/data"})
	for _, kind := range []string{"database", "volume"} {
		table := "scheduled_" + kind + "_backups"
		values := body{"team_id": 0, "frequency": "daily", "s3_storage_id": first.ID(), "save_s3": true, "disable_local_backup": true}
		if kind == "database" {
			values["database_type"], values["database_id"] = app.Class(r.T.Name), r.ID()
		} else {
			values["backupable_type"], values["backupable_id"] = app.Class(vol.T.Name), vol.ID()
		}
		schedule := d.Create(table, values)
		path := "/storages/" + first.UUID()
		b.sees(path, "Move to Second", schedule.UUID())
		if kind == "volume" {
			b.sees(path, "Volume data")
		}
		action := "/ui" + path + "/backups"
		changes := body{"kind": kind, "schedule": schedule.UUID(), "destination": outside.UUID()}
		b.refused(404, "Storage", "PATCH", action, changes)
		d.Update(schedule, body{"team_id": team.ID()})
		for _, to := range []string{"remove", second.UUID()} {
			changes["destination"] = to
			b.refused(404, "Backup", "PATCH", action, changes)
		}
		if d.Find(table, schedule.ID()).Int("s3_storage_id") != first.ID() {
			t.Fatal("changed another team's backup")
		}
		d.Update(schedule, body{"team_id": 0})
		b.must("PATCH", action, changes)
		changes["destination"] = "remove"
		b.refused(404, "Backup", "PATCH", action, changes)
		b.must("PATCH", "/ui/storages/"+second.UUID()+"/backups", changes)
		got := d.Find(table, schedule.ID())
		if !got.Null("s3_storage_id") || got.Bool("save_s3") || got.Bool("disable_local_backup") {
			t.Fatal("last storage removed without local fallback")
		}
	}
}

func TestBackupSize(t *testing.T) {
	for n, want := range map[int64]string{0: "0 B", 512: "512 B", 1024: "1 KB", 1536: "1.5 KB", 2 << 10: "2 KB", 1 << 20: "1 MB", 1572864: "1.5 MB", 5 << 20: "5 MB", 1 << 30: "1 GB", 10 << 30: "10 GB", 1 << 40: "1 TB"} {
		if got := backupSize(n); got != want {
			t.Error(n, got)
		}
	}
}
