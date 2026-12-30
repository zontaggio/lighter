package web

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/database"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/store"
)

func TestDatabasePages(t *testing.T) {
	x := start(t)
	p := x.resources()["database"]
	b := x.root()
	r := x.app.DB.One("standalone_postgresqls", "name='pg'")
	api := "/v1/databases/" + r.UUID()
	b.sees(p, "secret-word", "Internal URL", "General", "Environment Variables", "Persistent Storage", "Danger zone", "postgres_user", "postgres_db")
	b.sees(p+"/environment-variables", "Environment Variables")
	b.sees(p+"/danger", "Delete database", "Permanently delete all volumes")
	b.sees(strings.Split(p, "/database/")[0], "pg", r.UUID())
	host := app.ServerOf(x.app.DB, r)
	old := host.Str("ip")
	x.app.DB.Update(r, body{"is_public": true, "public_port": 15432})
	for ip, want := range map[string]string{"203.0.113.10": "203.0.113.10", "2a01:4f8::1": "[2a01:4f8::1]", "[2a01:4f8::1]": "[2a01:4f8::1]"} {
		x.app.DB.Update(host, body{"ip": ip})
		b.sees(p, want+":15432")
	}
	x.app.DB.Update(host, body{"ip": old})
	x.app.DB.Update(r, body{"is_public": false, "public_port": nil})
	b.must("PATCH", api, body{"description": "updated"})
	for _, name := range []string{"../other.sql", "a\\b.sql", "a..b.sql", "a b.sql", "a*.sql", "a;id.sql", "a|id.sql", "a&b.sql", "a>b.sql", "$(id).sql", "`id`.sql", "a\x00.sql"} {
		data, _ := json.Marshal([]body{{"filename": name, "content": "SELECT 1;"}})
		b.refused(422, "Invalid script filename", "PATCH", "/ui/databases/"+r.UUID()+"/settings", body{"init_scripts": string(data)})
	}
	x.app.DB.Update(r, body{"status": "exited:unhealthy"})
	b.must("PATCH", "/ui/databases/"+r.UUID()+"/settings", body{"init_scripts": `[{"filename":"01_schema.sql","content":"SELECT 1;"},{"filename":"init-script.sh","content":"true"}]`})
	b.must("PATCH", "/ui/databases/"+r.UUID()+"/settings", body{"postgres_conf": "work_mem = '8MB'", "init_scripts": `[{"filename":"init.sql","content":"SELECT 1;"}]`, "enable_ssl": true})
	b.must("PATCH", "/ui/databases/"+r.UUID()+"/settings", body{"postgres_conf": "work_mem = '8MB'", "enable_ssl": true})
	settings := "/ui/databases/" + r.UUID() + "/settings"
	for _, mode := range []string{"verify-ca", "verify-full", "require"} {
		b.must("PATCH", settings, body{"ssl_mode": mode})
		b.sees(p, `data-value="`+mode+`" aria-selected="true"`)
	}
	b.must("PATCH", settings, body{"enable_ssl": false})
	if saved := x.app.DB.Find(r.T.Name, r.ID()); saved.Bool("enable_ssl") || saved.Str("ssl_mode") != "require" {
		t.Fatal("disabled SSL should remember the mode")
	}
	b.must("PATCH", settings, body{"enable_ssl": true})
	scripts := "/ui/databases/" + r.UUID() + "/scripts"
	b.must("POST", scripts, body{"original": "init.sql", "remove": true})
	b.must("POST", scripts, body{"filename": "init.sql", "content": "SELECT 1;"})
	b.refused(422, "filename", "POST", scripts, body{"filename": "init.sql", "content": "SELECT 2;"})
	b.must("POST", scripts, body{"original": "init.sql", "filename": "init.sql", "content": "SELECT 3;"})
	b.sees(p, "SELECT 3;")
	b.sees(p, "work_mem", "init.sql", "Regenerate SSL certificate")
	b.must("POST", scripts, body{"remove": true, "original": "init.sql"})
	b.sees(p+"/healthcheck", "health_check_interval")
	b.must("PATCH", api, body{"health_check_interval": 12})
	b.sees(p+"/import", "Restore from S3", "Upload a backup")
	b.refused(422, "path", "POST", api+"/imports", body{"source": "server"})
	b.sees(p+"/backups", "New Backup")
	id := b.must("POST", api+"/backups", body{"frequency": "daily", "enabled": true})["uuid"].(string)
	x.app.DB.Update(r, body{"status": "running:healthy"})
	b.sees(p, `name="ssl_mode" value="require" disabled`, "Encryption settings can only be changed", `data-status-for="`+r.UUID()+`"`)
	b.refused(422, "stopped", "PATCH", settings, body{"enable_ssl": false})
	b.sees(p+"/backups", "daily", "Backup Now")
	path := api + "/backups/" + id
	b.must("PATCH", path, body{"frequency": "hourly", "backup_now": true})
	b.sees(p+"/backups", "hourly")
	config := x.app.DB.ByUUID("scheduled_database_backups", id)
	bad := x.app.DB.Create(config.T.Name, body{"database_type": app.Class(r.T.Name), "database_id": r.ID(), "team_id": 0, "frequency": "weekly", "save_s3": true})
	if _, page := b.open(p + "/backups"); strings.Count(page, "Unavailable") != 1 || !strings.Contains(page, "Local only") {
		t.Fatal("incorrect storage status")
	}
	x.app.DB.Delete(bad)
	e := x.app.DB.Create("scheduled_database_backup_executions", body{"scheduled_database_backup_id": config.ID(), "filename": x.app.BasePath + "/backups/sample.sql", "status": "success"})
	b.sees(p+"/backups", "sample.sql", "Download")
	x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "stat -c") {
			return remote.Result{Stdout: "7"}
		}
		return remote.Result{Stdout: "archive"}
	}}
	if b.must("GET", api+"/logs", nil)["logs"] != "archive" {
		t.Fatal("missing logs")
	}
	b.must("POST", api+"/stop", body{})
	if status, raw := b.open("/backups/database/" + r.UUID() + "/" + id + "/" + e.UUID()); status != 200 || raw != "archive" {
		t.Fatal(status)
	}
	runner := x.app.Remote.(*apptest.Remote)
	runner.Calls()
	b.refused(422, "incorrect", "POST", "/ui/confirm-password", body{"password": "wrong"})
	b.refused(423, "password", "DELETE", path+"/executions/"+e.UUID(), nil)
	if x.app.DB.Find(e.T.Name, e.ID()) == nil || len(runner.Calls()) != 0 {
		t.Fatal("unauthorized deletion")
	}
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
	if !x.app.DB.Exists("audit_events", "event='ui.database.backup_schedule_created' AND team_id=0") {
		t.Fatal("missing instance schedule audit")
	}
	if v := b.must("POST", "/ui/settings/backup", body{}); v["toast"] != "Backup queued. It will be available in a few minutes." || v["redirect"] != nil {
		t.Fatal(v)
	}
	x.app.Jobs.Drain()
	b.sees("/settings/backup", ".tar.gz", "success")
}

func TestServiceBackupPage(t *testing.T) {
	x := start(t)
	p := x.resources()["service"]
	b := x.root()
	db := x.app.DB
	s := db.One("services", "name='blog'")
	r := db.Create("service_databases", body{"name": "data", "service_id": s.ID(), "image": "postgres:16", "status": "running:healthy"})
	p += "/database-backups"
	b.sees(p, "data", "New Backup", "Restore from S3")
	path := "/ui/services/" + s.UUID() + "/databases/" + r.UUID() + "/backups"
	id := b.must("POST", path, body{"frequency": "daily"})["uuid"].(string)
	b.must("PATCH", path+"/"+id, body{"frequency": "hourly", "backup_now": true})
	b.sees(p, "hourly", "Backup Now")
	for _, image := range []string{"mariadb:11", "mysql:8", "postgres:16-alpine", "mongo:7"} {
		db.Update(r, body{"image": image})
		if status, html := b.open(p); status != 200 || strings.Contains(html, "Databases to back up") != (image != "mongo:7") {
			t.Fatal(image)
		}
		if image != "mongo:7" {
			b.must("PATCH", path+"/"+id, body{"databases_to_backup": "shop"})
			if db.ByUUID("scheduled_database_backups", id).Str("databases_to_backup") != "shop" {
				t.Fatal(image)
			}
		}
	}
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	b.must("DELETE", path+"/"+id, body{})
	b.sees(p, "New Backup")
	if db.ByUUID("scheduled_database_backups", id) != nil {
		t.Fatal("schedule still present")
	}
}

func TestClickhouseDataVolume(t *testing.T) {
	x := start(t)
	x.resources()
	b, db := x.root(), x.app.DB
	project := db.One("projects", "name='sea'")
	env := db.One("environments", "project_id=?", project.ID())
	id := b.must("POST", "/v1/databases/clickhouse", body{"project_uuid": project.UUID(), "environment_name": env.Str("name"), "server_uuid": db.Find("servers", 0).UUID(), "name": "events"})["uuid"].(string)
	page := environmentURL(project, env) + "/database/" + id
	x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "range .Mounts") {
			return remote.Result{Stdout: "volume 3f1c0ffee"}
		}
		return remote.Result{Stdout: "OK"}
	}}
	const blocked = "unnamed Docker volume 3f1c0ffee"
	b.sees(page, blocked, "Keep current data")
	for _, action := range []string{"start", "restart"} {
		b.refused(422, blocked, "POST", "/v1/databases/"+id+"/"+action, nil)
	}
	if got := b.must("POST", "/v1/deploy", body{"uuid": id}); !strings.Contains(text(got["deployments"].([]any)[0].(map[string]any)["message"]), blocked) {
		t.Error(got)
	}
	if db.Value("SELECT 1 FROM jobs WHERE kind LIKE 'database_%start'") != nil {
		t.Error("a start is queued")
	}
	member := x.member("volumes@example.org", nil)
	member.sees(page, blocked)
	if _, html := member.open(page); strings.Contains(html, "Keep current data") {
		t.Error("a member sees the action")
	}
	member.refused(403, "", "POST", "/ui/databases/"+id+"/operation/keep-data", nil)
	b.must("POST", "/ui/databases/"+id+"/operation/keep-data", nil)
	if _, html := b.open(page); strings.Contains(html, blocked) {
		t.Error("still blocked")
	}
	b.must("POST", "/v1/databases/"+id+"/start", nil)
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
		if table := map[string]string{"mysql": "standalone_mysqls", "redis": "standalone_redis"}[kind]; table != "" {
			db.Update(db.ByUUID(table, id), body{"status": "running:healthy"})
			b.sees(p, `name="enable_ssl" disabled`, "Encryption settings can only be changed")
			db.Update(db.ByUUID(table, id), body{"status": "exited:unhealthy"})
			if _, html := b.open(p); strings.Contains(html, `name="enable_ssl" disabled`) {
				t.Fatal(kind, "SSL control stale")
			}
		}
		b.must("PATCH", "/v1/databases/"+id, body{"description": "Changed"})
		b.sees(p, "Changed")
		backupPath := "/v1/databases/" + id + "/backups"
		switch kind {
		case "redis", "keydb", "dragonfly":
			b.refused(422, "not supported", "POST", backupPath, body{"frequency": "daily"})
		case "sqlite", "clickhouse", "postgresql", "mysql", "mariadb":
			cfg := map[string]string{"postgresql": "postgres_db", "mysql": "mysql_database", "mariadb": "mariadb_database", "clickhouse": "clickhouse_db"}[kind]
			row := db.ByUUID("standalone_"+kind+"s", id)

			if cfg != "" {
				db.Update(row, body{cfg: "analytics"})
			}
			result := b.must("POST", backupPath, body{"frequency": "daily"})
			schedule := db.ByUUID("scheduled_database_backups", text(result["uuid"]))
			if schedule.Bool("save_s3") || !schedule.Null("s3_storage_id") || schedule.Int("team_id") != project.Int("team_id") || schedule.Int("database_id") != row.ID() || cfg != "" && schedule.Str("databases_to_backup") != "analytics" || cfg == "" && !schedule.Null("databases_to_backup") {
				t.Error(kind, "backup defaults")
			}
		}
		if option := map[string]string{"postgresql": "keep_owners", "mysql": "restore_mysql_users", "mariadb": "restore_mysql_users", "sqlite": "sqlite_database"}[kind]; option != "" {
			table := map[string]string{"postgresql": "standalone_postgresqls", "mysql": "standalone_mysqls", "mariadb": "standalone_mariadbs", "sqlite": "standalone_sqlites"}[kind]
			row := db.ByUUID(table, id)
			db.Update(row, body{"status": "running:healthy"})
			b.sees(p+"/import", option)
			if _, html := b.open(p + "/import"); strings.Contains(html, "restore_mysql_users") != (kind == "mysql" || kind == "mariadb") || strings.Contains(html, "dump_all") != (kind != "sqlite") {
				t.Error(kind, "incorrect import controls")
			}
			x.app.Remote = &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Stdout: "128"} }}
			path := "/v1/databases/" + id + "/imports"
			in := body{"source": "server", "path": "/tmp/backup.gz", option: "yes"}
			b.refused(422, "", "POST", path, in)
			b.sees(p+"/import", "Upload a backup", "Restore from S3")
			var want any = int64(1)
			in[option] = true
			if kind == "sqlite" {
				for _, target := range []string{"../app.db", "/etc/passwd", "not-configured.db"} {
					in[option] = target
					b.refused(422, "not one of the files", "POST", path, in)
				}
				want = strings.Split(row.Str("sqlite_databases"), ",")[0]
				in[option] = want
			} else if kind != "postgresql" {
				in["dump_all"] = true
			}
			b.must("POST", path, in)
			b.sees(p+"/import", "Import · queued", `data-poll="2"`)
			if _, html := b.open(p + "/import"); strings.Contains(html, "Upload a backup") {
				t.Error("second import offered")
			}
			if got := db.Value("SELECT json_extract(args,'$." + option + "') FROM jobs WHERE kind='database_import' ORDER BY id DESC LIMIT 1"); got != want {
				t.Errorf("%s queued %v, want %v", kind, got, want)
			}
		}
		if kind == "sqlite" {
			for names, saved := range map[string]string{"app.db, cache.db": "app.db,cache.db", "jobs.sqlite": "jobs.sqlite"} {
				b.must("PATCH", "/v1/databases/"+id, body{"sqlite_databases": names})
				if got := db.ByUUID("standalone_sqlites", id).Str("sqlite_databases"); got != saved {
					t.Error(got, saved)
				}
			}
			for _, names := range []string{"app.db cache.db", "../escape.db", ".app.db", "app.db;id", "app.db,"} {
				b.refused(422, "sqlite_databases", "PATCH", "/v1/databases/"+id, body{"sqlite_databases": names})
			}
			b.refused(422, "is_public", "PATCH", "/v1/databases/"+id, body{"is_public": true, "public_port": 5432})
			a := db.One("applications", "name='web'")
			path := "/ui/databases/" + id + "/connections"
			b.sees(p+"/connections", "Connect Application")
			b.refused(422, "volume", "POST", path, body{"application_uuid": a.UUID(), "mount_path": "/data", "volume_name": "other"})
			result := b.must("POST", path, body{"application_uuid": a.UUID(), "mount_path": "/data"})
			if result["redirect"] != resourceURL(project, env, a)+"/persistent-storage" {
				t.Fatal(result)
			}
			b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
			b.refused(422, "mounted by web", "DELETE", "/v1/databases/"+id, nil)
			b.sees(p+"/connections", "Unlink")
			volume := db.One("local_persistent_volumes", "standalone_sqlite_id=?", db.ByUUID("standalone_sqlites", id).ID())
			b.must("DELETE", path+"/"+a.UUID(), nil)
			for _, action := range []string{"created", "deleted"} {
				event := db.One("audit_events", "event=? AND resource_uuid=?", "ui.application.storage_"+action, a.UUID())
				if event == nil || event.Map("metadata")["standalone_sqlite_uuid"] != id || store.ToInt(event.Map("metadata")["storage_id"]) != volume.ID() || action == "created" && event.Map("metadata")["mount_path"] != "/data" {
					t.Fatal("missing SQLite volume audit", action)
				}
			}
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
		b.sees(p, "/example", "Retention on this server", "Retention on S3")
		target := owner
		if kind == "service" {
			target = db.Create("service_applications", body{"name": "app", "image": "nginx", "service_id": owner.ID()})
		}
		for _, name := range []string{"bravo", "alpha", "charlie"} {
			vol := db.Create("local_persistent_volumes", body{"name": name + "-data", "mount_path": "/data/" + name, "resource_id": target.ID(), "resource_type": app.Class(target.T.Name)})
			db.Create("scheduled_volume_backups", body{"backupable_id": vol.ID(), "backupable_type": app.Class(vol.T.Name), "frequency": "daily", "team_id": 0})
		}
		for _, desc := range []bool{false, true} {
			url := p
			if desc {
				url += "?target=desc"
			}
			_, html := b.open(url)
			a, b, c := strings.Index(html, "alpha-data"), strings.Index(html, "bravo-data"), strings.Index(html, "charlie-data")
			if a < 0 || b < 0 || c < 0 || desc && (a < b || b < c) || !desc && (a > b || b > c) {
				t.Error(url, "target sorting")
			}
		}
		path := "/v1/" + kind + "s/" + owner.UUID() + "/storages/" + v.UUID() + "/backups"
		b.must("PUT", path, body{"frequency": "weekly", "enabled": true})
		b.sees(p, "weekly", "Backup Now")
		schedule := db.One("scheduled_volume_backups", "backupable_id=? AND frequency='weekly'", v.ID())
		e := db.Create("scheduled_volume_backup_executions", body{"scheduled_volume_backup_id": schedule.ID(), "status": "failed", "s3_cleanup_pending": true, "recovery_error": "s3_auth", "recovery_needs_attention": true})
		b.sees(p, "Needs attention (S3 credentials)", "Retry recovery")
		retry := "/ui/backups/volume/" + schedule.UUID() + "/" + e.UUID() + "/recover"
		other := x.login(x.user(kind+"@example.org").Str("email"), rootPassword)
		other.refused(404, "Schedule not found", "POST", retry, body{})
		b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
		b.must("POST", retry, body{})
		if db.Value("SELECT id FROM jobs WHERE kind='volume_backup_recovery' AND json_extract(args,'$.id')=?", e.ID()) == nil {
			t.Fatal("missing retry")
		}
		db.Delete(e)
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

func TestBackupHistory(t *testing.T) {
	x := start(t)
	pages := x.resources()
	d := x.app.DB
	owner := x.root()
	u := x.user("backup-reader@example.test")
	d.Exec("INSERT INTO team_user (team_id,user_id,role) VALUES (0,?,'member')", u.ID())
	reader := x.login(u.Str("email"), rootPassword)
	reader.must("POST", "/ui/team/switch", body{"team": 0})
	dest := d.Create("s3_storages", body{"team_id": 0, "name": "Offsite", "key": "example-key", "secret": "example-secret", "bucket": "archives", "endpoint": "https://example.test", "is_usable": true})
	pg := d.One("standalone_postgresqls", "name='pg'")
	s := d.One("services", "name='blog'")
	child := d.Create("service_databases", body{"name": "child", "service_id": s.ID(), "image": "postgres:16", "status": "running:healthy"})
	a := d.One("applications", "name='web'")
	d.Update(app.SettingsOf(d, d.Find("servers", 0)), body{"server_timezone": "America/Sao_Paulo"})
	for _, tc := range []struct {
		r      *store.Row
		kind   string
		volume bool
	}{{pg, "database", false}, {child, "service", false}, {child, "service", true}, {a, "application", true}} {
		r := tc.r
		typ := "database"
		page := pages[tc.kind] + "/backups"
		data := body{"team_id": 0, "frequency": "daily", "save_s3": true, "s3_storage_id": dest.ID()}
		if tc.volume {
			typ = "volume"
			page = pages[tc.kind] + "/volume-backups"
			v := d.Create("local_persistent_volumes", body{"name": "archive-data", "mount_path": "/archive", "resource_type": app.Class(r.T.Name), "resource_id": r.ID()})
			data["backupable_type"], data["backupable_id"] = app.Class(v.T.Name), v.ID()
		} else {
			if tc.kind == "service" {
				page = pages[tc.kind] + "/database-backups"
			}
			data["database_type"], data["database_id"] = app.Class(r.T.Name), r.ID()
		}
		key := "scheduled_" + typ + "_backup"
		b := d.Create(key+"s", data)
		execution := func(message string) *store.Row {
			return d.Create(key+"_executions", body{key + "_id": b.ID(), "status": "failed", "message": message, "finished_at": time.Date(2026, 1, 2, 12, 30, 0, 0, time.UTC)})
		}
		if r == pg {
			execution("oldest entry")
			for range 24 {
				execution("previous")
			}
		}
		msg := "dump stopped example-secret"
		if r == pg {
			msg += " " + pg.Str("postgres_password")
		}
		e := execution(msg)
		copyTo := d.Create("s3_storages", body{"team_id": 0, "name": "Mirror", "key": "example-key", "secret": "example-secret", "bucket": "mirror", "endpoint": "https://example.test", "is_usable": true})
		d.Create(typ+"_backup_s3_replicas", body{"execution_id": e.ID(), "s3_storage_id": copyTo.ID(), "s3_uploaded": true})
		d.Create(typ+"_backup_s3_replicas", body{"execution_id": e.ID(), "s3_storage_id": dest.ID(), "s3_uploaded": false, "message": "upload denied example-key"})
		owner.sees(page, e.Time("created_at").In(time.FixedZone("BRT", -3*3600)).Format("2006-01-02 15:04:05"), "dump stopped", "upload denied", "Mirror · Uploaded", "Offsite · Failed", "09:30:00")
		for _, who := range []*browser{reader, owner} {
			status, html := who.open(page)
			if status != 200 || strings.Contains(html, "secret-word") || strings.Contains(html, "example-secret") || strings.Contains(html, "example-key") || strings.Contains(html, "oldest entry") || who == reader && (strings.Contains(html, "dump stopped") || strings.Contains(html, "upload denied")) {
				t.Fatal(typ, tc.kind, status)
			}
		}
		if r == pg {
			other := d.Create(key+"s", body{"team_id": 0, "frequency": "weekly", "database_type": app.Class(r.T.Name), "database_id": r.ID()})
			d.Create(key+"_executions", body{key + "_id": other.ID(), "status": "success", "message": "other schedule output"})
			owner.sees(page, "Older", "Executions: 26 · Latest: failed", "Executions: 1 · Latest: success")
			owner.sees(page+"?schedule="+b.UUID()+"&page=2", "oldest entry", "Newer")
			if _, html := owner.open(page + "?schedule=" + b.UUID()); !strings.Contains(html, "dump stopped") || strings.Contains(html, "other schedule output") {
				t.Fatal("wrong execution scope")
			}
		}
		if tc.volume {
			continue
		}
		path := "/v1/databases/" + r.UUID() + "/backups/" + b.UUID()
		if tc.kind == "service" {
			path = "/ui/services/" + s.UUID() + "/databases/" + r.UUID() + "/backups/" + b.UUID()
		}
		owner.sees(page, "Databases to back up", "Backup updated successfully.")
		reader.refused(403, "", "PATCH", path, body{"backup_now": true})
		if _, html := reader.open(page); strings.Contains(html, "Backup Now") {
			t.Fatal("member can run backup")
		}
		for _, name := range []string{"postgres,app", "app", "postgres,app,analytics", "postgres", "postgres,example"} {
			owner.must("PATCH", path, body{"databases_to_backup": name})
			owner.sees(page, name)
			if d.Find(b.T.Name, b.ID()).Str("databases_to_backup") != name {
				t.Fatal("schedule database list")
			}
		}
		for _, status := range []string{"exited:unhealthy", "running:unhealthy", "restarting:unhealthy", "running:healthy"} {
			d.Update(r, body{"status": status})
			if _, html := owner.open(page); strings.Contains(html, "Start the database before running a backup.") == strings.HasPrefix(status, "running:") {
				t.Fatal("stale run button", status)
			}
			if strings.HasPrefix(status, "running:") {
				owner.must("PATCH", path, body{"backup_now": true})
			} else {
				owner.refused(422, "running", "PATCH", path, body{"backup_now": true})
			}
		}
		if !d.Exists("audit_events", "event='ui.database.backup_started' AND resource_uuid=?", r.UUID()) {
			t.Fatal("missing backup audit")
		}
	}
	if len(d.Rows("SELECT id FROM jobs WHERE kind='database_backup'")) != 4 {
		t.Error("backup queued for stopped target")
	}
}

func TestBackupDownload(t *testing.T) {
	x := start(t)
	x.resources()
	owner := x.root()
	d := x.app.DB
	r := d.One("standalone_postgresqls", "name='pg'")
	b := d.Create("scheduled_database_backups", body{"team_id": 0, "database_type": app.Class(r.T.Name), "database_id": r.ID(), "frequency": "daily"})
	e := d.Create("scheduled_database_backup_executions", body{"scheduled_database_backup_id": b.ID(), "status": "success", "filename": x.app.BasePath + "/backups/archive.tar.gz"})
	path := "/backups/database/" + r.UUID() + "/" + b.UUID() + "/" + e.UUID()
	host := d.Find("servers", 0)
	for _, user := range []string{"root", "ubuntu"} {
		d.Update(host, body{"user": user})
		x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
			if strings.HasPrefix(cmd, "sudo ") != (user != "root") {
				t.Error("wrong ssh user")
			}
			if strings.Contains(cmd, "stat -c") {
				return remote.Result{Stdout: "15"}
			}
			return remote.Result{Stdout: "backup contents"}
		}}
		resp, err := owner.http.Get(owner.url + path)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(raw) != "backup contents" || resp.ContentLength != 15 || resp.Header.Get("Content-Type") != "application/gzip" || resp.Header.Get("Content-Disposition") != `attachment; filename="archive.tar.gz"` {
			t.Error("invalid streamed response", resp.Status, err)
		}
	}
	x.app.Remote = &apptest.Remote{}
	if code, _ := owner.open(path); code != 404 {
		t.Fatal(code)
	}
	other := d.Create("teams", body{"name": "other"})
	key := d.Create("private_keys", body{"team_id": other.ID(), "name": "Foreign", "private_key": d.Find("private_keys", 0).Str("private_key")})
	d.Update(host, body{"private_key_id": key.ID()})
	if code, _ := owner.open(path); code != 403 {
		t.Fatal(code)
	}
	d.Update(host, body{"private_key_id": 0})
	x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "stat -c") {
			return remote.Result{Stdout: "15"}
		}
		return remote.Result{Code: 255, Stdout: "back", Stderr: "connection lost"}
	}}
	req := httptest.NewRequest("GET", path, nil)
	base, _ := url.Parse(owner.url)
	for _, cookie := range owner.http.Jar.Cookies(base) {
		req.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	var logs strings.Builder
	old := slog.Default()
	slog.SetDefault(app.Logger(&logs))
	defer slog.SetDefault(old)
	defer func() {
		if recover() != http.ErrAbortHandler || w.Body.String() != "back" || w.Header().Get("Content-Length") != "15" {
			t.Error("failed stream appended an error page", w.Code, w.Body.Len())
		}
		for _, part := range []string{"sent=4", "expected=15", "exit=255", "connection lost"} {
			if !strings.Contains(logs.String(), part) {
				t.Error(logs.String())
			}
		}
	}()
	x.web.ServeHTTP(w, req)
}

func TestBackupStorageTeam(t *testing.T) {
	x := start(t)
	d := x.app.DB
	pages := x.resources()
	root := x.root()
	team := d.Create("teams", body{"name": "Secondary", "show_boarding": false})
	d.Create("team_user", body{"team_id": team.ID(), "user_id": 0, "role": "owner"})
	storage := func(team int64, name string, usable bool) *store.Row {
		return d.Create("s3_storages", body{"name": name, "team_id": team, "key": "example", "secret": "example", "endpoint": "https://s3.example.test", "bucket": "archive", "is_usable": usable})
	}
	storage(0, "first-storage", true)
	storage(0, "disabled-storage", false)
	storage(team.ID(), "second-storage", true)
	svc := d.One("services", "name='blog'")
	child := d.Create("service_databases", body{"name": "data", "service_id": svc.ID(), "image": "postgres:16"})
	appPart := d.Create("service_applications", body{"name": "web", "service_id": svc.ID(), "image": "nginx"})
	for _, r := range []*store.Row{child, appPart} {
		d.Create("local_persistent_volumes", body{"name": r.Str("name"), "mount_path": "/data", "resource_type": app.Class(r.T.Name), "resource_id": r.ID()})
	}
	user := x.user("foreign@example.test")
	foreign := x.login(user.Str("email"), rootPassword)
	for _, path := range []string{pages["database"] + "/backups", pages["service"] + "/database-backups", pages["service"] + "/volume-backups"} {
		root.must("POST", "/ui/team/switch", body{"team": team.ID()})
		status, page := root.open(path)
		if status != 200 || d.Find("users", 0).Int("current_team_id") != 0 {
			t.Fatal(path, status)
		}
		if strings.HasSuffix(path, "backups") && (!strings.Contains(page, "first-storage") || strings.Contains(page, "disabled-storage") || strings.Contains(page, "second-storage")) {
			t.Error("wrong storage list", path)
		}
		if code, _ := foreign.open(path); code != 404 {
			t.Error(path, code)
		}
	}
}

func TestBackupDownloadTeam(t *testing.T) {
	x := start(t)
	x.resources()
	d := x.app.DB
	owner := x.root()
	user := x.user("reader@example.test")
	reader := x.login(user.Str("email"), rootPassword)
	d.Create("team_user", body{"team_id": 0, "user_id": user.ID(), "role": "member"})
	reader.must("POST", "/ui/team/switch", body{"team": 0})
	third := x.login(x.user("other@example.test").Str("email"), rootPassword)
	team := d.Create("teams", body{"name": "other", "show_boarding": false})
	d.Create("team_user", body{"team_id": team.ID(), "user_id": 0, "role": "owner"})
	owner.must("POST", "/ui/team/switch", body{"team": team.ID()})
	storage := func(name string, team int64) *store.Row {
		return d.Create("s3_storages", body{"name": name, "team_id": team, "endpoint": "https://s3.example.test", "region": "us-east-1", "bucket": name, "key": "example", "secret": "test", "is_usable": true, "use_path_style_endpoint": true})
	}
	primary, replica, foreign := storage("primary", 0), storage("replica", 0), storage("foreign", team.ID())
	pg := d.One("standalone_postgresqls", "name='pg'")
	vol := d.One("local_persistent_volumes", "resource_type=? AND resource_id=?", app.Class(pg.T.Name), pg.ID())
	for _, kind := range []string{"database", "volume"} {
		data := body{"frequency": "daily", "team_id": 0, "s3_storage_id": primary.ID()}
		key := "scheduled_" + kind + "_backup"
		if kind == "database" {
			data["database_type"], data["database_id"] = app.Class(pg.T.Name), pg.ID()
		} else {
			data["backupable_type"], data["backupable_id"] = app.Class(vol.T.Name), vol.ID()
		}
		schedule := d.Create(key+"s", data)
		e := d.Create(key+"_executions", body{key + "_id": schedule.ID(), "status": "success", "filename": x.app.BasePath + "/backups/archive.tar.gz", "local_storage_deleted": true})
		path := "/backups/database/" + pg.UUID() + "/" + schedule.UUID() + "/" + e.UUID()
		check := func(b *browser, want int, contains string) {
			t.Helper()
			code, out := b.open(path)
			if code != want || !strings.Contains(out, contains) || code != 302 && strings.Contains(out, "X-Amz-Signature") {
				t.Fatal(kind, code, want)
			}
		}
		add := func(s *store.Row) *store.Row {
			return d.Create(kind+"_backup_s3_replicas", body{"execution_id": e.ID(), "s3_storage_id": s.ID(), "s3_uploaded": true})
		}
		add(foreign)
		message := "Backup not available locally, but available on S3."
		if kind == "volume" {
			message = "Backup not found locally on the server."
		}
		check(owner, 404, message)
		_, foreignBody := third.open(path)
		if status, missing := third.open(strings.Replace(path, schedule.UUID(), app.Secret(24), 1)); status != 404 || !strings.Contains(missing, "Backup not found.") || !strings.Contains(foreignBody, "Backup not found.") {
			t.Fatal("distinguishable missing backup", kind)
		}
		if result := owner.must("POST", "/ui"+path+"/prepare", body{}); result["redirect"] != path {
			t.Fatal(result)
		}
		reader.refused(403, "", "POST", "/ui"+path+"/prepare", body{})
		add(replica)
		p := add(primary)
		check(reader, 403, "")
		check(third, 404, "")
		check(owner, 302, "/primary/")
		_, link := owner.open(path)
		u, err := url.Parse(link)
		if err != nil || u.Scheme != "https" || u.Host != "s3.example.test" || u.Path != "/primary"+e.Str("filename") || u.Query().Get("X-Amz-Signature") == "" || u.Query().Get("X-Amz-Expires") != "900" || !strings.Contains(u.Query().Get("response-content-disposition"), `attachment; filename="archive.tar.gz"`) {
			t.Fatal("incorrect presigned URL", kind)
		}
		d.Update(p, body{"s3_storage_deleted": true})
		check(owner, 302, "/replica/")
		d.Update(p, body{"s3_storage_deleted": false})
		d.Update(primary, body{"is_usable": false})
		check(owner, 302, "/replica/")
		d.Update(primary, body{"is_usable": true})
		d.Exec("UPDATE teams SET is_two_factor_required=1 WHERE id=0")
		check(owner, 403, "")
		d.Exec("UPDATE users SET two_factor_confirmed_at='2026-01-01 00:00:00' WHERE id=0")
		check(owner, 302, "/primary/")
		d.Exec("UPDATE users SET two_factor_confirmed_at=NULL WHERE id=0")
		d.Exec("UPDATE teams SET is_two_factor_required=0 WHERE id=0")
	}

}

func TestGeneralPersistence(t *testing.T) {
	x := start(t)
	paths := x.resources()
	d := x.app.DB
	b := x.root()
	b.must("PATCH", "/ui/team", body{"name": "Renamed team", "description": "Updated team"})
	b.sees("/", "Renamed team")
	for kind, table := range map[string]string{"database": "standalone_postgresqls", "application": "applications"} {
		r := d.One(table, "1")
		opts := "--hostname=persist-" + kind + " --read-only"
		b.must("PATCH", "/v1/"+kind+"s/"+r.UUID(), body{"name": "saved-" + kind, "description": "Updated description", "custom_docker_run_options": opts})
		b.sees(paths[kind], "saved-"+kind, "Updated description", opts)
	}
	r := d.One("standalone_postgresqls", "1")
	b.must("PATCH", "/v1/databases/"+r.UUID(), body{"postgres_user": "operator", "postgres_db": "appdb", "postgres_password": "changed-example"})
	b.sees(paths["database"], "operator", "appdb", "changed-example")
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
	endpoint := "/v1/databases/" + r.UUID()
	d.Update(r, body{"status": "exited"})
	b.must("POST", endpoint+"/start", nil)
	b.refused(409, "already in progress", "POST", endpoint+"/restart", nil)
	a := d.One("activity_log", "subject_id=? AND event='inline'", r.ID())
	p := maps.Clone(a.Map("properties"))
	b.sees(path, "Waiting for output.", `data-poll="2"`)
	p["status"] = "in_progress"
	d.Update(a, body{"properties": maps.Clone(p), "description": `[{"output":"activity-marker"},{"output":"<script>alert(1)</script>"}]`})
	b.sees(path, "activity-marker", "&lt;script&gt;")
	p["status"], p["exitCode"] = "finished", 0
	d.Update(a, body{"properties": maps.Clone(p)})
	if _, html := b.open(path); strings.Contains(html, `data-poll="2"`) || !strings.Contains(html, "activity-marker") {
		t.Error("polling after completion")
	}
	for _, msg := range []string{"SSH connection failed", "The command on the server timed out after 600 seconds.", ""} {
		p["status"], p["error"], p["exitCode"] = "error", msg, nil
		d.Update(a, body{"properties": p, "description": "[]"})
		if msg == "" {
			msg = "Job permanently failed"
		}
		if _, html := b.open(path); strings.Contains(html, `data-poll="2"`) || !strings.Contains(html, msg) {
			t.Error("terminal activity", msg)
		}
	}
	d.Update(a, body{"description": `[{"output":"activity-marker"}]`})
	for _, team := range []any{nil, 1, "invalid"} {
		p["team_id"] = team
		d.Update(a, body{"properties": maps.Clone(p)})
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
	d.Update(e, body{"filename": filepath.Join(x.app.DataDir, "backups", "gone.tar.gz")})
	if _, page := b.open("/settings/backup"); strings.Contains(page, path) {
		t.Fatal("a missing archive has a link")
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
	third := makeStorage("Third", 0)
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
		method, url := "PATCH", "/v1/databases/"+r.UUID()+"/backups/"+schedule.UUID()
		if kind == "volume" {
			method, url = "PUT", "/v1/databases/"+r.UUID()+"/storages/"+vol.UUID()+"/backups"
		}
		for _, invalid := range [][]string{{}, {outside.UUID()}} {
			b.refused(422, "s3_storage_uuids", method, url, body{"frequency": "weekly", "save_s3": true, "s3_storage_uuids": invalid})
			if old := d.Find(table, schedule.ID()); old.Str("frequency") != "daily" || old.Int("s3_storage_id") != first.ID() || !old.Bool("save_s3") {
				t.Fatal("invalid selection changed the schedule")
			}
		}
		fields := body{"frequency": "weekly", "save_s3": true, "s3_storage_uuids": []string{outside.UUID(), first.UUID(), third.UUID()}}
		b.must(method, url, fields)
		targets := database.Destinations(d, d.Find(table, schedule.ID()))
		if len(targets) != 2 || targets[0].ID() != first.ID() || targets[1].ID() != third.ID() {
			t.Fatal("wrong team destinations")
		}
		fields["s3_storage_uuids"] = []string{first.UUID(), third.UUID()}
		d.Update(third, body{"is_usable": false})
		fields["timeout"] = 7200
		b.must(method, url, fields)
		if d.Count("scheduled_"+kind+"_backup_s3_storage", "scheduled_"+kind+"_backup_id=?", schedule.ID()) != 2 {
			t.Fatal("lost unavailable storage")
		}
		d.Update(third, body{"is_usable": true})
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
		if got.Int("s3_storage_id") != third.ID() || !got.Bool("save_s3") {
			t.Fatal("lost remaining destination")
		}
		b.must("PATCH", "/ui/storages/"+third.UUID()+"/backups", changes)
		got = d.Find(table, schedule.ID())
		if !got.Null("s3_storage_id") || got.Bool("save_s3") || got.Bool("disable_local_backup") {
			t.Fatal("last storage removed without local fallback")
		}
	}
}

func TestStagedArchives(t *testing.T) {
	x := start(t)
	x.resources()
	owner := x.root()
	db := x.app.DB
	storage := db.Create("s3_storages", body{"team_id": 0, "name": "temporary", "endpoint": "https://s3.amazonaws.com", "bucket": "downloads", "region": "us-east-1", "key": "sample", "secret": "example", "is_usable": true})
	owner.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	status := 403
	x.app.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		if r.URL.Query().Has("list-type") {
			return 403, ""
		}
		if r.Method == "GET" {
			return 404, "<Error><Code>NoSuchLifecycleConfiguration</Code></Error>"
		}
		return status, ""
	})
	input := body{"destination": storage.UUID()}
	owner.refused(422, "expiration", "PATCH", "/ui/settings/downloads", input)
	if x.app.Settings().Int("file_download_s3_storage_id") != 0 {
		t.Fatal("saved rejected storage")
	}
	status = 200
	owner.must("PATCH", "/ui/settings/downloads", input)
	pg := db.One("standalone_postgresqls", "name='pg'")
	vol := db.One("local_persistent_volumes", "resource_type=? AND resource_id=?", app.Class(pg.T.Name), pg.ID())
	svc := db.One("services", "name='blog'")
	part := db.Create("service_databases", body{"name": "db", "image": "postgres:16", "service_id": svc.ID()})
	host := db.Find("servers", 0)
	db.Update(host, body{"user": "ubuntu"})
	size := "128"
	x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "curl") {
			if !strings.Contains(cmd, "sudo bash -ec ") || strings.Contains(cmd, " | sudo ") {
				t.Error("wrong sudo wrapper")
			}
			return remote.Result{}
		}
		return remote.Result{Stdout: size}
	}}
	team := db.Create("teams", body{"name": "other", "show_boarding": false})
	db.Create("team_user", body{"user_id": 0, "team_id": team.ID(), "role": "owner"})
	owner.must("POST", "/ui/team/switch", body{"team": team.ID()})
	var links []string
	var path string
	for _, r := range []*store.Row{pg, part, vol} {
		kind, ref, prefix := "database", "database", "/backups/database/"+pg.UUID()
		if r == vol {
			kind, ref = "volume", "backupable"
		}
		if r == part {
			prefix = "/backups/service/" + svc.UUID()
		}
		key := "scheduled_" + kind + "_backup"
		b := db.Create(key+"s", body{"team_id": 0, "frequency": "daily", ref + "_type": app.Class(r.T.Name), ref + "_id": r.ID()})
		e := db.Create(key+"_executions", body{key + "_id": b.ID(), "status": "success", "filename": x.app.BasePath + "/backups/file.gz"})
		path = prefix + "/" + b.UUID() + "/" + e.UUID()
		for _, size = range []string{"", "5368709121"} {
			if owner.must("POST", "/ui"+path+"/prepare", body{})["redirect"] != path {
				t.Fatal("no streaming fallback")
			}
		}
		size = "128"
		link := owner.must("POST", "/ui"+path+"/prepare", body{"download_id": "untrusted"})["redirect"].(string)
		if !strings.HasPrefix(link, path+"?download=") || strings.Contains(link, "untrusted") {
			t.Fatal(link)
		}
		links = append(links, link)
	}
	owner.refused(429, "in progress", "POST", "/ui"+path+"/prepare", body{})
	x.app.Jobs.Drain()
	for _, link := range links {
		if code, out := owner.open(link); code != 302 || !strings.Contains(out, "X-Amz-Signature") {
			t.Fatal(code, link)
		}
	}
	if code, _ := owner.open(path + "?" + strings.Split(links[0], "?")[1]); code != 404 {
		t.Fatal("different execution", code)
	}
	writer := x.user("writer@example.org")
	db.Create("team_user", body{"user_id": writer.ID(), "team_id": 0, "role": "member", "access": []body{{"scope": "resource", "uuid": pg.UUID(), "levels": []string{"write"}}}})
	other := x.login(writer.Str("email"), rootPassword)
	other.must("POST", "/ui/team/switch", body{"team": 0})
	if code, _ := other.open(links[0]); code != 200 {
		t.Fatal("download disclosed to another writer", code)
	}
	size = ""
	if code, _ := other.open(path); code != 404 {
		t.Fatal("write grant", code)
	}
	db.Exec("UPDATE team_user SET role='member' WHERE user_id=0 AND team_id=0")
	for _, link := range links {
		if code, _ := owner.open(link); code != 403 {
			t.Fatal("lost permission", code)
		}
	}
}
func TestImportFileCheck(t *testing.T) {
	x := start(t)
	page := x.resources()["database"]
	b := x.root()
	d := x.app.DB
	r := d.One("standalone_postgresqls", "1")
	d.Update(r, body{"status": "running:healthy"})
	b.sees(page+"/import", "Check file", "Upload a backup")
	action := "/ui/databases/" + r.UUID() + "/check-file"
	fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.HasPrefix(cmd, "stat -c %s -- '/backups/database.sql'") {
			return remote.Result{Stdout: "1024"}
		}
		return remote.Result{}
	}}
	x.app.Remote = fake
	b.sees(page+"/import", "Check S3 file")
	b.must("POST", action, body{"path": ""})
	b.refused(422, "select a storage", "POST", action, body{"source": "s3"})
	storage := d.Create("s3_storages", body{"name": "remote", "team_id": 0, "type": "sftp", "endpoint": "sftp://1.1.1.1/backups", "key": "backup", "secret": "password", "is_usable": true})
	b.refused(422, "host key", "POST", action, body{"source": "s3", "s3_storage_uuid": storage.UUID(), "path": "db.sql"})
	user := x.user("member-check@example.test")
	d.Create("team_user", body{"user_id": user.ID(), "team_id": 0, "role": "member"})
	member := x.login(user.Str("email"), rootPassword)
	member.must("POST", "/ui/team/switch", body{"team": 0})
	for _, source := range []string{"server", "s3"} {
		member.refused(403, "", "POST", action, body{"source": source, "path": "invalid"})
	}
	bucket := d.Create("s3_storages", body{"name": "bucket", "team_id": 0, "type": "s3", "endpoint": "https://example.org", "region": "us-east-1", "bucket": "Legacy-Bucket", "key": "test", "secret": "test", "is_usable": true})
	for _, p := range []string{"../db.sql", "bad;db.sql", "bad\ndb.sql", "bad'file.sql", "bad\\file.sql", "a|b.sql", "bad$var.sql", "bad\x00file.sql"} {
		b.refused(422, "S3 path", "POST", action, body{"source": "s3", "s3_storage_uuid": bucket.UUID(), "path": p})
	}
	for _, p := range []string{"../tmp", "/tmp/../etc/test.sql", "/bad;echo", "relative.sql", "/etc/$VAR", "/bad|command"} {
		b.refused(422, "path", "POST", action, body{"path": p})
	}
	if len(fake.Calls()) != 0 {
		t.Fatal("invalid path reached server")
	}
	b.refused(422, "empty", "POST", action, body{"path": "/missing.sql"})
	b.must("POST", action, body{"path": "/backups/database.sql"})
	if d.Exists("activity_log", "description='Database import'") {
		t.Fatal("file check started an import")
	}
	fake.Calls()
	d.Update(app.ServerOf(d, r), body{"team_id": 12})
	b.refused(400, "invalid", "POST", action, body{"path": "/backups/database.sql"})
	if len(fake.Calls()) != 0 {
		t.Fatal("checked a file on another team’s server")
	}
}

func TestImportRunningState(t *testing.T) {
	x := start(t)
	page := x.resources()["database"] + "/import"
	b, d := x.root(), x.app.DB
	r := d.One("standalone_postgresqls", "name='pg'")
	d.Update(r, body{"status": "running:healthy"})
	action := "/v1/databases/" + r.UUID() + "/imports"
	x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "mkdir -m 700 /tmp/jangada-import-") {
			return remote.Result{Code: 1, Stderr: "transfer failed"}
		}
		if strings.HasPrefix(cmd, "stat -c") {
			return remote.Result{Stdout: "10"}
		}
		return remote.Result{}
	}}
	s := d.Create("s3_storages", body{"team_id": 0, "name": "Backup", "key": "test", "secret": "sample", "bucket": "backup", "endpoint": "https://s3.amazonaws.com", "is_usable": true})
	const id = "11111111-2222-4333-8444-555555555555"
	upload := body{"source": "upload", "upload_id": id}
	b.refused(422, "completed upload was not found", "POST", action, upload)
	b.sees(page, "Upload a backup")
	b.refused(422, "S3 backup was not found", "POST", action, body{"source": "s3", "s3_storage_uuid": s.UUID(), "path": "missing.sql"})
	b.sees(page, "Restore from S3")
	file := database.UploadPath(x.app, 0, r, id)
	if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("SELECT 1;"), 0600); err != nil {
		t.Fatal(err)
	}
	b.must("POST", action, body{"source": "server", "path": "/tmp/test.sql"})
	b.sees(page, "Import · queued", `data-poll="2"`)
	host := app.ServerOf(d, r)
	d.Update(host, body{"team_id": d.Create("teams", body{"name": "Other"}).ID()})
	x.app.Jobs.Drain()
	d.Update(host, body{"team_id": 0})
	b.sees(page, "Invalid database server or container.", "Upload a backup")
	b.must("POST", action, upload)
	x.app.Jobs.Drain()
	b.sees(page, "Import · error", "transfer failed", "Upload a backup")
}

func TestCleanupHistory(t *testing.T) {
	x := start(t)
	pages := x.resources()
	owner := x.root()
	d := x.app.DB
	pg := d.One("standalone_postgresqls", "name='pg'")
	path := "/v1/databases/" + pg.UUID() + "/backups"
	b := owner.must("POST", path, body{"frequency": "daily"})["uuid"].(string)
	id := d.ByUUID("scheduled_database_backups", b).ID()
	history := "/ui/databases/" + pg.UUID() + "/backups/" + b + "/history/"
	table := "scheduled_database_backup_executions"
	makeRow := func(status string, gone bool) *store.Row {
		return d.Create(table, body{"scheduled_database_backup_id": id, "status": status, "local_storage_deleted": gone})
	}
	failed, local, missing, live, gone := makeRow("failed", false), makeRow("success", false), makeRow("success", true), makeRow("success", true), makeRow("success", true)
	for _, e := range []*store.Row{live, gone} {
		d.Update(e, body{"s3_uploaded": true})
		d.Create("database_backup_s3_replicas", body{"execution_id": e.ID(), "s3_uploaded": true, "s3_storage_deleted": e == gone})
	}
	owner.sees(pages["database"]+"/backups", "Clear failed entries", "Clear deleted entries")
	u := x.user("read@example.org")
	d.Create("team_user", body{"team_id": 0, "user_id": u.ID(), "role": "member"})
	reader := x.login(u.Str("email"), rootPassword)
	reader.must("POST", "/ui/team/switch", body{"team": 0})
	for _, filter := range []string{"deleted", "failed"} {
		reader.refused(403, "", "DELETE", history+filter, nil)
	}
	reader.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	reader.refused(403, "", "DELETE", path+"/"+b+"/executions/"+local.UUID(), nil)
	owner.must("DELETE", history+"deleted", nil)
	if d.Find(table, failed.ID()) == nil || d.Find(table, missing.ID()) != nil || d.Find(table, gone.ID()) != nil {
		t.Fatal("wrong deleted rows")
	}
	all := "/ui/databases/" + pg.UUID() + "/backups/history/"
	other := owner.must("POST", path, body{"frequency": "weekly"})["uuid"].(string)
	otherID := d.ByUUID("scheduled_database_backups", other).ID()
	extra := d.Create(table, body{"scheduled_database_backup_id": otherID, "status": "failed", "finished_at": store.Now().Add(-210 * time.Minute)})
	owner.sees(pages["database"]+"/backups", "3 hours ago", "Clear failed entries across all schedules")
	reader.refused(403, "", "DELETE", all+"failed", nil)
	owner.must("DELETE", history+"failed", nil)
	if d.Find(table, extra.ID()) == nil {
		t.Fatal("schedule cleanup affected siblings")
	}
	failed = makeRow("failed", false)
	missing = makeRow("success", true)
	foreign := d.Create("scheduled_database_backups", body{"team_id": 0, "database_id": pg.ID(), "database_type": app.Class("standalone_mysqls"), "frequency": "daily"})
	untouched := d.Create(table, body{"scheduled_database_backup_id": foreign.ID(), "status": "failed"})
	owner.must("DELETE", all+"failed", nil)
	if d.Find(table, untouched.ID()) == nil {
		t.Fatal("deleted another database history")
	}
	owner.must("DELETE", all+"deleted", nil)
	if d.Find(table, extra.ID()) != nil || d.Find(table, missing.ID()) != nil {
		t.Fatal("incomplete database cleanup")
	}
	if d.Find(table, failed.ID()) != nil || d.Find(table, live.ID()) == nil || d.Find(table, local.ID()) == nil {
		t.Fatal("wrong retained rows")
	}
}

func TestMutableResources(t *testing.T) {
	x := start(t)
	pages := x.resources()
	d := x.app.DB
	r := d.One("standalone_postgresqls", "1")
	v := d.Create("local_persistent_volumes", body{"name": "test-volume", "mount_path": "/test", "resource_type": app.Class(r.T.Name), "resource_id": r.ID()})
	s := d.Create("s3_storages", body{"team_id": 0, "name": "target", "endpoint": "https://s3.amazonaws.com", "key": "test", "secret": "test", "bucket": "sample", "is_usable": true})
	backup := d.Create("scheduled_database_backups", body{"team_id": 0, "frequency": "daily", "database_type": app.Class(r.T.Name), "database_id": r.ID(), "s3_storage_id": s.ID(), "save_s3": true})
	u := x.user("operator@example.org")
	b := x.login(u.Str("email"), rootPassword)
	for _, path := range []string{pages["server"], pages["database"], "/storages/" + s.UUID(), "/project/" + d.One("projects", "name='sea'").UUID()} {
		if code, _ := b.open(path); code != 404 && code != 403 {
			t.Error(path, code)
		}
	}
	d.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", u.ID())
	b.must("POST", "/ui/team/switch", body{"team": 0})
	for _, role := range []string{"member", "admin"} {
		d.Exec("UPDATE team_user SET role=? WHERE team_id=0 AND user_id=?", role, u.ID())
		for _, tc := range []struct {
			method, path string
			in           body
		}{
			{"PATCH", "/ui/databases/" + r.UUID() + "/settings", body{"init_scripts": `[{"filename":"init.sql","content":"SELECT 1;"}]`}},
			{"PATCH", "/ui/databases/" + r.UUID() + "/settings", body{"init_scripts": "[]"}},
			{"PUT", "/v1/databases/" + r.UUID() + "/storages/" + v.UUID() + "/backups", body{"frequency": "weekly"}},
			{"PATCH", "/ui/storages/" + s.UUID() + "/backups", body{"kind": "database", "schedule": backup.UUID(), "destination": "remove"}},
		} {
			if role == "member" {
				b.refused(403, "", tc.method, tc.path, tc.in)
			} else {
				b.must(tc.method, tc.path, tc.in)
			}
		}
	}
}

func TestScheduleLinks(t *testing.T) {
	x := start(t)
	b := x.root()
	pages := x.resources()
	d := x.app.DB
	pg := d.One("standalone_postgresqls", "name='pg'")
	api := "/databases/" + pg.UUID() + "/backups"
	page := pages["database"] + "/backups"
	id := b.must("POST", api, body{"frequency": "daily"})["uuid"].(string)
	for _, suffix := range []string{"", "/executions", "/danger", "/s3", "/retention"} {
		b.redirects(page+"/"+id+suffix, page+"?schedule="+id)
	}
	for _, enabled := range []bool{false, true} {
		b.must("PATCH", api+"/"+id, body{"enabled": enabled})
		if d.ByUUID("scheduled_database_backups", id).Bool("enabled") != enabled {
			t.Fatal("toggle failed")
		}
	}
	d.Update(d.ByUUID("scheduled_database_backups", id), body{"save_s3": true, "disable_local_backup": true})
	b.sees(page, "No validated S3 storage")
	b.must("PATCH", api+"/"+id, body{"save_s3": true, "disable_local_backup": true})
	if cfg := d.ByUUID("scheduled_database_backups", id); cfg.Bool("save_s3") || cfg.Bool("disable_local_backup") || !cfg.Null("s3_storage_id") {
		t.Fatal("invalid offsite settings")
	}
	d.Update(pg, body{"status": "exited"})
	b.sees(page+"?schedule="+id, "daily", "Start the database")
	d.Update(pg, body{"status": "running:healthy"})
	for _, name := range []string{"Bravo", "Alpha"} {
		d.Create("s3_storages", body{"name": name, "team_id": 0, "key": "test", "secret": "test", "bucket": "archive", "endpoint": "https://s3.amazonaws.com", "is_usable": true})
	}
	alpha := d.One("s3_storages", "name='Alpha'")
	b.sees(page, `value="`+alpha.UUID()+`" checked`)
	api += "/" + id
	b.must("PATCH", api, body{"save_s3": true, "disable_local_backup": true})
	cfg := d.ByUUID("scheduled_database_backups", id)
	if !cfg.Bool("save_s3") || d.Find("s3_storages", cfg.Int("s3_storage_id")).Str("name") != "Alpha" {
		t.Fatal("default destination")
	}
	d.Update(d.Find("s3_storages", cfg.Int("s3_storage_id")), body{"is_usable": false})
	b.sees(page, "Alpha (unavailable)")
	if result := b.must("PATCH", api, body{"backup_now": true}); result["redirect"] != nil || d.Value("SELECT 1 FROM jobs WHERE kind='database_backup' AND json_extract(args,'$.id')=?", cfg.ID()) == nil {
		t.Fatal(result)
	}
	b.must("PATCH", api, body{"save_s3": false, "database_backup_retention_amount_s3": 11, "database_backup_retention_days_s3": 30, "database_backup_retention_max_storage_s3": 4.5})
	b.refused(422, "frequency", "PATCH", api, body{"frequency": "not-cron", "enabled": false})
	cfg = d.Find(cfg.T.Name, cfg.ID())
	if cfg.Int("database_backup_retention_days_s3") != 30 || cfg.Str("database_backup_retention_max_storage_s3") != "4.5" || !cfg.Bool("enabled") || cfg.Bool("save_s3") || cfg.Bool("disable_local_backup") || cfg.Int("database_backup_retention_amount_s3") != 11 || cfg.Str("frequency") != "daily" {
		t.Fatal("inconsistent settings")
	}
	a := d.One("applications", "1")
	v := d.Create("local_file_volumes", body{"resource_type": app.Class("applications"), "resource_id": a.ID(), "is_directory": true, "mount_path": "/storage", "fs_path": "/srv/data"})
	path := "/applications/" + a.UUID() + "/storages/" + v.UUID() + "/backups"
	bravo := d.One("s3_storages", "name='Bravo'")
	b.must("PATCH", api, body{"s3_storage_uuids": []string{bravo.UUID()}})
	if saved := d.Find(cfg.T.Name, cfg.ID()); saved.Bool("save_s3") || saved.Int("s3_storage_id") != bravo.ID() {
		t.Fatal("lost disabled selection")
	}
	vid := b.must("PUT", path, body{"frequency": "weekly", "enabled": true, "save_s3": false, "s3_storage_uuids": []string{bravo.UUID()}})["uuid"].(string)
	volume := d.ByUUID("scheduled_volume_backups", vid)
	if volume.Int("s3_storage_id") != bravo.ID() || volume.Bool("save_s3") || volume.Int("timeout") != 36000 {
		t.Error("selection or timeout")
	}
	b.sees(pages["application"]+"/persistent-storage", "Backup enabled", "?storage="+v.UUID())
	for _, suffix := range []string{"", "/" + vid, "/" + vid + "/executions", "/" + vid + "/danger"} {
		b.sees(pages["application"]+"/backups"+suffix, "weekly", "/storage")
	}
	release := database.ClaimBackup(x.app, volume)
	defer release()
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	b.refused(409, "in progress", "DELETE", path, body{})
}

func TestOneOffVolumeBackup(t *testing.T) {
	x := start(t)
	p := x.resources()["application"]
	b := x.root()
	d := x.app.DB
	a := d.One("applications", "1")
	v := d.Create("local_persistent_volumes", body{"name": "manual-data", "mount_path": "/data", "resource_type": app.Class(a.T.Name), "resource_id": a.ID()})
	path := "/applications/" + a.UUID() + "/storages/" + v.UUID() + "/backups"
	b.sees(p+"/backups", "Backup Now")
	uuid := b.must("POST", path+"/run", body{})["uuid"].(string)
	cfg := d.ByUUID("scheduled_volume_backups", uuid)
	if cfg.Bool("enabled") || d.Value("SELECT json_extract(args,'$.id') FROM jobs WHERE kind='volume_backup'") != cfg.ID() {
		t.Fatal("manual run changed schedule")
	}
	d.Create("scheduled_volume_backup_executions", body{"scheduled_volume_backup_id": cfg.ID(), "status": "success", "filename": x.app.BasePath + "/backups/volumes/keep.tar.gz"})
	fake := &apptest.Remote{}
	x.app.Remote = fake
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	b.must("DELETE", path, body{"delete_local": false, "delete_s3": false})
	if d.Find(cfg.T.Name, cfg.ID()) != nil || len(fake.Calls()) != 0 {
		t.Error("archive deletion selection ignored")
	}
}

func TestSFTPHostKey(t *testing.T) {
	x := start(t)
	b := x.root()
	d := x.app.DB
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILhw/KsYTF9TQOwQX1EAM3gI5oxDS9Daz5nNuCixSRXT"
	const fingerprint = "SHA256:eWi1PeTgK0w2iDxELFYDaIMDP8CTLk3iJ/RR3e5u52U"
	r := d.Create("s3_storages", body{"team_id": 0, "type": "sftp", "name": "Remote", "endpoint": "sftp://1.1.1.1:2222/backups", "key": "user", "secret": "pass", "sftp_host_key": key, "is_usable": true})
	page := "/storages/" + r.UUID()
	reset := "/ui" + page + "/reset-host-key"
	path := "/v1/s3-storages/" + r.UUID()
	u := x.user("sftp@example.org")
	d.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", u.ID())
	member := x.login(u.Str("email"), rootPassword)
	member.must("POST", "/ui/team/switch", body{"team": 0})
	member.sees(page, fingerprint)
	member.refused(403, "", "POST", reset, nil)
	b.must("PATCH", path, body{"endpoint": "sftp://1.1.1.1:2222/other"})
	b.sees(page, fingerprint, "Reset host key", "Usable")
	x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "ssh-keyscan") {
			return remote.Result{Stdout: "example " + key}
		}
		return remote.Result{}
	}}
	for _, endpoint := range []string{"", "sftp://1.1.1.1:22/other", "sftp://8.8.8.8:22/other"} {
		if endpoint == "" {
			b.must("POST", reset, nil)
		} else {
			b.must("PATCH", path, body{"endpoint": endpoint})
		}
		row := d.Find("s3_storages", r.ID())
		if row.Bool("is_usable") || !row.Blank("sftp_host_key") {
			t.Fatal(endpoint)
		}
		b.must("POST", path+"/validate", nil)
		b.sees(page, fingerprint, "Usable")
	}
}

func TestServiceBackupDefaults(t *testing.T) {
	x := start(t)
	b := x.root()
	page := x.resources()["service"] + "/database-backups"
	d := x.app.DB
	s := d.One("services", "name='blog'")
	r := d.Create("service_databases", body{"name": "postgresql", "service_id": s.ID(), "image": "postgres:16-alpine"})
	path := "/ui/services/" + s.UUID() + "/databases/" + r.UUID() + "/backups"
	for _, tc := range []struct {
		service        string
		explicit, want bool
	}{{"drupal-with-postgresql", false, false}, {"odoo", false, true}, {"odoo", true, false}} {
		d.Update(s, body{"service_type": tc.service})
		fields := body{"frequency": "daily"}
		if tc.explicit {
			fields["dump_all"] = false
		}
		id := b.must("POST", path, fields)["uuid"].(string)
		schedule := d.ByUUID("scheduled_database_backups", id)
		if schedule.Bool("dump_all") != tc.want || schedule.Int("database_id") != r.ID() || schedule.Int("team_id") != 0 {
			t.Error(tc, schedule.Bool("dump_all"))
		}
		b.sees(page, "postgresql", id)
	}
}

func TestServiceBackupRoutes(t *testing.T) {
	x := start(t)
	page := x.resources()["service"]
	d, b := x.app.DB, x.root()
	s := d.One("services", "name='blog'")
	b.redirects(page+"/import-backup", page+"/volume-backups")
	outsider := x.user("outside@example.org")
	guest := x.login(outsider.Str("email"), rootPassword)
	for _, name := range []string{"primary", "analytics", "unsupported"} {
		image := "postgres:16"
		if name == "unsupported" {
			image = "redis:7"
		}
		p := d.Create("service_databases", body{"name": name, "image": image, "service_id": s.ID(), "status": "running:healthy"})
		if name == "unsupported" {
			continue
		}
		path := "/ui/services/" + s.UUID() + "/databases/" + p.UUID() + "/backups"
		id := b.must("POST", path, body{"frequency": "daily"})["uuid"].(string)
		legacy := page + "/" + p.UUID() + "/backups"
		for _, suffix := range []string{"", "/" + id, "/" + id + "/danger", "/" + id + "/executions"} {
			b.redirects(legacy+suffix, page+"/database-backups")
			if code, _ := guest.open(legacy + suffix); code == 200 {
				t.Fatal("foreign route")
			}
		}
		guest.refused(404, "", "PATCH", path+"/"+id, body{"backup_now": true})
		b.sees(page+"/database-backups?schedule="+id, "daily", id)
	}
	b.sees(page+"/database-backups", "primary", "analytics", "Restore from S3")
	if _, html := b.open(page + "/database-backups"); strings.Contains(html, "unsupported</") {
		t.Fatal("unsupported database")
	}
}

func TestSQLiteResourceTeam(t *testing.T) {
	x := start(t)
	pages := x.resources()
	d, b := x.app.DB, x.root()
	a := d.One("applications", "name='web'")
	e := d.Find("environments", a.Int("environment_id"))
	p := d.Find("projects", e.Int("project_id"))
	id := b.must("POST", "/v1/databases/sqlite", body{"project_uuid": p.UUID(), "environment_name": e.Str("name"), "server_uuid": d.Find("servers", 0).UUID(), "name": "local"})["uuid"].(string)
	db := d.ByUUID("standalone_sqlites", id)
	path := "/api/ui/databases/" + id + "/connections"
	page := strings.Split(pages["application"], "/application/")[0] + "/database/" + id + "/connections"
	user := x.user("connections@example.org")
	other := d.One("team_user", "user_id=?", user.ID()).Int("team_id")
	d.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'admin')", user.ID())
	q := d.Create("projects", body{"name": "foreign", "team_id": other})
	foreign := d.Create("applications", body{"name": "outside-app", "environment_id": d.One("environments", "project_id=?", q.ID()).ID(), "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "build_pack": "dockerimage", "git_repository": "", "git_branch": ""})
	member := x.login(user.Str("email"), rootPassword)
	member.must("POST", "/ui/team/switch", body{"team": other})
	tab := func(method, path, uuid string, status int) string {
		t.Helper()
		req, _ := http.NewRequest(method, member.url+path, strings.NewReader(`{"application_uuid":"`+uuid+`","mount_path":"/data"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Requested-With", "Jangada")
		req.Header.Set("X-Page-Team", "0")
		res, err := member.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		if res.StatusCode != status {
			t.Fatalf("%s %d %.160s", path, res.StatusCode, raw)
		}
		return string(raw)
	}
	if html := tab("GET", page, "", 200); !strings.Contains(html, a.UUID()) || strings.Contains(html, foreign.UUID()) {
		t.Fatal("team options", strings.Contains(html, a.UUID()), strings.Contains(html, foreign.UUID()), strings.Contains(html, "Connect Application"))
	}
	tab("POST", path, foreign.UUID(), 404)
	v := d.One("local_persistent_volumes", "resource_type=? AND resource_id=?", app.Class(db.T.Name), db.ID())
	name := v.Str("name")
	d.Exec("UPDATE local_persistent_volumes SET name='/tmp/data' WHERE id=?", v.ID())
	tab("POST", path, a.UUID(), 422)
	d.Update(d.Find(v.T.Name, v.ID()), body{"name": name})
	tab("POST", path, a.UUID(), 200)
	mount := d.One(v.T.Name, "standalone_sqlite_id=?", db.ID())
	orphan := path + "/orphan-" + mount.Str("id")
	tab("DELETE", orphan, "", 404)
	clone := b.must("POST", "/applications/"+a.UUID()+"/clone", body{"environment_uuid": e.UUID(), "destination_uuid": d.Find("standalone_dockers", 0).UUID()})
	copy := d.ByUUID("applications", text(clone["uuid"]))
	if d.Exists(v.T.Name, "resource_type=? AND resource_id=? AND (name=? OR standalone_sqlite_id IS NOT NULL)", app.Class(a.T.Name), copy.ID(), name) {
		t.Fatal("clone kept link")
	}
	d.Exec("UPDATE team_user SET role='member' WHERE user_id=? AND team_id=0", user.ID())
	tab("DELETE", path+"/"+a.UUID(), "", 403)
	tab("POST", path, a.UUID(), 403)
	d.Exec("UPDATE applications SET deleted_at=CURRENT_TIMESTAMP WHERE id=?", a.ID())
	b.sees(page, "Deleted application", mount.Str("id"))
	b.must("DELETE", strings.TrimPrefix(orphan, "/api"), nil)
	if d.Find(v.T.Name, mount.ID()) != nil || d.Find(v.T.Name, v.ID()) == nil {
		t.Fatal("unlink changed data")
	}
}

func TestDiscardStagedImport(t *testing.T) {
	for _, source := range []string{"server", "s3"} {
		x := start(t)
		x.resources()
		b, d := x.root(), x.app.DB
		pg := d.One("standalone_postgresqls", "name='pg'")
		path := "/v1/databases/" + pg.UUID() + "/imports"
		const id = "11111111-2222-4333-8444-555555555555"
		var buf bytes.Buffer
		w := multipart.NewWriter(&buf)
		w.WriteField("upload_id", id)
		part, err := w.CreateFormFile("file", "test.sql")
		if err != nil {
			t.Fatal(err)
		}
		part.Write([]byte("SELECT 1;"))
		w.Close()
		req, _ := http.NewRequest("POST", b.url+"/api"+path+"/uploads", &buf)
		req.Header.Set("Content-Type", w.FormDataContentType())
		req.Header.Set("X-Requested-With", "Jangada")
		res, err := b.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		file := database.UploadPath(x.app, 0, pg, id)
		if _, err := os.Stat(file); err != nil || res.StatusCode != 201 {
			t.Fatal(err, res.StatusCode)
		}
		x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
			if strings.Contains(cmd, "lsjson --stat") {
				return remote.Result{Stdout: `{"Size":10,"IsDir":false}`}
			}
			return remote.Result{Stdout: "10"}
		}}
		in := body{"source": source, "path": "/tmp/test.sql"}
		if source == "s3" {
			s := d.Create("s3_storages", body{"team_id": 0, "name": "sample", "bucket": "sample", "endpoint": "https://s3.amazonaws.com", "key": "key", "secret": "sample", "is_usable": true})
			in["s3_storage_uuid"] = s.UUID()
			in["path"] = "test.sql"
		}
		b.must("POST", path, in)
		if _, err := os.Stat(file); !os.IsNotExist(err) {
			t.Fatal("staged file retained", source)
		}
	}
}
