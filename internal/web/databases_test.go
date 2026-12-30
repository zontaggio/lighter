package web

import (
	"encoding/json"
	"net/http"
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
			b.must("POST", path, body{"application_uuid": a.UUID(), "mount_path": "/data"})
			b.sees(p+"/connections", "Unlink")
			b.must("DELETE", path+"/"+a.UUID(), nil)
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
