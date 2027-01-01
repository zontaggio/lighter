package database

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/notify"
	"github.com/zontaggio/lighter/internal/remote"
	sched "github.com/zontaggio/lighter/internal/schedule"
	"github.com/zontaggio/lighter/internal/store"
)

func schedule(a *app.App, r *store.Row) *store.Row {
	return a.DB.Create(schedules, map[string]any{"team_id": 0, "database_type": app.Class(r.T.Name), "database_id": r.ID(), "frequency": "daily", "save_s3": false})
}
func volumeSchedule(a *app.App, r *store.Row) *store.Row {
	v := a.DB.One("local_persistent_volumes", "resource_type = ? AND resource_id = ?", app.Class(r.T.Name), r.ID())
	return a.DB.Create(volumes, map[string]any{"team_id": 0, "backupable_type": app.Class(v.T.Name), "backupable_id": v.ID(), "frequency": "daily", "stop_during_backup": true})
}
func TestRetention(t *testing.T) {
	for _, test := range []struct {
		field string
		limit any
		keep  int
	}{{"amount", 2, 2}, {"days", 3, 2}, {"max_storage", 0.5, 1}, {"max_storage", 0, 3}} {
		t.Run(test.field+store.String(test.limit), func(t *testing.T) {
			a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "test"})
			b := schedule(a, r)
			a.DB.Update(b, map[string]any{"database_backup_retention_" + test.field + "_locally": test.limit})
			for i := range 3 {
				a.DB.Create(executionTable(b), map[string]any{scheduleKey(b): b.ID(), "status": "success", "size": 1 << 30, "filename": a.BasePath + "/backups/one.dmp", "created_at": store.Now().Add(-time.Duration(i*48) * time.Hour)})
			}
			w := backup{App: a, ctx: t.Context(), schedule: b, server: app.ServerOf(a.DB, r)}
			if err := w.retention(); err != nil {
				t.Fatal(err)
			}
			if n := a.DB.Count(executionTable(b), "local_storage_deleted = 0"); int(n) != test.keep {
				t.Errorf("kept %d: %v", n, f.Calls())
			}
		})
	}
}
func TestBackupReplicas(t *testing.T) {
	a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "test"})
	a.DB.Update(r, map[string]any{"status": "running"})
	b := schedule(a, r)
	a.DB.Update(b, map[string]any{"save_s3": true})
	for _, name := range []string{"primary", "replica"} {
		s := a.DB.Create("s3_storages", map[string]any{"name": name, "key": "example", "secret": "sample", "endpoint": "https://s3.amazonaws.com", "bucket": name, "team_id": 0})
		a.DB.Create("scheduled_database_backup_s3_storage", map[string]any{scheduleKey(b): b.ID(), "s3_storage_id": s.ID()})
	}
	f.Reply = func(cmd string) remote.Result {
		if strings.Contains(cmd, "storage:replica/") {
			return remote.Result{Code: 1, Stderr: "private"}
		}
		return remote.Result{Stdout: "123"}
	}
	if err := Backup(t.Context(), a, b, ""); err != nil {
		t.Fatal(err)
	}
	x := a.DB.One(executionTable(b), "1=1")
	t.Run("stream replica", func(t *testing.T) {
		prior := f.Reply
		defer func() { f.Reply = prior }()
		if !HasReplica(a.DB, b, x) {
			t.Fatal("no replica")
		}
		rep := a.DB.One(replicaTable(b), "s3_uploaded=0")
		a.DB.Update(rep, map[string]any{"s3_uploaded": true})
		defer a.DB.Update(rep, map[string]any{"s3_uploaded": false})
		for _, available := range []bool{true, false} {
			f.Reply = func(cmd string) remote.Result {
				if strings.Contains(cmd, "lsjson") {
					return remote.Result{Stdout: `{"Size":4}`}
				}
				if available && strings.Contains(cmd, "storage:replica/") {
					return remote.Result{Stdout: "data-more"}
				}
				return remote.Result{Code: 1}
			}
			var buf strings.Builder
			var size int64
			ok, err := StreamReplica(t.Context(), a, app.ServerOf(a.DB, r), b, x, func(n int64) { size = n }, &buf)
			if err != nil || ok != available || ok && (buf.String() != "data" || size != 4) || !ok && size != 0 {
				t.Fatal(ok, err, size, buf.String())
			}
		}
		sftp := a.DB.Create("s3_storages", map[string]any{"name": "SFTP", "team_id": 0, "type": "sftp", "endpoint": "sftp://1.1.1.1/backup", "key": "user", "secret": "fixture", "sftp_host_key": "ssh-ed25519 fixture"})
		extra := a.DB.Create(replicaTable(b), map[string]any{"execution_id": x.ID(), "s3_storage_id": sftp.ID(), "s3_uploaded": true})
		defer a.DB.Delete(extra)
		f.Reply = func(cmd string) remote.Result {
			if !strings.Contains(cmd, "host_keys = ssh-ed25519 fixture") {
				return remote.Result{Code: 1}
			}
			if strings.Contains(cmd, "lsjson") {
				return remote.Result{Stdout: `{"Size":4}`}
			}
			return remote.Result{Stdout: "data-excess"}
		}
		var buf strings.Builder
		var size int64
		ok, err := StreamReplica(t.Context(), a, app.ServerOf(a.DB, r), b, x, func(n int64) { size = n }, &buf)
		if !ok || err != nil || size != 4 || buf.String() != "data" {
			t.Fatal("SFTP replica", ok, err, size)
		}
	})
	if x.Bool("s3_uploaded") || x.Bool("local_storage_deleted") || x.Str("status") != "success" || x.Int("size") != 123 || !strings.Contains(x.Str("message"), "replica") || a.DB.Count(replicaTable(b), "s3_uploaded = 1") != 1 {
		t.Fatal(x.Str("message"), f.Calls())
	}
}
func TestStorageValidation(t *testing.T) {
	for raw, want := range map[string]string{"s3.example.com": "https://s3.example.com", "http://192.168.1.50:9000": "http://192.168.1.50:9000", "http:/192.168.1.50:9000": "http:/192.168.1.50:9000", "minio.internal:9000": "https://minio.internal:9000", "ftp://s3.example.com": "ftp://s3.example.com", "https://bucket.nyc3.digitaloceanspaces.com": "https://nyc3.digitaloceanspaces.com"} {
		if got := S3Endpoint(raw); got != want {
			t.Error(raw, got)
		}
	}
	a := apptest.New(t)
	s := a.DB.Create("s3_storages", map[string]any{"name": "test", "key": "example", "secret": "sample", "endpoint": "https://s3.amazonaws.com", "bucket": "bucket", "team_id": 0})
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		if r.Header.Get("Authorization") == "" || r.URL.Query().Get("list-type") != "2" {
			t.Error("missing signature or list query")
		}
		if r.URL.Host == "bucket.s3.amazonaws.com" {
			return 200, "<ListBucketResult/>"
		}
		return 400, "SecondLevelDomainForbidden"
	})
	if err := ValidateStorage(t.Context(), a, s); err != nil || s.Bool("use_path_style_endpoint") || !s.Bool("is_usable") {
		t.Fatal(err)
	}
	a.HTTP = apptest.HTTP(func(*http.Request) (int, string) { t.Error("contacted invalid storage"); return 500, "" })
	for _, endpoint := range []string{"http://127.0.0.1", "http://169.254.169.254", "http://[::1]", "https://10.0.0.1"} {
		s.Set("endpoint", endpoint)
		if ValidateStorage(t.Context(), a, s) == nil {
			t.Error(endpoint)
		}
	}
	for host, want := range map[string]bool{"oss-cn-hangzhou.aliyuncs.com": false, "cos.ap.myqcloud.com": false, "aliyuncs.com.example.com": true, "s3.amazonaws.com": true} {
		if PathStyle(host) != want {
			t.Error(host)
		}
	}
}
func TestRecoverVolume(t *testing.T) {
	a, r, f := fixture(t, "standalone_redis", map[string]any{})
	b := volumeSchedule(a, r)
	f.Reply = func(cmd string) remote.Result {
		if strings.Contains(cmd, "docker ps") {
			return remote.Result{Stdout: "abc123abc123"}
		}
		if strings.Contains(cmd, "docker start") {
			return remote.Result{Code: 1}
		}
		return remote.Result{Stdout: "99"}
	}
	if Backup(t.Context(), a, b, "") == nil {
		t.Fatal("ignored restart failure")
	}
	x := a.DB.One(executionTable(b), "1=1")
	if !x.Bool("stop_recovery_pending") || x.Str("status") != "failed" {
		t.Fatal("recovery not recorded")
	}
	f.Reply = nil
	if err := recoverVolumes(t.Context(), a, x.ID()); err != nil {
		t.Fatal(err)
	}
	if a.DB.Find(x.T.Name, x.ID()).Bool("stop_recovery_pending") {
		t.Fatal("still pending")
	}
}

func TestRetentionPerDatabase(t *testing.T) {
	a, r, _ := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "test"})
	b := schedule(a, r)
	active := map[string]bool{"a": true, "b": true}
	var rows []*store.Row
	for i, name := range []string{"a", "b", "a", "old", "b"} {
		rows = append(rows, a.DB.Create(executionTable(b), map[string]any{scheduleKey(b): b.ID(), "database_name": name, "size": 1 << 30, "created_at": store.Now().AddDate(0, 0, -10-i)}))
	}
	for _, tc := range []struct {
		setting string
		want    string
	}{{"days", "old,b"}, {"amount", "a,old,b"}, {"max_storage", "old,b"}} {
		key := "database_backup_retention_" + tc.setting + "_locally"
		b.Set(key, 1)
		if tc.setting == "days" {
			b.Set(key, 2)
		}
		var got []string
		for _, x := range expired(rows, b, "locally", active) {
			got = append(got, x.Str("database_name"))
		}
		if strings.Join(got, ",") != tc.want {
			t.Errorf("%s: %v", tc.setting, got)
		}
		b.Set(key, 0)
	}
}

func TestRetentionPerReplica(t *testing.T) {
	for _, volume := range []bool{false, true} {
		a, r, _ := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "test"})
		b := schedule(a, r)
		field := "database_backup_retention_amount_s3"
		if volume {
			b = volumeSchedule(a, r)
			field = "retention_amount_s3"
		}
		a.DB.Update(b, map[string]any{"save_s3": true, field: 1})
		var targets []*store.Row
		for _, name := range []string{"first", "second"} {
			targets = append(targets, a.DB.Create("s3_storages", map[string]any{"team_id": 0, "name": name, "bucket": name, "key": "example", "secret": "sample", "endpoint": "https://s3.amazonaws.com"}))
		}
		for i := range 2 {
			values := map[string]any{scheduleKey(b): b.ID(), "database_name": "a", "created_at": store.Now().AddDate(0, 0, -i), "status": "success", "filename": a.BasePath + "/backups/" + store.String(i) + ".dmp", "s3_uploaded": i == 1}
			if volume {
				delete(values, "database_name")
			}
			x := a.DB.Create(executionTable(b), values)
			for k, s := range targets {
				a.DB.Create(replicaTable(b), map[string]any{"execution_id": x.ID(), "s3_storage_id": s.ID(), "s3_uploaded": i == 1 || k == 0})
			}
		}
		w := backup{App: a, ctx: t.Context(), schedule: b, resource: r, server: app.ServerOf(a.DB, r)}
		a.HTTP = apptest.HTTP(func(*http.Request) (int, string) { return 403, "denied" })
		if w.retention() == nil || a.DB.Count(executionTable(b), "s3_storage_deleted=0") != 2 || a.DB.Count(replicaTable(b), "s3_storage_deleted=1") != 0 {
			t.Fatal("failed delete lost history")
		}
		var calls []string
		a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
			calls = append(calls, req.URL.Host+req.URL.Path)
			return 204, ""
		})
		if err := w.retention(); err != nil {
			t.Fatal(err)
		}
		if len(calls) != 1 || !strings.Contains(calls[0], "first") || a.DB.Count(replicaTable(b), "s3_storage_deleted=1") != 1 || a.DB.Count(executionTable(b), "s3_storage_deleted=1") != 0 {
			t.Fatal("wrong replica removed")
		}
		old := a.DB.One(executionTable(b), "s3_uploaded=1")
		a.DB.Exec("DELETE FROM s3_storages WHERE id=?", targets[1].ID())
		if err := w.retention(); err != nil || len(calls) != 1 {
			t.Fatal("attempted to delete from missing destination", err)
		}
		old = a.DB.Find(executionTable(b), old.ID())
		if old == nil || !old.Bool("s3_storage_deleted") {
			t.Fatal("lost local archive or kept missing replica")
		}
		a.DB.Update(old, map[string]any{"local_storage_deleted": true})
		if err := w.retention(); err != nil || a.DB.Find(executionTable(b), old.ID()) != nil {
			t.Fatal("execution without copies retained", err)
		}
	}
}

func TestServiceDatabaseBackups(t *testing.T) {
	a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "test"})
	service := a.DB.Create("services", map[string]any{"name": "stack", "docker_compose_raw": "services: {}", "server_id": 0, "environment_id": r.Int("environment_id"), "destination_type": app.Class("standalone_dockers"), "destination_id": 0})
	f.Reply = func(cmd string) remote.Result {
		if strings.Contains(cmd, "stat -c") {
			return remote.Result{Stdout: "100"}
		}
		return remote.Result{Stdout: "db"}
	}
	for _, tc := range []struct{ image, bin, env string }{{"supabase/postgres:15", "pg_dump", "PGHOST=127.0.0.1"}, {"mysql:8", "mysqldump", "--no-tablespaces"}, {"mariadb:11", "mariadb-dump", "MARIADB_DATABASE"}, {"mongo:8", "mongodump", "MONGO_INITDB_ROOT_USERNAME"}} {
		db := a.DB.Create("service_databases", map[string]any{"name": "db", "service_id": service.ID(), "image": tc.image, "status": "running"})
		b := schedule(a, db)
		if err := Backup(t.Context(), a, b, ""); err != nil {
			t.Fatal(err)
		}
		calls := strings.Join(f.Calls(), "\n")
		if strings.Contains(tc.bin, "dump") && (tc.bin == "mysqldump" || tc.bin == "mariadb-dump") {
			for _, piece := range []string{"unset MYSQL_PWD", `-u "$user" -N`, `export MYSQL_PWD="$root_password"`} {
				if !strings.Contains(calls, piece) {
					t.Error(piece)
				}
			}
		}
		if !strings.Contains(calls, tc.bin) || !strings.Contains(calls, tc.env) || !strings.Contains(calls, "db-"+service.UUID()) {
			t.Fatal(tc.image, calls)
		}
		if tc.bin == "mongodump" {
			continue
		}
		if row := a.DB.One(executionTable(b), scheduleKey(b)+"=?", b.ID()); row.Str("database_name") != "db" {
			t.Fatal(tc.image, row.Str("database_name"))
		}
		for _, all := range []bool{false, true} {
			a.DB.Update(b, map[string]any{"dump_all": all, "databases_to_backup": "shop,blog"})
			if err := Backup(t.Context(), a, b, ""); err != nil {
				t.Fatal(err)
			}
			want := "db,shop,blog"
			if all {
				want += ",all"
			}
			if names := a.DB.Value("SELECT group_concat(database_name, ',' ORDER BY id) FROM scheduled_database_backup_executions WHERE scheduled_database_backup_id=? AND status='success'", b.ID()); names != want {
				t.Fatal(tc.image, names)
			}
		}
	}
}

func TestVolumeDriverOptions(t *testing.T) {
	for _, tc := range []struct {
		driver, kind, device, opts string
		host                       bool
	}{
		{"local", "", "", "", false}, {"local", "none", "/srv/data", "rw, bind", true}, {"local", "ext4", "/dev/example", "", true}, {"local", "nfs4", ":/data", "rw", false}, {"local", "cifs", "//host/share", "", false}, {"local", "tmpfs", "tmpfs", "", false}, {"local", "nfs", "/data", "rbind", true}, {"other", "ext4", "/dev/example", "", false},
	} {
		if hostVolume(tc.driver, map[string]string{"type": tc.kind, "device": tc.device, "o": tc.opts}) != tc.host {
			t.Error(tc)
		}
	}
}

func TestVolumeClone(t *testing.T) {
	a, r, f := fixture(t, "standalone_redis", map[string]any{})
	v := a.DB.One("local_persistent_volumes", "resource_id=? AND resource_type=?", r.ID(), app.Class(r.T.Name))
	f.Reply = func(cmd string) remote.Result {
		return remote.Result{Stdout: `[{"Driver":"local","Options":{"type":"none","device":"/srv/data","o":"bind"}}]`}
	}
	if err := cloneVolume(a, app.Job{Context: t.Context(), Args: map[string]any{"source_volume": "source", "target_volume": v.Str("name"), "volume_id": v.ID(), "source_server_id": 0}}); err != nil {
		t.Fatal(err)
	}
	calls := strings.Join(f.Calls(), "\n")
	if !strings.Contains(calls, "com.docker.compose.project="+r.UUID()) || strings.Contains(calls, "/srv/data") || strings.Contains(calls, "cp -a") || !a.DB.Find(v.T.Name, v.ID()).Bool("ignores_compose_driver_options") {
		t.Fatal(calls)
	}
}

func TestMissingBackups(t *testing.T) {
	a, r, _ := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "test"})
	d := a.DB
	notify.Register(a)
	channel := d.One("discord_notification_settings", "team_id=0")
	a.HTTP = apptest.HTTP(func(*http.Request) (int, string) { return 400, "" })
	for _, b := range []*store.Row{schedule(a, r), volumeSchedule(a, r)} {
		old := store.Now().AddDate(0, 0, -5)
		d.Update(channel, map[string]any{"discord_enabled": false, "discord_webhook_url": "https://discord.example.org"})
		d.Update(b, map[string]any{"enabled": true, "missing_backup_notification_days": 2, "created_at": old})
		checkMissing(a, b.T.Name)
		d.Update(channel, map[string]any{"discord_enabled": true})
		for _, change := range []map[string]any{{"enabled": false}, {"enabled": true, "missing_backup_notification_days": 0}, {"missing_backup_notification_days": 2, "created_at": store.Now()}} {
			d.Update(b, change)
			checkMissing(a, b.T.Name)
		}
		count := func() int64 { return store.ToInt(d.Value("SELECT count(*) FROM jobs WHERE kind='notify'")) }
		if count() != 0 || d.Count("notification_throttles", "notifiable_type=?", b.T.Name) != 0 {
			t.Fatal("premature notification")
		}
		d.Update(b, map[string]any{"created_at": old})
		checkMissing(a, b.T.Name)
		checkMissing(a, b.T.Name)
		if count() != 1 {
			t.Fatal("missing or duplicate notification", b.T.Name)
		}
		var values map[string]any
		if err := json.Unmarshal([]byte(store.String(d.Value("SELECT args FROM jobs WHERE kind='notify'"))), &values); err != nil {
			t.Fatal(err)
		}
		if err := a.Jobs.Kind("notify").Run(app.Job{Context: t.Context(), Args: values}); err == nil {
			t.Fatal("expected provider error")
		}
		d.Exec("DELETE FROM jobs WHERE kind='notify'")
		if d.Count("notification_throttles", "notifiable_type=?", b.T.Name) != 0 {
			t.Fatal("failure did not release claim", b.T.Name)
		}
		checkMissing(a, b.T.Name)
		d.Exec("UPDATE notification_throttles SET sent_at=?", old)
		x := d.Create(executionTable(b), map[string]any{scheduleKey(b): b.ID(), "status": "success", "created_at": old.AddDate(0, 0, 1)})
		if b.T.Name == schedules {
			d.Delete(x)
		}
		checkMissing(a, b.T.Name)
		checkMissing(a, b.T.Name)
		if count() != 2 {
			t.Fatal("missing rearmed notification", b.T.Name, count())
		}
		d.Exec("DELETE FROM jobs WHERE kind='notify'")
	}
}

func TestPartialVolumeUpload(t *testing.T) {
	a, r, f := fixture(t, "standalone_redis", map[string]any{})
	b := volumeSchedule(a, r)
	s := a.DB.Create("s3_storages", map[string]any{"name": "Archive", "key": "example", "secret": "sample", "endpoint": "https://s3.amazonaws.com", "bucket": "archives", "team_id": 0})
	a.DB.Update(b, map[string]any{"save_s3": true, "s3_storage_id": s.ID(), "disable_local_backup": true})
	status := 500
	a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) { return status, "sample" })
	f.Reply = func(cmd string) remote.Result {
		if strings.Contains(cmd, "rcat ") {
			return remote.Result{Code: 1, Stderr: "sample"}
		}
		return remote.Result{}
	}
	if err := Backup(t.Context(), a, b, ""); err == nil {
		t.Fatal("stream failure was ignored")
	}
	x := a.DB.One(executionTable(b), "1=1")
	if !x.Bool("s3_cleanup_pending") || strings.Contains(x.Str("message"), "sample") {
		t.Fatal("missing cleanup or credential in error")
	}
	status = 204
	f.Reply = nil
	if err := recoverVolumes(t.Context(), a, x.ID()); err != nil {
		t.Fatal(err)
	}
	if a.DB.Find(x.T.Name, x.ID()).Bool("s3_cleanup_pending") || a.DB.Count(replicaTable(b), "s3_storage_deleted=1") != 1 {
		t.Fatal("cleanup incomplete")
	}
}

func TestRevalidationCursor(t *testing.T) {
	exists := func(file string) bool { _, err := os.Stat(file); return err == nil }
	a := apptest.New(t)
	file := filepath.Join(a.DataDir, "storage-validation.cursor")
	for _, name := range []string{"first", "second"} {
		s := a.DB.Create("s3_storages", map[string]any{"name": name, "key": "example", "secret": "sample", "endpoint": "https://s3.amazonaws.com", "bucket": name, "team_id": 0, "is_usable": false})
		if name == "first" {
			if err := os.WriteFile(file, []byte(s.Str("id")), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	var calls int
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) { calls++; return 200, "<ListBucketResult/>" })
	if err := revalidate(t.Context(), a, time.Now()); err != nil || calls != 0 || !exists(file) {
		t.Fatal("lost cursor on timeout")
	}
	if err := revalidate(t.Context(), a, time.Now().Add(time.Minute)); err != nil || calls != 1 || exists(file) || !a.DB.One("s3_storages", "name='second'").Bool("is_usable") {
		t.Fatal("did not resume")
	}
	a.DB.Exec("UPDATE s3_storages SET id=0 WHERE name='first'")
	a.DB.Create("s3_storages", map[string]any{"name": "third", "key": "example", "secret": "sample", "endpoint": "https://s3.amazonaws.com", "bucket": "third", "team_id": 0, "is_usable": false})
	calls = 0
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		calls++
		if strings.Contains(r.URL.String(), "first") {
			return 403, "denied"
		}
		return 200, "<ListBucketResult/>"
	})
	if err := revalidate(t.Context(), a, time.Now().Add(time.Minute)); err != nil || calls != 2 || a.DB.Find("s3_storages", 0).Bool("is_usable") || !a.DB.One("s3_storages", "name='third'").Bool("is_usable") {
		t.Fatal("zero id, failure or usable storage", calls, err)
	}
}

func TestStorageFailureMail(t *testing.T) {
	a := apptest.New(t)
	a.UpdateSettings(map[string]any{"resend_enabled": true, "smtp_from_address": "sender@example.com"})
	s := a.DB.Create("s3_storages", map[string]any{"name": "Backup", "team_id": 0, "endpoint": "https://s3.amazonaws.com", "key": "test", "secret": "sample", "bucket": "backup", "is_usable": true})
	code, mails := 403, 0
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		if r.Method == "POST" {
			mails++
			return 200, `{"id":"sent"}`
		}
		return code, ""
	})
	for _, n := range []int{403, 403, 200, 403} {
		code = n
		_ = ValidateStorage(t.Context(), a, a.DB.Find("s3_storages", s.ID()))
	}
	if mails != 2 {
		t.Fatal(mails)
	}
}
func TestBackupCompression(t *testing.T) {
	a := apptest.New(t)
	s := a.DB.Find("servers", 0)
	for _, v := range []int{0, 25, 30, 50, 75, 100, 150} {
		a.DB.Update(app.SettingsOf(a.DB, s), map[string]any{"backup_compression_cpu_percentage": v})
		if v == 0 || v == 30 || v > 100 {
			v = 25
		}
		if cmd := compressor(a.DB, s); !strings.Contains(cmd, "* "+store.String(v)+" + 99") || !strings.Contains(cmd, "command -v pigz") || !strings.Contains(cmd, "pigz -3 -p") || !strings.Contains(cmd, "gzip -3") {
			t.Fatal(cmd)
		}
	}
}

func TestVolumeRecoveryExclusion(t *testing.T) {
	a, r, f := fixture(t, "standalone_redis", map[string]any{})
	b := volumeSchedule(a, r)
	x := a.DB.Create(executionTable(b), map[string]any{scheduleKey(b): b.ID(), "stop_container_ids": []string{"aaaaaaaaaaaa", "bbbbbbbbbbbb", "cccccccccccc"}, "stop_recovery_pending": true})
	release := ClaimBackup(a, b)
	if err := recoverVolumes(t.Context(), a, x.ID()); err != nil || len(f.Calls()) != 0 {
		t.Fatal("recovered during live backup")
	}
	release()
	if err := recoverVolumes(t.Context(), a, 0); err != nil || len(f.Calls()) != 0 {
		t.Fatal("ignored heartbeat")
	}
	f.Reply = func(script string) remote.Result {
		cmd := exec.Command("bash", "-ec", `docker(){
 if [ "$1" = inspect ];then
 case "$4" in aaaaaaaaaaaa) echo "Error: no such object: $4" >&2;return 1;; *) echo false;; esac
 else test "$2" != bbbbbbbbbbbb;fi
 }
 `+script)
		if err := cmd.Run(); err != nil {
			return remote.Result{Code: 1}
		}
		return remote.Result{}
	}
	if recoverVolumes(t.Context(), a, x.ID()) == nil {
		t.Fatal("missed failed restart")
	}
	x = a.DB.Find(x.T.Name, x.ID())
	if ids := x.List("stop_container_ids"); len(ids) != 1 || ids[0] != "bbbbbbbbbbbb" || !x.Bool("recovery_needs_attention") {
		t.Fatal(ids)
	}
	f.Calls()
	if err := recoverVolumes(t.Context(), a, 0); err != nil || len(f.Calls()) != 0 {
		t.Fatal("automatic retry")
	}
	f.Reply = nil
	if err := recoverVolumes(t.Context(), a, x.ID()); err != nil || a.DB.Find(x.T.Name, x.ID()).Bool("stop_recovery_pending") {
		t.Fatal("manual recovery", err)
	}
}

func TestUserDatabaseNamedCoolify(t *testing.T) {
	a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "example", "postgres_db": "appdb"})
	a.DB.Update(r, map[string]any{"name": "coolify-db", "status": "running:healthy"})
	b := schedule(a, r)
	f.Reply = func(string) remote.Result { return remote.Result{Stdout: "128"} }
	if err := Backup(t.Context(), a, b, ""); err != nil {
		t.Fatal(err)
	}
	x := a.DB.One(executionTable(b), "1=1")
	calls := strings.Join(f.Calls(), " ")
	if strings.Contains(calls, "exec coolify-db ") || x.Str("database_name") != "appdb" || !strings.Contains(x.Str("filename"), "/backups/databases/") || !strings.Contains(calls, r.UUID()) {
		t.Fatal(x.Str("filename"))
	}
}

func TestArchiveReplicas(t *testing.T) {
	a, r, _ := fixture(t, "standalone_redis", map[string]any{})
	for _, b := range []*store.Row{schedule(a, r), volumeSchedule(a, r)} {
		x := a.DB.Create(executionTable(b), map[string]any{scheduleKey(b): b.ID(), "status": "success", "filename": a.BasePath + "/backups/sample.dmp", "local_storage_deleted": true})
		var primary *store.Row
		for _, bucket := range []string{"secondary", "primary"} {
			s := a.DB.Create("s3_storages", map[string]any{"name": bucket, "team_id": 0, "endpoint": "https://s3.amazonaws.com", "bucket": bucket, "key": "test", "secret": "example", "use_path_style_endpoint": true, "is_usable": true})
			a.DB.Create(replicaTable(b), map[string]any{"execution_id": x.ID(), "s3_storage_id": s.ID(), "s3_uploaded": true})
			if bucket == "primary" {
				primary = s
				a.DB.Update(b, map[string]any{"s3_storage_id": s.ID()})
			}
		}
		if link := ArchiveURL(a, b, x); !strings.Contains(link, "/primary/") || !strings.Contains(link, "response-content-disposition") {
			t.Fatal("missing primary")
		}
		a.DB.Update(primary, map[string]any{"is_usable": false})
		if !strings.Contains(ArchiveURL(a, b, x), "/secondary/") {
			t.Fatal("no fallback")
		}
		a.DB.Exec("UPDATE "+replicaTable(b)+" SET s3_storage_deleted=1 WHERE execution_id=?", x.ID())
		if ArchiveURL(a, b, x) != "" {
			t.Fatal("returned deleted replica")
		}
	}
}

func TestDumpFailures(t *testing.T) {
	a, r, f := fixture(t, "standalone_mysqls", map[string]any{"mysql_root_password": "private-root", "mysql_password": "private-user"})
	a.DB.Update(r, map[string]any{"status": "running:healthy"})
	b := schedule(a, r)
	a.DB.Update(b, map[string]any{"timeout": 600, "databases_to_backup": "primary,secondary"})
	a.Jobs.Register("notify", app.Kind{Run: func(app.Job) error { return nil }})
	server := app.ServerOf(a.DB, r)
	for _, tc := range []struct {
		code   int
		reason string
	}{{1, "failed login"}, {124, "timeout of 600 seconds"}, {137, "SIGKILL"}, {143, "SIGTERM"}, {255, "SSH connection"}} {
		user := "root"
		if tc.code == 137 {
			user = "deploy"
		}
		a.DB.Update(server, map[string]any{"user": user})
		f.Reply = func(cmd string) remote.Result {
			if strings.Contains(cmd, "mysqldump") && strings.Contains(cmd, "secondary") {
				message := "last progress line"
				if tc.code == 1 {
					message = tc.reason
				}
				if tc.code == 124 {
					message = "private-root command"
				}
				return remote.Result{Code: tc.code, Stderr: message}
			}
			return remote.Result{Stdout: "123"}
		}
		if err := Backup(t.Context(), a, b, ""); err == nil {
			t.Fatal("missing failure")
		}
		out := strings.Join(f.Calls(), "\n")
		if strings.Count(out, "mysqldump") != 2 || !strings.Contains(out, "rm -f --") || !strings.Contains(out, "chmod 700") || strings.Contains(out, "chown") != (user == "deploy") || user == "deploy" && !strings.Contains(out, "deploy:deploy") {
			t.Fatal(tc, out)
		}
		rows := a.DB.All(executionTable(b), "1 ORDER BY id DESC LIMIT 2")
		if rows[0].Str("status") != "failed" || rows[1].Str("status") != "success" || rows[0].Null("finished_at") || rows[1].Null("finished_at") {
			t.Error("incorrect execution states")
		}
		message := rows[0].Str("message")
		notice := store.String(a.DB.Value("SELECT json_extract(args,'$.output') FROM jobs WHERE kind='notify' ORDER BY id DESC LIMIT 1"))
		if tc.code == 124 && (!strings.HasPrefix(message, "The backup stopped with exit code 124: it did not finish within the backup timeout of 600 seconds.") || !strings.HasSuffix(message, "The backup timeout of 600 seconds has passed.")) {
			t.Error(message)
		}
		if tc.code != 1 && !strings.HasPrefix(message, "The backup stopped with exit code "+strconv.Itoa(tc.code)+":") || !strings.Contains(message, tc.reason) || notice != message || strings.Contains(message, "private-root") || tc.code > 124 && !strings.Contains(message, "last progress line") || tc.code == 1 && message != tc.reason {
			t.Error(tc, message, notice)
		}
	}
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Minute))
	defer cancel()
	if err := Backup(ctx, a, b, ""); err == nil || !strings.Contains(err.Error(), "exit code 124") || len(f.Calls()) > 0 {
		t.Error("ignored deadline", err)
	}
}

func TestBackupProgressAndRotation(t *testing.T) {
	type fields = map[string]any
	a, r, f := fixture(t, "standalone_postgresqls", fields{"postgres_password": "example"})
	a.DB.Update(r, fields{"status": "running:healthy"})
	b := schedule(a, r)
	table := executionTable(b)
	a.DB.Update(b, fields{"databases_to_backup": "first,second,third", "database_backup_retention_amount_locally": 1})
	f.Reply = func(cmd string) remote.Result {
		if strings.Contains(cmd, "pg_dump") && strings.Contains(cmd, "second") {
			return remote.Result{Code: 1, Stderr: "database missing"}
		}
		return remote.Result{Stdout: "128"}
	}
	a.DB.On(table, func(_ *store.DB, event store.Event, x *store.Row) {
		if event == store.Saving && !x.Stored && x.Str("database_name") == "second" && b.Bool("enabled") {
			panic("failed insert")
		}
	})
	a.DB.Update(b, fields{"enabled": true})
	func() {
		defer func() {
			if recover() != "failed insert" {
				t.Error("missing insert failure")
			}
		}()
		_ = Backup(t.Context(), a, b, "")
	}()
	first := a.DB.One(table, "1")
	if first.Str("database_name") != "first" || first.Str("status") != "success" || first.Blank("filename") || first.Null("finished_at") || strings.Contains(strings.Join(f.Calls(), " "), "rm -f") {
		t.Fatal("earlier dump lost")
	}
	a.DB.Update(b, fields{"enabled": false})
	if Backup(t.Context(), a, b, "") == nil {
		t.Fatal("missing error")
	}
	rows := a.DB.All(table, "1 ORDER BY id")
	if len(rows) != 3 || a.DB.Find(table, first.ID()) != nil || !strings.Contains(strings.Join(f.Calls(), " "), "rm -f -- "+remote.Quote(first.Str("filename"))) {
		t.Fatal("retention failed", len(rows))
	}
	for i, status := range []string{"success", "failed", "success"} {
		if rows[i].Str("database_name") != []string{"first", "second", "third"}[i] || rows[i].Str("status") != status || rows[i].Null("finished_at") {
			t.Fatal("wrong status", i)
		}
	}
	a.DB.Update(b, fields{"dump_all": true})
	w := backup{App: a, ctx: t.Context(), resource: r, schedule: b, server: app.ServerOf(a.DB, r), kind: "postgresql"}
	for range 2 {
		a.DB.Create(table, fields{scheduleKey(b): b.ID(), "database_name": "all", "filename": a.BasePath + "/backups/" + store.NewID() + ".dmp", "status": "success"})
	}
	f.Reply = func(string) remote.Result { return remote.Result{Code: 1, Stderr: "denied"} }
	if w.retention() == nil || a.DB.Count(table, "local_storage_deleted=0") != 5 {
		t.Fatal("lost file after failed deletion")
	}
	f.Reply = nil
	if err := w.retention(); err != nil || a.DB.Count(table, "status='success'") != 1 || a.DB.One(table, "status='success'").Str("database_name") != "all" {
		t.Fatal("dump-all retention", err)
	}
	f.Reply = func(cmd string) remote.Result {
		if strings.Contains(cmd, "rm -f") && strings.Contains(cmd, "/backups/") {
			return remote.Result{Code: 1, Stderr: "denied"}
		}
		return remote.Result{Stdout: "128"}
	}
	if err := Backup(t.Context(), a, b, ""); err != nil {
		t.Fatal("retention changed backup result", err)
	}
	if a.DB.Count(table, "status='success' AND database_name='all'") != 2 {
		t.Fatal("expected a single new full dump and an undeleted old archive")
	}
}

func TestArchiveDeletion(t *testing.T) {
	a, r, f := fixture(t, "standalone_redis", map[string]any{})
	server := app.ServerOf(a.DB, r)
	s := a.DB.Create("s3_storages", map[string]any{"name": "storage", "team_id": 0, "endpoint": "https://s3.example.test", "use_path_style_endpoint": true, "bucket": "backups", "key": "example", "secret": "sample"})
	for _, code := range []int{301, 302, 303, 307, 308, 204} {
		calls := 0
		a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
			calls++
			if req.Method != "DELETE" || req.URL.Path != "/backups/data/coolify/backups/db/old.dmp" || req.URL.Query().Get("X-Amz-Signature") == "" {
				t.Fatal("unexpected S3 delete")
			}
			return code, ""
		})
		err := transfer(t.Context(), a, server, s, "delete", "", "/data/coolify/backups/db/old.dmp")
		if calls != 1 || (err == nil) != (code == 204) {
			t.Error(code, calls, err)
		}
	}
	s.Set("type", "webdav").Set("endpoint", "https://s3.amazonaws.com/root")
	if err := transfer(t.Context(), a, server, s, "delete", "", "/data/coolify/backups/db/old.dmp"); err != nil {
		t.Fatal(err)
	}
	cmd := f.Calls()[0]
	if strings.Count(cmd, "rmdir ") != 4 || strings.Contains(cmd, "rmdirs") || !strings.Contains(cmd, "storage:data/coolify/backups/db") || !strings.Contains(cmd, "|| exit 0") {
		t.Fatal("unbounded cleanup")
	}
}

func TestSQLiteDump(t *testing.T) {
	for _, pipeline := range []string{"false | gzip", "(echo partial; false) | gzip", "echo sample | false", "echo sample | gzip"} {
		script := dumpScript(pipeline)
		out, err := exec.Command("sh", "-c", script).Output()
		if err == nil {
			unzip := exec.Command("gzip", "-dc")
			unzip.Stdin = strings.NewReader(string(out))
			if content, err := unzip.Output(); err != nil || string(content) != "sample\n" {
				t.Fatal("invalid compressed dump")
			}
		}
		if (err == nil) != (!strings.Contains(pipeline, "false")) {
			t.Error(pipeline, err)
		}
	}
	a, r, f := fixture(t, "standalone_sqlites", map[string]any{"image": "sqlite", "sqlite_databases": "main.db"})
	a.DB.Update(r, map[string]any{"status": "running:healthy"})
	b := schedule(a, r)
	f.Reply = func(cmd string) remote.Result {
		if strings.Contains(cmd, "VACUUM INTO") {
			return remote.Result{Code: 1, Stderr: "failed dump"}
		}
		return remote.Result{}
	}
	if err := Backup(t.Context(), a, b, ""); err == nil {
		t.Fatal("ignored dump failure")
	}
	calls := strings.Join(f.Calls(), "\n")
	if !strings.Contains(calls, "bash -o pipefail") || !strings.Contains(calls, "rm -f --") || !strings.Contains(calls, "sqlite-backup-main.db-") || !a.DB.Exists(executionTable(b), "status='failed' AND filename IS NULL") {
		t.Fatal(calls)
	}
	for _, data := range []string{"", "CREATE TABLE t (x TEXT);", "SQLite format 3\x00" + strings.Repeat("\x00", 84)} {
		dir := t.TempDir()
		cmd := exec.Command("sh", "-c", `backup=archive
stream(){ cat; }
fail(){ echo "$1" >&2; exit 1; }
sqlite3(){ touch restored; }
`+fragment("sqlite"))
		cmd.Dir = dir
		cmd.Stdin = strings.NewReader(data)
		out, err := cmd.CombinedOutput()
		if err != nil && !strings.Contains(string(out), "The backup is not a SQLite database. Nothing was changed.") {
			t.Fatal(string(out))
		}
		_, marker := os.Stat(filepath.Join(dir, "restored"))
		_, temp := os.Stat(filepath.Join(dir, "archive.db"))
		if (err == nil) != strings.HasPrefix(data, "SQLite") || (err == nil) != (marker == nil) || !os.IsNotExist(temp) {
			t.Fatal(err, marker, temp)
		}
	}
}

func TestCloneDestinations(t *testing.T) {
	a, r, f := fixture(t, "standalone_redis", map[string]any{})
	d := a.DB
	to := d.Create("servers", map[string]any{"name": "target", "team_id": 0, "user": "deploy", "port": 22, "ip": "192.0.2.10", "private_key_id": 0})
	v := d.One("local_persistent_volumes", "resource_type=? AND resource_id=?", app.Class(r.T.Name), r.ID())
	service := d.Create("services", map[string]any{"name": "cache", "docker_compose_raw": "services: {}", "server_id": 0, "environment_id": r.Int("environment_id"), "destination_id": 0, "destination_type": app.Class("standalone_dockers")})
	part := d.Create("service_databases", map[string]any{"service_id": service.ID(), "name": "cache", "image": "redis"})
	application := d.Create("applications", map[string]any{"name": "web", "environment_id": r.Int("environment_id"), "git_repository": "", "git_branch": "", "build_pack": "dockerimage", "destination_id": 0, "destination_type": app.Class("standalone_dockers")})
	for _, tc := range []struct {
		info, want                   string
		remote, copy, plain, invalid bool
	}{
		{"[]", "", false, false, false, false},
		{`[{"Driver":"local"}]`, "docker volume create --label", false, true, true, false},
		{`[{"Driver":"rclone","Options":{"remote":"minio:bucket"}}]`, "--driver 'rclone' --opt 'remote=minio:bucket'", false, true, false, false},
		{`[{"Driver":"local","Options":{"o":"rw,bind","device":"/srv/app"}}]`, "sudo sh -c", true, false, true, false},
		{`[{"Driver":"local","Options":{"type":"nfs","device":":/storage"}}]`, "device=:/storage", true, true, false, false},
		{`[{"Driver":"local","Options":{"type":"nfs","o":"a'b;echo"}}]`, remote.Quote("o=a'b;echo"), false, true, false, false},
		{`[{"Driver":"local","Options":{"--help":"bad"}}]`, "", false, false, false, true},
	} {
		owner, project := application, application
		if tc.remote {
			owner, project = part, service
		}
		v = d.Find(v.T.Name, v.ID())
		d.Update(v, map[string]any{"resource_type": app.Class(owner.T.Name), "resource_id": owner.ID(), "ignores_compose_driver_options": false})
		j := app.Job{Context: t.Context(), Args: map[string]any{"source_volume": "source", "target_volume": v.Str("name"), "volume_id": v.ID(), "source_server_id": 0}}
		if tc.remote {
			j.Args["target_server_id"] = to.ID()
		}
		f.Reply = func(cmd string) remote.Result {
			if strings.Contains(cmd, "mktemp") {
				return remote.Result{Stdout: "/var/tmp/lighter-clone.A123456789"}
			}
			if strings.Contains(cmd, "volume inspect") {
				return remote.Result{Stdout: tc.info}
			}
			return remote.Result{}
		}
		err := cloneVolume(a, j)
		out := strings.Join(f.Calls(), "\n")
		if (err != nil) != tc.invalid || !strings.Contains(out, tc.want) || strings.Contains(out, "volume create") != (tc.want != "") || strings.Contains(out, "com.docker.compose.project="+project.UUID()) != (tc.want != "") || strings.Contains(out, "/srv/app") || (strings.Contains(out, "cp -a") || strings.Contains(out, "upload ")) != tc.copy || d.Find(v.T.Name, v.ID()).Bool("ignores_compose_driver_options") != tc.plain {
			t.Errorf("%v %v %s", tc, err, out)
		}
	}
}

func TestReplicaDiagnostics(t *testing.T) {
	a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "db-password"})
	a.DB.Update(r, map[string]any{"status": "running"})
	a.Jobs.Register("notify", app.Kind{})
	a.HTTP = apptest.HTTP(func(*http.Request) (int, string) { return 204, "" })
	for _, b := range []*store.Row{schedule(a, r), volumeSchedule(a, r)} {
		a.DB.Update(b, map[string]any{"save_s3": true})
		if b.T.Name == volumes {
			a.DB.Update(b, map[string]any{"stop_during_backup": false})
		}
		var secrets []string
		for _, name := range []string{"main", "second"} {
			s := a.DB.Create("s3_storages", map[string]any{"name": name, "team_id": 0, "key": name + "-access", "secret": name + "-secret", "bucket": name, "endpoint": "https://s3.amazonaws.com", "is_usable": true})
			secrets = append(secrets, s.Str("key"), s.Str("secret"))
			a.DB.Create(strings.TrimSuffix(b.T.Name, "s")+"_s3_storage", map[string]any{scheduleKey(b): b.ID(), "s3_storage_id": s.ID()})
		}
		f.Reply = func(cmd string) remote.Result {
			if strings.Contains(cmd, "copyto ") {
				return remote.Result{Code: 1, Stderr: "rclone: upload rejected for " + strings.Join(secrets, " / ")}
			}
			return remote.Result{Stdout: "128"}
		}
		if err := Backup(t.Context(), a, b, ""); err != nil {
			t.Fatal(err)
		}
		x := a.DB.One(executionTable(b), "1=1")
		rows := a.DB.All(replicaTable(b), "execution_id=?", x.ID())
		if x.Str("status") != "success" || x.Bool("local_storage_deleted") || len(rows) != 2 {
			t.Fatal("missing local archive or destination")
		}
		notice := store.String(a.DB.Value("SELECT json_extract(args,'$.output') FROM jobs WHERE kind='notify' ORDER BY id DESC LIMIT 1"))
		for _, msg := range []string{x.Str("message"), notice, rows[0].Str("message"), rows[1].Str("message")} {
			if !strings.Contains(msg, "rclone: upload rejected") {
				t.Error("missing reason")
			}
			for _, secret := range secrets {
				if strings.Contains(msg, secret) {
					t.Fatal("storage credential disclosed")
				}
			}
		}
	}
}

func TestBackupPermissions(t *testing.T) {
	for _, user := range []string{"root", "ubuntu"} {
		a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "test"})
		a.DB.Update(r, map[string]any{"status": "running"})
		a.DB.Update(a.DB.Find("servers", 0), map[string]any{"user": user})
		f.Reply = func(string) remote.Result { return remote.Result{Stdout: "123"} }
		if err := Backup(t.Context(), a, schedule(a, r), ""); err != nil {
			t.Fatal(err)
		}
		commands := strings.Join(f.Calls(), "\n")
		mkdir, restrict, dump := strings.Index(commands, "mkdir -p '"), strings.Index(commands, "chmod 700 '"), strings.Index(commands, "pg_dump")
		if mkdir < 0 || restrict < mkdir || dump < restrict || user == "root" && strings.Contains(commands, "chown") || user != "root" && (!strings.Contains(commands, "sudo chmod 700") || !strings.Contains(commands, "chown -h ubuntu:ubuntu") || !strings.Contains(commands, "chmod o-rwx")) {
			t.Error(user, commands)
		}
	}
}

func TestRevalidationRestart(t *testing.T) {
	a := apptest.New(t)
	const kind = "revalidate_unusable_s3_storages"
	const key = "kernel:" + kind
	q := app.NewJobs(a)
	run := app.Kind{Run: func(j app.Job) error { return revalidate(j.Context, a, time.Now().Add(time.Minute)) }}
	q.Register(kind, run)
	q.PushOnce(key, kind, nil)
	q.Stop()
	q = app.NewJobs(a)
	defer q.Stop()
	q.Register(kind, run)
	q.PushOnce(key, kind, nil)
	if a.DB.Value("SELECT count(*) FROM jobs WHERE key=?", key) != int64(1) {
		t.Fatal("duplicate dispatch after restart")
	}
	q.Drain()
	if a.DB.Value("SELECT count(*) FROM jobs WHERE key=?", key) != int64(0) {
		t.Fatal("abandoned lock")
	}
}

func TestClickhouseVolume(t *testing.T) {
	a, r, f := fixture(t, "standalone_clickhouses", map[string]any{"clickhouse_admin_password": "test"})
	mount := "volume 3f1c0ffee"
	f.Reply = func(cmd string) remote.Result {
		if strings.Contains(cmd, "docker inspect --format '{{range .Mounts}}") {
			return remote.Result{Stdout: mount}
		}
		return remote.Result{}
	}
	if err := Start(t.Context(), a, r); err == nil || !strings.Contains(err.Error(), "unnamed Docker volume 3f1c0ffee") {
		t.Fatal(err)
	}
	if calls := strings.Join(f.Calls(), "\n"); strings.Contains(calls, "docker rm") {
		t.Error(calls)
	}
	for keep, removed := range map[any]bool{nil: false, false: true} {
		if err := stop(t.Context(), a, r, app.Job{Args: map[string]any{"keep_anonymous_data_volume": keep}}); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.Join(f.Calls(), "\n"), "docker rm -f") != removed {
			t.Error("container removed", !removed)
		}
	}
	for _, name := range []string{"x/../../../srv/other-app-data", "../etc", "/srv/data", ""} {
		mount = "volume " + name
		if KeepAnonymousVolume(t.Context(), a, a.DB, r) {
			t.Error("accepted", name)
		}
	}
	mount = "volume 3f1c0ffee"
	where := "resource_id=? AND resource_type=? AND mount_path='/var/lib/clickhouse'"
	if !KeepAnonymousVolume(t.Context(), a, a.DB, r) || a.DB.One("local_persistent_volumes", where, r.ID(), app.Class(r.T.Name)).Str("name") != "3f1c0ffee" || a.DB.Count("local_persistent_volumes", where, r.ID(), app.Class(r.T.Name)) != 1 {
		t.Error("volume not kept")
	}
	if AnonymousVolume(t.Context(), a, r) != "" || StartBlocked(t.Context(), a, r) != nil {
		t.Error("still blocked")
	}
}

func TestBackupAdmission(t *testing.T) {
	a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "example", "status": "running"})
	d := a.DB
	d.Update(r, map[string]any{"status": "running"})
	f.Reply = func(string) remote.Result { return remote.Result{Stdout: "512"} }
	for _, b := range []*store.Row{schedule(a, r), volumeSchedule(a, r)} {
		d.Update(b, map[string]any{"enabled": false, "timeout": 120})
		kind := strings.TrimSuffix(strings.TrimPrefix(b.T.Name, "scheduled_"), "s")
		run := a.Jobs.Kind(kind).Run
		j := app.Job{Context: t.Context(), Args: map[string]any{"id": b.ID(), "scheduled": true}}
		if err := run(j); err != nil || d.Count(executionTable(b), "") != 0 {
			t.Fatal("disabled schedule ran", err)
		}
		j.Args["scheduled"] = false
		release := ClaimBackup(a, b)
		err := run(j)
		release()
		if err != nil || d.Count(executionTable(b), "") != 0 {
			t.Fatal("overlapping backup", err)
		}
		if b.T.Name == volumes {
			continue
		}
		for _, age := range []int{241, 119} {
			x := d.Create(executionTable(b), map[string]any{scheduleKey(b): b.ID(), "status": "running"})
			d.Exec("UPDATE "+executionTable(b)+" SET created_at=? WHERE id=?", store.Now().Add(-time.Duration(age)*time.Second), x.ID())
		}
		if err := run(j); err != nil {
			t.Fatal(err)
		}
		if d.Count(executionTable(b), "status='running' AND finished_at IS NULL") != 1 || d.Count(executionTable(b), "status='failed' AND finished_at IS NOT NULL AND message LIKE '%exceeded maximum allowed time%'") != 1 || d.Count(executionTable(b), "status='success'") != 1 {
			t.Fatal("stale and manual backup status")
		}
	}
}

func TestBackupStorageMissing(t *testing.T) {
	a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "example", "status": "running"})
	a.DB.Update(r, map[string]any{"status": "running"})
	f.Reply = func(string) remote.Result { return remote.Result{Stdout: "512"} }
	for _, id := range []any{nil, 12345} {
		b := schedule(a, r)
		a.DB.Update(b, map[string]any{"save_s3": true, "s3_storage_id": id, "disable_local_backup": true})
		if err := Backup(t.Context(), a, b, ""); err != nil {
			t.Fatal(err)
		}
		x := a.DB.One(executionTable(b), scheduleKey(b)+"=?", b.ID())
		want := "null"
		if id != nil {
			want = "12345"
		}
		if b.Bool("save_s3") || !b.Null("s3_storage_id") || x.Str("status") != "success" || x.Bool("local_storage_deleted") || !strings.Contains(x.Str("message"), "storage ID: "+want) {
			t.Fatal(id, x.Str("message"))
		}
	}
}

type storageCall struct {
	apptest.Remote
	call remote.Call
}

func (s *storageCall) Do(_ context.Context, c remote.Call) (remote.Result, error) {
	s.call = c
	return remote.Result{}, nil
}

func TestStorageCredentials(t *testing.T) {
	a, r, _ := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "example"})
	runner := &storageCall{}
	a.Remote = runner
	server := app.ServerOf(a.DB, r)
	for _, user := range []string{"root", "deploy"} {
		server.Set("user", user)
		for _, flag := range []bool{false, true} {
			s := a.DB.Create("s3_storages", map[string]any{"team_id": 0, "name": "offsite", "key": "example-access", "secret": "example-secret", "bucket": "archives", "region": "us-west-1", "endpoint": "https://s3.amazonaws.com/path", "use_path_style_endpoint": flag, "skip_tls_verification": flag})
			for op, source := range map[string]string{"upload": "/tmp/backup.sql", "stream": "type=volume,src=cache,dst=/source,readonly"} {
				if _, err := rclone(t.Context(), a, server, s, op, source, "dump"); err != nil {
					t.Fatal(err)
				}
				c := runner.call
				if strings.Contains(c.Command, "example-") || !strings.Contains(c.Command, "--retries 3") || strings.Contains(c.Command, "--retries-sleep 10s") != (op == "upload") || strings.Contains(c.Command, base64.StdEncoding.EncodeToString([]byte(s.Str("secret")))) || strings.HasPrefix(c.Command, "sudo docker run") != (user != "root") || !strings.Contains(c.Command, "--mount ") || strings.Contains(c.Command, "--no-check-certificate") != flag {
					t.Fatal("unsafe transfer command", op)
				}
				for _, part := range []string{"access_key_id = example-access", "secret_access_key = example-secret", "force_path_style = " + strconv.FormatBool(flag), "region = us-west-1", "max_upload_parts = 1000", "endpoint = https://s3.amazonaws.com/path"} {
					if !strings.Contains(c.Input, part) {
						t.Error("missing storage configuration", op, strings.Split(part, " ")[0])
					}
				}
			}
		}
	}

}
func TestBackupPaths(t *testing.T) {
	a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "example"})
	d := a.DB
	svc := d.Create("services", map[string]any{"name": "stack", "docker_compose_raw": "services: {}", "server_id": 0, "environment_id": r.Int("environment_id"), "destination_type": app.Class("standalone_dockers"), "destination_id": 0})
	db := d.Create("service_databases", map[string]any{"service_id": svc.ID(), "image": "postgres:16", "name": "invalid name", "status": "running"})
	b := schedule(a, db)
	for _, bad := range []string{"invalid name", "bad\nname", "bad'quote"} {
		d.Update(db, map[string]any{"name": bad})
		if err := Backup(t.Context(), a, b, ""); err == nil || !strings.Contains(err.Error(), "Invalid database container") || len(f.Calls()) != 0 {
			t.Fatal("unsupported service container", err)
		}
	}
	d.Update(db, map[string]any{"name": "pg-main_db.1"})
	d.Update(b, map[string]any{"databases_to_backup": "safe_db-1,../db name"})
	f.Reply = func(string) remote.Result { return remote.Result{Stdout: "128"} }
	if err := Backup(t.Context(), a, b, ""); err != nil {
		t.Fatal(err)
	}
	rows := d.All(executionTable(b), "1 ORDER BY id")
	if len(rows) != 2 {
		t.Fatal(len(rows))
	}
	for i, part := range []string{"safe_db-1", "..-db-name"} {
		if !strings.HasSuffix(rows[i].Str("filename"), "-"+rows[i].UUID()+".dmp") || !strings.Contains(rows[i].Str("filename"), "/stack-pg-main_db.1-"+svc.UUID()+"/pg-dump-"+part+"-") {
			t.Error(rows[i].Str("filename"))
		}
	}
	commands := strings.Join(f.Calls(), "\n")
	for _, piece := range []string{strings.Trim(remote.Quote("docker exec 'pg-main_db.1-"+svc.UUID()+"' sh"), "'"), "PGUSER", "POSTGRESQL_USERNAME", "pg_dump --format=custom", "../db name"} {
		if !strings.Contains(commands, piece) {
			t.Error(piece)
		}
	}
	if strings.Contains(commands, "--no-owner") || strings.Contains(commands, "--no-acl") {
		t.Error("dump discarded ownership")
	}
}

func TestArchiveDestinations(t *testing.T) {
	a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "example"})
	d := a.DB
	d.Update(r, map[string]any{"status": "running"})
	for _, b := range []*store.Row{schedule(a, r), volumeSchedule(a, r)} {
		settings := map[string]any{"save_s3": true, "disable_local_backup": true}
		if b.T.Name == volumes {
			settings["stop_during_backup"] = false
		}
		d.Update(b, settings)
		for _, bucket := range []string{"first", "second"} {
			s := d.Create("s3_storages", map[string]any{"name": bucket, "team_id": 0, "bucket": bucket, "key": "example", "secret": "sample", "endpoint": "https://s3.amazonaws.com"})
			d.Create(strings.TrimSuffix(b.T.Name, "s")+"_s3_storage", map[string]any{scheduleKey(b): b.ID(), "s3_storage_id": s.ID()})
		}
		for _, fail := range []bool{true, false} {
			f.Reply = func(cmd string) remote.Result {
				if fail && strings.Contains(cmd, "copyto ") && strings.Contains(cmd, "storage:first/") {
					return remote.Result{Code: 1}
				}
				return remote.Result{Stdout: "128"}
			}
			if err := Backup(t.Context(), a, b, ""); err != nil {
				t.Fatal(err)
			}
			x := d.One(executionTable(b), "1 ORDER BY id DESC")
			expected := 2
			if fail {
				expected = 1
			}
			if strings.Contains(strings.Join(f.Calls(), " "), "rm -f -- "+remote.Quote(x.Str("filename"))) == fail || x.Bool("local_storage_deleted") == fail || x.Bool("s3_uploaded") == fail || int(d.Count(replicaTable(b), "execution_id=? AND s3_uploaded=1", x.ID())) != expected || fail && !strings.Contains(x.Str("message"), "first") {
				t.Fatal(b.T.Name, fail, x.Str("message"))
			}
		}
	}
}

func TestRecoveryFailures(t *testing.T) {
	a, r, f := fixture(t, "standalone_redis", map[string]any{})
	a.Jobs.Register("notify", app.Kind{Run: func(app.Job) error { return nil }})
	db := a.DB
	b := volumeSchedule(a, r)
	s := db.Create("s3_storages", map[string]any{"team_id": 0, "name": "Archive", "endpoint": "https://s3.amazonaws.com", "region": "us-east-1", "bucket": "archive", "key": "key", "secret": "example"})
	x := db.Create(executionTable(b), map[string]any{scheduleKey(b): b.ID(), "stop_recovery_pending": true, "stop_container_ids": []string{"abcdef123456"}, "s3_cleanup_pending": true, "filename": a.BasePath + "/backups/example", "status": "failed"})
	db.Create(replicaTable(b), map[string]any{"execution_id": x.ID(), "s3_storage_id": s.ID()})
	f.Reply = func(string) remote.Result { return remote.Result{Code: 255} }
	code := "AccessDenied"
	calls := 0
	a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
		calls++
		if code == "" {
			return 204, ""
		}
		return 403, "<Error><Code>" + code + "</Code><Message>private</Message></Error>"
	})
	for i, tc := range []struct {
		code, want string
		manual     bool
	}{
		{"AccessDenied", "server_unreachable", false}, {"AccessDenied", "s3_auth", false}, {"NoSuchBucket", "s3_auth", false}, {"NoSuchBucket", "s3_bucket", true}, {"", "", true},
	} {
		code = tc.code
		if i == 1 {
			f.Reply = nil
		}
		id := int64(0)
		if tc.manual {
			id = x.ID()
		}
		err := recoverVolumes(t.Context(), a, id)
		if err != nil && strings.Contains(err.Error(), "private") {
			t.Fatal("provider message disclosed")
		}
		x = db.Find(x.T.Name, x.ID())
		if x.Str("recovery_error") != tc.want || x.Bool("recovery_needs_attention") != strings.HasPrefix(tc.want, "s3_") || x.Null("recovery_last_attempt_at") != (tc.want == "") {
			t.Fatal(i, x.Str("recovery_error"))
		}
	}
	if calls != 4 || db.Value("SELECT count(*) FROM jobs WHERE kind='notify' AND json_extract(args,'$.event')='recovery_failed'") != int64(1) {
		t.Fatal("retry or duplicate notification", calls)
	}
}

func TestRecoveryRetention(t *testing.T) {
	a, r, f := fixture(t, "standalone_redis", map[string]any{})
	b := volumeSchedule(a, r)
	a.DB.Update(b, map[string]any{"retention_amount_locally": 1})
	for _, flag := range []string{"stop_recovery_pending", "s3_cleanup_pending"} {
		for _, gone := range []bool{false, true} {
			a.DB.Create(executionTable(b), map[string]any{scheduleKey(b): b.ID(), "status": "success", "local_storage_deleted": gone, flag: true, "filename": a.BasePath + "/backups/pending.tar.gz"})
		}
	}
	a.DB.Create(executionTable(b), map[string]any{scheduleKey(b): b.ID(), "status": "success", "filename": a.BasePath + "/backups/latest.tar.gz"})
	w := backup{App: a, ctx: t.Context(), schedule: b, server: app.ServerOf(a.DB, r)}
	if err := w.retention(); err != nil || len(f.Calls()) != 0 || a.DB.Count(executionTable(b), "") != 5 {
		t.Fatal("removed pending recovery", err)
	}
}

func TestStorageDetachment(t *testing.T) {
	a, r, _ := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "example"})
	d := a.DB
	for _, b := range []*store.Row{schedule(a, r), volumeSchedule(a, r)} {
		x := d.Create(executionTable(b), map[string]any{scheduleKey(b): b.ID(), "status": "success", "s3_uploaded": false, "filename": "/tmp/backup"})
		var targets []*store.Row
		for _, name := range []string{"first", "second"} {
			s := d.Create("s3_storages", map[string]any{"team_id": 0, "name": name, "bucket": name, "endpoint": "https://s3.amazonaws.com", "key": "example", "secret": "sample"})
			targets = append(targets, s)
			d.Create(strings.TrimSuffix(b.T.Name, "s")+"_s3_storage", map[string]any{scheduleKey(b): b.ID(), "s3_storage_id": s.ID()})
			d.Create(replicaTable(b), map[string]any{"execution_id": x.ID(), "s3_storage_id": s.ID(), "s3_uploaded": true})
		}
		first, second := targets[0], targets[1]
		d.Update(b, map[string]any{"save_s3": true, "disable_local_backup": true, "s3_storage_id": first.ID()})
		d.Exec("CREATE TRIGGER reject_summary BEFORE UPDATE ON " + x.T.Name + " BEGIN SELECT RAISE(ABORT,'unavailable'); END")
		func() {
			defer func() {
				if recover() == nil {
					t.Fatal("missing rollback")
				}
			}()
			d.Delete(first)
		}()
		d.Exec("DROP TRIGGER reject_summary")
		b = d.Find(b.T.Name, b.ID())
		if len(Destinations(d, b)) != 2 || b.Int("s3_storage_id") != first.ID() || d.Exists(replicaTable(b), "execution_id=? AND s3_storage_deleted=1", x.ID()) {
			t.Fatal("partial detachment")
		}
		d.Delete(first)
		b = d.Find(b.T.Name, b.ID())
		if len(Destinations(d, b)) != 1 || b.Int("s3_storage_id") != second.ID() || !b.Bool("save_s3") || d.Find(x.T.Name, x.ID()).Bool("s3_storage_deleted") {
			t.Fatal("lost second copy")
		}
		d.Delete(second)
		b = d.Find(b.T.Name, b.ID())
		if b.Bool("save_s3") || b.Bool("disable_local_backup") || !b.Null("s3_storage_id") || !d.Find(x.T.Name, x.ID()).Bool("s3_storage_deleted") {
			t.Fatal("last copy still active")
		}
	}
}

func TestIncompleteReplicas(t *testing.T) {
	a, r, _ := fixture(t, "standalone_redis", map[string]any{})
	b := volumeSchedule(a, r)
	d := a.DB
	server := app.ServerOf(d, r)
	x := d.Create(executionTable(b), map[string]any{scheduleKey(b): b.ID(), "filename": a.BasePath + "/backups/test.tar.gz", "status": "failed", "s3_cleanup_pending": true, "local_storage_deleted": true})
	for _, name := range []string{"east", "west", "complete"} {
		s := d.Create("s3_storages", map[string]any{"name": name, "team_id": 0, "region": name, "bucket": name, "key": "example", "secret": "sample", "endpoint": "https://s3.amazonaws.com"})
		d.Create(replicaTable(b), map[string]any{"execution_id": x.ID(), "s3_storage_id": s.ID(), "s3_uploaded": name == "complete"})
	}
	calls := map[string]int{}
	a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
		for _, name := range []string{"east", "west", "complete"} {
			if strings.Contains(req.URL.Query().Get("X-Amz-Credential"), "/"+name+"/s3/") {
				calls[name]++
				if name == "west" && calls[name] == 1 {
					return 403, ""
				}
				return 204, ""
			}
		}
		return 500, "wrong region"
	})
	if cleanupPartial(t.Context(), a, server, b, x) == nil || !d.Find(x.T.Name, x.ID()).Bool("s3_cleanup_pending") {
		t.Fatal("lost pending cleanup")
	}
	if err := cleanupPartial(t.Context(), a, server, b, x); err != nil || d.Find(x.T.Name, x.ID()).Bool("s3_cleanup_pending") || calls["east"] != 1 || calls["west"] != 2 || calls["complete"] != 0 {
		t.Fatal(err, calls)
	}
	d.Exec("DELETE FROM s3_storages WHERE name='complete'")
	if err := DeleteArchive(t.Context(), a, server, b, x, true); err == nil || d.Find(x.T.Name, x.ID()).Bool("s3_storage_deleted") {
		t.Fatal("lost inaccessible replica")
	}
}

const rcloneImage = "/rclone/rclone:1.75.2@sha256:2687085f718d3c628f7fdfb77c52a1d344332aed543110bb88088f2c70d43eb5"

func TestRcloneTransfer(t *testing.T) {
	a, _, f := fixture(t, "standalone_redis", map[string]any{})
	h := a.DB.Find("servers", 0)
	s := a.DB.Create("s3_storages", map[string]any{"name": "Archive", "key": "example", "secret": "sample", "endpoint": "https://s3.amazonaws.com", "bucket": "archive", "team_id": 0})
	for _, tc := range []struct {
		user, registry, custom, want string
		fail                         bool
	}{
		{"root", "docker.io", "", "docker.io" + rcloneImage, false},
		{"ubuntu", "ghcr.io", "", "ghcr.io" + rcloneImage, true},
		{"root", "ghcr.io", "mirror.example.org/test:1", "mirror.example.org/test:1", true},
	} {
		h.Set("user", tc.user)
		a.UpdateSettings(map[string]any{"docker_registry_url": tc.registry})
		t.Setenv("RCLONE_IMAGE", tc.custom)
		ctx := t.Context()
		lifetime := "86400"
		if tc.fail {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, time.Hour)
			defer cancel()
			lifetime = "3900"
		}
		const file = "/data/db/pg-[1].dmp"
		f.Calls()
		if err := transfer(ctx, a, h, s, "upload", file, file); err != nil {
			t.Fatal(err)
		}
		cmd, _, _ := strings.Cut(f.Calls()[0], "\n<<< ")
		if strings.HasPrefix(cmd, "sudo ") != (tc.user != "root") || !strings.Contains(cmd, "--label coolify.type=rclone") || !strings.Contains(cmd, "--mount 'type=bind,src="+file+",dst=/backup/pg-[1].dmp,readonly'") || !strings.Contains(cmd, "'"+tc.want+"' "+lifetime+" sh -c") {
			t.Fatal(cmd)
		}
		// Run the actual inner shell with a failing or successful copy.
		script := `docker(){ while [ "$1" != "-c" ];do shift;done;shift;printf "%s" "$1"; }
 ` + strings.TrimPrefix(cmd, "sudo ")
		inner, err := exec.Command("sh", "-c", script).Output()
		if err != nil {
			t.Fatal(err)
		}
		code := "0"
		if tc.fail {
			code = "7"
		}
		run := `exec 3>&1; rclone(){ case "$*" in *copyto*) return ` + code + `;; *delete*) printf "%s" "$*" >&3;; esac; }
 ` + strings.ReplaceAll(string(inner), "/cfg/rclone.conf", filepath.Join(t.TempDir(), "config"))
		out, err := exec.Command("sh", "-c", run).CombinedOutput()
		if (err != nil) != tc.fail || tc.fail && err.Error() != "exit status 7" || !tc.fail && len(out) != 0 || tc.fail && !strings.Contains(string(out), `delete storage:archive/data/db/ --max-depth 1 --include /pg-\[1\].dmp.`+strings.Repeat("[0-9a-f]", 8)+".partial") {
			t.Fatal(string(out), err)
		}
	}
}

func TestBackupDuringOperation(t *testing.T) {
	a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "test"})
	d := a.DB
	d.Update(r, map[string]any{"status": "running:healthy"})
	b := schedule(a, r)
	key := "database-operation:" + r.UUID()
	a.Jobs.Register("notify", app.Kind{})
	for _, op := range []string{"database-start", "database_import"} {
		x := d.Create("activity_log", map[string]any{"description": "database operation", "subject_id": r.ID(), "subject_type": app.Class(r.T.Name), "properties": map[string]any{"operation": op, "status": "in_progress", "type_uuid": r.UUID(), "team_id": 0}})
		a.Jobs.PushOnce(key, strings.ReplaceAll(op, "-", "_"), map[string]any{"activity_id": x.ID()})
		if err := Backup(t.Context(), a, b, ""); err == nil || !strings.Contains(err.Error(), "operation") || len(f.Calls()) != 0 {
			t.Fatal("overlapping operation", err)
		}
		d.Exec("DELETE FROM jobs WHERE key=?", key)
		if err := Backup(t.Context(), a, b, ""); err == nil || len(f.Calls()) != 0 {
			t.Fatal("ignored active operation", op)
		}
		if d.Value("SELECT 1 FROM jobs WHERE kind='notify'") != nil || !d.Exists(executionTable(b), "status='failed' AND message LIKE 'Skipped%' AND filename IS NULL AND finished_at IS NOT NULL") {
			t.Fatal("skip generated an alert or invalid execution")
		}
		d.Exec("UPDATE activity_log SET updated_at=? WHERE id=?", store.Now().Add(-24*time.Hour), x.ID())
	}
	f.Reply = func(string) remote.Result { return remote.Result{Stdout: "512"} }
	for range 2 {
		if err := Backup(t.Context(), a, b, ""); err != nil {
			t.Fatal(err)
		}
	}
	if d.Value("SELECT COUNT(DISTINCT filename) FROM scheduled_database_backup_executions WHERE status='success'") != int64(2) {
		t.Fatal("archive names collided")
	}
}

func TestMissingServiceDatabaseName(t *testing.T) {
	a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "test"})
	d := a.DB
	s := d.Create("services", map[string]any{"name": "stack", "docker_compose_raw": "services: {}", "server_id": 0, "environment_id": r.Int("environment_id")})
	db := d.Create("service_databases", map[string]any{"service_id": s.ID(), "image": "mysql:8", "name": "db", "status": "running"})
	b := schedule(a, db)
	a.Jobs.Register("notify", app.Kind{Run: func(app.Job) error { return nil }})
	if err := Backup(t.Context(), a, b, ""); err == nil || !d.Exists(executionTable(b), "status='failed' AND message LIKE '%No database to back up%' AND finished_at IS NOT NULL") || d.Value("SELECT json_extract(args,'$.event') FROM jobs WHERE kind='notify'") != "backup_failed" {
		t.Fatal("missing failure", err)
	}
	if calls := strings.Join(f.Calls(), " "); !strings.Contains(calls, "MYSQL_DATABASE") || strings.Contains(calls, "mysqldump") {
		t.Error(calls)
	}
}

func TestFTPSCommands(t *testing.T) {
	a, r, _ := fixture(t, "standalone_redis", map[string]any{})
	a.UpdateSettings(map[string]any{"webhook_allow_localhost": true, "webhook_allowed_internal_hosts": []any{"localhost"}})
	f := &storageCall{}
	a.Remote = f
	s := a.DB.New("s3_storages", map[string]any{"type": "ftps", "key": "example:account", "secret": "test", "endpoint": "ftps://[2001:db8::1]:2222/backup"})
	config, _, err := rcloneConfig(a.DB, s)
	if err != nil || !strings.Contains(config, "host = 2001:db8::1\nport = 2222") || !strings.Contains(config, "user = example:account\n") {
		t.Fatal("FTPS config", err)
	}
	s.Set("endpoint", "ftps://localhost/backups")
	h := app.ServerOf(a.DB, r)
	for _, file := range []string{"a\rb", "a\nb", "a\x00b", "a\tb"} {
		if _, err := rclone(t.Context(), a, h, s, "stat", "", file); err == nil || f.call.Command != "" {
			t.Fatal("accepted control character")
		}
	}
	for _, op := range []string{"stat", "cat"} {
		if _, err := rclone(t.Context(), a, h, s, op, "", "a file"); err != nil {
			t.Fatal(err)
		}
		cmd := f.call.Command
		if !strings.Contains(cmd, "--add-host 'localhost=") || !strings.Contains(cmd, "--timeout 60s") || !strings.Contains(cmd, "--contimeout 15s") || strings.Contains(cmd, "example:account") {
			t.Fatal(cmd)
		}
	}
	s.Fill(map[string]any{"team_id": 0, "name": "Archive", "bucket": "backups"})
	a.DB.Save(s)
	b := volumeSchedule(a, r)
	x := a.DB.Create(executionTable(b), map[string]any{scheduleKey(b): b.ID(), "filename": "backup.tar.gz", "status": "success"})
	a.DB.Create(replicaTable(b), map[string]any{"execution_id": x.ID(), "s3_storage_id": s.ID(), "s3_uploaded": true})
	for _, data := range []string{"data", "data-more", "da"} {
		a.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
			if strings.Contains(cmd, "lsjson") {
				return remote.Result{Stdout: `{"Size":4}`}
			}
			return remote.Result{Stdout: data}
		}}
		var out strings.Builder
		ok, err := StreamReplica(t.Context(), a, h, b, x, func(int64) {}, &out)
		if !ok || (err == nil) != (data == "data") || out.String() != data[:min(4, len(data))] {
			t.Error(data, out.String(), err)
		}
	}
}

func TestVolumeStream(t *testing.T) {
	for _, code := range []int{0, 1, 2} {
		cmd := exec.Command("sh", "-c", "tar(){ return "+strconv.Itoa(code)+"; }; "+volumeTar)
		if err := cmd.Run(); (err != nil) != (code > 1) || code == 2 && cmd.ProcessState.ExitCode() != 2 {
			t.Error(code, err)
		}
	}
	for _, tc := range []struct {
		code, visible, size int
		success             bool
	}{{0, 1, 128, true}, {1, 3, 128, true}, {1, 1, 64, false}, {0, 1, 64, false}} {
		a, r, f := fixture(t, "standalone_redis", map[string]any{})
		b := volumeSchedule(a, r)
		s := a.DB.Create("s3_storages", map[string]any{"name": "Archive", "key": "example", "secret": "sample", "endpoint": "https://s3.amazonaws.com", "bucket": "archives", "team_id": 0})
		a.DB.Update(b, map[string]any{"save_s3": true, "s3_storage_id": s.ID(), "disable_local_backup": true})
		a.HTTP = apptest.HTTP(func(*http.Request) (int, string) { return 500, "" })
		reads := 0
		f.Reply = func(cmd string) remote.Result {
			switch {
			case strings.Contains(cmd, "rcat "):
				for _, flag := range []string{"tee /cfg/measure", "wc -c", "--s3-disable-checksum=false", "--mount", "/source,readonly"} {
					if !strings.Contains(cmd, flag) {
						t.Error(flag)
					}
				}
				return remote.Result{Code: tc.code, Stdout: "128\n", Stderr: "response lost"}
			case strings.Contains(cmd, "lsjson --stat"):
				reads++
				if reads < tc.visible {
					return remote.Result{Code: 1}
				}
				return remote.Result{Stdout: `{"Size":` + strconv.Itoa(tc.size) + `,"IsDir":false}`}
			case strings.Contains(cmd, "copyto "):
				t.Error("fell back to a local upload")
			}
			return remote.Result{}
		}
		err := Backup(t.Context(), a, b, "")
		x := a.DB.One(executionTable(b), "1")
		if (err == nil) != tc.success || x.Bool("s3_uploaded") != tc.success || !x.Bool("local_storage_deleted") || tc.success && (x.Int("size") != 128 || reads != tc.visible) || !tc.success && reads != 3 {
			t.Error(tc, err, reads)
		}
	}
}

func TestOrphanVolumeArchives(t *testing.T) {
	a, r, f := fixture(t, "standalone_redis", map[string]any{})
	d := a.DB
	b := volumeSchedule(a, r)
	s := d.Create("s3_storages", map[string]any{"name": "Historical", "team_id": 0, "bucket": "original", "key": "test", "secret": "example", "endpoint": "https://s3.example.test", "use_path_style_endpoint": true})
	x := d.Create(executionTable(b), map[string]any{scheduleKey(b): b.ID(), "filename": a.BasePath + "/backups/volumes/test/archive.tar.gz", "status": "success", "s3_storage_id": s.ID(), "s3_uploaded": true})
	status := 500
	calls := 0
	a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
		calls++
		if req.Method != "DELETE" || !strings.HasPrefix(req.URL.Path, "/original/") {
			t.Fatal("wrong archive destination")
		}
		return status, ""
	})
	d.Update(b, map[string]any{"backupable_id": b.Int("backupable_id") + 100})
	for range 2 {
		if err := recoverVolumes(t.Context(), a, 0); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 0 || d.Value("SELECT COUNT(*) FROM jobs WHERE kind='delete_orphan_volume_backup'") != int64(1) {
		t.Fatal("cleanup not queued exactly once")
	}
	job := map[string]any{"id": b.ID()}
	if err := a.Jobs.RunStep(t.Context(), "delete_orphan_volume_backup", job); err == nil || d.Find(volumes, b.ID()) == nil || d.Find(x.T.Name, x.ID()).Bool("s3_storage_deleted") {
		t.Error("lost execution after failed cleanup", err)
	}
	status = 204
	if err := a.Jobs.RunStep(t.Context(), "delete_orphan_volume_backup", job); err != nil || d.Find(volumes, b.ID()) != nil || d.Find(x.T.Name, x.ID()) != nil || calls != 2 || len(f.Calls()) != 0 {
		t.Error("cleanup", err, calls)
	}
}

func TestVolumeCloneArchives(t *testing.T) {
	a, _, f := fixture(t, "standalone_redis", map[string]any{})
	host := a.DB.Create("servers", map[string]any{"name": "target", "team_id": 0, "ip": "192.0.2.10", "private_key_id": 0})
	j := app.Job{Context: t.Context(), Args: map[string]any{"source_server_id": 0, "target_server_id": host.ID(), "source_volume": "src", "target_volume": "dst"}}
	for _, k := range []string{"source_volume", "target_volume"} {
		saved := j.Args[k]
		j.Args[k] = "vol/../other"
		if cloneVolume(a, j) == nil || len(f.Calls()) != 0 {
			t.Fatal(k)
		}
		j.Args[k] = saved
	}
	for _, user := range []string{"deploy", "root"} {
		a.DB.Exec("UPDATE servers SET user=?", user)
		for _, fail := range []bool{false, true} {
			f.Reply = func(cmd string) remote.Result {
				switch {
				case strings.Contains(cmd, "volume inspect"):
					return remote.Result{Stdout: `[{"Driver":"local"}]`}
				case strings.Contains(cmd, "mktemp"):
					return remote.Result{Stdout: "/var/tmp/lighter-clone.A123456789"}
				case fail && strings.Contains(cmd, "tar -C /source"):
					return remote.Result{Code: 1}
				}
				return remote.Result{}
			}
			err := cloneVolume(a, j)
			calls := strings.Join(f.Calls(), "\n")
			if (err != nil) != fail || strings.Count(calls, "rm -rf --") != 2 || user == "deploy" && strings.Count(calls, "mktemp -d") != 2 || user == "root" && strings.Count(calls, "mkdir -m 700") != 2 || strings.Contains(calls, "/tmp/clone-") {
				t.Error(user, fail, err, calls)
			}
		}
	}
}

func TestSkippedBackupDelivery(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	sched.Start(t.Context(), a)()
	const deliveries = "scheduled_job_deliveries"
	type args = map[string]any
	for _, kind := range []string{"database_backup", "volume_backup"} {
		fields := args{"frequency": "daily", "team_id": 0, "enabled": false}
		if kind == "database_backup" {
			fields["database_id"], fields["database_type"] = 1, app.Class("standalone_postgresqls")
		} else {
			fields["backupable_id"], fields["backupable_type"] = 1, app.Class("local_persistent_volumes")
		}
		b := a.DB.Create("scheduled_"+kind+"s", fields)
		for _, enabled := range []bool{false, true} {
			a.DB.Update(b, args{"enabled": enabled})
			if enabled {
				defer ClaimBackup(a, b)()
			}
			when := store.Now()
			if !enabled {
				when = when.Add(-time.Hour)
			}
			jobType := "database-backup"
			if kind == "volume_backup" {
				jobType = "volume-backup"
			}
			row := a.DB.Create(deliveries, args{"schedule_key": kind, "scheduled_for": when, "job_type": jobType, "resource_id": b.ID(), "status": "enqueued"})
			j := app.Job{Context: t.Context(), Args: args{"id": b.ID(), "scheduled": true, "occurrence": row.UUID()}}
			if err := a.Jobs.Kind(kind).Run(j); err != nil || a.DB.Find(deliveries, row.ID()).Str("status") != "skipped" || a.DB.Exists("scheduled_"+kind+"_executions", "1=1") {
				t.Error(kind, enabled, err)
			}
		}
	}
}

func TestVolumeEndpointPath(t *testing.T) {
	a, r, f := fixture(t, "standalone_redis", map[string]any{})
	b := volumeSchedule(a, r)
	s := a.DB.Create("s3_storages", map[string]any{"team_id": 0, "name": "path", "bucket": "archive", "key": "example", "secret": "sample", "endpoint": "https://8.8.8.8/storage/v1/s3"})
	a.DB.Update(b, map[string]any{"save_s3": true, "disable_local_backup": true, "stop_during_backup": false, "s3_storage_id": s.ID()})
	f.Reply = func(string) remote.Result { return remote.Result{Stdout: "128"} }
	if err := Backup(t.Context(), a, b, ""); err != nil {
		t.Fatal(err)
	}
	cmd := strings.Join(f.Calls(), " ")
	x := a.DB.One(executionTable(b), "1")
	if strings.Contains(cmd, "rcat ") || !strings.Contains(cmd, "copyto ") || !x.Bool("local_storage_deleted") || !x.Bool("s3_uploaded") {
		t.Fatal("expected a local archive followed by an upload")
	}
}

func TestReplicaWriteFailure(t *testing.T) {
	for _, fail := range []bool{false, true} {
		a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "example", "status": "running"})
		d := a.DB
		d.Update(r, map[string]any{"status": "running"})
		b := schedule(a, r)
		d.Update(b, map[string]any{"save_s3": true, "disable_local_backup": true})
		for _, name := range []string{"first", "second"} {
			s := d.Create("s3_storages", map[string]any{"team_id": 0, "name": name, "bucket": name, "region": name, "key": "example", "secret": "example", "endpoint": "https://s3.amazonaws.com"})
			d.Create("scheduled_database_backup_s3_storage", map[string]any{scheduleKey(b): b.ID(), "s3_storage_id": s.ID()})
			if name == "first" {
				d.Exec("CREATE TRIGGER fail_first BEFORE INSERT ON database_backup_s3_replicas WHEN NEW.s3_storage_id=" + s.Str("id") + " BEGIN SELECT RAISE(ABORT,'replica write error'); END")
			}
		}
		f.Reply = func(cmd string) remote.Result {
			if strings.Contains(cmd, "copyto ") {
				for _, bucket := range []string{"first", "second"} {
					if strings.Contains(cmd, "storage:"+bucket+"/") && !strings.Contains(cmd, "region = "+bucket) {
						t.Error("wrong region")
					}
				}
				if fail && strings.Contains(cmd, "storage:first/") {
					return remote.Result{Code: 1, Stderr: "access denied"}
				}
			}
			return remote.Result{Stdout: "128"}
		}
		if err := Backup(t.Context(), a, b, ""); err != nil {
			t.Fatal(err)
		}
		x := d.One(executionTable(b), "1")
		if x.Str("status") != "success" || x.Bool("s3_uploaded") || x.Bool("local_storage_deleted") || x.Bool("s3_storage_deleted") || !strings.Contains(x.Str("message"), "first: replica persistence failed") || strings.Contains(x.Str("message"), "access denied") != fail || d.Count(replicaTable(b), "s3_uploaded=1") != 1 || strings.Contains(strings.Join(f.Calls(), " "), "rm -f") {
			t.Fatal(x.Str("message"))
		}
	}
}

func TestRetentionWithLocalDisabled(t *testing.T) {
	for _, state := range []string{"none", "failed", "deleted", "live", "local"} {
		a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "example"})
		b := schedule(a, r)
		d := a.DB
		d.Update(b, map[string]any{"disable_local_backup": state != "local", "save_s3": true, "database_backup_retention_amount_locally": 1})
		s := d.Create("s3_storages", map[string]any{"team_id": 0, "name": "storage", "bucket": "test", "key": "example", "secret": "test", "endpoint": "https://s3.amazonaws.com"})
		for _, name := range []string{"old", "new"} {
			x := d.Create(executionTable(b), map[string]any{scheduleKey(b): b.ID(), "filename": a.BasePath + "/backups/" + name + ".dmp", "status": "success", "database_name": "db"})
			if state != "none" && state != "local" {
				d.Create(replicaTable(b), map[string]any{"execution_id": x.ID(), "s3_storage_id": s.ID(), "s3_uploaded": state != "failed", "s3_storage_deleted": state == "deleted"})
			}
		}
		w := backup{App: a, ctx: t.Context(), resource: r, schedule: b, server: app.ServerOf(d, r)}
		if err := w.retention(); err != nil {
			t.Fatal(err)
		}
		want := state == "live" || state == "local"
		old := d.One(executionTable(b), "filename LIKE '%old.dmp'")
		if strings.Contains(strings.Join(f.Calls(), " "), "/old.dmp") != want || (old == nil) != (state == "local") || old != nil && old.Bool("local_storage_deleted") != want || !d.Exists(executionTable(b), "filename LIKE '%new.dmp' AND local_storage_deleted=0") {
			t.Fatal(state)
		}
	}
}

func TestPostgresDumpQuoting(t *testing.T) {
	a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "example"})
	b := schedule(a, r)
	const name = "backup's db"
	f.Reply = func(string) remote.Result { return remote.Result{Stdout: "128"} }
	for _, image := range []string{"supabase/postgres:15", "postgres:16"} {
		a.DB.Update(r, map[string]any{"status": "running", "image": image})
		for _, all := range []bool{true, false} {
			a.DB.Update(b, map[string]any{"databases_to_backup": name, "dump_all": all})
			if err := Backup(t.Context(), a, b, ""); err != nil {
				t.Fatal(err)
			}
			calls := strings.Join(f.Calls(), " ")
			file := a.DB.One(executionTable(b), "1 ORDER BY id DESC").Str("filename")
			if strings.Contains(calls, "PGHOST=127.0.0.1") != strings.HasPrefix(image, "supabase/") || !strings.Contains(calls, strings.Trim(remote.Quote("docker exec "+remote.Quote(r.UUID())+" "), "'")) || !strings.Contains(calls, "mkdir -p "+remote.Quote(filepath.Dir(file))) || !strings.Contains(calls, "stat -c %s -- "+remote.Quote(file)) || !all && image == "postgres:16" && !strings.Contains(calls, strings.Trim(remote.Quote(" -- "+remote.Quote(name)+" > "), "'")) {
				t.Fatal(image, all, calls)
			}
		}
	}
}
