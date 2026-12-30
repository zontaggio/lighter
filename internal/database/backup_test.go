package database

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/notify"
	"jangada/internal/remote"
	"jangada/internal/store"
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
	a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "test"})
	b := schedule(a, r)
	a.DB.Update(b, map[string]any{"save_s3": true, "database_backup_retention_amount_s3": 1})
	var targets []*store.Row
	for _, name := range []string{"first", "second"} {
		targets = append(targets, a.DB.Create("s3_storages", map[string]any{"team_id": 0, "name": name, "bucket": name, "key": "example", "secret": "sample", "endpoint": "https://s3.amazonaws.com"}))
	}
	for i := range 2 {
		x := a.DB.Create(executionTable(b), map[string]any{scheduleKey(b): b.ID(), "database_name": "a", "created_at": store.Now().AddDate(0, 0, -i), "status": "success", "filename": a.BasePath + "/backups/" + store.String(i) + ".dmp", "s3_uploaded": i == 1})
		for k, s := range targets {
			a.DB.Create(replicaTable(b), map[string]any{"execution_id": x.ID(), "s3_storage_id": s.ID(), "s3_uploaded": i == 1 || k == 0})
		}
	}
	w := backup{App: a, ctx: t.Context(), schedule: b, resource: r, server: app.ServerOf(a.DB, r)}
	if err := w.retention(); err != nil {
		t.Fatal(err)
	}
	if calls := f.Calls(); len(calls) != 1 || !strings.Contains(calls[0], "storage:first/") || a.DB.Count(replicaTable(b), "s3_storage_deleted=1") != 1 || a.DB.Count(executionTable(b), "s3_storage_deleted=1") != 0 {
		t.Fatal("wrong replica removed")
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
	f.Reply = func(cmd string) remote.Result {
		if strings.Contains(cmd, "rcat ") || strings.Contains(cmd, "deletefile ") {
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
			return 200, "{}"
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
	for _, v := range []int{0, 25, 50, 75, 100, 150} {
		a.DB.Update(app.SettingsOf(a.DB, s), map[string]any{"backup_compression_cpu_percentage": v})
		if v == 0 || v > 100 {
			v = 25
		}
		if cmd := compressor(a.DB, s); !strings.Contains(cmd, "* "+store.String(v)+" + 99") || !strings.Contains(cmd, "gzip -3") {
			t.Fatal(cmd)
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
		if !strings.Contains(commands, "chmod 700 '") || strings.Contains(commands, "chown -h ubuntu:ubuntu") != (user != "root") {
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
	server := app.ServerOf(a.DB, r)
	f.Reply = func(string) remote.Result { return remote.Result{Stdout: "volume orphan"} }
	if err := Start(t.Context(), a, r); err == nil || !strings.Contains(err.Error(), "anonymous") {
		t.Fatal(err)
	}
	a.DB.Create("local_persistent_volumes", map[string]any{"resource_id": r.ID(), "resource_type": app.Class(r.T.Name), "mount_path": "/var/lib/clickhouse", "name": "orphan"})
	if anonymous(t.Context(), a, r, server) {
		t.Error("managed volume")
	}
}
