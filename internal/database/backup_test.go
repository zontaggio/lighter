package database

import (
	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/remote"
	"jangada/internal/store"
	"net/http"
	"strings"
	"testing"
	"time"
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
	if x.Bool("s3_uploaded") || x.Bool("local_storage_deleted") || x.Str("status") != "success" || x.Int("size") != 123 || !strings.Contains(x.Str("message"), "replica") || a.DB.Count(replicaTable(b), "s3_uploaded = 1") != 1 {
		t.Fatal(x.Str("message"), f.Calls())
	}
}
func TestStorageValidation(t *testing.T) {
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
