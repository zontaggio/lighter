package database

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/remote"
)

// A restart leaves no unfinished file, no stopped container, and no copy of the instance database.
func TestInterruptedBackups(t *testing.T) {
	a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "x"})
	dump, volume := schedule(a, r), volumeSchedule(a, r)
	file := a.BasePath + "/backups/databases/root-team-0/"
	running := a.DB.Create(executionTable(dump), map[string]any{scheduleKey(dump): dump.ID(), "filename": file + "cut.dmp"})
	good := a.DB.Create(executionTable(dump), map[string]any{scheduleKey(dump): dump.ID(), "filename": file + "good.dmp", "status": "success"})
	x := a.DB.Create(executionTable(volume), map[string]any{scheduleKey(volume): volume.ID(), "filename": a.BasePath + "/backups/volumes/cut.tar.gz", "stop_recovery_pending": true, "stop_container_ids": []string{"abc123abc123"}})
	snapshot := filepath.Join(a.DataDir, "backups", ".snapshot-1")
	archive := filepath.Join(a.DataDir, "backups", "lighter-20270101T000000Z-abcdefgh.tar.gz")
	os.MkdirAll(snapshot, 0o700)
	os.WriteFile(filepath.Join(snapshot, "APP_KEY"), []byte("key"), 0o600)
	os.WriteFile(archive, []byte("x"), 0o600)
	instance := a.DB.Create(schedules, map[string]any{"database_type": "instance", "database_id": 0, "team_id": 0, "frequency": "daily"})
	a.DB.Create(executionTable(instance), map[string]any{scheduleKey(instance): instance.ID(), "filename": archive})

	Recover(a)
	a.DB.Exec("UPDATE scheduled_database_backup_executions SET status='failed' WHERE status='running'") // the next call at the start
	a.Jobs.Drain()

	calls := strings.Join(f.Calls(), "\n")
	for _, want := range []string{"rm -f -- '" + file + "cut.dmp'", "volumes/cut.tar.gz'", "docker start 'abc123abc123'"} {
		if !strings.Contains(calls, want) {
			t.Error("missing:", want, calls)
		}
	}
	if strings.Contains(calls, "good.dmp") || a.DB.Find(good.T.Name, good.ID()).Blank("filename") || !a.DB.Find(running.T.Name, running.ID()).Blank("filename") {
		t.Error("wrong file removed")
	}
	if got := a.DB.Find(x.T.Name, x.ID()); got.Str("status") != "failed" || got.Bool("stop_recovery_pending") {
		t.Error("volume backup still open")
	}
	for _, path := range []string{snapshot, archive} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Error("left:", path)
		}
	}
}

// limited records the time limit of the long commands.
type limited struct {
	*apptest.Remote
	limits map[string]time.Duration
	hang   bool
}

func (r limited) Do(ctx context.Context, c remote.Call) (remote.Result, error) {
	if ctx.Err() != nil {
		return remote.Result{}, ctx.Err()
	}
	for _, name := range []string{"tar -C /source", "rclone"} {
		if strings.Contains(c.Script+c.Command, name) {
			r.limits[name] = c.Timeout
		}
	}
	if r.hang && strings.Contains(c.Script, "tar -C /source") {
		<-ctx.Done()
		return remote.Result{}, ctx.Err()
	}
	r.Remote.Do(ctx, c)
	return remote.Result{Stdout: "99"}, nil
}

// An archive and its upload may take as long as the schedule allows, not the hour of other commands.
func TestLongVolumeBackup(t *testing.T) {
	a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "x"})
	slow := limited{f, map[string]time.Duration{}, false}
	a.Remote = slow
	s := a.DB.Create("s3_storages", map[string]any{"team_id": 0, "name": "s", "region": "us-east-1", "key": "k", "secret": "s", "bucket": "b", "endpoint": "https://8.8.8.8", "is_usable": true})
	b := volumeSchedule(a, r)
	a.DB.Update(b, map[string]any{"timeout": 36000, "stop_during_backup": false, "save_s3": true, "s3_storage_id": s.ID()})
	if err := Backup(t.Context(), a, b, ""); err != nil {
		t.Fatal(err)
	}
	if len(slow.limits) != 2 {
		t.Fatal(slow.limits)
	}
	for name, limit := range slow.limits {
		if limit < 9*time.Hour {
			t.Error(name, limit)
		}
	}

	slow.hang = true
	a.Remote = slow
	a.DB.Update(b, map[string]any{"timeout": 1, "save_s3": false})
	f.Calls()
	if Backup(t.Context(), a, b, "") == nil {
		t.Fatal("no timeout")
	}
	if !strings.Contains(strings.Join(f.Calls(), "\n"), "rm -f -- ") {
		t.Error("the unfinished archive stays")
	}
}
