package database

import (
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/store"
)

// registerInterrupted removes the unfinished file of a database backup that a restart interrupted.
func registerInterrupted(a *app.App) {
	a.Jobs.Register("remove_interrupted_backup", app.Kind{Tries: 5, Backoff: 10 * time.Minute, Run: func(j app.Job) error {
		x := a.DB.Find("scheduled_database_backup_executions", j.Int("id"))
		if x == nil || x.Str("status") != "failed" {
			return nil
		}
		b := a.DB.Find(schedules, x.Int("scheduled_database_backup_id"))
		if b == nil {
			return nil
		}
		server := app.ServerOf(a.DB, backupResource(a.DB, b))
		if server == nil || server.Int("team_id") != b.Int("team_id") {
			return nil
		}
		return dropPartial(j.Context, a, server, x)
	}})
}

// Recover runs once before the workers start. No backup runs then, so each open one was interrupted.
func Recover(a *app.App) {
	work, _ := filepath.Glob(filepath.Join(a.DataDir, "backups", ".snapshot-*"))
	for _, dir := range work { // a copy of the database and the key
		if err := os.RemoveAll(dir); err != nil {
			slog.Error("remove an interrupted instance backup", "error", err)
		}
	}
	for _, x := range a.DB.All("scheduled_database_backup_executions", "status='running' AND filename IS NOT NULL") {
		if filepath.Dir(x.Str("filename")) == filepath.Join(a.DataDir, "backups") {
			if err := removeInstance(a, x); err != nil {
				slog.Error("remove an interrupted instance backup", "error", err)
			}
			continue
		}
		a.Jobs.Push("remove_interrupted_backup", map[string]any{"id": x.ID()})
	}
	// Containers that stopped for a backup must not wait for the next check.
	for _, x := range a.DB.All("scheduled_volume_backup_executions", "status='running'") {
		a.Jobs.PushAt(store.Now(), "volume-recovery:"+x.UUID(), "volume_backup_recovery", map[string]any{"id": x.ID()})
	}
}
