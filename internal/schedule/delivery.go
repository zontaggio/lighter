package schedule

import (
	"context"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/store"
)

const deliveries = "scheduled_job_deliveries"

// A queue row and its occurrence commit together. Only an unclaimed row may
// start after a restart. A claimed backup or task may already have had effects.
func installDeliveries(a *app.App) {
	recoverDeliveries(a, store.Now())
	for _, name := range []string{"database_backup", "volume_backup", "scheduled_task", "docker_cleanup"} {
		if !a.Jobs.Has(name) {
			continue
		}
		k := a.Jobs.Kind(name)
		run := k.Run
		k.Run = func(j app.Job) (err error) {
			uuid := j.Str("occurrence")
			if uuid == "" {
				return run(j)
			}
			now := store.Now()
			if a.DB.Exec("UPDATE scheduled_job_deliveries SET status='claimed',started_at=?,updated_at=? WHERE uuid=? AND status='enqueued' AND resource_id=? AND job_type=?", now, now, uuid, j.Int("id"), strings.ReplaceAll(name, "_", "-")) != 1 {
				return nil
			}
			status := "failed"
			defer func() {
				if err != nil && j.Attempt < k.Tries && j.Context.Err() == nil {
					status = "enqueued"
				}
				a.DB.Exec("UPDATE scheduled_job_deliveries SET status=?,updated_at=? WHERE uuid=? AND status='claimed'", status, store.Now(), uuid)
			}()
			if name == "scheduled_task" || name == "docker_cleanup" {
				// A running Docker command can finish after SSH disconnects. Give it
				// eight seconds of the worker's ten-second shutdown window to report
				// its result. Keep the original deadline and never replay a claim.
				parent := j.Context
				deadline, ok := parent.Deadline()
				if !ok {
					deadline = now.Add(k.Timeout)
				}
				ctx, cancel := context.WithDeadline(context.WithoutCancel(parent), deadline)
				defer cancel()
				stop := context.AfterFunc(parent, func() {
					timer := time.NewTimer(8 * time.Second)
					defer timer.Stop()
					select {
					case <-ctx.Done():
					case <-timer.C:
						cancel()
					}
				})
				defer stop()
				j.Context = ctx
			}
			err = run(j)
			if err == nil {
				status = "completed"
				if name == "scheduled_task" || name == "database_backup" || name == "volume_backup" || name == "docker_cleanup" {
					switch j.Str("task_result") {
					case "failed", "skipped":
						status = j.Str("task_result")
					}
				}
			}
			return err
		}
		a.Jobs.Register(name, k)
	}
}

func recoverDeliveries(a *app.App, now time.Time) {
	a.DB.Tx(func(d *store.DB) error {
		d.Exec("UPDATE scheduled_task_executions SET status='failed', finished_at=?, updated_at=?, message=? WHERE status='running' AND finished_at IS NULL", now, now, "Scheduled task interrupted by a restart.")
		for _, r := range d.All(deliveries, "status IN ('pending','enqueued','claimed') ORDER BY scheduled_for DESC") {
			key := r.Str("schedule_key")
			kind := strings.ReplaceAll(r.Str("job_type"), "-", "_")
			if table(kind) == "" || !a.Jobs.Has(kind) {
				continue
			}
			when := r.Time("scheduled_for")
			late := now.Sub(when) > time.Hour
			backup := kind == "volume_backup" || kind == "database_backup"
			newer := d.Exists(deliveries, "schedule_key=? AND scheduled_for>?", key, when)
			if r.Str("status") == "claimed" || late && (!backup || newer || now.Sub(when) > 24*time.Hour) {
				if kind == "volume_backup" && r.Str("status") != "claimed" {
					if b := d.Find("scheduled_volume_backups", r.Int("resource_id")); b != nil {
						const msg = "Skipped: the queued job did not start within 60 minutes."
						x := d.Create("scheduled_volume_backup_executions", args{"scheduled_volume_backup_id": b.ID(), "status": "failed", "message": msg, "finished_at": now})
						if a.Jobs.Has("notify") {
							a.Jobs.Enqueue(d, now, "", "notify", args{"event": "volume_backup_failed", "team": b.Int("team_id"), "backup_id": b.ID(), "execution_id": x.ID(), "output": msg})
						}
					}
				}
				d.Update(r, args{"status": "failed"})
				d.Exec("DELETE FROM jobs WHERE key=? AND json_extract(args,'$.occurrence')=?", key, r.UUID())
				continue
			}
			if d.Value("SELECT 1 FROM jobs WHERE key=? AND json_extract(args,'$.occurrence')=?", key, r.UUID()) != nil {
				continue
			}
			if d.Value("SELECT 1 FROM jobs WHERE key=?", key) != nil {
				d.Update(r, args{"status": "skipped"})
				continue
			}
			payload := r.Map("payload")
			if payload == nil {
				payload = args{}
			}
			payload["occurrence"], payload["id"] = r.UUID(), r.Int("resource_id")
			d.Update(r, args{"status": "enqueued", "enqueued_at": now})
			a.Jobs.Enqueue(d, now, key, kind, payload)
		}
		return nil
	})
	pruneDeliveries(a.DB, now)
}
func pruneDeliveries(d *store.DB, now time.Time) {
	d.Exec("DELETE FROM scheduled_job_deliveries WHERE (status IN ('completed','skipped') AND updated_at<?) OR (status='failed' AND created_at<?)", now.Add(-48*time.Hour), now.Add(-30*24*time.Hour))
}
