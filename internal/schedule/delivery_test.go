package schedule

import (
	"context"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/store"
	"testing"
	"time"
)

func TestDeliveryRecovery(t *testing.T) {
	a := apptest.New(t)
	now := store.Now()
	calls := make(chan int64, 8)
	for _, name := range []string{"database_backup", "scheduled_task"} {
		a.Jobs.Register(name, app.Kind{Run: func(j app.Job) error { calls <- j.Int("id"); return nil }})
	}
	for i, tc := range []struct {
		key, kind, status string
		age               time.Duration
	}{
		{"a", "scheduled-task", "claimed", time.Minute},
		{"b", "scheduled-task", "pending", 2 * time.Hour},
		{"c", "database-backup", "enqueued", 2 * time.Hour},
		{"d", "database-backup", "pending", 25 * time.Hour},
		{"e", "scheduled-task", "enqueued", time.Minute},
		{"c", "database-backup", "enqueued", 4 * time.Hour},
	} {
		r := a.DB.Create(deliveries, args{"schedule_key": tc.key, "scheduled_for": now.Add(-tc.age), "job_type": tc.kind, "resource_id": i, "status": tc.status})
		if i == 0 {
			a.Jobs.PushOnce("a", "scheduled_task", args{"id": i, "occurrence": r.UUID()})
		}
	}
	installDeliveries(a)
	recoverDeliveries(a, now)
	a.Jobs.Drain()
	if len(calls) != 2 || a.DB.Count(deliveries, "status='completed' AND resource_id IN (2,4)") != 2 || a.DB.Count(deliveries, "status='failed'") != 4 {
		t.Fatal(len(calls), a.DB.Rows("SELECT resource_id,status FROM scheduled_job_deliveries"))
	}
	recoverDeliveries(a, now)
	a.Jobs.Drain()
	if len(calls) != 2 {
		t.Fatal("duplicate execution")
	}
	pruneDeliveries(a.DB, now.Add(31*24*time.Hour))
	if a.DB.Count(deliveries, "1") != 0 {
		t.Fatal("retention")
	}
}

func TestClaimedTaskShutdown(t *testing.T) {
	a := apptest.New(t)
	parent, stop := context.WithCancel(t.Context())
	defer stop()
	calls := 0
	a.Jobs.Register("scheduled_task", app.Kind{Run: func(j app.Job) error {
		calls++
		stop()
		if err := j.Context.Err(); err != nil {
			return err
		}
		j.Args["task_result"] = "success"
		return nil
	}})
	installDeliveries(a)
	row := a.DB.Create(deliveries, args{"schedule_key": "scheduled-task:1", "scheduled_for": store.Now(), "job_type": "scheduled-task", "resource_id": 1, "status": "enqueued"})
	run := a.Jobs.Kind("scheduled_task").Run
	for _, ctx := range []context.Context{parent, t.Context()} {
		if err := run(app.Job{Context: ctx, Args: args{"id": 1, "occurrence": row.UUID()}}); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 || a.DB.Find(deliveries, row.ID()).Str("status") != "completed" {
		t.Fatal("lost or repeated task", calls)
	}
}

func TestExpiredVolumeBackup(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	now := store.Now()
	for _, name := range []string{"volume_backup", "notify"} {
		a.Jobs.Register(name, app.Kind{Run: func(app.Job) error { return nil }})
	}
	b := d.Create("scheduled_volume_backups", args{"team_id": 0, "frequency": "daily", "backupable_id": 1, "backupable_type": app.Class("local_persistent_volumes")})
	r := d.Create(deliveries, args{"schedule_key": "volume", "scheduled_for": now.Add(-36 * time.Hour), "job_type": "volume-backup", "resource_id": b.ID(), "status": "enqueued"})
	for range 2 {
		recoverDeliveries(a, now)
	}
	if d.Find(deliveries, r.ID()).Str("status") != "failed" || d.Count("scheduled_volume_backup_executions", "scheduled_volume_backup_id=? AND status='failed' AND finished_at IS NOT NULL AND message LIKE '%60 minutes%'", b.ID()) != 1 || d.Value("SELECT count(*) FROM jobs WHERE kind='notify' AND json_extract(args,'$.event')='volume_backup_failed'") != int64(1) || d.Value("SELECT 1 FROM jobs WHERE kind='volume_backup'") != nil {
		t.Fatal("stale backup redelivered or alert missing")
	}
}
