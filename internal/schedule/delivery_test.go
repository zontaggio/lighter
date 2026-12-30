package schedule

import (
	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/store"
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
