package schedule

import (
	"fmt"
	"io"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/session"
	"github.com/zontaggio/lighter/internal/store"
)

func registerCleanup(a *app.App) {
	a.Jobs.Register("cleanup_database", app.Kind{Run: func(app.Job) error { cleanupDatabase(a.DB, 60, true, io.Discard); return nil }})
}

func cleanupDatabase(d *store.DB, days int, apply bool, out io.Writer) {
	now := store.Now()
	before := now.AddDate(0, 0, -days)
	if !apply {
		fmt.Fprintln(out, "Dry run")
	}
	for _, x := range []struct {
		table, where string
		cutoff       any
	}{
		{"sessions", "last_activity < ?", now.Add(-session.Lifetime).Unix()},
		{"audit_events", "created_at < ?", now.AddDate(0, 0, -90)},
		{"activity_log", "created_at < ?", before},
		{"application_deployment_queues", "created_at < ?", before},
		{"scheduled_task_executions", "created_at < ?", before},
		{"scheduled_database_backup_executions", "created_at < ? AND status='failed'", before},
		{"github_runner_executions", "created_at < ? AND status NOT IN ('queued','provisioning','idle','running')", before},
	} {
		from := " FROM " + x.table + " WHERE " + x.where
		fmt.Fprintf(out, "Delete %d entries from %s.\n", store.ToInt(d.Value("SELECT COUNT(*)"+from, x.cutoff)), x.table)
		if apply {
			if x.table == "audit_events" {
				app.PruneAudit(d)
				continue
			}
			for d.Exec("DELETE FROM "+x.table+" WHERE id IN (SELECT id"+from+" LIMIT 1000)", x.cutoff) == 1000 {
			}
		}
	}
}
