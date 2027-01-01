package schedule

import (
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/store"
	"strings"
	"testing"
)

func TestHistoryCleanup(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	Register(a)
	now := store.Now()
	for i, age := range []int{61, 5} {
		when := now.AddDate(0, 0, -age)
		d.Exec("INSERT INTO sessions(id,payload,last_activity) VALUES (?, '', ?)", store.NewID(), when.Unix())
		for range 12 {
			d.Exec("INSERT INTO activity_log(description,created_at) VALUES ('test',?)", when)
		}
		for j, status := range strings.Fields("completed failed cancelled timed_out queued provisioning idle running") {
			d.Exec("INSERT INTO github_runner_executions(uuid,github_app_id,trigger_workflow_job_id,status,created_at) VALUES (?,0,?,?,?)", store.NewID(), i*10+j+1, status, when)
		}
	}
	d.Exec("WITH RECURSIVE n(i) AS (VALUES (1) UNION ALL SELECT i+1 FROM n WHERE i<2500) INSERT INTO audit_events(event,source,action,actor_type,description,created_at) SELECT 'old','test','test','test','test',? FROM n", now.AddDate(0, 0, -91))
	var report strings.Builder
	cleanupDatabase(d, 60, false, &report)
	for _, text := range []string{"12 entries from activity_log", "1 entries from sessions", "4 entries from github_runner_executions", "2500 entries from audit_events"} {
		if !strings.Contains(report.String(), text) {
			t.Error(text, report.String())
		}
	}
	if d.Count("activity_log", "1") != 24 || d.Count("github_runner_executions", "1") != 16 || d.Count("sessions", "1") != 2 {
		t.Fatal("dry run deleted history")
	}
	a.Jobs.Push("cleanup_database", nil)
	a.Jobs.Drain()
	if d.Count("activity_log", "1") != 12 || d.Count("sessions", "1") != 1 || d.Count("github_runner_executions", "1") != 12 || d.Count("audit_events", "event='old'") != 0 {
		t.Fatal("retention")
	}
}
