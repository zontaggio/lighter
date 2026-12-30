package schedule

import (
	"strings"
	"testing"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
)

func TestScheduleCommands(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	a.Jobs.Register("database_backup", app.Kind{})
	for range 3 {
		a.DB.Create("scheduled_database_backups", args{"database_type": "instance", "database_id": 0, "team_id": 0, "frequency": "every_minute", "enabled": true})
	}
	run := func(name string, argv ...string) string {
		t.Helper()
		var out strings.Builder
		if err := Command(a, name, argv, &out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	for _, cmd := range [][]string{{"logs:scheduled", "--date=2026-01-01;bad"}, {"app:update-channel", "invalid"}, {"scheduled:dispatch", "--type=none"}, {"scheduled:diagnostics", "--type=none"}, {"schedule:run-manual", "--chunk=0"}} {
		if err := Command(a, cmd[0], cmd[1:], &strings.Builder{}); err == nil {
			t.Fatal(cmd)
		}
	}
	for _, pair := range [][2]string{{"nightly", ""}, {"preview", "nightly"}, {"stable", "nightly"}, {"preview", ""}} {
		run("app:update-channel", pair[0])
		if a.Settings().Str("previous_update_channel") != pair[1] || a.Settings().Str("update_channel") != pair[0] {
			t.Fatal(pair)
		}
	}
	if got := run("scheduled:diagnostics", "--type=backups"); strings.Count(got, "scheduled-backup:") != 3 || !strings.Contains(got, "due true") {
		t.Fatal(got)
	}
	if got := run("schedule:run-manual", "--dry-run", "--type=backups", "--max=1"); strings.Count(got, "database_backup") != 1 {
		t.Fatal(got)
	}
	run("schedule:run-manual", "--frequency=daily")
	if a.DB.Value("SELECT count(*) FROM jobs") != int64(0) {
		t.Fatal("dry run dispatched")
	}
	run("schedule:run-manual", "--chunk=1", "--delay=5", "--max=2")
	if a.DB.Value("SELECT max(run_at)-min(run_at) FROM jobs") != int64(5000) {
		t.Fatal("batch delay")
	}
	a.DB.Exec("DELETE FROM jobs")
	run("scheduled:dispatch", "--type=tasks")
	if a.DB.Value("SELECT count(*) FROM jobs") != int64(0) {
		t.Fatal("type filter")
	}
	run("scheduled:dispatch", "--type=backups")
	run("scheduled:dispatch", "--type=backups")
	if a.DB.Value("SELECT count(*) FROM jobs") != int64(3) {
		t.Fatal("due dispatch")
	}
}

func TestDeliveryLog(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	b := d.Create("scheduled_database_backups", args{"database_type": "instance", "database_id": 0, "team_id": 0, "frequency": "daily"})
	for i, status := range []string{"enqueued", "failed"} {
		d.Create(deliveries, args{"schedule_key": "scheduled-backup", "job_type": "database-backup", "resource_id": b.ID(), "status": status, "scheduled_for": time.Date(2026, 1, 1, i, 0, 0, 0, time.UTC), "payload": args{"value": "hidden"}})
	}
	for _, tc := range []struct {
		args []string
		rows int
	}{{nil, 1}, {[]string{"--errors"}, 1}, {[]string{"--all", "--daily", "--backup-name=inst"}, 2}, {[]string{"--weekly"}, 0}, {[]string{"--task-name=example"}, 0}, {[]string{"--all", "--lines=1"}, 1}} {
		var out strings.Builder
		err := Command(a, "logs:scheduled", append([]string{"--date=2026-01-01"}, tc.args...), &out)
		if err != nil || strings.Count(out.String(), "database_backup") != tc.rows || strings.Contains(out.String(), "hidden") {
			t.Error(err, tc, out.String())
		}
	}
}

func TestCleanupCommands(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	run := func(name string, argv ...string) {
		t.Helper()
		if err := Command(a, name, argv, &strings.Builder{}); err != nil {
			t.Fatal(err)
		}
	}
	b := d.Create("scheduled_database_backups", args{"database_type": "instance", "database_id": 0, "team_id": 0, "frequency": "daily"})
	const table = "scheduled_database_backup_executions"
	for _, status := range []string{"success", "failed", "running"} {
		d.Create(table, args{"scheduled_database_backup_id": b.ID(), "status": status})
	}
	d.Exec("UPDATE "+table+" SET created_at=?", time.Now().AddDate(0, 0, -15))
	for i, status := range []string{"queued", "provisioning", "idle", "running", "completed", "failed", "timed_out", "cancelled"} {
		d.Create("github_runner_executions", args{"github_app_id": 0, "trigger_workflow_job_id": i + 1, "status": status})
	}
	d.Exec("UPDATE github_runner_executions SET created_at=?", time.Now().AddDate(0, 0, -15))
	run("cleanup:database", "--keep-days=10")
	run("cleanup:database", "--yes")
	if d.Count("github_runner_executions", "1") != 8 || d.Count(table, "1") != 3 {
		t.Fatal("premature deletion")
	}
	run("cleanup:database", "--keep-days=10", "--yes")
	if d.Count("github_runner_executions", "1") != 4 || d.Exists("github_runner_executions", "trigger_workflow_job_id>4") || d.Count(table, "1") != 2 || d.Exists(table, "status='failed'") {
		t.Fatal("retention")
	}
}
