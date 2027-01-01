package schedule

import (
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/notify"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

func TestCron(t *testing.T) {
	base := time.Date(2024, 2, 1, 0, 0, 0, 0, time.UTC)
	for expr, want := range map[string]string{"every_minute": "02-01 00:01", "hourly": "02-01 01:00", "daily": "02-02 00:00", "weekly": "02-04 00:00", "@monthly": "03-01 00:00", "yearly": "01-01 00:00", "0 0 L * *": "02-29 00:00", "0 0 3W * *": "02-02 00:00", "0 0 * FEB fri#2": "02-09 00:00", "0 0 ? * 5L": "02-23 00:00", "*/10 9-17 * * MON-FRI": "02-01 09:00", "0 0 10 * 7": "02-04 00:00", "5,15 * * * *": "02-01 00:05"} {
		c, e := Parse(expr)
		if e != nil || c.Next(base).Format("01-02 15:04") != want {
			t.Error(expr, e, c.Next(base))
		}
	}
	for _, expr := range []string{"bad", "60 * * * *", "*/0 * * * *", "* 24 * * *", "0 0 ? * ?", "* * * * 8", "* * 0 * *", "* * * 13 *", "* * * * MON#6"} {
		if _, e := Parse(expr); e == nil {
			t.Error(expr)
		}
	}
}
func TestOccurrence(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	zone, _ := time.LoadLocation("America/New_York")
	cron, _ := Parse("30 1 * * *")
	first := time.Date(2025, 11, 2, 5, 30, 0, 0, time.UTC)
	e := entry{"periodic", "prune_audit", -1, cron, zone, first}
	e.run(a, first)
	e.run(a, first)
	if len(a.DB.Rows("SELECT * FROM jobs")) != 1 {
		t.Fatal("no job")
	}
	a.DB.Exec("DELETE FROM jobs")
	e.run(a, first.Add(time.Hour))
	if len(a.DB.Rows("SELECT * FROM jobs")) != 0 {
		t.Fatal("duplicate during fall back")
	}
	a.Jobs.Register("docker_cleanup", app.Kind{})
	e = entry{"docker-cleanup:0", "docker_cleanup", 0, cron, zone, first}
	e.run(a, first.Add(9*time.Minute))
	if len(a.DB.Rows("SELECT * FROM jobs")) != 1 {
		t.Fatal("missed run")
	}
	a.DB.Exec("DELETE FROM jobs")
	e.run(a, first.Add(24*time.Hour+time.Hour+11*time.Minute))
	if len(a.DB.Rows("SELECT * FROM jobs")) != 0 {
		t.Fatal("too late")
	}
}
func TestCommand(t *testing.T) {
	if got, err := ContainerCommand("echo $HOME", true); err != nil || got != "sh -c 'echo $HOME'" {
		t.Error(got, err)
	}
	for input, want := range map[string]string{"echo 'a b' \"\"": " 'echo' 'a b' ''", "x a\\ b $X": " 'x' 'a b' '$X'", "echo \"a\\$b\"": " 'echo' 'a$b'", "''": " ''"} {
		got, e := ContainerCommand(input, false)
		if e != nil || " "+got != want {
			t.Error(input, got)
		}
	}
	for _, input := range []string{"    ", "unclosed'"} {
		if _, e := ContainerCommand(input, false); e == nil {
			t.Error(input)
		}
	}
}
func TestTaskTimeout(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	if got := a.Jobs.Kind("scheduled_task").Timeout; got <= 36000*time.Second { // the longest timeout of a task
		t.Error(got)
	}
}

func TestTask(t *testing.T) {
	a := apptest.New(t)
	notify.Register(a)
	Register(a)
	d := a.DB
	p := d.Create("projects", args{"team_id": 0, "name": "demo"})
	env := d.One("environments", "project_id = ?", p.ID())
	svc := d.Create("services", args{"docker_compose_raw": "services: {}", "name": "web", "environment_id": env.ID(), "server_id": 0, "destination_id": 0, "destination_type": app.Class("standalone_dockers")})
	row := d.Create("scheduled_tasks", args{"name": "test", "service_id": svc.ID(), "team_id": 0, "enabled": true, "frequency": "daily", "command": "echo 'ok'"})
	found := false
	for _, e := range entries(a, time.Now()) {
		if e.kind == "scheduled_task" && e.id == row.ID() {
			found = true
		}
	}
	if !found {
		t.Fatal("service task missing from schedule")
	}
	fake := &apptest.Remote{}
	a.Remote = fake
	run := func(want string) {
		t.Helper()
		if err := task(a, app.Job{Context: t.Context(), Args: args{"id": row.ID()}, Attempt: 1}); err != nil {
			t.Fatal(err)
		}
		if got := d.Value("SELECT status FROM scheduled_task_executions ORDER BY id DESC LIMIT 1"); got != want {
			t.Fatal(got, want)
		}
	}
	run("skipped")
	d.Create("service_applications", args{"service_id": svc.ID(), "name": "api", "image": "test", "status": "running:healthy"})
	fake.Reply = func(string) remote.Result { return remote.Result{Code: 1, Stderr: "password=hidden"} }
	d.Update(row, args{"consecutive_failures": 9, "failing_since": time.Now().Add(-25 * time.Hour)})
	run("failed")
	if d.Find("scheduled_tasks", row.ID()).Bool("enabled") || strings.Contains(d.One("scheduled_task_executions", "status = 'failed'").Str("message"), "hidden") {
		t.Fatal("disable or redaction failed")
	}
	queued := app.Job{Context: t.Context(), Args: args{"id": row.ID(), "occurrence": "queued"}}
	if err := task(a, queued); err != nil || queued.Str("task_result") != "skipped" || d.Count("scheduled_task_executions", "") != 2 {
		t.Fatal("ran disabled task", err)
	}
	fake.Reply = func(string) remote.Result { return remote.Result{Stdout: "null\n"} }
	run("success")
	if d.One("scheduled_task_executions", "status='success'").Str("message") != "" || d.Value("SELECT json_extract(args,'$.output') FROM jobs WHERE json_extract(args,'$.event')='task_success'") != "" {
		t.Fatal("literal null in task output")
	}
	fake.Reply = nil
	if d.Find("scheduled_tasks", row.ID()).Int("consecutive_failures") != 0 || !strings.Contains(fake.Calls()[0], "docker exec 'api-") {
		t.Fatal("recovery")
	}
	host := d.Find("servers", 0)
	application := d.Create("applications", args{"environment_id": env.ID(), "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "name": "test", "build_pack": "dockerfile", "git_repository": "", "git_branch": ""})
	d.Update(row, args{"service_id": nil})
	if resource(d, row) != nil {
		t.Fatal("orphan task has parent")
	}
	d.Update(row, args{"application_id": application.ID()})
	if app.ServerOf(d, resource(d, row)).ID() != host.ID() {
		t.Fatal("wrong task server")
	}
	for _, tc := range []struct{ pack, container, want string }{
		{"dockerfile", "", "serving"}, {"dockerfile", "stopped", "serving"}, {"dockerfile", "starting", "starting"}, {"dockercompose", "worker", "worker-" + application.UUID()},
	} {
		application.Set("build_pack", tc.pack)
		row.Set("container", tc.container)
		used := ""
		fake.Reply = func(cmd string) remote.Result {
			if strings.Contains(cmd, "docker exec") {
				used = cmd
				return remote.Result{}
			}
			return remote.Result{Stdout: `{"Names":"stopped","State":"exited"}
{"Names":"serving","State":"running","CreatedAt":"01","Status":"Up (healthy)"}
{"Names":"starting","State":"running","CreatedAt":"02","Status":"Up (health: starting)"}
{"Names":"worker-` + application.UUID() + `","State":"running"}`}
		}
		if status, msg := execute(a, app.Job{Context: t.Context()}, host, application, row); status != "success" || !strings.Contains(used, "docker exec '"+tc.want+"'") {
			t.Fatal(tc, status, msg, used)
		}
	}
}
func TestTokenWarnings(t *testing.T) {
	a := apptest.New(t)
	notify.Register(a)
	Register(a)
	d := a.DB
	now := time.Now()
	for i, h := range []int{-1, 12, 36, 180} {
		d.Create("personal_access_tokens", args{"team_id": 0, "tokenable_type": app.Class("users"), "tokenable_id": 0, "name": "sample", "token": string(rune('a' + i)), "expires_at": now.Add(time.Duration(h) * time.Hour)})
	}
	warn(a)
	if d.Value("SELECT 1 FROM jobs") != nil {
		t.Fatal("no channel")
	}
	d.Create("personal_access_tokens", args{"team_id": 0, "tokenable_type": app.Class("users"), "tokenable_id": 42, "name": "removed", "token": "removed", "expires_at": now.Add(time.Hour)})
	d.Update(d.One("webhook_notification_settings", "team_id = 0"), args{"webhook_enabled": true})
	warn(a)
	if d.One("personal_access_tokens", "token='b'").Null("api_token_expiration_warning_sent_at") || d.Exists("personal_access_tokens", "token!='b' AND api_token_expiration_warning_sent_at IS NOT NULL") {
		t.Fatal("incorrect warning markers")
	}
	warn(a)
	if len(d.Rows("SELECT * FROM jobs")) != 1 {
		t.Fatal("expected one warning")
	}
}

func TestVolumeSchedule(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	a.Jobs.Register("volume_backup", app.Kind{Run: func(app.Job) error { return nil }})
	p := d.Create("projects", args{"team_id": 0, "name": "Example"})
	e := d.One("environments", "project_id = ?", p.ID())
	svc := d.Create("services", args{"name": "test", "server_id": 0, "environment_id": e.ID(), "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "docker_compose_raw": "services: {}"})
	volume := d.Create("local_persistent_volumes", args{"resource_id": svc.ID(), "resource_type": app.Class("services"), "name": "test", "mount_path": "/data"})
	b := d.Create("scheduled_volume_backups", args{"backupable_type": app.Class(volume.T.Name), "backupable_id": volume.ID(), "team_id": 0, "enabled": true, "frequency": "every_minute"})
	now := time.Now().UTC()
	for _, e := range entries(a, now) {
		if e.kind != "volume_backup" {
			continue
		}
		if resource(d, b).UUID() != svc.UUID() {
			t.Fatal("wrong resource")
		}
		x := d.Create("scheduled_volume_backup_executions", args{"scheduled_volume_backup_id": b.ID(), "status": "failed", "stop_recovery_pending": true})
		e.run(a, now)
		if d.Value("SELECT count(*) FROM jobs WHERE kind='volume_backup'") != int64(0) {
			t.Fatal("started during recovery")
		}
		d.Update(x, args{"stop_recovery_pending": false, "s3_cleanup_pending": true, "recovery_needs_attention": true})
		e.run(a, now.Add(time.Minute))
		if d.Value("SELECT json_extract(args,'$.id') FROM jobs WHERE kind='volume_backup'") != b.ID() {
			t.Fatal("missing backup")
		}
		return
	}
	t.Fatal("missing schedule")
}

func TestInstanceBackupSchedule(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	a.Jobs.Register("database_backup", app.Kind{})
	a.DB.Create("scheduled_database_backups", args{"database_type": "instance", "database_id": 0, "team_id": 0, "frequency": "every_minute", "enabled": true})
	now := time.Now()
	for _, e := range entries(a, now) {
		if e.kind == "database_backup" {
			e.run(a, now)
			e.run(a, now)
		}
	}
	if len(a.DB.Rows("SELECT * FROM jobs WHERE kind='database_backup'")) != 1 {
		t.Fatal("expected one backup")
	}
}

func TestTaskApplicationContainers(t *testing.T) {
	a := apptest.New(t)
	a.Remote = &apptest.Remote{Reply: func(string) remote.Result {
		return remote.Result{Stdout: `{"Names":"old","State":"exited"}
{"Names":"preview","State":"running","Labels":"coolify.pullRequestId=3"}
{"Names":"ready","State":"running","CreatedAt":"2026-01-01"}
{"Names":"starting","State":"running","Status":"(health: starting)","CreatedAt":"2026-01-02"}`}
	}}
	for _, x := range []struct{ pack, container, want string }{{"static", "", "ready"}, {"dockercompose", "", "ready,starting"}, {"static", "starting", "ready,starting"}} {
		p := a.DB.New("applications", args{"uuid": "demo", "build_pack": x.pack})
		task := a.DB.New("scheduled_tasks", args{"container": x.container})
		names, err := containers(a, app.Job{Context: t.Context()}, a.DB.Find("servers", 0), p, task)
		if err != nil || strings.Join(names, ",") != x.want {
			t.Fatal(names, err)
		}
	}
}

func TestPeriodicUnique(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	for _, kind := range []string{"release_orphaned_records", "revalidate_unusable_s3_storages"} {
		a.Jobs.Register(kind, app.Kind{})
		count := 0
		for _, job := range entries(a, store.Now()) {
			if job.kind == kind {
				count++
				if job.next.Minute() != 0 || job.cron.Next(job.next).Sub(job.next) != time.Hour {
					t.Fatal(kind, job.next)
				}
			}
		}
		if count != 1 {
			t.Fatal(kind, count)
		}
	}
	cron, _ := Parse("every_minute")
	now := time.Now().UTC().Truncate(time.Minute)
	a.Jobs.Register("enforce_backup_retention", app.Kind{Run: func(app.Job) error { return nil }})
	start := now.Truncate(time.Hour)
	found := false
	for _, task := range entries(a, start) {
		if task.kind == "enforce_backup_retention" {
			found = true
			if task.key != "kernel:enforce_backup_retention" || !task.cron.Next(start).Equal(start.Add(30*time.Minute)) {
				t.Fatal("retention cadence")
			}
		}
	}
	if !found {
		t.Fatal("missing retention job")
	}
	e := entry{"periodic", "prune_audit", -1, cron, time.UTC, now}
	e.run(a, now)
	e.run(a, now.Add(time.Minute))
	if a.DB.Value("SELECT COUNT(*) FROM jobs WHERE key='periodic'") != int64(1) {
		t.Fatal("duplicate dispatch")
	}
	a.Jobs.Drain()
	e.run(a, now.Add(2*time.Minute))
	if a.DB.Value("SELECT COUNT(*) FROM jobs WHERE key='periodic'") != int64(1) {
		t.Fatal("lock not released")
	}
}

func TestTaskServer(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	if resource(d, d.New("scheduled_tasks")) != nil {
		t.Fatal("parentless task")
	}
	p := d.Create("projects", args{"name": "project", "team_id": 0})
	e := d.One("environments", "project_id=?", p.ID())
	application := d.Create("applications", args{"name": "demo", "environment_id": e.ID(), "build_pack": "static", "git_repository": "demo", "git_branch": "main", "destination_id": 0, "destination_type": app.Class("standalone_dockers")})
	service := d.Create("services", args{"name": "example", "environment_id": e.ID(), "server_id": 0, "docker_compose_raw": "services: {}"})
	for _, in := range []args{{"application_id": application.ID()}, {"service_id": service.ID()}} {
		parent := resource(d, d.New("scheduled_tasks", in))
		if host := app.ServerOf(d, parent); host == nil || host.ID() != 0 {
			t.Fatal(in)
		}
	}
}

func TestScheduleMetadata(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	Register(a)
	for _, kind := range []string{"database_backup", "volume_backup"} {
		a.Jobs.Register(kind, app.Kind{})
	}
	d.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1,server_timezone='Asia/Tokyo'")
	p := d.Create("projects", args{"team_id": 0, "name": "example"})
	env := d.One("environments", "project_id=?", p.ID())
	application := d.Create("applications", args{"name": "test", "environment_id": env.ID(), "build_pack": "static", "git_repository": "demo", "git_branch": "main", "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "status": "running:healthy"})
	svc := d.Create("services", args{"server_id": 0, "name": "test", "environment_id": env.ID(), "docker_compose_raw": "services: {}"})
	part := d.Create("service_databases", args{"service_id": svc.ID(), "name": "db", "image": "postgres", "status": "running:healthy"})
	for _, owner := range []args{{"application_id": application.ID()}, {"service_id": svc.ID()}} {
		owner["name"] = "job"
		owner["team_id"] = 0
		owner["command"] = "echo example"
		owner["enabled"] = true
		owner["frequency"] = "every_minute"
		d.Create("scheduled_tasks", owner)
	}
	d.Create("scheduled_database_backups", args{"database_type": app.Class("service_databases"), "database_id": part.ID(), "team_id": 0, "frequency": "every_minute", "enabled": true})
	for _, owner := range []args{{"resource_type": app.Class("applications"), "resource_id": application.ID()}, {"resource_type": app.Class("service_databases"), "resource_id": part.ID()}} {
		owner["name"] = "data"
		owner["mount_path"] = "/data"
		volume := d.Create("local_persistent_volumes", owner)
		d.Create("scheduled_volume_backups", args{"backupable_type": app.Class(volume.T.Name), "backupable_id": volume.ID(), "team_id": 0, "frequency": "every_minute", "enabled": true})
	}
	now := time.Now()
	for _, e := range entries(a, now) {
		if e.id <= 0 {
			continue
		}
		if e.loc.String() != "Asia/Tokyo" {
			t.Error(e)
		}
		e.run(a, now)
	}
	for kind, n := range map[string]int64{"scheduled_task": 2, "database_backup": 1, "volume_backup": 2} {
		if got := d.Value("SELECT count(*) FROM jobs WHERE kind=?", kind); got != n {
			t.Error(kind, got)
		}
	}
}

func TestServingContainer(t *testing.T) {
	a := apptest.New(t)
	r := a.DB.New("applications", args{"build_pack": "dockerfile"})
	task := a.DB.New("scheduled_tasks", args{})
	for _, tc := range []struct{ old, new, want string }{
		{"healthy", "health: starting", "old"}, {"healthy", "unhealthy", "old"}, {"healthy", "healthy", "new"}, {"healthy", "", "new"}, {"unhealthy", "health: starting", "new"}, {"healthy", "exited", "old"}, {"exited", "exited", ""},
	} {
		row := func(name, date, status string) string {
			state := "running"
			if status == "exited" {
				state = status
			}
			return `{"Names":"` + name + `","State":"` + state + `","CreatedAt":"2026-10-25 ` + date + `","Status":"Up (` + status + `)"}`
		}
		a.Remote = &apptest.Remote{Reply: func(string) remote.Result {
			return remote.Result{Stdout: row("old", "02:30:00 +0200 CEST", tc.old) + "\n" + row("new", "02:10:00 +0100 CET", tc.new)}
		}}
		got, err := containers(a, app.Job{Context: t.Context()}, a.DB.Find("servers", 0), r, task)
		if err != nil || strings.Join(got, ",") != tc.want {
			t.Fatal(tc, got, err)
		}
	}
}

func TestTaskOutputLimit(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	p := d.Create("projects", args{"team_id": 0, "name": "demo"})
	env := d.One("environments", "project_id = ?", p.ID())
	svc := d.Create("services", args{"docker_compose_raw": "services: {}", "name": "web", "environment_id": env.ID(), "server_id": 0, "destination_id": 0, "destination_type": app.Class("standalone_dockers")})

	d.Create("service_applications", args{"service_id": svc.ID(), "name": "api", "image": "test", "status": "running:healthy"})
	row := d.New("scheduled_tasks", args{"command": "echo example", "use_shell": true})
	h := d.Find("servers", 0)
	h.Set("user", "root")
	for _, n := range []int{5242880, 5242881} {
		a.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
			if !strings.Contains(cmd, "head -c 5242881") {
				t.Fatal("missing remote cap")
			}
			out, err := exec.Command("bash", "-c", "docker(){ head -c "+store.String(n)+" /dev/zero | tr '\\000' x; }; "+cmd).Output()
			if err != nil {
				t.Fatal(err)
			}
			return remote.Result{Stdout: string(out)}
		}}
		state, out := execute(a, app.Job{Context: t.Context()}, h, svc, row)
		if state != "success" || strings.Count(out, "x") != 5242880 || strings.Contains(out, "truncated") != (n > 5242880) {
			t.Fatal(state, n, len(out))
		}
	}
}

func TestImageDigestSlot(t *testing.T) {
	a := apptest.New(t)
	a.Jobs.Register("image_scan_digest", app.Kind{})
	a.DB.Exec("UPDATE server_settings SET is_image_scan_enabled=1 WHERE server_id=0")
	for _, job := range entries(a, store.Now()) {
		if job.kind != "image_scan_digest" {
			continue
		}
		if job.next.Hour() < 6 || job.next.Hour() >= 8 || job.cron.Next(job.next).Sub(job.next) != 24*time.Hour {
			t.Fatal(job.next)
		}
		job.run(a, job.next)
		if a.DB.Value("SELECT count(*) FROM jobs WHERE kind='image_scan_digest' AND json_extract(args,'$.team')=0") != int64(1) {
			t.Fatal("digest not queued")
		}
		a.DB.Exec("DELETE FROM jobs WHERE kind='image_scan_digest'")
		job.run(a, job.next.Add(time.Minute))
		if a.DB.Value("SELECT count(*) FROM jobs WHERE kind='image_scan_digest'") != int64(0) {
			t.Fatal("duplicate digest")
		}
		return
	}
	t.Fatal("missing digest schedule")
}

func TestPeriodicRestart(t *testing.T) {
	a := apptest.New(t)
	started := make(chan struct{})
	a.Jobs.Register("periodic", app.Kind{Run: func(j app.Job) error { close(started); <-j.Context.Done(); return j.Context.Err() }})
	a.Jobs.PushOnce("hourly", "periodic", nil)
	a.Jobs.Start()
	<-started
	a.Jobs.Stop()
	q := app.NewJobs(a)
	defer q.Stop()
	runs := make(chan struct{}, 2)
	q.Register("periodic", app.Kind{Run: func(j app.Job) error { runs <- struct{}{}; return nil }})
	q.PushOnce("hourly", "periodic", nil)
	if a.DB.Value("SELECT count(*) FROM jobs WHERE key='hourly'") != int64(1) {
		t.Fatal("lost or duplicated interrupted job")
	}
	q.Drain()
	q.PushOnce("hourly", "periodic", nil)
	q.Drain()
	if len(runs) != 2 {
		t.Fatal("worker restart left a stale lock")
	}
}

func TestMinuteOccurrences(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	now := time.Date(2026, 2, 10, 11, 5, 0, 0, time.UTC)
	cron, _ := Parse("every_minute")
	e := entry{"periodic", "prune_audit", -1, cron, time.UTC, now}
	for i := range 3 {
		at := now.Add(time.Duration(i) * time.Minute)
		e.run(a, at)
		if a.DB.Value("SELECT count(*) FROM jobs WHERE key='periodic'") != int64(1) {
			t.Fatal("missing", at)
		}
		a.DB.Exec("DELETE FROM jobs")
		e.run(a, at.Add(59*time.Second))
		if a.DB.Value("SELECT count(*) FROM jobs") != int64(0) {
			t.Fatal("duplicate", at)
		}
	}
}
