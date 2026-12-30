package deploy

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/remote"
)

func TestHelperCleanup(t *testing.T) {
	a, r := setup(t)
	Queue(a, a.DB, r, Options{DeploymentUUID: "finished"})
	Queue(a, a.DB, r, Options{DeploymentUUID: "active", PullRequestID: 2})
	a.DB.Update(a.DB.One(queues, "deployment_uuid='finished'"), map[string]any{"status": "finished"})
	a.DB.Create("activity_log", map[string]any{"description": "import", "properties": map[string]any{"operation": "database_import", "status": "in_progress", "operation_uuid": "restore"}})
	b := a.DB.Create("scheduled_database_backups", map[string]any{"team_id": 0, "frequency": "daily", "database_type": `App\Models\StandalonePostgresql`, "database_id": 1})
	v := a.DB.Create("scheduled_volume_backups", map[string]any{"team_id": 0, "frequency": "daily", "backupable_type": `App\Models\Application`, "backupable_id": r.ID()})
	a.DB.Create("scheduled_database_backup_executions", map[string]any{"scheduled_database_backup_id": b.ID(), "uuid": "upload", "status": "running"})
	a.DB.Create("scheduled_volume_backup_executions", map[string]any{"scheduled_volume_backup_id": v.ID(), "uuid": "volume", "status": "running"})
	server := a.DB.Find("servers", 0)
	for _, user := range []string{"root", "deploy"} {
		server.Set("user", user)
		fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
			if strings.Contains(cmd, "jq -s") {
				var rows strings.Builder
				for i, image := range strings.Fields("coollabsio/coolify-helper:1 docker.io/coollabsio/coolify-helper:2 ghcr.io/coollabsio/coolify-helper@sha256:abc registry.example/team/coollabsio/coolify-helper:latest coollabsio/coolify:latest coollabsio/coolify-realtime:latest coolify-helper:latest someone/coolify-helper:1 evil/coollabsio/coolify-helper-copy:latest coollabsio/not-coolify-helper:latest") {
					fmt.Fprintf(&rows, `{"Names":"finished","ID":"id%d","Image":"%s"}`+"\n", i, image)
				}
				for i, name := range strings.Fields("active browser backup-of-upload backup-of-stale volume-upload-volume backup-decompress-restore") {
					fmt.Fprintf(&rows, `{"Names":"%s","ID":"test%d","Image":"coollabsio/coolify-helper:latest"}`+"\n", name, i)
				}
				if _, err := exec.LookPath("jq"); err != nil {
					t.Skip("jq unavailable")
				}
				shell := exec.Command("sh", "-c", "docker(){ cat; }; sudo(){ \"$@\"; }; "+cmd)
				shell.Stdin = strings.NewReader(rows.String())
				out, err := shell.CombinedOutput()
				if err != nil {
					t.Fatal(cmd, err, string(out))
				}
				return remote.Result{Stdout: string(out)}
			}
			if strings.Contains(cmd, "label=coolify.type=rclone") {
				var rows strings.Builder
				for i, name := range strings.Fields("volume-backup-missing backup-of-upload volume-upload-volume s3-restore-restore s3-restore-missing backup-of-recent") {
					year := 2020
					if i == 5 {
						year = 2099
					}
					fmt.Fprintf(&rows, `{"Names":"%s","ID":"rc%d","CreatedAt":"%d-12-12 00:00:00 +0000 UTC"}`+"\n", name, i, year)
				}
				return remote.Result{Stdout: rows.String()}
			}
			return remote.Result{}
		}}
		a.Remote = fake
		cleanupHelpers(t.Context(), a, server)
		commands := strings.Join(fake.Calls(), "\n")
		if strings.Count(commands, "container rm") != 7 {
			t.Fatal(commands)
		}
		for _, id := range strings.Fields("id0 id1 id2 id3 test3 rc0 rc4") {
			if !strings.Contains(commands, "rm -f '"+id+"'") {
				t.Fatal(commands)
			}
		}
	}
}

func TestPreviewCleanup(t *testing.T) {
	a, r := setup(t)
	p := a.DB.Create("application_previews", map[string]any{"application_id": r.ID(), "pull_request_id": 2, "pull_request_html_url": "https://example.com/pr"})
	a.DB.Delete(p)
	var lines []string
	for name, labels := range map[string]string{
		"legacy":     "coolify.applicationId=4,com.docker.compose.project=" + r.UUID() + ",coolify.pullRequestId=9",
		"orphan":     "coolify.applicationUuid=" + r.UUID() + ",coolify.pullRequestId=2,coolify.pullRequestId=3",
		"trashed":    "coolify.applicationUuid=" + r.UUID() + ",coolify.pullRequestId=2",
		"unknown":    "coolify.applicationUuid=missing,coolify.pullRequestId=9",
		"production": "coolify.applicationUuid=" + r.UUID() + ",coolify.pullRequestId=0",
	} {
		lines = append(lines, fmt.Sprintf(`{"Names":"%s","Labels":"%s"}`, name, labels))
	}
	fake := &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Stdout: strings.Join(lines, "\n")} }}
	a.Remote = fake
	cleanupPreviews(t.Context(), a, a.DB.Find("servers", 0))
	commands := strings.Join(fake.Calls(), "\n")
	if strings.Count(commands, "docker rm") != 2 || !strings.Contains(commands, "rm -f 'legacy'") || !strings.Contains(commands, "rm -f 'orphan'") {
		t.Fatal(commands)
	}
}

func TestCheckQueue(t *testing.T) {
	a, r := setup(t)
	a.Remote = &apptest.Remote{}
	Queue(a, a.DB, r, Options{})
	if len(CheckQueue(t.Context(), a, time.Hour, true)) != 0 || len(CheckQueue(t.Context(), a, 0, false)) != 1 {
		t.Fatal("age")
	}
	CleanupQueue(t.Context(), a, 7)
	if len(CheckQueue(t.Context(), a, 0, true)) != 1 || a.DB.One(queues, "").Str("status") != "failed" {
		t.Fatal("team or status")
	}
}

type blockedBuild struct {
	apptest.Remote
	started, stopped chan struct{}
}

func (b *blockedBuild) Do(ctx context.Context, c remote.Call) (remote.Result, error) {
	if strings.HasPrefix(c.Script, "docker run -d ") {
		close(b.started)
		<-ctx.Done()
		close(b.stopped)
		return remote.Result{}, ctx.Err()
	}
	return b.Remote.Do(ctx, c)
}

func TestCancelInterruptsWorker(t *testing.T) {
	a, r := setup(t)
	Register(a)
	b := &blockedBuild{started: make(chan struct{}), stopped: make(chan struct{})}
	a.Remote = b
	b.Reply = func(cmd string) remote.Result {
		if strings.Contains(cmd, "docker ps -a --filter name=cancelme") {
			return remote.Result{Stdout: "cancelme"}
		}
		return remote.Result{}
	}
	Queue(a, a.DB, r, Options{DeploymentUUID: "cancelme"})
	q := a.DB.One(queues, "")
	a.Jobs.Start()
	select {
	case <-b.started:
	case <-time.After(3 * time.Second):
		t.Fatal("worker did not start")
	}
	if !Cancel(t.Context(), a, q) || Cancel(t.Context(), a, q) {
		t.Fatal("cancellation must win once")
	}
	select {
	case <-b.stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("SSH call was not interrupted")
	}
	a.Jobs.Drain()
	if a.DB.Find(queues, q.ID()).Str("status") != "cancelled-by-user" {
		t.Fatal("worker overwrote cancellation")
	}
	calls := strings.Join(b.Calls(), "\n")
	if !strings.Contains(calls, "docker rm -f cancelme") || strings.Contains(calls, "kill ") {
		t.Fatal("helper was not cleaned up", calls)
	}
	d := deployment{a: a, q: q, ctx: t.Context()}
	func() {
		defer func() {
			if _, ok := recover().(abort); !ok {
				t.Fatal("worker accepted a command after cancellation")
			}
		}()
		d.call(a.DB.Find("servers", 0), "docker version", false)
	}()
	if len(b.Calls()) != 0 {
		t.Fatal("remote work after cancellation")
	}
}

type splitOutput struct{ apptest.Remote }

func (s *splitOutput) Do(_ context.Context, c remote.Call) (remote.Result, error) {
	c.Output(false, strings.Repeat("ok\n", 11000)+"synthetic-")
	c.Output(false, "locked-value\n")
	return remote.Result{Stdout: "synthetic-locked-value\n"}, nil
}
func TestStreamingRedaction(t *testing.T) {
	a, r := setup(t)
	a.Remote = &splitOutput{}
	Queue(a, a.DB, r, Options{})
	q := a.DB.One(queues, "")
	d := deployment{a: a, r: r, q: q, ctx: t.Context(), locked: []string{"synthetic-locked-value"}}
	d.call(a.DB.Find("servers", 0), "docker build .", false)
	logs := a.DB.Find(queues, q.ID()).Str("logs")
	if strings.Contains(logs, "synthetic-") || strings.Contains(logs, "locked-value") || strings.Count(logs, "\"order\"") != 2 {
		t.Fatal("partial secret or duplicate log")
	}
}

func TestCommandContainer(t *testing.T) {
	a, r := setup(t)
	Queue(a, a.DB, r, Options{})
	d := deployment{a: a, r: r, q: a.DB.One(queues, ""), ctx: t.Context(), uuid: r.UUID(), server: a.DB.Find("servers", 0)}
	for _, tc := range []struct {
		names, specified, want string
		pr                     int64
	}{
		{"", "web", "", 0}, {"db", "", "db", 0}, {"db", "web", "db", 0},
		{"db web", "", "error", 0}, {"db web", "api", "error", 0}, {"db web", "web", "web", 0}, {"db web", "web", "web", 42},
	} {
		d.pr = tc.pr
		suffix := "-" + r.UUID()
		if tc.pr != 0 {
			suffix += "-pr-42"
		}
		cmd, want := "echo ready", "echo ready"
		if tc.pr != 0 {
			cmd, want = "echo 'one'\r\necho two\recho three\n\necho four", "echo 'one' echo two echo three  echo four"
		}
		r.Set("post_deployment_command", cmd)
		r.Set("post_deployment_command_container", tc.specified)
		fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
			if !strings.Contains(cmd, "label=coolify.applicationUuid="+r.UUID()) {
				return remote.Result{}
			}
			var out strings.Builder
			for _, name := range strings.Fields(tc.names) {
				fmt.Fprintf(&out, `{"Names":"%s","Labels":"coolify.applicationUuid=%s,coolify.pullRequestId=%d"}`+"\n", name+suffix, r.UUID(), tc.pr)
			}
			return remote.Result{Stdout: out.String()}
		}}
		a.Remote = fake
		func() {
			defer func() {
				if v := recover(); v != nil {
					if _, ok := v.(abort); !ok || tc.want != "error" {
						panic(v)
					}
				} else if tc.want == "error" {
					t.Error(tc)
				}
			}()
			d.command("post_deployment_command")
		}()
		calls := fake.Calls()
		if tc.want == "error" || tc.want == "" {
			if len(calls) != 1 {
				t.Error(tc, calls)
			}
		} else if len(calls) != 2 || !strings.Contains(calls[1], "docker exec "+tc.want+suffix+" sh -c "+remote.Quote(want)) {
			t.Error(tc, calls)
		}
	}
}

func TestEndedDeployment(t *testing.T) {
	a, r := setup(t)
	Register(a)
	fake := &apptest.Remote{}
	a.Remote = fake
	Queue(a, a.DB, r, Options{})
	q := a.DB.One(queues, "")
	for _, status := range []string{"finished", "failed", "cancelled-by-user", "skipped"} {
		a.DB.Update(q, map[string]any{"status": status})
		err := a.Jobs.Kind("application_deployment").Run(app.Job{Context: t.Context(), Args: map[string]any{"id": q.ID()}})
		if err != nil || len(fake.Calls()) != 0 || a.DB.Find(queues, q.ID()).Str("status") != status {
			t.Fatal(status, err)
		}
	}
}

func TestCommitMessageReuse(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	for _, tc := range []struct {
		app                     int64
		commit, status, message string
	}{
		{r.ID(), "abc", "finished", "first"}, {r.ID(), "abc", "finished", "second"}, {r.ID(), "abc", "skipped", "skip reason"},
		{r.ID() + 1, "abc", "finished", "foreign"}, {r.ID(), "HEAD", "finished", "unresolved"},
	} {
		db.Create(queues, map[string]any{"application_id": tc.app, "server_id": 0, "deployment_uuid": app.Secret(20), "commit": tc.commit, "status": tc.status, "commit_message": tc.message})
	}
	Queue(a, db, r, Options{Commit: "abc", ForceRebuild: true})
	d := deployment{a: a, r: r, q: db.One(queues, "status='in_progress'")}
	for _, tc := range []struct{ commit, want string }{{"HEAD", ""}, {"xyz", ""}, {"abc", "second"}, {"xyz", "second"}} {
		d.commit = tc.commit
		d.reuseCommitMessage()
		if got := db.Find(queues, d.q.ID()).Str("commit_message"); got != tc.want {
			t.Error(tc, got)
		}
	}
}

func TestBlockedImage(t *testing.T) {
	a, r := setup(t)
	fake := &apptest.Remote{}
	a.Remote = fake
	a.DB.Update(r, map[string]any{"build_pack": "dockerimage", "docker_registry_image_name": "nginx"})
	Queue(a, a.DB, r, Options{})
	q := a.DB.One(queues, "")
	a.DB.Update(q, map[string]any{"scan_gate_result": map[string]any{"blocked": true}})
	if Run(a, q) == "" || a.DB.Find(queues, q.ID()).Str("status") != "failed" {
		t.Fatal("scan block ignored")
	}
	for _, cmd := range fake.Calls() {
		if strings.Contains(cmd, " compose ") && strings.Contains(cmd, " up ") {
			t.Fatal("started blocked image")
		}
	}
}

func TestRecoverQueue(t *testing.T) {
	a, r := setup(t)
	backup := a.DB.Create("scheduled_database_backups", map[string]any{"database_type": "instance", "database_id": 0, "team_id": 0, "frequency": "daily"})
	a.DB.Create("scheduled_database_backup_executions", map[string]any{"scheduled_database_backup_id": backup.ID()})
	a.DB.Create("scheduled_task_executions", map[string]any{"scheduled_task_id": 1})
	a.DB.Create("scheduled_task_executions", map[string]any{"scheduled_task_id": 1, "status": "success"})
	Queue(a, a.DB, r, Options{})
	Queue(a, a.DB, r, Options{ForceRebuild: true})
	if a.DB.Count(queues, "status='queued'") != 1 {
		t.Fatal("expected waiting deployment")
	}
	for range 2 {
		if err := Recover(a); err != nil {
			t.Fatal(err)
		}
	}
	for _, table := range []string{"scheduled_task_executions", "scheduled_database_backup_executions"} {
		if a.DB.Count(table, "status='failed' AND finished_at IS NOT NULL AND message LIKE '%interrupted%'") != 1 {
			t.Error(table)
		}
	}
	if a.DB.Count(queues, "status='failed' AND finished_at IS NOT NULL") != 2 || a.DB.Value("SELECT count(*) FROM jobs WHERE kind='application_deployment'") != int64(0) {
		t.Fatal("interrupted jobs left active")
	}
	q := a.DB.One(queues, "")
	when := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	a.DB.Exec("UPDATE application_deployment_queues SET finished_at=NULL,updated_at=? WHERE id=?", when, q.ID())
	if err := Recover(a); err != nil {
		t.Fatal(err)
	}
	q = a.DB.Find(queues, q.ID())
	a.DB.Update(q, map[string]any{"status": "finished"})
	if !a.DB.Find(queues, q.ID()).Time("finished_at").Equal(when) {
		t.Fatal("lost previous end time")
	}
}
func TestRailpackCancel(t *testing.T) {
	a, r := setup(t)
	a.DB.Update(r, map[string]any{"build_pack": "railpack"})
	Queue(a, a.DB, r, Options{DeploymentUUID: "railtest"})
	fake := &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Stdout: "railtest"} }}
	a.Remote = fake
	q := a.DB.One(queues, "")
	a.DB.Update(q, map[string]any{"status": "cancelled-by-user"})
	CleanupCancelled(t.Context(), a, q)
	calls := strings.Join(fake.Calls(), "\n")
	if !strings.Contains(calls, "if flock -n -x 9; then DOCKER_CONFIG=/root/.docker docker buildx stop coolify-railpack") {
		t.Fatal(calls)
	}
}

func TestTeamQueueCleanup(t *testing.T) {
	a, r := setup(t)
	fake := &apptest.Remote{}
	a.Remote = fake
	Queue(a, a.DB, r, Options{DeploymentUUID: "old"})
	Queue(a, a.DB, r, Options{DeploymentUUID: "new", ForceRebuild: true})
	CleanupQueue(t.Context(), a, 0)
	if a.DB.Count(queues, "status='failed'") != 2 || len(fake.Calls()) != 2 {
		t.Fatal(fake.Calls())
	}
}

type importRunner struct {
	logCode int
	remote.Runner
	calls []string
	drops int
	code  int
}

func (r *importRunner) Do(_ context.Context, c remote.Call) (remote.Result, error) {
	r.calls = append(r.calls, c.Script+c.Command)
	if strings.Contains(c.Script, "git clone") && r.drops > 0 {
		r.drops--
		return remote.Result{}, &remote.Lost{Err: fmt.Errorf("connection lost")}
	}
	switch {
	case strings.Contains(c.Script, "cat /artifacts/deploy/Dockerfile"):
		return remote.Result{Stdout: "FROM example\nHEALTHCHECK --interval=12s CMD true"}, nil
	case strings.Contains(c.Script, "nixpacks plan"):
		return remote.Result{Stdout: `{"phases":{"setup":{}}}`}, nil
	case strings.Contains(c.Script, "git log -1"):
		return remote.Result{Code: r.logCode, Stdout: "parent commit"}, nil
	case strings.Contains(c.Script, "git ls-remote"):
		return remote.Result{Stdout: strings.Repeat("a", 40) + "\trefs/heads/main"}, nil
	case strings.Contains(c.Script, "realpath"):
		return remote.Result{Stdout: "inside"}, nil
	}
	return remote.Result{Code: r.code}, nil
}

func TestImportRetry(t *testing.T) {
	a, r := setup(t)
	Queue(a, a.DB, r, Options{})
	s := a.DB.Find("servers", 0)
	d := deployment{a: a, r: r, q: a.DB.One(queues, ""), ctx: t.Context(), builder: s, server: s, id: "deploy", root: "/artifacts/deploy"}
	for _, tc := range []struct {
		drops, code, calls int
		failed             bool
	}{{1, 0, 3, false}, {0, 1, 1, true}, {3, 0, 5, true}} {
		runner := &importRunner{drops: tc.drops, code: tc.code}
		a.Remote = runner
		func() {
			defer func() {
				if _, failed := recover().(abort); failed != tc.failed {
					t.Error(tc)
				}
			}()
			d.execute(s, "git clone", false, remote.Tries)
		}()
		if len(runner.calls) != tc.calls || tc.calls > 1 && (!strings.Contains(runner.calls[1], "pkill git; rm -rf") || !strings.Contains(runner.calls[1], d.root)) {
			t.Error(tc, runner.calls)
		}
	}
	runner := &importRunner{}
	a.Remote = runner
	d.additional = true
	d.commit = "abc"
	d.r.Set("docker_registry_image_name", "repo/app")
	d.work = d.root
	d.build()
	if !strings.Contains(strings.Join(runner.calls, "\n"), "docker pull") {
		t.Error(runner.calls)
	}
}

func TestCheckoutCommit(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	db.Update(r, map[string]any{"git_repository": "https://example.test/team/app.git"})
	for _, commit := range []string{"HEAD", "  ", "pinned"} {
		Queue(a, db, r, Options{Commit: commit, ForceRebuild: true})
		q := db.One(queues, "status='in_progress'")
		s := db.Find("servers", 0)
		d := deployment{ctx: t.Context(), a: a, q: q, r: r, server: s, builder: s, root: "/artifacts/deploy", work: "/artifacts/deploy/submodule", id: "deploy", branch: "main", commit: q.Str("commit")}
		runner := &importRunner{}
		a.Remote = runner
		o := d.resolve()
		if commit == "pinned" && o.Commit != "pinned" || commit != "pinned" && o.Commit != strings.Repeat("a", 40) {
			t.Fatal(commit, o.Commit)
		}
		for _, code := range []int{0, 1} {
			runner.calls = nil
			runner.logCode = code
			d.checkout(o)
			last := runner.calls[len(runner.calls)-1]
			if !strings.Contains(last, "cd /artifacts/deploy && git log -1") || db.Find(queues, q.ID()).Null("commit_message") != (code == 1) {
				t.Error(last, code)
			}
		}
		db.Update(q, map[string]any{"status": "finished"})
	}
}

func TestPreviewHealth(t *testing.T) {
	a, r := setup(t)
	Queue(a, a.DB, r, Options{})
	s := a.DB.Find("servers", 0)
	runner := &importRunner{}
	a.Remote = runner
	d := deployment{a: a, r: r, q: a.DB.One(queues, ""), ctx: t.Context(), builder: s, server: s, id: "deploy", root: "/artifacts/deploy", pack: "dockerfile", pr: 42}
	for _, pr := range []int64{42, 0} {
		d.pr = pr
		d.readHealth("/artifacts/deploy/Dockerfile")
		saved := a.DB.Find("applications", r.ID())
		if saved.Bool("custom_healthcheck_found") != (pr == 0) || (saved.Int("health_check_interval") == 12) != (pr == 0) {
			t.Fatal(pr, runner.calls)
		}
	}
}

func TestDeploymentTimeout(t *testing.T) {
	a, r := setup(t)
	Register(a)
	a.Remote = &apptest.Remote{}
	Queue(a, a.DB, r, Options{})
	q := a.DB.One(queues, "")
	if !q.Null("finished_at") {
		t.Fatal("premature finish")
	}
	builder := a.DB.Create("servers", map[string]any{"team_id": 0, "private_key_id": 0, "user": "root", "name": "build", "ip": "192.0.2.55", "port": 22})
	a.DB.Update(q, map[string]any{"build_server_id": builder.ID()})
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	if err := run(ctx, a, q); err == nil {
		t.Fatal("no timeout")
	}
	got := a.DB.Find(queues, q.ID())
	if n := a.DB.Value("SELECT count(DISTINCT json_extract(args,'$.server')) FROM jobs WHERE kind='cleanup_helper_containers' AND run_at>? AND json_extract(args,'$.server') IN (0,?)", time.Now().Add(9*time.Minute).UnixMilli(), builder.ID()); n != int64(2) {
		t.Error("missing delayed cleanup", n)
	}
	if got.Null("finished_at") || got.Str("status") != "failed" || !strings.Contains(got.Str("logs"), "configured timeout") {
		t.Error(got.Str("status"), got.Str("logs"))
	}
}

func TestBitbucketRedeploy(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	db.Update(r, map[string]any{"git_repository": "https://bitbucket.org/org/demo.git"})
	s := db.Find("servers", 0)
	a.Remote = &importRunner{}
	Queue(a, db, r, Options{GitType: "bitbucket", PullRequestID: 42})
	q := db.One(queues, "")
	d := deployment{a: a, r: r, server: s, builder: s, pr: 42, id: "deploy", q: q, ctx: t.Context(), commit: "HEAD"}
	func() {
		defer func() {
			if reason, ok := recover().(abort); !ok || !strings.Contains(string(reason), "Bitbucket pull request #42") || db.Find(queues, q.ID()).Str("commit") != "HEAD" {
				t.Fatal("missing bitbucket commit", reason)
			}
		}()
		d.resolve()
	}()
	for i, pr := range []int{42, 42, 7} {
		db.Create(queues, map[string]any{"application_id": r.ID(), "server_id": 0, "pull_request_id": pr, "commit": strings.Repeat([]string{"a", "b", "c"}[i], 40), "deployment_uuid": app.Secret(20), "status": "finished"})
	}
	if d.resolve().Commit != strings.Repeat("b", 40) || db.Find(queues, q.ID()).Str("commit") != d.commit {
		t.Error("wrong previous commit")
	}
	d.commit = strings.Repeat("d", 40)
	if d.resolve().Commit != strings.Repeat("d", 40) {
		t.Error("replaced webhook commit")
	}
	q.Set("git_type", "github")
	d.commit = "HEAD"
	if d.resolve().Commit != strings.Repeat("a", 40) {
		t.Error("did not resolve Git ref")
	}
}

func TestGeneratedComposeOrder(t *testing.T) {
	for _, pack := range []string{"dockerfile", "nixpacks", "railpack", "static"} {
		a, r := setup(t)
		a.DB.Update(r, map[string]any{"git_repository": "https://example.test/team/app.git", "build_pack": pack, "ports_exposes": "80"})
		runner := &importRunner{Runner: &apptest.Remote{}}
		a.Remote = runner
		Queue(a, a.DB, r, Options{DeploymentUUID: "deploy", ForceRebuild: true})
		q := a.DB.One(queues, "")
		failure := Run(a, q)
		commands := strings.Join(runner.calls, "\n")
		build := strings.LastIndex(commands, "bash /artifacts/build.sh")
		write := strings.Index(commands, "tee /artifacts/deploy/docker-compose.yaml")
		if build < 0 || write <= build {
			t.Errorf("%s: build %d, compose %d, %s", pack, build, write, failure)
		}
	}
}

func TestPrivateDeploymentFailures(t *testing.T) {
	for _, op := range []string{"pre_deployment_command", "post_deployment_command", "health_check_command"} {
		a, r := setup(t)
		Queue(a, a.DB, r, Options{})
		d := deployment{a: a, r: r, q: a.DB.One(queues, ""), ctx: t.Context(), server: a.DB.Find("servers", 0), s: a.DB.One("application_settings", "application_id=?", r.ID()), uuid: r.UUID(), container: "web"}
		r.Set(op, "echo private-command").Set("health_check_type", "cmd")
		a.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
			switch {
			case strings.Contains(cmd, "label=coolify.applicationUuid="):
				return remote.Result{Stdout: `{"Names":"web","Labels":"coolify.applicationUuid=` + r.UUID() + `,coolify.pullRequestId=0"}`}
			case strings.Contains(cmd, "Health.Status"):
				return remote.Result{Stdout: `"unhealthy"`}
			case strings.Contains(cmd, "Health.Log"):
				return remote.Result{Stdout: "private-probe"}
			case strings.Contains(cmd, "docker logs"), strings.Contains(cmd, "docker exec"):
				return remote.Result{Stderr: "private-output", Code: 1}
			}
			return remote.Result{}
		}}
		func() {
			defer func() {
				cause := recover()
				v, ok := cause.(abort)
				if !ok || strings.Contains(string(v), "private-") {
					t.Fatal(op, cause)
				}
				d.log(string(v), "stderr", "")
			}()
			if op == "health_check_command" {
				d.health()
			} else {
				d.command(op)
			}
		}()
		var rows []map[string]any
		if err := json.Unmarshal([]byte(a.DB.Find(queues, d.q.ID()).Str("logs")), &rows); err != nil {
			t.Fatal(err)
		}
		var private, public string
		for _, row := range rows {
			if row["admin_only"] == true {
				private += fmt.Sprint(row["output"])
			} else {
				public += fmt.Sprint(row["output"])
			}
		}
		if strings.Contains(public, "private-") || !strings.Contains(private, "private-command") || !strings.Contains(private, "private-output") || op == "health_check_command" && !strings.Contains(private, "private-probe") {
			t.Error(op, public, private)
		}
	}
}

func TestDeploymentCommandFailure(t *testing.T) {
	a, r := setup(t)
	Queue(a, a.DB, r, Options{})
	server := a.DB.Find("servers", 0)
	d := deployment{a: a, r: r, q: a.DB.One(queues, ""), ctx: t.Context(), locked: []string{"locked-text"}}
	for _, tc := range []struct {
		cmd, stderr, want, avoid string
		code                     int
	}{
		{write(".env", "sample-text"), "", "Sensitive command hidden", "c2FtcGxlLXRleHQ=", 1},
		{helperCommand("build", write("/artifacts/build-time.env", "sample-text")), "", "Sensitive command hidden", "base64", 1},
		{"railpack prepare --env PASSWORD=private-data", "", "Sensitive command hidden", "private-data", 1},
		{"ls absent", "locked-text", "ls absent", "locked-text", 2},
		{"docker build .", "#26 exporting layers", "SSH connection", "Registries page", 255},
		{"docker network inspect app", `ParseAddr("fde4:75c5:b9d4::1/64"): unexpected character`, "systemctl restart docker", "SSH connection", 1},
		{"docker network inspect app", `ParseAddr("fde4:75c5:b9d4::1 "): unexpected character`, "ParseAddr", "systemctl restart docker", 1},
		{"docker pull private", `Head "https://ghcr.io/v2/test/image/manifests/1": denied`, "Registries page", "SSH connection", 1},
		{"docker pull private", "manifest unknown", "manifest unknown", "Registries page", 1},
	} {
		a.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result { return remote.Result{Stderr: cmd + "\n" + tc.stderr, Code: tc.code} }}
		func() {
			defer func() {
				msg, ok := recover().(abort)
				if !ok || !strings.Contains(string(msg), tc.want) || strings.Contains(string(msg), tc.avoid) {
					t.Error(tc.cmd, msg)
				}
			}()
			d.call(server, tc.cmd, false)
		}()
	}
	logs := a.DB.Find(queues, d.q.ID()).Str("logs")
	for _, secret := range []string{"c2FtcGxlLXRleHQ=", "private-data", "locked-text"} {
		if strings.Contains(logs, secret) {
			t.Fatal("unredacted deployment output")
		}
	}
}

func TestHelperCredentials(t *testing.T) {
	a, r := setup(t)
	Queue(a, a.DB, r, Options{})
	server := a.DB.Find("servers", 0)
	r.Set("custom_docker_run_options", "--security-opt seccomp=/etc/docker/example.json")
	d := deployment{a: a, r: r, s: a.DB.One("application_settings", "application_id=?", r.ID()), q: a.DB.One(queues, ""), ctx: t.Context(), server: server, builder: server, id: "helper", network: "coolify", root: "/artifacts/test"}
	fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
		switch {
		case strings.Contains(cmd, "echo $HOME"):
			return remote.Result{Stdout: "/root"}
		case strings.Contains(cmd, "test -f /root/.docker/config.json"):
			return remote.Result{Stdout: "OK"}
		case strings.Contains(cmd, "for f in /etc/ssl"):
			return remote.Result{Stdout: "/etc/ssl/cert.pem"}
		}
		return remote.Result{}
	}}
	a.Remote = fake
	d.prepare()
	raw := strings.Join(fake.Calls(), "\n")
	for _, part := range []string{"/root/.docker/config.json:/root/.docker/config.json:ro", "/etc/ssl/cert.pem:/etc/ssl/certs/ca-certificates.crt:ro", "/etc/docker/example.json", "docker run -d"} {
		if !strings.Contains(raw, part) {
			t.Error(part)
		}
	}
	if before, _, ok := strings.Cut(raw, "docker run -d"); !ok || !strings.Contains(before, remote.RemoveContainer(d.id)) {
		t.Error("old helper still present at launch")
	}
	if !strings.Contains(d.sourceEnv(), "source /artifacts/build-time.env && set +a && export DOCKER_CONFIG=/root/.docker") {
		t.Error("build secrets override registry configuration")
	}
}

func TestRollingCleanup(t *testing.T) {
	a, r := setup(t)
	a.DB.Update(r, map[string]any{"build_pack": "dockerimage", "docker_registry_image_name": "nginx", "health_check_enabled": false})
	started := false
	first, second, concurrent := r.UUID()+"-20250612T010203", r.UUID()+"-010203123456", r.UUID()+"-20250612T010205"
	fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, " up --build -d") {
			started = true
		}
		if !strings.Contains(cmd, "label=coolify.applicationUuid="+r.UUID()) {
			return remote.Result{}
		}
		names := []string{first, second}
		if started {
			names = append(names, concurrent)
		}
		var out strings.Builder
		for _, name := range names {
			fmt.Fprintf(&out, `{"Names":"%s","Labels":"coolify.applicationUuid=%s,coolify.pullRequestId=0"}`+"\n", name, r.UUID())
		}
		return remote.Result{Stdout: out.String()}
	}}
	a.Remote = fake
	Queue(a, a.DB, r, Options{})
	if err := Run(a, a.DB.One(queues, "")); err != "" {
		t.Fatal(err)
	}
	calls := strings.Join(fake.Calls(), "\n")
	if !started || !strings.Contains(calls, first) || !strings.Contains(calls, second) || strings.Contains(calls, concurrent) {
		t.Fatal("rolling cleanup included the wrong generation", started, strings.Contains(calls, first), strings.Contains(calls, second), strings.Contains(calls, concurrent))
	}
}
