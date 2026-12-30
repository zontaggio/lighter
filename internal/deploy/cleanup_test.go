package deploy

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"jangada/internal/apptest"
	"jangada/internal/remote"
)

func TestHelperCleanup(t *testing.T) {
	a, r := setup(t)
	Queue(a, a.DB, r, Options{DeploymentUUID: "finished"})
	Queue(a, a.DB, r, Options{DeploymentUUID: "active", PullRequestID: 2})
	a.DB.Update(a.DB.One(queues, "deployment_uuid='finished'"), map[string]any{"status": "finished"})
	fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "jq -s") {
			return remote.Result{Stdout: `[{"Names":"finished","ID":"aa"},{"Names":"active","ID":"bb"},{"Names":"browser","ID":"cc"},{"Names":"backup-of-stale","ID":"dd"}]`}
		}
		if strings.Contains(cmd, "label=coolify.type=rclone") {
			return remote.Result{Stdout: `{"Names":"volume-backup-missing","ID":"ee","CreatedAt":"2020-12-12 00:00:00 +0000 UTC"}
{"Names":"s3-restore-x","ID":"ff","CreatedAt":"2099-12-12 00:00:00 +0000 UTC"}`}
		}
		return remote.Result{}
	}}
	a.Remote = fake
	cleanupHelpers(t.Context(), a, a.DB.Find("servers", 0))
	commands := strings.Join(fake.Calls(), "\n")
	if strings.Count(commands, "container rm") != 3 {
		t.Fatal(commands)
	}
	for _, id := range []string{"aa", "dd", "ee"} {
		if !strings.Contains(commands, "rm -f '"+id+"'") {
			t.Fatal(commands)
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
	Queue(a, a.DB, r, Options{})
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
	a.DB.Update(r, map[string]any{"post_deployment_command": "echo ready", "post_deployment_command_container": "web"})
	fake := &apptest.Remote{Reply: func(string) remote.Result {
		return remote.Result{Stdout: fmt.Sprintf("{\"Names\":\"db-%[1]s\",\"Labels\":\"coolify.applicationUuid=%[1]s\"}\n{\"Names\":\"web-%[1]s\",\"Labels\":\"coolify.applicationUuid=%[1]s\"}", r.UUID())}
	}}
	a.Remote = fake
	Queue(a, a.DB, r, Options{})
	d := deployment{a: a, r: r, q: a.DB.One(queues, ""), ctx: t.Context(), uuid: r.UUID(), server: a.DB.Find("servers", 0)}
	d.command("post_deployment_command")
	if got := fake.Calls(); len(got) != 2 || !strings.Contains(got[1], "docker exec web-"+r.UUID()+" sh -c 'echo ready'") {
		t.Fatal(got)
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
