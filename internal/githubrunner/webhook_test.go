package githubrunner

import (
	"github.com/zontaggio/lighter/internal/apptest"
	"strings"
	"testing"
)

func TestWorkflowJob(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	d := a.DB
	s := d.Find("github_apps", 0)
	d.Update(s, fields{"installation_id": 42})
	d.Create(configs, fields{"server_id": 0, "github_app_id": 0, "labels": []string{"test"}})
	job := fields{"id": 1, "labels": []any{"self-hosted", "TEST"}}
	data := fields{"action": "queued", "workflow_job": job, "installation": fields{"id": 41}}
	send := func() { WorkflowJob(t.Context(), a, s, data) }
	send()
	if d.Count(executions, "") != 0 {
		t.Fatal("foreign installation")
	}
	data["installation"] = fields{"id": 42}
	long := strings.Repeat("é", 300)
	job["name"], job["workflow_name"], job["html_url"] = long, long, long
	data["repository"] = fields{"full_name": long}
	check := func(keys string) {
		t.Helper()
		r := d.One(executions, "workflow_job_id=?", job["id"])
		for _, key := range strings.Fields(keys) {
			if r.Str(key) != strings.Repeat("é", 255) {
				t.Error(key)
			}
		}
		if !r.Null("workflow_job_html_url") {
			t.Error("overlong URL")
		}
	}
	send()
	send()
	e := d.One(executions, "")
	if e == nil || d.Count(executions, "") != 1 {
		t.Fatal("duplicate delivery")
	}
	check("workflow_name job_name repository_full_name")
	d.Update(e, fields{"runner_name": "test", "status": "idle"})
	job["id"], job["runner_name"], data["action"] = 2, "test", "completed"
	job["conclusion"] = long
	send()
	send()
	if d.Count(executions, "status='completed' AND trigger_workflow_job_id=2") != 1 || d.Count(executions, "status='queued' AND trigger_workflow_job_id=1") != 1 {
		t.Fatal("lost runner demand")
	}
	check("workflow_name job_name repository_full_name conclusion")
	job["id"], job["runner_name"] = 1, "other"
	send()
	if d.Count(executions, "status='cancelled'") != 1 {
		t.Fatal("not cancelled")
	}
}

func TestRunnerReassignment(t *testing.T) {
	for _, state := range []string{"queued", "failed", "provisioning", "idle", "running"} {
		t.Run(state, func(t *testing.T) {
			a := apptest.New(t)
			Register(a)
			d := a.DB
			source := d.Find("github_apps", 0)
			d.Update(source, fields{"installation_id": 42})
			d.Create(configs, fields{"server_id": 0, "github_app_id": 0, "labels": []string{"test"}})
			send := func(id int, action, name string) {
				WorkflowJob(t.Context(), a, source, fields{"installation": fields{"id": 42}, "action": action, "workflow_job": fields{"id": id, "runner_name": name, "name": "build", "labels": []any{"self-hosted", "test"}}})
			}
			send(1, "queued", "")
			send(2, "queued", "")
			one := d.One(executions, "trigger_workflow_job_id=1")
			two := d.One(executions, "trigger_workflow_job_id=2")
			d.Update(one, fields{"runner_name": "first", "status": "idle", "provision_attempts": 3})
			d.Update(two, fields{"status": state})
			d.Exec("DELETE FROM jobs")
			send(2, "in_progress", "first")
			if d.Count(executions, "") != 2 || !d.Exists(executions, "id=? AND status='running' AND workflow_job_id=2", one.ID()) {
				t.Fatal("unexpected execution")
			}
			queued := d.Value("SELECT count(*) FROM jobs WHERE kind='provision_github_runner'")
			if state != "queued" && state != "failed" {
				if queued != int64(0) || d.Find(executions, two.ID()).Str("status") != state {
					t.Fatal("replaced pending runner")
				}
				return
			}
			if queued != int64(1) || d.Find(executions, two.ID()) != nil || !d.Exists(executions, "trigger_workflow_job_id=1 AND job_name='build' AND status='queued'") {
				t.Fatal("lost original job")
			}
			send(2, "completed", "first")
			send(1, "completed", "elsewhere")
			if d.Count(executions, "status='completed'") != 1 || d.Count(executions, "status='cancelled'") != 1 {
				t.Fatal("stale runner after completion")
			}
		})
	}
}
