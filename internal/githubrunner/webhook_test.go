package githubrunner

import (
	"jangada/internal/apptest"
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
	send()
	send()
	e := d.One(executions, "")
	if e == nil || d.Count(executions, "") != 1 {
		t.Fatal("duplicate delivery")
	}
	d.Update(e, fields{"runner_name": "test", "status": "idle"})
	job["id"], job["runner_name"], data["action"] = 2, "test", "completed"
	send()
	send()
	if d.Count(executions, "status='completed' AND trigger_workflow_job_id=2") != 1 || d.Count(executions, "status='queued' AND trigger_workflow_job_id=1") != 1 {
		t.Fatal("lost runner demand")
	}
	job["id"], job["runner_name"] = 1, "other"
	send()
	if d.Count(executions, "status='cancelled'") != 1 {
		t.Fatal("not cancelled")
	}
}
