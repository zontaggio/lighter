package githubrunner

import (
	"jangada/internal/apptest"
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
