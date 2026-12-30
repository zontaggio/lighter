package githubrunner

import (
	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/remote"
	"net/http"
	"strings"
	"testing"
)

func TestLifecycle(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	d := a.DB
	d.Update(d.Find("github_apps", 0), fields{"organization": "sample", "runner_group_id": 1})
	s := d.Create("servers", fields{"team_id": 0, "private_key_id": 0, "name": "build", "ip": "192.0.2.1", "user": "root"})
	d.Update(app.SettingsOf(d, s), fields{"is_reachable": true, "is_usable": true, "server_role": "both"})
	c := d.Create(configs, fields{"server_id": s.ID(), "github_app_id": 0, "labels": []string{"test"}, "max_runners": 1})
	e := d.Create(executions, fields{"github_app_id": 0, "trigger_workflow_job_id": 1, "labels": []string{"self-hosted", "TEST"}})
	for _, test := range []struct {
		labels    []string
		pr, match bool
	}{
		{[]string{"linux"}, false, false}, {[]string{"test", "invalid"}, false, false}, {[]string{"TEST"}, true, false}, {[]string{"self-hosted", "TEST"}, false, true},
	} {
		if matches(c, d.New(executions, fields{"labels": test.labels, "is_pull_request": test.pr})) != test.match {
			t.Error(test)
		}
	}
	removed := false
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		switch r.URL.Path {
		case "/orgs/sample/actions/runners/23":
			removed = r.Method == "DELETE"
			return 204, ""
		case "/orgs/sample/actions/runners/generate-jitconfig":
			return 201, `{"runner":{"id":23},"encoded_jit_config":"fixture"}`
		case "/repos/sample/demo/actions/runs/1":
			return 200, `{"event":"push"}`
		case "/repos/sample/demo/actions/jobs/1":
			return 200, `{"status":"completed"}`
		}
		t.Fatal(r.URL.Path)
		return 500, ""
	})
	fake := &apptest.Remote{}
	a.Remote = fake
	j := app.Job{Context: t.Context(), Args: fields{"id": e.ID()}}
	if err := provision(a, j); err != nil {
		t.Fatal(err)
	}
	if d.Find(executions, e.ID()).Str("status") != "idle" {
		t.Fatal("not provisioned")
	}
	calls := strings.Join(fake.Calls(), "\n")
	if !strings.Contains(calls, "ACTIONS_RUNNER_HOOK_JOB_STARTED") || strings.Contains(calls, "--privileged") || !strings.Contains(calls, "<<< ACTIONS_RUNNER_INPUT_JITCONFIG=fixture") {
		t.Error(calls)
	}
	fake.Reply = func(string) remote.Result {
		return remote.Result{Stdout: "bad;id foo exited\nabc coolify-runner-abc exited other"}
	}
	if err := reconcile(a, app.Job{Context: t.Context(), Args: fields{"server": s.ID()}}); err != nil {
		t.Fatal(err)
	}
	if d.Find(executions, e.ID()).Str("status") != "failed" || len(fake.Calls()) != 1 {
		t.Fatal("reconcile")
	}
	a.Jobs.Drain()
	if !removed || !strings.Contains(strings.Join(fake.Calls(), " "), "docker rm -f -v coolify-runner-"+e.UUID()) {
		t.Fatal("cleanup did not deregister and remove the failed runner")
	}
	src := d.Find("github_apps", 0)
	if event, err := WorkflowRunEvent(t.Context(), a, src, "sample/demo", 1); event != "push" || err != nil {
		t.Fatal(event, err)
	}
	if yes, err := CancelUnfinished(t.Context(), a, src, "sample/demo", 1); yes || err != nil {
		t.Fatal(yes, err)
	}
}
