package githubrunner

import (
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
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
	if !strings.Contains(calls, "umask 077 && rm -f ") || !strings.Contains(calls, "--env-file") || strings.Contains(calls, "/var/run/docker.sock") || !strings.Contains(calls, "ACTIONS_RUNNER_HOOK_JOB_STARTED") || strings.Contains(calls, "--privileged") || !strings.Contains(calls, "<<< ACTIONS_RUNNER_INPUT_JITCONFIG=fixture") {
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

func TestRunnerConfig(t *testing.T) {
	for _, event := range []string{"", "pull_request", "pull_request_target", "pull_request_review", "pull_request_review_comment", "push", "workflow_dispatch", "schedule", "merge_group"} {
		cmd := exec.Command("bash", "-c", hook)
		cmd.Env = []string{"GITHUB_EVENT_NAME=" + event}
		if (cmd.Run() != nil) != (event == "" || strings.HasPrefix(event, "pull_request")) {
			t.Error(event)
		}
	}
	a := apptest.New(t)
	d := a.DB
	d.Update(d.Find("github_apps", 0), fields{"organization": "sample", "runner_group_id": 1})
	s := d.Find("servers", 0)
	e := d.Create(executions, fields{"github_app_id": 0, "trigger_workflow_job_id": 1, "status": "provisioning", "labels": []string{"test"}})
	c := d.Create(configs, fields{"server_id": 0, "github_app_id": 0, "labels": []string{"test"}, "cpu_limit": "2", "memory_limit": "512m", "runner_image": "runner:custom"})
	fake := &apptest.Remote{}
	a.Remote = fake
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) { return 201, `{"runner":{"id":23},"encoded_jit_config":"fixture"}` })
	for _, mode := range []string{"none", "dind", "sysbox"} {
		user := "root"
		if mode != "none" {
			user = "deploy"
		}
		d.Update(e, fields{"server_id": s.ID(), "status": "provisioning"})
		s.Set("user", user)
		c.Set("docker_mode", mode)
		c.Set("allow_pull_requests", mode == "sysbox")
		if err := start(a, t.Context(), e, c, s); err != nil {
			t.Fatal(err)
		}
		calls := strings.Join(fake.Calls(), "\n")
		file := directory + e.UUID() + ".env"
		for _, part := range []string{"sh -c 'umask 077 && rm -f " + file + " && cat > " + file + "'", "--env-file " + file, "docker pull 'runner:custom'", "--network coolify-runner-" + e.UUID(), "--cpus '2'", "--memory '512m'", "--pids-limit 4096"} {
			if !strings.Contains(calls, part) {
				t.Error(mode, part)
			}
		}
		_, rest, found := strings.Cut(calls, "sh -c 'umask ")
		script, input, ok := strings.Cut(rest, "'\n<<< ")
		if !found || !ok || !strings.HasPrefix(input, "ACTIONS_RUNNER_INPUT_JITCONFIG=fixture\n") {
			t.Fatal("expected runner configuration on stdin")
		}
		dir := t.TempDir()
		if user != "root" {
			if err := os.WriteFile(dir+"/runner.env", []byte("old"), 0644); err != nil {
				t.Fatal(err)
			}
		}
		write := exec.Command("sh", "-c", "umask "+strings.ReplaceAll(script, file, "runner.env"))
		write.Dir = dir
		write.Stdin = strings.NewReader(strings.SplitN(input, "\n", 2)[0] + "\n")
		if err := write.Run(); err != nil {
			t.Fatal(err)
		}
		if st, err := os.Stat(dir + "/runner.env"); err != nil || st.Mode().Perm() != 0600 {
			t.Fatal("runner file permissions", st, err)
		}
		if raw, err := os.ReadFile(dir + "/runner.env"); err != nil || string(raw) != "ACTIONS_RUNNER_INPUT_JITCONFIG=fixture\n" {
			t.Fatal("runner file contents", err)
		}
		for part, want := range map[string]bool{"sudo sh -c 'umask": user != "root", "--privileged": mode == "dind", "--runtime=sysbox-runc": mode == "sysbox", "ACTIONS_RUNNER_HOOK_JOB_STARTED": mode != "sysbox", "DOCKER_HOST=unix:///var/run/docker.sock": mode != "none"} {
			if strings.Contains(calls, part) != want {
				t.Error(mode, part)
			}
		}
	}
}

func TestRunnerCapacityAndTransfer(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	d := a.DB
	s := d.Create("servers", fields{"team_id": 0, "private_key_id": 0, "name": "build", "ip": "192.0.2.1", "user": "root"})
	d.Update(app.SettingsOf(d, s), fields{"is_reachable": true, "is_usable": true, "server_role": "both"})
	d.Create(configs, fields{"server_id": s.ID(), "github_app_id": 0, "labels": []string{"test"}, "max_runners": 1})
	results := make(chan int64, 8)
	for i := 1; i <= 8; i++ {
		e := d.Create(executions, fields{"github_app_id": 0, "trigger_workflow_job_id": i, "labels": []string{"test"}})
		go func() {
			_, c, _ := reserve(d, e.ID())
			if c == nil {
				results <- 0
			} else {
				results <- e.ID()
			}
		}()
	}
	var winner int64
	for range 8 {
		if id := <-results; id != 0 {
			if winner != 0 {
				t.Fatal("over capacity")
			}
			winner = id
		}
	}
	e := d.Find(executions, winner)
	if e == nil || !stillProvisioning(a, e, s) {
		t.Fatal("no reservation")
	}
	fake := &apptest.Remote{}
	a.Remote = fake
	d.Update(d.Find("servers", s.ID()), fields{"server_metadata": fields{"transfer": fields{"status": "transferred"}}})
	if stillProvisioning(a, e, s) || d.Find(executions, winner).Str("status") != "cancelled" {
		t.Fatal("transfer ignored")
	}
	d.Update(e, fields{"runner_id": 100})
	if err := cleanup(a, t.Context(), e); err != nil || len(fake.Calls()) != 0 || d.Value("SELECT 1 FROM jobs WHERE kind='deregister_github_runner'") != nil {
		t.Fatal("touched transferred runner")
	}
}

func TestRunnerRecovery(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	d := a.DB
	host := d.Create("servers", fields{"team_id": 0, "private_key_id": 0, "name": "build", "ip": "192.0.2.1", "user": "root"})
	d.Update(app.SettingsOf(d, host), fields{"is_reachable": true, "is_usable": true, "server_role": "both"})
	cfg := d.Create(configs, fields{"server_id": host.ID(), "github_app_id": 0, "labels": []string{"test"}, "is_enabled": false, "capacity_wait_timeout": 30})
	now := store.Now()
	for i := range 12 {
		d.Create(executions, fields{"github_app_id": 0, "trigger_workflow_job_id": i + 1, "queued_at": now.Add(-5 * time.Minute)})
	}
	old := d.Create(executions, fields{"github_app_id": 0, "trigger_workflow_job_id": 20, "queued_at": now.Add(-31 * time.Minute)})
	lost := d.Create(executions, fields{"github_app_id": 0, "trigger_workflow_job_id": 22, "status": "idle", "runner_id": 99})
	run := func() {
		t.Helper()
		if err := reconcile(a, app.Job{Context: t.Context()}); err != nil {
			t.Fatal(err)
		}
	}
	run()
	run()
	count := func(kind string) int64 { return store.ToInt(d.Value("SELECT count(*) FROM jobs WHERE kind=?", kind)) }
	if count("provision_github_runner") != 10 || count("reconcile_github_runners") != 0 || count("deregister_github_runner") != 1 || d.Find(executions, lost.ID()) != nil {
		t.Fatal("recovery did not isolate disabled host or deduplicate jobs")
	}
	if d.Find(executions, old.ID()).Str("status") != "timed_out" {
		t.Fatal("lost disabled timeout")
	}
	d.Create(executions, fields{"github_app_id": 0, "trigger_workflow_job_id": 23, "server_id": host.ID(), "status": "running"})
	run()
	if count("reconcile_github_runners") != 1 {
		t.Fatal("disabled host still has running workflow")
	}
	d.Delete(cfg)
	for _, age := range []int{59, 61} {
		d.Create(executions, fields{"github_app_id": 0, "trigger_workflow_job_id": age, "queued_at": now.Add(-time.Duration(age) * time.Minute)})
	}
	run()
	if d.Count(executions, "status='timed_out'") != 2 || d.One(executions, "trigger_workflow_job_id=59").Str("status") != "queued" {
		t.Fatal("default wait")
	}
}

func TestWorkflowDeliveries(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	d := a.DB
	source := d.Find("github_apps", 0)
	d.Update(source, fields{"installation_id": 42})
	d.Create(configs, fields{"server_id": 0, "github_app_id": 0, "labels": []string{"build"}, "is_enabled": true})
	long := strings.Repeat("é", 270)
	job := fields{"id": 7, "name": long, "workflow_name": long, "html_url": long, "labels": []any{"build"}}
	event := fields{"action": "queued", "installation": fields{"id": 99}, "workflow_job": job, "repository": fields{"full_name": long}}
	deliver := func() { WorkflowJob(t.Context(), a, source, event) }
	deliver()
	if d.Count(executions, "1") != 0 {
		t.Fatal("wrong installation")
	}
	event["installation"] = fields{"id": 42}
	deliver()
	deliver()
	if d.Count(executions, "1") != 1 || d.Value("SELECT COUNT(*) FROM jobs WHERE kind='provision_github_runner'") != int64(1) {
		t.Fatal("duplicate or missing demand")
	}
	r := d.One(executions, "trigger_workflow_job_id=7")
	if !r.Null("workflow_job_html_url") {
		t.Fatal("partial URL")
	}
	d.Update(r, fields{"runner_name": "sample", "status": "idle"})
	job["runner_name"] = "sample"
	job["conclusion"] = long
	event["action"] = "completed"
	deliver()
	deliver()
	r = d.Find(executions, r.ID())
	for _, field := range strings.Fields("workflow_name job_name repository_full_name conclusion") {
		if r.Str(field) != strings.Repeat("é", 255) {
			t.Fatal(field)
		}
	}
	if r.Str("status") != "completed" || d.Value("SELECT COUNT(*) FROM jobs WHERE kind='cleanup_github_runner'") != int64(1) {
		t.Fatal("duplicate or missing cleanup")
	}
}

func TestCleanupWorkflow(t *testing.T) {
	a := apptest.New(t)
	var calls []string
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		if r.Method == "GET" {
			return 200, `{"status":"in_progress","run_id":23}`
		}
		return 202, "{}"
	})
	for _, tc := range []struct {
		status      string
		started, id any
		repo        string
		cancel      bool
	}{
		{"completed", store.Now(), 1, "sample/demo", false}, {"failed", nil, 1, "sample/demo", false}, {"failed", store.Now(), nil, "sample/demo", false}, {"failed", store.Now(), 1, "", false}, {"failed", store.Now(), 1, "sample/demo", true}, {"cancelled", store.Now(), 1, "sample/demo", true},
	} {
		calls = nil
		e := a.DB.New(executions, fields{"github_app_id": 0, "status": tc.status, "started_at": tc.started, "workflow_job_id": tc.id, "repository_full_name": tc.repo})
		if err := cleanup(a, t.Context(), e); err != nil {
			t.Fatal(err)
		}
		if tc.cancel && strings.Join(calls, " ") != "GET /repos/sample/demo/actions/jobs/1 POST /repos/sample/demo/actions/runs/23/cancel" || !tc.cancel && len(calls) > 0 {
			t.Error(tc, calls)
		}
	}
}

func TestRunnerSelection(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	for i, name := range []string{"local", "disabled", "deployment", "restricted", "busy", "free"} {
		h := d.Find("servers", 0)
		if i > 0 {
			h = d.Create("servers", fields{"name": name, "team_id": 0, "private_key_id": 0, "user": "root", "ip": "192.0.2." + store.String(i)})
		}
		role := "both"
		if name == "deployment" {
			role = "deployment"
		}
		d.Update(app.SettingsOf(d, h), fields{"is_reachable": true, "is_usable": true, "server_role": role})
		cfg := d.Create(configs, fields{"server_id": h.ID(), "github_app_id": 0, "labels": []string{"build"}, "max_runners": 2, "is_enabled": name != "disabled", "allow_pull_requests": name != "restricted"})
		if name == "busy" {
			d.Create(executions, fields{"github_app_id": 0, "trigger_workflow_job_id": 100, "github_runner_config_id": cfg.ID(), "status": "running", "server_id": h.ID()})
		}
	}
	for i, want := range []string{"free", "busy", "free", "", "restricted"} {
		e := d.Create(executions, fields{"github_app_id": 0, "trigger_workflow_job_id": i + 1, "labels": []string{"build"}, "is_pull_request": i != 4})
		_, _, h := reserve(d, e.ID())
		if h == nil && want != "" || h != nil && h.Str("name") != want {
			t.Errorf("job %d want %q", i, want)
		}
	}
}
