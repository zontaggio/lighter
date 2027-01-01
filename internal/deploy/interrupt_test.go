package deploy

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

// host keeps the containers of one application. At call number `at` the process dies: the call never returns.
type host struct {
	apptest.Remote
	mu     sync.Mutex
	uuid   string
	state  map[string]string
	newest string
	calls  int
	at     int
	after  bool // the command still has its effect
	died   chan bool
	hook   func(cmd string) *remote.Result
}

var composeName = regexp.MustCompile(`container_name: '?"?([A-Za-z0-9-]+)`)

func (h *host) Do(_ context.Context, c remote.Call) (remote.Result, error) {
	h.mu.Lock()
	h.calls++
	dies := h.calls == h.at
	h.mu.Unlock()
	if dies && !h.after {
		h.died <- true
		select {}
	}
	r := h.apply(c.Script+c.Command, c.Input)
	if dies {
		h.died <- true
		select {}
	}
	return r, nil
}

func (h *host) apply(cmd, input string) remote.Result {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.hook != nil {
		if r := h.hook(cmd); r != nil {
			return *r
		}
	}
	if m := composeName.FindStringSubmatch(input); m != nil {
		h.newest = m[1]
	}
	switch {
	case strings.Contains(cmd, " up ") && strings.Contains(cmd, "compose"):
		h.state[h.newest] = "running"
	case strings.Contains(cmd, "docker stop"), strings.Contains(cmd, "docker rm -f"):
		for name := range h.state {
			if strings.Contains(cmd, name) && strings.Contains(cmd, "docker stop") {
				h.state[name] = "exited"
			} else if strings.Contains(cmd, name) {
				delete(h.state, name)
			}
		}
	case strings.Contains(cmd, ".State.Health.Status"):
		return remote.Result{Stdout: `"healthy"`}
	case strings.Contains(cmd, "label=coolify.applicationUuid="):
		var out strings.Builder
		for name, state := range h.state {
			fmt.Fprintf(&out, `{"Names":"%s","State":"%s","Labels":"coolify.applicationUuid=%s,coolify.pullRequestId=0"}`+"\n", name, state, h.uuid)
		}
		return remote.Result{Stdout: out.String()}
	}
	return remote.Result{}
}

func (h *host) running() (old, fresh int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for name, state := range h.state {
		if state == "running" && strings.HasSuffix(name, "-old") {
			old++
		} else if state == "running" {
			fresh++
		}
	}
	return
}

func deploying(t *testing.T, fields map[string]any) (*app.App, *store.Row, *host) {
	a, r := setup(t)
	a.Jobs.Register("notify", app.Kind{})
	a.DB.Update(r, map[string]any{"build_pack": "dockerimage", "docker_registry_image_name": "nginx", "health_check_enabled": true})
	a.DB.Update(r, fields)
	h := &host{uuid: r.UUID(), state: map[string]string{r.UUID() + "-old": "running"}, died: make(chan bool, 1)}
	a.Remote = h
	Queue(a, a.DB, r, Options{})
	return a, a.DB.One(queues, ""), h
}

// The process dies before and after each command of a deployment. The deployment ends as failed with one message, does
// not run again, and does not block the next one. A rolling update always leaves a version that serves.
func TestKilledDeployment(t *testing.T) {
	for _, after := range []bool{false, true} {
		for n := 1; ; n++ {
			a, q, h := deploying(t, nil)
			h.at, h.after = n, after
			done := make(chan string, 1)
			go func() { done <- Run(a, q) }()
			select {
			case <-h.died:
			case failure := <-done:
				if old, fresh := h.running(); failure != "" || old != 0 || fresh != 1 || n < 20 {
					t.Fatal("the whole deployment", n, failure, old, fresh)
				}
				n = -1
			}
			if n < 0 {
				break
			}
			if err := Recover(a); err != nil {
				t.Fatal(err)
			}
			if old, fresh := h.running(); old+fresh == 0 {
				t.Errorf("call %d, after=%v: nothing serves", n, after)
			}
			if got := a.DB.Find(queues, q.ID()).Str("status"); got != "failed" {
				t.Errorf("call %d: %s", n, got)
			}
			if jobs := a.DB.Rows("SELECT kind, json_extract(args,'$.event') FROM jobs WHERE kind IN ('application_deployment','notify')"); len(jobs) != 1 || jobs[0][1] != "deployment_failed" {
				t.Errorf("call %d: %v", n, jobs)
			}
			if next := Queue(a, a.DB, a.DB.Find("applications", q.Get("application_id")), Options{}); a.DB.One(queues, "deployment_uuid=?", next.DeploymentUUID).Str("status") != "in_progress" {
				t.Errorf("call %d: the next deployment waits", n)
			}
		}
	}
}

// Once the new container is healthy and the old one stops, a failure must not take the new one away.
func TestFailureAfterSwitch(t *testing.T) {
	a, q, h := deploying(t, nil)
	h.hook = func(cmd string) *remote.Result {
		if strings.Contains(cmd, "docker stop") && strings.Contains(cmd, "-old") {
			a.DB.Exec("UPDATE application_deployment_queues SET status='failed' WHERE id=?", q.ID())
		}
		return nil
	}
	Run(a, q)
	if _, fresh := h.running(); fresh != 1 {
		t.Error("the only running version is gone")
	}
}

// A database that fails for a while, such as on a full disk, must not leave a deployment without an end.
func TestDeploymentSurvivesDatabaseErrors(t *testing.T) {
	a, q, h := deploying(t, nil)
	a.DB.Exec("CREATE TABLE broken(n INTEGER)")
	a.DB.Exec("CREATE TRIGGER full BEFORE UPDATE ON application_deployment_queues WHEN (SELECT count(*) FROM broken)>0 BEGIN SELECT RAISE(ABORT,'database or disk is full'); END")
	h.hook = func(cmd string) *remote.Result {
		if strings.Contains(cmd, " up ") {
			a.DB.Exec("INSERT INTO broken VALUES(1)")
			go func() { time.Sleep(20 * time.Millisecond); a.DB.Exec("DELETE FROM broken") }()
			return &remote.Result{Code: 1, Stderr: "no space left"}
		}
		return nil
	}
	a.Remote = waiting{h}
	func() {
		defer func() { recover() }() // the job reports the error of the log
		Run(a, q)
	}()
	if got := a.DB.Find(queues, q.ID()).Str("status"); got != "failed" {
		t.Error(got)
	}
	if old, _ := h.running(); old != 1 {
		t.Error("the old version is gone")
	}
}

type waiting struct{ *host }

func (waiting) Sleep(time.Duration) { time.Sleep(time.Millisecond) }

// The new version serves when its last command runs, so the deployment is done whatever the command says.
func TestFailedFinalCommand(t *testing.T) {
	a, q, h := deploying(t, map[string]any{"post_deployment_command": "exit 1"})
	h.hook = func(cmd string) *remote.Result {
		if strings.Contains(cmd, "sh -c 'exit 1'") {
			return &remote.Result{Code: 1}
		}
		return nil
	}
	failure := Run(a, q)
	q = a.DB.Find(queues, q.ID())
	if failure != "" || q.Str("status") != "finished" || !strings.Contains(q.Str("logs"), "Post-deployment command failed.") {
		t.Error(failure, q.Str("status"))
	}
}

func TestTimeoutOfServer(t *testing.T) {
	a, q, h := deploying(t, nil)
	a.DB.Exec("UPDATE server_settings SET dynamic_timeout=1")
	h.hook = func(cmd string) *remote.Result {
		if strings.Contains(cmd, "docker version") {
			time.Sleep(1100 * time.Millisecond)
		}
		return nil
	}
	Run(a, q)
	q = a.DB.Find(queues, q.ID())
	if q.Str("status") != "failed" || !strings.Contains(q.Str("logs"), "timeout of 1s") {
		t.Error(q.Str("status"), q.Str("logs"))
	}
}
