package deploy

import (
	"encoding/base64"
	"github.com/zontaggio/jangada/internal/remote"
	"strings"
	"sync"
	"testing"

	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/sshkey"
	"github.com/zontaggio/jangada/internal/store"
)

func setup(t *testing.T) (*app.App, *store.Row) {
	a := apptest.New(t)
	for _, name := range []string{"application_deployment", "cancel_superseded_deployment"} {
		a.Jobs.Register(name, app.Kind{})
	}
	d := a.DB
	p := d.Create("projects", map[string]any{"name": "project", "team_id": 0})
	e := d.One("environments", "project_id = ?", p.ID())
	r := d.Create("applications", map[string]any{"name": "app", "destination_type": app.Class("standalone_dockers"), "destination_id": 0, "environment_id": e.ID(), "git_repository": "demo", "git_branch": "main", "build_pack": "dockerfile"})
	return a, r
}

func TestQueue(t *testing.T) {
	a, r := setup(t)
	d := a.DB
	d.Update(d.One("server_settings", "server_id = 0"), map[string]any{"deployment_queue_limit": 1})
	for i, c := range []struct {
		o       Options
		status  string
		running int64
	}{
		{Options{DeploymentUUID: "first"}, "queued", 1},
		{Options{}, "skipped", 1},
		{Options{PullRequestID: 1}, "queued", 2},
		{Options{ForceRebuild: true}, "queued", 2},
		{Options{}, "queue_full", 2},
	} {
		q := Queue(a, d, r, c.o)
		if q.Status != c.status || d.Count(queues, "status = 'in_progress'") != c.running || i == 1 && q.DeploymentUUID != "first" {
			t.Fatalf("%d: %+v", i, q)
		}
	}
	next := d.One(queues, "status = 'queued'")
	if StartQueued(a, next.ID(), false) || !StartQueued(a, next.ID(), true) || StartQueued(a, next.ID(), true) {
		t.Fatal("force start must dispatch once")
	}
}

func TestConcurrentAdmission(t *testing.T) {
	a, r := setup(t)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { Queue(a, a.DB, a.DB.Find("applications", r.ID()), Options{}) })
	}
	wg.Wait()
	if a.DB.Count(queues, "") != 1 || store.ToInt(a.DB.Value("SELECT count(*) FROM jobs")) != 1 {
		t.Fatal("duplicate")
	}
}

func TestSupersede(t *testing.T) {
	for _, c := range []struct {
		origin           Options
		started, replace bool
	}{
		{Options{IsAPI: true}, false, true}, {Options{IsWebhook: true}, false, true}, {Options{IsMCP: true}, false, true}, {Options{IsAPI: true}, true, false}, {Options{}, false, false}, {Options{IsAPI: true, RestartOnly: true}, false, false}, {Options{IsAPI: true, Rollback: true}, false, false},
	} {
		a, r := setup(t)
		d := a.DB
		Queue(a, d, r, c.origin)
		old := d.One(queues, "")
		if c.started {
			d.Update(old, map[string]any{"deploy_started_at": store.Now()})
		}
		Queue(a, d, r, Options{IsAPI: true, Commit: "new", CancelPrevious: "building"})
		if (d.Find(queues, old.ID()).Str("status") == "cancelled-by-user") != c.replace || d.Count(queues, "status = 'queued'") != 1 {
			t.Fatal(c)
		}
		if c.replace {
			if d.Find(queues, old.ID()).Null("finished_at") {
				t.Fatal("missing cancellation time")
			}
			NextAfterCancel(a, nil, r)
			if d.Count(queues, "status = 'in_progress'") != 1 {
				t.Fatal("did not resume")
			}
		}
	}
}

func TestBuildSlots(t *testing.T) {
	a, r := setup(t)
	d := a.DB
	d.Update(d.One("application_settings", "application_id = ?", r.ID()), map[string]any{"is_build_server_enabled": true})
	for _, name := range []string{"one", "two"} {
		b := d.Create("servers", map[string]any{"team_id": 0, "name": name, "ip": name, "private_key_id": 0})
		d.Update(app.SettingsOf(d, b), map[string]any{"server_role": "build", "is_reachable": true, "is_usable": true, "concurrent_builds": 1})
	}
	for i := range int64(3) {
		Queue(a, d, r, Options{PullRequestID: i})
	}
	if len(d.Ints("SELECT DISTINCT build_server_id FROM application_deployment_queues WHERE status = 'in_progress'")) != 2 || d.Count(queues, "status = 'queued'") != 1 {
		t.Fatal("slot reservation")
	}
}

func TestHostKeys(t *testing.T) {
	a, r := setup(t)
	Queue(a, a.DB, r, Options{})
	d := deployment{a: a, r: r, q: a.DB.One(queues, "")}
	_, key, err := sshkey.Generate(0)
	if err != nil {
		t.Fatal(err)
	}
	d.saveHosts("example.org " + key)
	d.saveHosts("not a key")
	_, other, err := sshkey.Generate(0)
	if err != nil {
		t.Fatal(err)
	}
	d.saveHosts("example.org " + other)
	if a.DB.Find("applications", r.ID()).Str("git_ssh_known_hosts") != "example.org "+strings.TrimSpace(key) {
		t.Fatal("did not pin first host key")
	}
}

func TestBuilderApproval(t *testing.T) {
	for _, limitedUser := range []bool{false, true} {
		a, r := setup(t)
		a.Remote = &apptest.Remote{}
		d := a.DB
		type values = map[string]any
		u := d.Create("users", values{"email": "builder@site.test", "name": "builder", "password": "x"})
		d.Create("team_user", values{"team_id": 0, "user_id": u.ID(), "role": "member", "access": []values{{"scope": "resource", "uuid": r.UUID(), "levels": []string{"write"}}}})
		builder := d.Create("servers", values{"team_id": 0, "name": "builder", "ip": "192.0.2.20", "private_key_id": 0})
		d.Update(app.SettingsOf(d, builder), values{"server_role": "build", "is_reachable": true, "is_usable": true})
		settings := d.One("application_settings", "application_id=?", r.ID())
		d.Update(settings, values{"is_build_server_enabled": !limitedUser})
		if !limitedUser {
			u = d.Find("users", 0)
		}
		actor := &access.Actor{DB: d, User: u}
		Queue(a, d.As(&app.By{Actor: actor}), r, Options{})
		q := d.One(queues, "1")
		want := "build settings changed"
		if limitedUser {
			d.Update(settings, values{"is_build_server_enabled": true})
			want = limited
		} else {
			d.Update(r, values{"build_command": "changed"})
		}
		Run(a, q)
		if got := d.Find(queues, q.ID()).Str("logs"); !strings.Contains(got, want) {
			t.Fatal(limitedUser, got)
		}
		if !needsApproval(a, d, r, 0) || Queue(a, d, r, Options{IsWebhook: true}).Status != "skipped" {
			t.Fatal("unapproved webhook")
		}
		d.Update(q, values{"status": "finished", "build_server_id": builder.ID()})
		saveConfiguration(d, r, q, Snapshot(a, d, r))
		if needsApproval(a, d, r, 0) {
			t.Fatal("unchanged settings")
		}
		d.Update(r, values{"build_command": "new command"})
		if !needsApproval(a, d, r, 0) {
			t.Fatal("approved changed command")
		}
	}
}

func TestQueuedCommit(t *testing.T) {
	for _, force := range []bool{true, false} {
		a, r := setup(t)
		a.Jobs.Register("notify", app.Kind{})
		db := a.DB
		for _, commit := range []string{"first", "second", "third"} {
			Queue(a, db, r, Options{Commit: commit, ForceRebuild: true})
		}
		bad := db.One(queues, "\x60commit\x60='second'")
		db.Update(bad, map[string]any{"commit": "$(id)"})
		db.Update(db.One(queues, "status='in_progress'"), map[string]any{"status": "finished"})
		if force && StartQueued(a, bad.ID(), true) {
			t.Fatal("forced invalid commit")
		}
		NextAfterCancel(a, db.Find("servers", 0), r)
		bad = db.Find(queues, bad.ID())
		if bad.Str("status") != "failed" || !strings.Contains(bad.Str("logs"), "Deployment could not be started: Invalid deployment commit") || db.Value("SELECT count(*) FROM jobs WHERE kind='notify'") != int64(1) || db.One(queues, "status='in_progress'").Str("commit") != "third" {
			t.Fatal(force, bad.Str("status"), bad.Str("logs"))
		}
	}
}

func TestAdditionalQueue(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	s := db.Create("servers", map[string]any{"name": "other", "team_id": 0, "private_key_id": 0, "ip": "other"})
	db.Update(db.One("server_settings", "server_id=?", s.ID()), map[string]any{"concurrent_builds": 1})
	Queue(a, db, r, Options{Commit: "first"})
	Queue(a, db, r, Options{Commit: "second", ForceRebuild: true})
	next := db.One(queues, "status='queued'")
	db.Update(next, map[string]any{"server_id": s.ID()})
	db.Update(db.One(queues, "status='in_progress'"), map[string]any{"status": "finished"})
	NextAfterCancel(a, db.Find("servers", 0), r)
	if db.Find(queues, next.ID()).Str("status") != "in_progress" {
		t.Fatal("additional queue stalled")
	}
	Queue(a, db, r, Options{Commit: "third", ForceRebuild: true})
	other := db.One(queues, "status='queued'")
	db.Update(other, map[string]any{"server_id": s.ID(), "pull_request_id": 7})
	NextAfterCancel(a, s, nil)
	if db.Find(queues, other.ID()).Str("status") != "queued" {
		t.Fatal("exceeded additional server limit")
	}
	db.Update(next, map[string]any{"status": "finished"})
	NextAfterCancel(a, s, nil)
	if db.Find(queues, other.ID()).Str("status") != "in_progress" {
		t.Fatal("next deployment stalled")
	}
}

func TestRestartSource(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	for _, tc := range []struct{ branch, previous, want string }{
		{"main", "", "HEAD"}, {"main", "rollback", "rollback"}, {"other", "rollback", "HEAD"},
	} {
		db.Update(r, map[string]any{"git_branch": tc.branch})
		Queue(a, db, r, Options{RestartOnly: true})
		q := db.One(queues, "status='in_progress'")
		if got := q.Str("commit"); got != tc.want {
			t.Error(tc, got)
		}
		db.Update(q, map[string]any{"status": "finished", "commit": "rollback", "configuration_snapshot": Snapshot(a, db, r)})
		d := deployment{q: q, r: r, commit: "1.27-alpine"}
		r.Set("docker_registry_image_tag", "latest")
		if d.imageTag() != "1.27-alpine" {
			t.Error("lost rollback tag")
		}
		r.Set("docker_registry_image_tag", nil)
	}
}

func TestForceStartOnce(t *testing.T) {
	a, r := setup(t)
	Queue(a, a.DB, r, Options{})
	Queue(a, a.DB, r, Options{ForceRebuild: true})
	q := a.DB.One(queues, "status='queued'")
	if q == nil || StartQueued(a, q.ID(), false) {
		t.Fatal("ignored queue limit")
	}
	results := make(chan bool, 2)
	for range 2 {
		go func() { results <- StartQueued(a, q.ID(), true) }()
	}
	if <-results == <-results || StartQueued(a, q.ID(), true) {
		t.Fatal("force start must happen exactly once")
	}
}

func TestDispatchFailure(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	for _, tc := range []struct{ name, tag, preview, field string }{{"invalid name", "", "", "image name"}, {"web", "invalid tag", "", "image tag"}, {"web", "", "invalid tag", "preview image tag"}} {
		db.Update(r, map[string]any{"docker_registry_image_name": tc.name, "docker_registry_image_tag": tc.tag})
		func() {
			defer func() {
				p, ok := recover().(*app.Problem)
				if !ok || p.Error() != "Docker registry "+tc.field+" contains invalid characters." {
					t.Fatal(tc, p)
				}
			}()
			Queue(a, db, r, Options{DeploymentUUID: tc.field, DockerRegistryImageTag: tc.preview})
		}()
		q := db.One(queues, "deployment_uuid=?", tc.field)
		if q.Str("status") != "failed" || !strings.Contains(q.Str("logs"), "Deployment could not be started") {
			t.Fatal(tc)
		}
	}
	db.Update(r, map[string]any{"docker_registry_image_name": "ghcr.io/demo/app", "docker_registry_image_tag": "$API_VERSION"})
	Queue(a, db, r, Options{DeploymentUUID: "next"})
	if !db.Exists(queues, "deployment_uuid='next' AND status='in_progress'") || db.Value("SELECT count(*) FROM jobs WHERE kind='application_deployment'") != int64(1) {
		t.Fatal("next deployment blocked")
	}
}

func TestDispatchExhaustion(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	a.Jobs.Register("notify", app.Kind{})
	for _, commit := range []string{"first", "second", "third"} {
		Queue(a, db, r, Options{Commit: commit, ForceRebuild: true})
	}
	db.Exec("UPDATE application_deployment_queues SET \"commit\"='invalid ref' WHERE status='queued'")
	db.Update(db.One(queues, "status='in_progress'"), map[string]any{"status": "finished"})
	for range 2 {
		NextAfterCancel(a, db.Find("servers", 0), r)
		if db.Count(queues, "status='failed'") != 2 || db.Value("SELECT count(*) FROM jobs WHERE kind='notify'") != int64(2) {
			t.Fatal("failed deployments repeated or skipped")
		}
	}
	for _, name := range []string{"full", "available"} {
		s := db.Create("servers", map[string]any{"name": name, "team_id": 0, "private_key_id": 0, "ip": name})
		if name == "full" {
			db.Update(app.SettingsOf(db, s), map[string]any{"deployment_queue_limit": 0})
		}
		dest := db.One("standalone_dockers", "server_id=?", s.ID())
		db.Create("additional_destinations", map[string]any{"application_id": r.ID(), "server_id": s.ID(), "standalone_docker_id": dest.ID()})
	}
	q := db.One(queues, "status='finished'")
	additional(a, db, q, r, 0)
	if !db.Exists(queues, "server_name='available' AND status='in_progress'") || !strings.Contains(db.Find(queues, q.ID()).Str("logs"), "Deployment to full was not queued") {
		t.Fatal("additional server dispatch")
	}
}

func TestGitStepHints(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	Queue(a, db, r, Options{})
	d := deployment{a: a, r: r, q: db.One(queues, ""), builder: db.Find("servers", 0), ctx: t.Context(), network: "coolify", id: "job", branch: "main", commit: "HEAD"}
	priv, key, err := sshkey.Generate(0)
	if err != nil {
		t.Fatal(err)
	}
	r.Set("git_repository", "git@example.org:repo").Set("private_key_id", 0).Set("git_ssh_known_hosts", "removed.example "+key)
	db.Update(db.Find("private_keys", 0), map[string]any{"private_key": priv})
	a.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "ls-remote") {
			return remote.Result{Stdout: strings.Repeat("a", 40) + "\trefs/heads/main"}
		}
		return remote.Result{Stdout: "removed.example " + strings.TrimSpace(key) + "\nnew.example " + key}
	}}
	d.resolve()
	if got := db.Find("applications", r.ID()).Str("git_ssh_known_hosts"); got != "new.example "+strings.TrimSpace(key) {
		t.Fatal("restored a removed key or lost a new key")
	}
	if strings.Contains(db.Find(queues, d.q.ID()).Str("logs"), base64.StdEncoding.EncodeToString([]byte(priv))) {
		t.Fatal("logged key material")
	}
	for _, tc := range []struct{ msg, hint string }{
		{"Host key verification failed.", GitHostHint}, {"ssh: connect to host example port 22: Operation timed out", "Docker network coolify"}, {"Could not resolve hostname example", "Docker network coolify"}, {"Failed to connect to example", "Docker network coolify"}, {"Permission denied (publickey).", ""},
	} {
		db.Update(db.Find(queues, d.q.ID()), map[string]any{"logs": "[]"})
		a.Remote = &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Code: 128, Stderr: tc.msg} }}
		func() {
			defer func() {
				if _, ok := recover().(abort); !ok {
					t.Fatal("expected failed Git step")
				}
			}()
			d.resolve()
		}()
		logs := db.Find(queues, d.q.ID()).Str("logs")
		if strings.Contains(logs, GitHostHint) != (tc.hint == GitHostHint) || strings.Contains(logs, "Docker network coolify") != (tc.hint == "Docker network coolify") {
			t.Error(tc.msg, logs)
		}
	}
}

func TestQueueCommitSelection(t *testing.T) {
	for _, tc := range []struct{ configured, explicit, want string }{
		{"", "", "HEAD"}, {"default", "", "default"}, {"default", "selected", "selected"}, {"bad ref", "", ""}, {"default", "-invalid", ""},
	} {
		a, r := setup(t)
		r.Set("git_commit_sha", tc.configured)
		func() {
			defer func() {
				if p := recover(); p != nil {
					if problem, ok := p.(*app.Problem); !ok || tc.want != "" || problem.Status != 400 || a.DB.Count(queues, "") != 0 {
						t.Fatal(tc, p)
					}
				}
			}()
			Queue(a, a.DB, r, Options{Commit: tc.explicit})
			if tc.want == "" || a.DB.One(queues, "").Str("commit") != tc.want {
				t.Error(tc)
			}
		}()
	}
}
