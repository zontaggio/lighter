package deploy

import (
	"strings"
	"sync"
	"testing"

	"jangada/internal/access"
	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/sshkey"
	"jangada/internal/store"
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
	db.Update(r, map[string]any{"docker_registry_image_name": "ghcr.io/demo/app", "docker_registry_image_tag": "latest"})
	Queue(a, db, r, Options{DeploymentUUID: "next"})
	if !db.Exists(queues, "deployment_uuid='next' AND status='in_progress'") || db.Value("SELECT count(*) FROM jobs WHERE kind='application_deployment'") != int64(1) {
		t.Fatal("next deployment blocked")
	}
}
