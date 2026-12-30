package deploy

import (
	"testing"

	"jangada/internal/app"
	"jangada/internal/imagescan"
	"jangada/internal/store"
)

func TestAdditionalDestinations(t *testing.T) {
	a, r := setup(t)
	a.Jobs.Register("notify", app.Kind{})
	db := a.DB
	for _, name := range []string{"west", "east"} {
		s := db.Create("servers", map[string]any{"name": name, "team_id": 0, "private_key_id": 0, "ip": name})
		dest := db.One("standalone_dockers", "server_id=?", s.ID())
		db.Create("additional_destinations", map[string]any{"application_id": r.ID(), "server_id": s.ID(), "standalone_docker_id": dest.ID()})
	}
	complete := func(q *store.Row, status string) {
		db.Tx(func(tx *store.DB) error {
			tx.Update(q, map[string]any{"status": status})
			finish(a, tx, q, r)
			return nil
		})
	}
	Queue(a, db, r, Options{DeploymentUUID: "parent", Commit: "abcdef", Rollback: true, IsAPI: true})
	complete(db.One(queues, ""), "finished")
	children := db.All(queues, "parent_deployment_uuid='parent'")
	if len(children) != 2 {
		t.Fatal("child count", len(children))
	}
	for _, q := range children {
		if !q.Bool("rollback") || q.Str("commit") != "abcdef" || !q.Bool("is_api") || q.Str("status") != "in_progress" {
			t.Fatal("child options")
		}
	}
	complete(children[0], "failed")
	if db.Value("SELECT count(*) FROM jobs WHERE kind='notify'") != int64(0) {
		t.Fatal("early notification")
	}
	complete(children[1], "finished")
	if db.Value("SELECT json_extract(args,'$.event') FROM jobs WHERE kind='notify'") != "deployment_failed" || db.Count(queues, "") != 3 {
		t.Fatal("combined notification")
	}
}

func TestRestartCounters(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	p := db.Create("application_previews", map[string]any{"application_id": r.ID(), "pull_request_id": 8, "pull_request_html_url": "https://example.org/8"})
	for _, row := range []*store.Row{r, p} {
		db.Update(row, map[string]any{"restart_count": 5, "restart_limit_reached": true, "last_restart_at": store.Now()})
	}
	Queue(a, db, r, Options{PullRequestID: 8})
	q := db.One(queues, "")
	db.Update(q, map[string]any{"status": "finished"})
	finish(a, db, q, r)
	if db.Find("application_previews", p.ID()).Bool("restart_limit_reached") || !db.Find("applications", r.ID()).Bool("restart_limit_reached") {
		t.Fatal("preview reset")
	}
	Queue(a, db, r, Options{})
	q = db.One(queues, "pull_request_id=0")
	db.Update(q, map[string]any{"status": "finished"})
	finish(a, db, q, r)
	if r.Bool("restart_limit_reached") || !r.Null("last_restart_at") || r.Int("restart_count") != 0 {
		t.Fatal("production reset")
	}
}

func TestAfterCommitFailure(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	a.Jobs.Register("notify", app.Kind{})
	Queue(a, db, r, Options{DeploymentUUID: "first"})
	Queue(a, db, r, Options{DeploymentUUID: "next", ForceRebuild: true})
	db.On(queues, func(tx *store.DB, e store.Event, q *store.Row) {
		if e == store.Updated && q.Dirty("status") && q.Str("status") == "finished" {
			tx.AfterCommit(func() { panic("listener failed") })
		}
	})
	d := deployment{a: a, r: r, server: db.Find("servers", 0), q: db.One(queues, "deployment_uuid='first'")}
	d.gate = imagescan.Gate{App: a, Queue: d.q, Row: r, Server: d.server}
	if db.One(queues, "deployment_uuid='next'").Str("status") != "queued" {
		t.Fatal("expected queued deployment")
	}
	d.complete("finished", Snapshot(a, db, r))
	if db.Find(queues, d.q.ID()).Str("status") != "finished" || db.One(queues, "deployment_uuid='next'").Str("status") != "in_progress" {
		t.Fatal("lost deployment transition")
	}
}
