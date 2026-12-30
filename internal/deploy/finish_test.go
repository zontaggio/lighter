package deploy

import (
	"testing"

	"jangada/internal/app"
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
