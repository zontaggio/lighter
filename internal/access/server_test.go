package access_test

import (
	"testing"

	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/apptest"
)

func TestServerPolicies(t *testing.T) {
	db := apptest.New(t).DB
	key := db.Find("private_keys", 0)
	dest := db.Create("swarm_dockers", map[string]any{"server_id": 0, "network": "overlay", "name": "overlay"})
	for _, role := range []string{"owner", "admin", "member", "outside"} {
		user := db.Create("users", map[string]any{"name": role, "email": role + "@example.test", "password": "x"})
		if role != "outside" {
			db.Create("team_user", map[string]any{"user_id": user.ID(), "team_id": 0, "role": role})
		}
		actor := access.Actor{DB: db, User: user}
		admin := role == "owner" || role == "admin"
		if actor.Allow("view", key) != admin || actor.Allow("update", key) != admin || actor.Allow("delete", key) != admin || actor.Allow("view", dest) != (role != "outside") || actor.Allow("delete", dest) != admin || actor.Allow("transfer", db.Find("servers", 0)) != (role == "owner") {
			t.Error(role)
		}
	}
}
