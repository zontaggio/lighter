package access_test

import (
	"testing"

	"jangada/internal/access"
	"jangada/internal/apptest"
	"jangada/internal/store"
)

func TestResourcePolicies(t *testing.T) {
	db := apptest.New(t).DB
	team := db.Create("teams", map[string]any{"name": "team"}).ID()
	p := db.Create("projects", map[string]any{"team_id": team, "name": "ours"})
	e := db.One("environments", "project_id=?", p.ID())
	r := db.Create("applications", map[string]any{"name": "app", "environment_id": e.ID(), "git_repository": "", "git_branch": "main", "build_pack": "dockerimage"})
	key := db.New("private_keys", map[string]any{"team_id": team})
	root := db.Find("private_keys", 0)
	for _, role := range []string{"owner", "admin", "member", "outside"} {
		u := db.Create("users", map[string]any{"name": role, "email": role + "@example.test", "password": "x"})
		if role != "outside" {
			db.Create("team_user", map[string]any{"team_id": team, "user_id": u.ID(), "role": role})
		}
		db.Create("team_user", map[string]any{"team_id": 0, "user_id": u.ID(), "role": "member"})
		a := &access.Actor{DB: db, User: u}
		admin := role == "admin" || role == "owner"
		for _, row := range []*store.Row{p, e, r, key, db.New("application_previews", map[string]any{"application_id": r.ID()}), db.New("application_settings", map[string]any{"application_id": r.ID()})} {
			for _, op := range []string{"view", "update", "delete", "restore", "forceDelete"} {
				want := op == "view" && role != "outside" || admin && (op == "update" || op == "delete")
				if a.Allow(op, row) != want {
					t.Errorf("%s %s %s", role, op, row.T.Name)
				}
			}
			if (a.DenyCreate(row.T.Name, team, nil) == "") != admin {
				t.Error("create", role, row.T.Name)
			}
		}
		if (a.DenyCreate("environments", team, p) == "") != admin {
			t.Error("environment", role)
		}
		for _, table := range []string{"application_previews", "application_settings", "applications", "projects", "private_keys"} {
			for _, op := range []string{"view", "update", "delete"} {
				if a.Allow(op, db.New(table)) {
					t.Error("orphan", op, table)
				}
			}
		}
		for _, op := range []string{"view", "update", "delete"} {
			if a.Allow(op, root) {
				t.Error("root key", op)
			}
		}
		if a.Allow("deploy", r) != admin || a.Allow("deploy", db.New("application_previews", map[string]any{"application_id": r.ID()})) != admin {
			t.Error("deploy", role)
		}
	}
	owner := &access.Actor{DB: db, User: db.Find("users", 0)}
	for _, op := range []string{"view", "update", "delete"} {
		if !owner.Allow(op, root) {
			t.Error("owner", op)
		}
	}
}

func TestAccessAfterTeamSwitch(t *testing.T) {
	db := apptest.New(t).DB
	user := db.Find("users", 0)
	team := db.Create("teams", map[string]any{"name": "other"}).ID()
	p := db.Create("projects", map[string]any{"team_id": team, "name": "granted"})
	other := db.Create("projects", map[string]any{"team_id": team, "name": "private"})
	root := db.Create("projects", map[string]any{"team_id": 0, "name": "root"})
	db.Create("team_user", map[string]any{"team_id": team, "user_id": user.ID(), "role": "member", "access": []any{map[string]any{"scope": "project", "uuid": p.UUID(), "levels": []string{"write"}}}})
	a := &access.Actor{DB: db, User: user}
	for _, r := range []*store.Row{p, root, other, p} {
		where, args := a.Visible("projects", r.Int("team_id"))
		want := r != other
		if db.Exists("projects", "("+where+") AND id=?", append(args, r.ID())...) != want || a.Allow("update", r) != want || a.Allow("delete", r) != (r == root) {
			t.Error(r.Str("name"))
		}
	}
	if !a.Allow("view", db.New("standalone_postgresqls", map[string]any{"id": 0})) {
		t.Error("instance database")
	}
}
