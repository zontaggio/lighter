package access_test

import (
	"testing"

	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/store"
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

func TestServerPlacement(t *testing.T) {
	type fields = map[string]any
	d := apptest.New(t).DB
	p := d.Create("projects", fields{"team_id": 0, "name": "allowed"})
	e := d.One("environments", "project_id=?", p.ID())
	host := func(name string) *store.Row {
		return d.Create("servers", fields{"team_id": 0, "name": name, "ip": name + ".example", "private_key_id": 0})
	}
	first, second, third := host("first"), host("second"), host("third")
	local := d.Find("servers", 0)
	dest := d.One("standalone_dockers", "server_id=?", first.ID())
	if dest == nil {
		dest = d.Create("standalone_dockers", fields{"name": "one", "server_id": first.ID(), "network": "one"})
	}
	swarm := d.Create("swarm_dockers", fields{"id": dest.ID(), "name": "second", "server_id": second.ID(), "network": "swarm"})
	r := d.Create("applications", fields{"name": "web", "environment_id": e.ID(), "destination_type": app.Class("swarm_dockers"), "destination_id": swarm.ID(), "build_pack": "dockerimage", "git_branch": "", "git_repository": ""})
	scopes := []any{fields{"scope": "project", "uuid": p.UUID(), "levels": []any{"write"}}}
	member := d.Create("users", fields{"email": "scoped@example.test", "name": "member", "password": "sample"})
	grant := d.Create("team_user", fields{"team_id": 0, "user_id": member.ID(), "role": "member", "access": scopes})
	scoped := &access.Actor{DB: d, User: member}
	token := &access.Actor{DB: d, User: d.Find("users", 0), Token: d.New("personal_access_tokens", fields{"team_id": 0, "abilities": []any{"write"}, "scopes": scopes})}
	for _, a := range []*access.Actor{scoped, token} {
		if !a.Allow("placeResource", second) || a.Allow("placeResource", first) || a.Allow("placeResource", local) || a.Allow("placeResource", third) || a.DenyCreate("credentials", 0, nil) == "" || a.DenyCreate("projects", 0, nil) == "" {
			t.Fatal("project placement")
		}
	}
	d.Create("additional_destinations", fields{"application_id": r.ID(), "server_id": first.ID(), "standalone_docker_id": dest.ID()})
	if !scoped.Allow("placeResource", first) || !token.Allow("placeResource", first) {
		t.Fatal("additional server")
	}
	d.Update(grant, fields{"access": []any{fields{"scope": "team", "levels": []any{"write"}}}})
	wide := &access.Actor{DB: d, User: member}
	root := &access.Actor{DB: d, User: d.Find("users", 0)}
	if !wide.Allow("placeResource", third) || wide.Allow("placeResource", local) || !root.Allow("placeResource", local) || wide.DenyCreate("credentials", 0, nil) != "" || wide.DenyCreate("projects", 0, nil) != "" {
		t.Fatal("team placement")
	}
}
