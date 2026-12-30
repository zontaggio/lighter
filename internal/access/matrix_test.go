package access_test

import (
	"os"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/sshkey"
	"github.com/zontaggio/jangada/internal/store"
)

type matrixActor struct {
	Team, Role string
	TokenOf    string `yaml:"token_of"`
	Grants     []map[string]any
	Token      []any
	Scopes     []map[string]any `yaml:"token_scopes"`
}

func TestAuthorizationMatrix(t *testing.T) {
	var matrix struct {
		Fixture struct {
			Records map[string]struct{ UUID string }
		}
		Actors     map[string]matrixActor
		Operations []struct {
			Operation string
			Expect    map[string]string
		}
	}
	raw, err := os.ReadFile("testdata/matrix.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err = yaml.Unmarshal(raw, &matrix); err != nil {
		t.Fatal(err)
	}
	db := apptest.New(t).DB
	teams := map[string]int64{"root": 0}
	for _, name := range []string{"main", "other"} {
		teams[name] = db.Create("teams", map[string]any{"name": name}).ID()
	}
	team := teams["main"]
	records := map[string]*store.Row{}
	makeRow := func(name, table string, fields map[string]any) *store.Row {
		fields["uuid"] = matrix.Fixture.Records[name].UUID
		r := db.Create(table, fields)
		records[name] = r
		return r
	}
	project := makeRow("project", "projects", map[string]any{"name": "matrix", "team_id": team})
	prod := db.One("environments", "project_id = ?", project.ID())
	db.Update(prod, map[string]any{"uuid": matrix.Fixture.Records["production"].UUID})
	records["production"] = prod
	makeRow("staging", "environments", map[string]any{"name": "staging", "project_id": project.ID()})
	server := makeRow("server", "servers", map[string]any{"name": "matrix", "team_id": team, "private_key_id": 0, "ip": "example.test"})
	dest := db.One("standalone_dockers", "server_id = ?", server.ID())
	for name, table := range map[string]string{"application": "applications", "service": "services", "database": "standalone_postgresqls"} {
		data := map[string]any{"name": name, "environment_id": prod.ID(), "destination_id": dest.ID(), "destination_type": app.Class("standalone_dockers")}
		switch name {
		case "service":
			data["server_id"], data["docker_compose_raw"] = server.ID(), "services: {}"
		case "application":
			data["git_repository"], data["git_branch"], data["build_pack"] = "", "", "dockerimage"
		case "database":
			data["postgres_password"] = "test"
		}
		makeRow(name, table, data)
	}
	records["variable"] = db.Create("shared_environment_variables", map[string]any{"team_id": team, "environment_id": prod.ID(), "type": "environment", "key": "TEST", "value": "example"})
	grants := func(specs []map[string]any) any {
		if specs == nil {
			return nil
		}
		for _, g := range specs {
			g["uuid"] = records[g["target"].(string)].UUID()
		}
		return specs
	}
	actors := map[string]*access.Actor{}
	for name, def := range matrix.Actors {
		if def.Team == "" {
			continue
		}
		u := db.Create("users", map[string]any{"name": name, "email": name + "@example.test", "password": "x"})
		db.Create("team_user", map[string]any{"team_id": teams[def.Team], "user_id": u.ID(), "role": def.Role, "access": grants(def.Grants)})
		actors[name] = &access.Actor{DB: db, User: u}
	}
	for name, def := range matrix.Actors {
		if def.TokenOf != "" {
			actors[name] = &access.Actor{DB: db, User: actors[def.TokenOf].User}
			def.Team = matrix.Actors[def.TokenOf].Team
		}
		if def.Token != nil {
			actors[name].Token = db.New("personal_access_tokens", map[string]any{"team_id": teams[def.Team], "abilities": def.Token, "scopes": grants(def.Scopes)})
		}
	}
	cells := 0
	for _, row := range matrix.Operations {
		for name, want := range row.Expect {
			cells++
			got := decision(actors[name], row.Operation, records)
			if got != want {
				t.Errorf("%s %s: %s, want %s", row.Operation, name, got, want)
			}
		}
	}
	t.Logf("%d cells", cells)
}

// Map the route and UI guards in AuthorizationMatrixTest to policy calls without executing the actions.
func decision(a *access.Actor, op string, records map[string]*store.Row) string {
	if op == "POST /api/feedback" || op == "ui help.send-feedback" {
		return "allow"
	}
	if a == nil {
		return "login"
	}
	team := records["project"].Int("team_id")
	allow := func(ok bool) string {
		if ok {
			return "allow"
		}
		return "403"
	}
	if op == "ui instance.upgrade" {
		return allow(a.InstanceAdmin())
	}
	if op == "ui database.stop" {
		return allow(a.Allow("stop", records["database"]))
	}
	if op == "GET /" {
		return "allow"
	}
	if op == "GET /dashboard/canvas" {
		return allow(a.WholeTeam(team) || !a.Member(team))
	}
	method, path, _ := strings.Cut(op, " ")
	api := strings.HasPrefix(path, "/api/")
	has := func(s string) bool { return strings.Contains(path, s) }
	ability := "view"
	if api {
		tokenTeam := a.Token.Int("team_id")
		if (has("/servers/") || has("/notifications/")) && !a.WholeTeam(tokenTeam) {
			return "403"
		}
		required := map[string]string{"GET": "read", "POST": "write", "PATCH": "write", "DELETE": "delete"}[method]
		if has("/start") || has("/stop") || has("/restart") || has("/rollback") {
			required = "deploy"
		}
		levels := a.Token.List("abilities")
		if !slices.Contains(levels, any("root")) && (!slices.Contains(levels, any(required)) || has("/backups/run") && !slices.Contains(levels, any("deploy"))) {
			return "403"
		}
		if has("/notifications/") {
			return allow(a.Admin(tokenTeam))
		}
		ability = map[string]string{"read": "view", "write": "update", "deploy": "deploy", "delete": "delete"}[required]
		if has("/destinations/") || has("/dns/") {
			ability = "update"
		}
	} else if strings.HasSuffix(path, "/edit") || has("/server/") {
		ability = "update"
	}
	if !a.Member(team) {
		return "404"
	}
	target := "project"
	switch {
	case has("{server}"):
		target = "server"
	case has("{production_variable}"):
		target = "variable"
	case has("{service}"):
		target = "service"
	case has("{application}"):
		target = "application"
	case has("{database}"):
		target = "database"
	case has("{production}"):
		target = "production"
	}
	r := records[target]
	if target == "variable" && !a.CanOpen(records["production"]) {
		return "404"
	}
	if r.Has("environment_id") && target != "variable" {
		if !a.CanOpen(records["production"]) {
			return "404"
		}
		if !a.Can(access.Read, r) && path != "/project/{project}/environment/{production}/database/{database}" {
			return "404"
		}
	}
	return allow(a.Allow(ability, r))
}

func TestDatabasePolicies(t *testing.T) {
	d := apptest.New(t).DB
	type data = map[string]any
	p := d.Create("projects", data{"name": "project", "team_id": 0})
	e := d.One("environments", "project_id=?", p.ID())
	r := d.Create("standalone_postgresqls", data{"environment_id": e.ID(), "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "name": "db", "postgres_password": "example"})
	v := d.Create("environment_variables", data{"key": "USER", "resourceable_id": r.ID(), "resourceable_type": app.Class(r.T.Name)})
	for _, role := range []string{"admin", "member", "outsider"} {
		u := d.Create("users", data{"name": role, "email": role + "@example.test", "password": "x"})
		if role != "outsider" {
			d.Create("team_user", data{"team_id": 0, "user_id": u.ID(), "role": role})
		}
		a := &access.Actor{DB: d, User: u}
		for _, tc := range []struct {
			row, parent  *store.Row
			table, write string
		}{
			{e, p, "environments", "update delete"}, {r, e, "databases", "update delete manage manageBackups manageEnvironment"}, {v, r, "environment_variables", "update delete manageEnvironment"},
		} {
			if !a.Allow("viewAny", tc.row) || a.Allow("view", tc.row) != (role != "outsider") || (a.DenyCreate(tc.table, 0, tc.parent) == "") != (role == "admin") {
				t.Error(role, tc.table, "view or create")
			}
			missing := d.New(tc.row.T.Name, data{"id": 99999})
			for _, ability := range strings.Fields(tc.write + " view restore forceDelete") {
				want := role == "admin" && ability != "restore" && ability != "forceDelete" || role == "member" && ability == "view"
				if a.Allow(ability, tc.row) != want || a.Allow(ability, missing) {
					t.Error(role, tc.table, ability)
				}
			}
		}
		if role == "admin" {
			instance := d.New(r.T.Name, data{"id": 0})
			if !a.Allow("update", instance) {
				t.Fatal("admin cannot update instance")
			}
			a.Token = d.New("personal_access_tokens", data{"team_id": 0, "abilities": []any{"write"}, "scopes": []any{data{"scope": "resource", "uuid": r.UUID()}}})
			if !a.Allow("update", r) || a.Allow("update", instance) {
				t.Fatal("scope bypass")
			}
		}
	}
}

func TestRecordPolicies(t *testing.T) {
	instance := apptest.New(t)
	d := instance.DB
	type values = map[string]any
	team := d.Create("teams", values{"name": "Main"})
	tid := team.ID()
	project := d.Create("projects", values{"name": "Sea", "team_id": tid})
	env := d.One("environments", "project_id=?", project.ID())
	host := d.Create("servers", values{"name": "test", "ip": "example.com", "team_id": tid, "private_key_id": 0})
	dest := d.One("standalone_dockers", "server_id=?", host.ID())
	stack := d.Create("services", values{"name": "web", "server_id": host.ID(), "environment_id": env.ID(), "docker_compose_raw": "services: {}"})
	application := d.Create("applications", values{"name": "app", "environment_id": env.ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": dest.ID(), "build_pack": "dockerimage", "git_repository": "", "git_branch": ""})
	variable := d.New("shared_environment_variables", values{"type": "team", "team_id": tid})
	for _, role := range []string{"owner", "admin", "member", "outsider"} {
		u := d.Create("users", values{"name": role, "email": role + "@example.org", "password": "x", "current_team_id": 0})
		d.Create("team_user", values{"team_id": 0, "user_id": u.ID(), "role": "owner"})
		member := role != "outsider"
		admin := role == "owner" || role == "admin"
		if member {
			d.Create("team_user", values{"team_id": tid, "user_id": u.ID(), "role": role})
		}
		a := &access.Actor{DB: d, User: u}
		check := func(r *store.Row, want bool, abilities string) {
			for _, op := range strings.Fields(abilities) {
				if a.Allow(op, r) != want {
					t.Errorf("%s %s %s want %v", role, r.T.Name, op, want)
				}
			}
		}
		check(team, member, "view")
		check(team, admin, "update manageMembers manageInvitations")
		check(team, role == "owner", "delete")
		for _, table := range []string{"integration_tokens", "cloud_provider_tokens", "cloud_init_scripts"} {
			check(d.New(table, values{"team_id": tid}), admin, "view update delete")
		}
		check(d.New("application_settings", nil), false, "view update delete")
		for _, r := range []*store.Row{
			stack, application, variable, d.New("application_settings", values{"application_id": application.ID()}),
			d.New("service_applications", values{"service_id": stack.ID()}), d.New("service_databases", values{"service_id": stack.ID()}),
			d.New("standalone_postgresqls", values{"id": 51, "environment_id": env.ID()}),
			dest, d.New("swarm_dockers", values{"server_id": host.ID()}), d.New("private_keys", values{"team_id": tid}), d.New("s3_storages", values{"team_id": tid}),
		} {
			if r.Has("service_id") {
				if id, ok := instance.TeamOf(d, r); !ok || id != tid {
					t.Error("wrong service team")
				}
			}
			check(r, member, "view")
			check(r, admin, "update delete")
			check(r, false, "restore forceDelete")
			switch r.T.Name {
			case "applications", "services":
				check(r, admin, "deploy stop manageEnvironment")
			case "standalone_postgresqls":
				check(r, admin, "manage manageBackups manageEnvironment")
			case "s3_storages":
				check(r, admin, "validateConnection")
			case "shared_environment_variables":
				check(r, admin, "manageEnvironment")
			}
			if (a.DenyCreate(r.T.Name, tid, nil) == "") != admin {
				t.Error(role, r.T.Name, "create")
			}
		}
		if (a.DenyCreate("environments", tid, project) == "") != admin || a.DenyCreate("teams", tid, nil) != "" {
			t.Error(role)
		}
		a.Token = d.New("personal_access_tokens", values{"team_id": tid, "abilities": []any{"read", "write"}, "scopes": []any{values{"scope": "project", "uuid": project.UUID()}}})
		check(variable, false, "view update")
	}
}

func TestGrantVisibility(t *testing.T) {
	d := apptest.New(t).DB
	type values = map[string]any
	u := d.Create("users", values{"email": "member@example.org", "name": "Member", "password": "x", "current_team_id": 0})
	team := d.Create("teams", values{"name": "Shared"})
	d.Create("team_user", values{"team_id": 0, "user_id": u.ID(), "role": "owner"})
	membership := d.Create("team_user", values{"team_id": team.ID(), "user_id": u.ID(), "role": "member"})
	project := d.Create("projects", values{"team_id": team.ID(), "name": "Project"})
	other := d.Create("projects", values{"team_id": team.ID(), "name": "Other"})
	foreign := d.Create("projects", values{"team_id": 0, "name": "Foreign"})
	env := d.One("environments", "project_id=?", project.ID())
	sibling := d.Create("environments", values{"project_id": project.ID(), "name": "stage"})
	service := func(e *store.Row, name string) *store.Row {
		return d.Create("services", values{"name": name, "environment_id": e.ID(), "docker_compose_raw": "services: {}", "server_id": 0})
	}
	first, second, stage := service(env, "first"), service(env, "second"), service(sibling, "stage")
	all := []*store.Row{project, env, sibling, first, second, stage, other}
	for _, tc := range []struct {
		scope       string
		target      *store.Row
		level, role string
		visible     []*store.Row
	}{
		{"", nil, "read", "member", all},
		{"project", project, "write", "member", []*store.Row{project, env, sibling, first, second, stage}},
		{"environment", env, "delete", "member", []*store.Row{project, env, first, second}},
		{"resource", first, "deploy", "member", []*store.Row{project, env, first}},
		{"project", foreign, "write", "member", nil},
		{"resource", first, "read", "admin", all},
	} {
		var grants any
		if tc.target != nil {
			grants = []values{{"scope": tc.scope, "uuid": tc.target.UUID(), "levels": []string{tc.level}}}
		}
		d.Update(membership, values{"role": tc.role, "access": grants})
		a := &access.Actor{DB: d, User: u}
		for _, r := range all {
			want := slices.Contains(tc.visible, r)
			got := a.Can(access.Read, r)
			if r == project || r == env || r == sibling || r == other {
				got = a.CanOpen(r)
			}
			where, args := a.Visible(r.T.Name, team.ID())
			if got != want || d.Exists(r.T.Name, where+" AND id=?", append(args, r.ID())...) != want {
				t.Errorf("%s %s: %s %d", tc.role, tc.scope, r.T.Name, r.ID())
			}
		}
		for level, permitted := range map[access.Level]bool{access.Write: tc.level == "write", access.ReadSensitive: tc.level == "write", access.Deploy: tc.level == "write" || tc.level == "deploy", access.Delete: tc.level == "delete"} {
			if a.Can(level, first) != (tc.role == "admin" || permitted && tc.target != foreign) {
				t.Error(tc.scope, tc.role, level)
			}
		}
	}
}

func TestCredentialScope(t *testing.T) {
	d := apptest.New(t).DB
	type values = map[string]any
	u := d.Create("users", values{"email": "member@site.test", "name": "member", "password": "x"})
	m := d.Create("team_user", values{"team_id": 0, "user_id": u.ID(), "role": "member"})
	p := d.Create("projects", values{"team_id": 0, "name": "project"})
	e := d.One("environments", "project_id=?", p.ID())
	host := d.Find("servers", 0)
	other := d.Create("servers", values{"name": "other", "ip": "192.0.2.55", "team_id": 0, "private_key_id": 0})
	private, _, _ := sshkey.Generate(0)
	key := d.Create("private_keys", values{"name": "deploy", "private_key": private, "team_id": 0})
	for _, scope := range []string{"project", "team", "admin"} {
		role := "member"
		if scope == "admin" {
			role = "admin"
		}
		d.Update(m, values{"role": role, "access": []values{{"scope": scope, "uuid": p.UUID(), "levels": []string{"write"}}}})
		a := &access.Actor{DB: d, User: u}
		for _, kind := range []string{"credentials", "build_servers"} {
			if (a.DenyCreate(kind, 0, e) == "") != (scope != "project") {
				t.Error(scope, kind)
			}
		}
		if a.Allow("placeResource", host) != (role == "admin") || a.Allow("placeResource", other) != (scope != "project") {
			t.Error(scope, "placement")
		}
		if a.Allow("useAsDeployKey", d.Find("private_keys", 0)) != (role == "admin") || a.Allow("useAsDeployKey", key) != (scope != "project") {
			t.Error(scope, "selection")
		}
		d.Update(host, values{"private_key_id": key.ID()})
		if a.Allow("useAsDeployKey", key) != (role == "admin") {
			t.Error(scope, "changed host key")
		}
		d.Update(host, values{"private_key_id": 0})
	}
}

func TestTargetTeamPermissions(t *testing.T) {
	d := apptest.New(t).DB
	team := d.Find("teams", 0)
	token := d.New("integration_tokens", map[string]any{"team_id": 0})
	for _, role := range []string{"owner", "admin", "member", "outsider"} {
		user := d.Create("users", map[string]any{"name": role, "email": role + "@example.test", "password": "x"})
		if role != "outsider" {
			d.Create("team_user", map[string]any{"user_id": user.ID(), "team_id": 0, "role": role})
		}
		a := &access.Actor{DB: d, User: user}
		admin := role == "owner" || role == "admin"
		if a.Allow("view", team) != (role != "outsider") || a.Allow("delete", team) != (role == "owner") || a.DenyCreate("teams", 0, nil) != "" {
			t.Error(role)
		}
		for _, ability := range []string{"update", "manageMembers", "viewAdmin", "manageInvitations"} {
			if a.Allow(ability, team) != admin {
				t.Error(role, ability)
			}
		}
		for _, ability := range []string{"view", "update", "delete"} {
			if a.Allow(ability, token) != admin {
				t.Error(role, ability)
			}
		}
		for _, kind := range []string{"projects", "applications", "services", "databases"} {
			if (a.DenyCreate(kind, 0, nil) == "") != admin {
				t.Error(role, kind)
			}
		}
	}
}
