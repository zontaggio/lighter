package access_test

import (
	"os"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"jangada/internal/access"
	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/store"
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
