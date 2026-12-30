package api

import (
	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/database"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

func (s *Server) projectRoutes() {
	s.on("GET /projects", "read", listProjects)
	s.on("GET /projects/{uuid}", "read", getProject)
	s.on("GET /projects/{uuid}/environments", "read", listEnvironments)
	s.on("GET /projects/{uuid}/{environment}", "read", getEnvironment)
	s.on("POST /projects/{uuid}/environments", "write", createEnvironment)
	s.on("PATCH /projects/{uuid}/environments/{environment}", "write", updateEnvironment)
	s.on("DELETE /projects/{uuid}/environments/{environment}", "delete", deleteEnvironment)
	s.on("POST /projects", "write", createProject)
	s.on("PATCH /projects/{uuid}", "write", updateProject)
	s.on("DELETE /projects/{uuid}", "delete", deleteProject)
}

// Project returns the project of the team, or ends the request.
func (c *Ctx) Project(uuid string) *store.Row {
	where, args := c.Actor.Visible("projects", c.Team)
	p := c.DB.One("projects", "team_id = ? AND uuid = ? AND "+where, append([]any{c.Team, uuid}, args...)...)
	if p == nil {
		c.Fail(404, "Project not found.")
	}
	return p
}

// Environment finds an environment by uuid first: a user can name one after the uuid of another.
func (c *Ctx) Environment(project *store.Row, nameOrUUID string) *store.Row {
	where, args := c.Actor.Visible("environments", c.Team)
	for _, column := range []string{"uuid", "name"} {
		if e := c.DB.One("environments", "project_id = ? AND "+column+" = ? AND "+where, append([]any{project.ID(), nameOrUUID}, args...)...); e != nil {
			return e
		}
	}
	return nil
}

func (c *Ctx) mustEnvironment(project *store.Row) *store.Row {
	e := c.Environment(project, c.Param("environment"))
	if e == nil {
		c.Fail(404, "Environment not found.")
	}
	return e
}

func listProjects(c *Ctx) (int, any) {
	where, args := c.Actor.Visible("projects", c.Team)
	return 200, pick(c.DB.All("projects", "team_id = ? AND "+where, append([]any{c.Team}, args...)...), "id", "name", "description", "uuid")
}

func (c *Ctx) environments(project *store.Row) []*store.Row {
	where, args := c.Actor.Visible("environments", c.Team)
	return c.DB.All("environments", "project_id = ? AND "+where, append([]any{project.ID()}, args...)...)
}

func getProject(c *Ctx) (int, any) {
	p := c.Project(c.Param("uuid"))
	c.Authorize("view", p)
	return 200, p.With("environments", c.ShowAll(c.environments(p)))
}

// environmentRelations are the resources in the answer for an environment: name in the answer and table.
var environmentRelations = [][2]string{{"applications", "applications"}, {"postgresqls", "standalone_postgresqls"}, {"redis", "standalone_redis"},
	{"mongodbs", "standalone_mongodbs"}, {"mysqls", "standalone_mysqls"}, {"mariadbs", "standalone_mariadbs"}, {"services", "services"}}

func getEnvironment(c *Ctx) (int, any) {
	p := c.Project(c.Param("uuid"))
	c.Authorize("view", p)
	e := c.mustEnvironment(p)
	for _, rel := range environmentRelations {
		where, args := c.Actor.Visible(rel[1], c.Team)
		rows := c.DB.All(rel[1], "environment_id = ? AND "+where, append([]any{e.ID()}, args...)...)
		vars := database.LoadURLVariables(c.DB, rows)
		shown := make([]any, len(rows))
		for i, r := range rows {
			shown[i] = c.resourceWithVariables(r, vars)
		}
		e.With(rel[0], shown)
	}
	return 200, e
}

func createProject(c *Ctx) (int, any) {
	c.AuthorizeCreate("projects", nil)
	c.NeedJSON()
	c.Check([]string{"name", "description"}, valid.Rules{"name": valid.Name, "description": valid.Description}, valid.NameMessages)
	p := c.DB.Create("projects", map[string]any{"name": c.In["name"], "description": c.In["description"], "team_id": c.Team})
	return 201, map[string]any{"uuid": p.UUID()}
}

func updateProject(c *Ctx) (int, any) {
	c.NeedJSON()
	c.Check([]string{"name", "description"}, valid.Rules{"name": valid.OptionalName, "description": valid.Description}, valid.NameMessages)
	p := c.Project(c.Param("uuid"))
	c.Authorize("update", p)
	c.DB.Update(p, c.Only("name", "description"))
	return 201, map[string]any{"uuid": p.UUID(), "name": p.Get("name"), "description": p.Get("description")}
}

// EnvironmentEmpty tells whether the environment has no resources.
func EnvironmentEmpty(db *store.DB, environment *store.Row) bool {
	for _, t := range access.ResourceTables {
		if db.Exists(t, "environment_id = ?", environment.ID()) {
			return false
		}
	}
	return true
}

func deleteProject(c *Ctx) (int, any) {
	p := c.Project(c.Param("uuid"))
	c.Authorize("delete", p)
	for _, e := range c.DB.All("environments", "project_id = ?", p.ID()) {
		if !EnvironmentEmpty(c.DB, e) {
			c.Fail(400, "Project has resources, so it cannot be deleted.")
		}
	}
	c.DB.Delete(p)
	return 200, msg("Project deleted.")
}

func listEnvironments(c *Ctx) (int, any) {
	return 200, pick(c.environments(c.Project(c.Param("uuid"))), "id", "name", "uuid")
}

func createEnvironment(c *Ctx) (int, any) {
	c.NeedJSON()
	c.Check([]string{"name"}, valid.Rules{"name": valid.Name}, valid.NameMessages)
	p := c.Project(c.Param("uuid"))
	c.Authorize("update", p)
	if c.DB.Exists("environments", "project_id = ? AND name = ?", p.ID(), c.In["name"]) {
		c.Fail(409, "Environment with this name already exists.")
	}
	e := c.DB.Create("environments", map[string]any{"name": c.In["name"], "project_id": p.ID()})
	c.Audit("api.project.environment_created", map[string]any{"team_id": c.Team, "project_uuid": p.UUID(), "environment_uuid": e.UUID(), "environment_name": e.Str("name")})
	return 201, map[string]any{"uuid": e.UUID()}
}

func updateEnvironment(c *Ctx) (int, any) {
	c.NeedJSON()
	fields := []string{"name", "description"}
	c.Check(fields, valid.Rules{"name": valid.OptionalName, "description": valid.Description}, valid.NameMessages)
	p := c.Project(c.Param("uuid"))
	e := c.mustEnvironment(p)
	c.Authorize("update", e)
	if c.Filled("name") && c.Str("name") != e.Str("name") && c.DB.Exists("environments", "project_id = ? AND name = ? AND id != ?", p.ID(), c.In["name"], e.ID()) {
		c.Fail(409, "Environment with this name already exists.")
	}
	c.DB.Update(e, c.Only(fields...))
	changed := []string{}
	for _, f := range fields {
		if c.Has(f) {
			changed = append(changed, f)
		}
	}
	c.Audit("api.project.environment_updated", map[string]any{"team_id": c.Team, "project_uuid": p.UUID(), "environment_uuid": e.UUID(), "environment_name": e.Str("name"), "changed_fields": changed})
	return 200, map[string]any{"uuid": e.UUID(), "name": e.Get("name"), "description": e.Get("description")}
}

func deleteEnvironment(c *Ctx) (int, any) {
	p := c.Project(c.Param("uuid"))
	e := c.mustEnvironment(p)
	c.Authorize("delete", e)
	if !EnvironmentEmpty(c.DB, e) {
		c.Fail(400, "Environment has resources, so it cannot be deleted.")
	}
	c.DB.Delete(e)
	c.Audit("api.project.environment_deleted", map[string]any{"team_id": c.Team, "project_uuid": p.UUID(), "environment_uuid": e.UUID(), "environment_name": e.Str("name")})
	return 200, msg("Environment deleted.")
}

// Resource shows an application, service, or database in a list.
func (c *Ctx) Resource(r *store.Row) store.Show {
	return c.resourceWithVariables(r, database.LoadURLVariables(c.DB, []*store.Row{r}))
}
func (c *Ctx) resourceWithVariables(r *store.Row, vars database.URLVariables) store.Show {
	var show store.Show
	switch r.T.Name {
	case "applications":
		show = showApplication(c, r, false)
		show.Except = map[string]bool{"git_https_password": true}
	case "services":
		show = showService(c, r)
		show.Except["destination"] = true
	default:
		show = c.showDatabase(r, vars)
		delete(show.Except, "legacy_password_quoting")
	}
	delete(show.Except, "id")
	if dest := app.Morph(c.DB, r, "destination"); dest != nil {
		if server := app.ServerOf(c.DB, r); server != nil {
			r.With("destination", dest.With("server", c.nestedServer(server, false)))
		}
	}
	return show
}
