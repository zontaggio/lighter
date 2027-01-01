package web

import (
	"os"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/resource"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

func (s *Server) operationPages() {
	s.tab(commonKinds, config, "Resource Operations", "resource-operations", func(x *place) bool { return x.can("update") }, s.operations)
	const path = "/project/{project}/environment/{environment}/clone"
	s.page(path, func(c *api.Ctx) *Page {
		p, e := s.environment(c)
		c.Authorize("update", p)
		c.Authorize("view", e)
		f := cloneForm(c)
		f.Action = "POST /ui" + environmentURL(p, e) + "/clone"
		f.Fields[0] = Field{Name: "name", Label: "New name", Required: true}
		if c.Actor.DenyCreate("projects", c.Team, nil) == "" {
			f.Fields = append(f.Fields, Field{Name: "project", Label: "Create a new project", Type: "check"})
		}
		return &Page{Title: "Clone Environment", Crumbs: projectCrumbs(p, e), Body: []any{f}}
	})
	s.api.UI("POST "+path, api.Ready, s.cloneEnvironment)
}

func destinationField(c *api.Ctx, exclude *store.Row) Field {
	dest := Field{Name: "destination_uuid", Label: "Destination", Type: "select", Required: true}
	for _, server := range c.DB.All("servers", "team_id = ? ORDER BY name", c.Team) {
		if exclude != nil && server.ID() == exclude.ID() || !resource.CanHost(c.DB, server) || !c.Actor.Allow("placeResource", server) {
			continue
		}
		for _, table := range []string{"standalone_dockers", "swarm_dockers"} {
			for _, r := range c.DB.All(table, "server_id = ?", server.ID()) {
				dest.Options = append(dest.Options, Option{Value: r.UUID(), Label: server.Str("name") + " / " + r.Str("network")})
			}
		}
	}
	return dest
}
func cloneForm(c *api.Ctx) Form {
	dest := destinationField(c, nil)
	return Form{Title: "Clone", Submit: "Clone", Fields: []any{Field{Name: "name", Label: "Name"}, dest, Field{Name: "clone_volumes", Type: "check", Label: "Copy volume data", Help: "Leave unchecked to keep running resources unchanged. Copying volume data temporarily stops running sources."}}}
}

func (s *Server) operations(x *place) []any {
	var out []any
	target := Field{Name: "environment_uuid", Label: "Environment", Type: "select", Required: true}
	for _, p := range s.visible(x.Ctx, "projects", "team_id = ? ORDER BY name", x.Team) {
		for _, e := range s.visible(x.Ctx, "environments", "project_id = ? ORDER BY name", p.ID()) {
			if e.ID() != x.E.ID() && x.Actor.Allow("update", e) {
				target.Options = append(target.Options, Option{Label: p.Str("name") + " / " + e.Str("name"), Value: e.UUID()})
			}
		}
	}
	if x.Actor.DenyCreate(x.Kind+"s", x.Team, x.E) == "" {
		f := cloneForm(x.Ctx)
		f.Action = "POST " + x.API + "/clone"
		f.Then = "/project/{project_uuid}/environment/{environment_uuid}/" + x.Kind + "/{uuid}"
		choice := target
		choice.Value = x.E.UUID()
		choice.Options = append([]Option{{Label: x.P.Str("name") + " / " + x.E.Str("name"), Value: x.E.UUID()}}, target.Options...)
		f.Fields = append(f.Fields, choice)
		out = append(out, f)
	}
	if len(target.Options) > 0 {
		out = append(out, Form{Title: "Move", Action: "POST " + x.API + "/move", Submit: "Move", Then: "/project/{project_uuid}/environment/{environment_uuid}/" + x.Kind + "/" + x.Row.UUID(), Fields: []any{target}})
	}
	if os.Getenv("APP_ENV") == "local" && x.can("update") {
		dest := destinationField(x.Ctx, app.ServerOf(x.DB, x.Row))
		if len(dest.Options) > 0 {
			out = append(out, Form{Title: "Migrate to another server", Note: "Migration stops the source. Redeploy after the transfer completes.", Action: "POST " + x.API + "/migrate", Submit: "Migrate", All: true, Fields: []any{dest, Field{Name: "migrate_volumes", Label: "Transfer volume data", Type: "check", Value: true}}})
		}
	}
	return out
}

func (s *Server) cloneEnvironment(c *api.Ctx) (int, any) {
	p, e := s.environment(c)
	c.Authorize("update", p)
	c.Authorize("view", e)
	c.Check([]string{"name", "destination_uuid", "project", "clone_volumes"}, valid.Rules{"name": valid.Name, "destination_uuid": {"required|string"}, "project": {"boolean"}, "clone_volumes": {"boolean"}})
	newProject, volumes := c.Bool("project", false), c.Bool("clone_volumes", false)
	if newProject {
		c.AuthorizeCreate("projects", nil)
	}
	destination := api.ResourceDestination(c)
	name := c.Str("name")
	var sources []*store.Row
	for _, table := range access.ResourceTables {
		for _, r := range c.DB.All(table, "environment_id = ?", e.ID()) {
			c.Authorize("update", r)
			if volumes {
				ability := "deploy"
				if table == "services" {
					ability = "stop"
				}
				c.Authorize(ability, r)
			}
			if c.DB.Exists("secret_manager_links", "resourceable_type = ? AND resourceable_id = ?", app.Class(table), r.ID()) {
				c.AuthorizeCreate("credentials", nil)
			}
			if err := resource.LoadCloneFiles(c.R.Context(), c.App, r); err != nil {
				c.Fail(422, "Could not read the source service configuration.")
			}
			sources = append(sources, r)
		}
	}
	var target *store.Row
	err := c.DB.Tx(func(d *store.DB) error {
		if newProject {
			if d.Exists("projects", "team_id = ? AND name = ?", c.Team, name) {
				return app.Invalid("name", "Project with the same name already exists.")
			}
			p = d.Create("projects", body{"name": name, "team_id": c.Team, "description": p.Str("description") + " (clone)"})
			name = e.Str("name")
			target = d.One("environments", "project_id = ? AND name = ?", p.ID(), name)
		} else if d.Exists("environments", "project_id = ? AND name = ?", p.ID(), name) {
			return app.Invalid("name", "Environment with the same name already exists.")
		}
		if target == nil {
			target = d.Create("environments", body{"name": name, "project_id": p.ID()})
		}
		for _, r := range sources {
			resource.Clone(c.App, d, r, destination, target.ID(), "", volumes)
		}
		return nil
	})
	if err != nil {
		panic(err)
	}
	c.Audit("ui.project.clone_started", body{"source_environment_uuid": e.UUID(), "environment_uuid": target.UUID(), "destination_uuid": destination.UUID()})
	return 201, body{"redirect": environmentURL(p, target)}
}
