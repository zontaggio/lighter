package api

import (
	"os"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/env"
	"github.com/zontaggio/lighter/internal/resource"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

func moveResource(c *Ctx, r *store.Row) (int, any) {
	c.Authorize("update", r)
	c.Check(nil, valid.Rules{"environment_uuid": {"required|string"}})
	for k := range c.In {
		if k != "environment_uuid" {
			c.Fail(422, "This field is not allowed.")
		}
	}
	target := relocationTarget(c, r)
	name := app.Headline(resourceKind(r))
	if target.ID() == r.Int("environment_id") {
		c.Fail(400, name+" is already in this environment.")
	}
	old := c.DB.Find("environments", r.Int("environment_id"))
	project := c.DB.Find("projects", target.Int("project_id"))
	c.DB.Update(r, map[string]any{"environment_id": target.ID()})
	c.Audit("api."+resourceKind(r)+".moved", map[string]any{"team_id": c.Team, "resource_uuid": r.UUID(), "resource_type": resourceKind(r), "from_project_uuid": c.DB.Find("projects", old.Int("project_id")).UUID(), "from_environment_uuid": old.UUID(), "to_project_uuid": project.UUID(), "to_environment_uuid": target.UUID()})
	return 200, map[string]any{"message": name + " moved successfully.", "uuid": r.UUID(), "project_uuid": project.UUID(), "environment_uuid": target.UUID()}
}

func relocationTarget(c *Ctx, r *store.Row) *store.Row {
	where, args := c.Actor.Visible("environments", c.Team)
	target := c.need(c.DB.One("environments", "uuid = ? AND project_id IN (SELECT id FROM projects WHERE team_id = ?) AND "+where, append([]any{c.Str("environment_uuid"), c.Team}, args...)...), "Target environment not found or not owned by your team.")
	c.Authorize("update", target)
	old := c.DB.Find("environments", r.Int("environment_id"))
	project := c.DB.Find("projects", target.Int("project_id"))
	denyProject := old.Int("project_id") != project.ID() && !c.Actor.Allow("viewSensitive", project)
	denyEnvironment := !c.Actor.Allow("viewSensitive", target)
	if denyProject || denyEnvironment {
		check := func(value string) {
			for _, ref := range env.Refs(value) {
				if ref.Type == "project" && denyProject || ref.Type == "environment" && denyEnvironment {
					panic(app.Invalid("environment_uuid", "The resource references the shared variable "+ref.Type+"."+ref.Key+", and you cannot read the "+ref.Type+" variables of the target environment."))
				}
			}
		}
		for _, v := range c.DB.All("environment_variables", variableScope, app.Class(r.T.Name), r.ID()) {
			check(v.Str("value"))
		}
		if r.Has("docker_compose_raw") {
			check(r.Str("docker_compose_raw"))
			var root yaml.Node
			if yaml.Unmarshal([]byte(r.Str("docker_compose_raw")), &root) == nil {
				nodes := []*yaml.Node{&root}
				for budget := 100000; len(nodes) > 0; budget-- {
					if budget == 0 {
						panic(app.Invalid("docker_compose_raw", "The Docker Compose file has too many values after its YAML aliases are expanded."))
					}
					n := nodes[0]
					nodes = append(nodes[1:], n.Content...)
					if n.Alias != nil {
						nodes = append(nodes, n.Alias)
					}
					check(n.Value)
				}
			}
		}
	}
	return target
}

func cloneResource(c *Ctx, find func(*Ctx, string) *store.Row) (int, any) {
	c.NeedJSON()
	fields := []string{"destination_uuid", "name", "clone_volumes"}
	if c.Session != nil {
		fields = append(fields, "environment_uuid")
	}
	c.Check(fields, valid.Rules{"destination_uuid": {"required|string"}, "name": valid.OptionalName, "clone_volumes": {"boolean"}, "environment_uuid": {"string"}}, commonRequired, valid.NameMessages)
	r := find(c, c.Param("uuid"))
	c.Authorize("update", r)
	kind := resourceKind(r)
	target := c.DB.Find("environments", r.Int("environment_id"))
	if c.Session != nil && c.Filled("environment_uuid") && c.Str("environment_uuid") != target.UUID() {
		target = relocationTarget(c, r)
	}
	c.AuthorizeCreate(kind+"s", target)
	volumes := c.Bool("clone_volumes", false)
	if volumes {
		if r.T.Name == "services" {
			c.Authorize("stop", r)
		} else {
			c.Authorize("deploy", r)
		}
		c.requireDeploy("Cloning volume data stops and starts the source resource, so it needs a token with the deploy permission.")
	}
	dest := ResourceDestination(c)
	if c.DB.Exists("secret_manager_links", variableScope, app.Class(r.T.Name), r.ID()) {
		c.AuthorizeCreate("credentials", nil)
	}
	if err := resource.LoadCloneFiles(c.R.Context(), c.App, r); err != nil {
		c.Fail(422, "Could not read the source service configuration.")
	}
	clone := resource.Clone(c.App, c.DB, r, dest, target.ID(), strings.TrimSpace(c.Str("name")), volumes)
	c.Audit("api."+kind+".cloned", map[string]any{"team_id": c.Team, "source_uuid": r.UUID(), kind + "_uuid": clone.UUID(), kind + "_name": clone.Str("name"), "destination_uuid": dest.UUID(), "clone_volumes": volumes})
	out := map[string]any{"uuid": clone.UUID(), "message": app.Headline(kind) + " cloned."}
	if c.Session != nil {
		out["environment_uuid"] = target.UUID()
		out["project_uuid"] = c.DB.Find("projects", target.Int("project_id")).UUID()
	}
	return 201, out
}

func ResourceDestination(c *Ctx) *store.Row {
	for _, table := range []string{"standalone_dockers", "swarm_dockers"} {
		dest := c.DB.One(table, "uuid = ? AND server_id IN (SELECT id FROM servers WHERE team_id = ? AND deleted_at IS NULL)", c.Str("destination_uuid"), c.Team)
		if dest == nil {
			continue
		}
		server := c.DB.Find("servers", dest.Int("server_id"))
		if !resource.CanHost(c.DB, server) {
			break
		}
		c.Authorize("placeResource", server)
		return dest
	}
	c.Fail(404, "Destination not found.")
	return nil
}

func migrateResource(c *Ctx, r *store.Row) (int, any) {
	c.Authorize("update", r)
	if os.Getenv("APP_ENV") != "local" {
		return 404, msg("")
	}
	c.Check(nil, valid.Rules{"destination_uuid": {"required|string"}, "migrate_volumes": {"boolean"}})
	extra := map[string]string{}
	for key := range c.In {
		if key != "destination_uuid" && key != "migrate_volumes" {
			extra[key] = "This field is not allowed."
		}
	}
	if len(extra) > 0 {
		return 422, map[string]any{"message": "Validation failed.", "errors": extra}
	}
	dest := ResourceDestination(c)
	source := app.Morph(c.DB, r, "destination")
	volumes := c.Bool("migrate_volumes", true)
	n, err := resource.Migrate(c.R.Context(), c.App, r, dest, volumes)
	if err != nil {
		return 422, map[string]any{"message": err.Error(), "errors": valid.Errors{"destination_id": {err.Error()}}}
	}
	kind := resourceKind(r)
	c.Audit("api."+kind+".migrated", map[string]any{"team_id": c.Team, "resource_uuid": r.UUID(), "resource_type": kind, "from_destination_uuid": source.UUID(), "to_destination_uuid": dest.UUID(), "from_server_id": source.Int("server_id"), "to_server_id": dest.Int("server_id"), "migrate_volumes": volumes, "async": n > 0, "volume_jobs": n})
	message := "Resource migrated to the new server. Redeploy when ready."
	if n > 0 {
		message = "Migration started. The resource was stopped and volume data is being transferred. Destination will update when transfer completes. Redeploy afterwards."
	} else if !volumes {
		message = "Resource migrated to the new server. Volume data was not transferred. Redeploy when ready."
	}
	return 200, map[string]any{"message": message, "uuid": r.UUID(), "destination_uuid": dest.UUID(), "async": n > 0, "volume_jobs": n}
}
