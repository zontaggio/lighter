package api

import (
	"maps"
	"slices"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/dns"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

const variableExists = "Environment variable already exists. Use PATCH request to update it."
const variableMissing = "Environment variable not found."

var commonRequired = valid.Messages{"required": "This field is required."}

var variableRules = valid.Rules{
	"key": {"required|string|max:255", valid.EnvKeyPattern}, "value": {"nullable|string"},
	"is_literal": {"boolean"}, "is_multiline": {"boolean"}, "is_shown_once": {"boolean"}, "comment": {"nullable|string|max:256"},
}

func (s *Server) commonRoutes() {
	s.resourceJobs()
	dns.Register(s.App)
	s.on("GET /dns/zones", "read", dnsZones)
	for kind, path := range map[string]string{"team": "/team/envs", "project": "/projects/{uuid}/envs", "environment": "/projects/{uuid}/environments/{environment}/envs", "server": "/servers/{uuid}/envs"} {
		h := func(c *Ctx) (int, any) { return c.sharedVariables(kind) }
		s.on("GET "+path, "read", h)
		s.on("POST "+path, "write", h)
		s.on("PATCH "+path+"/{id}", "write", h)
		s.on("DELETE "+path+"/{id}", "delete", h)
	}
	s.on("GET /tags", "read", teamTags)
	s.on("POST /tags", "write", teamTags)
	s.on("PATCH /tags/{uuid}", "write", teamTags)
	s.on("DELETE /tags/{uuid}", "delete", teamTags)
	for kind, find := range map[string]func(*Ctx, string) *store.Row{"applications": (*Ctx).Application, "services": (*Ctx).Service, "databases": (*Ctx).Database} {
		path := "/" + kind + "/{uuid}/"
		on := func(method, sub, ability string, h func(*Ctx, *store.Row) (int, any)) {
			s.on(method+" "+path+sub, ability, func(c *Ctx) (int, any) { return h(c, find(c, c.Param("uuid"))) })
		}
		on("POST", "move", "write", moveResource)
		s.on("POST "+path+"clone", "write", func(c *Ctx) (int, any) { return cloneResource(c, find) })
		on("POST", "migrate", "write", migrateResource)
		on("GET", "storages", "read", storages)
		on("POST", "storages", "write", storages)
		on("PATCH", "storages", "write", storages)
		on("DELETE", "storages/{storage}", "delete", storages)
		on("GET", "secret-manager", "read", SecretSource)
		on("PATCH", "secret-manager", "write", SecretSource)
		on("DELETE", "secret-manager", "delete", SecretSource)
		on("GET", "secret-manager/keys", "write", SecretSource)
		on("POST", "secret-manager/references", "write", SecretSource)
		on("POST", "secret-manager/import", "write", SecretSource)
		if kind != "databases" {
			on("GET", "dns", "read", resourceDNS)
			on("POST", "dns", "write", resourceDNS)
			on("POST", "dns/replace", "write", resourceDNS)
			on("DELETE", "dns/{hostname}", "delete", resourceDNS)
			on("GET", "scheduled-tasks", "read", scheduledTasks)
			on("POST", "scheduled-tasks", "write", scheduledTasks)
			on("PATCH", "scheduled-tasks/{task}", "write", scheduledTasks)
			on("DELETE", "scheduled-tasks/{task}", "delete", scheduledTasks)
			on("GET", "scheduled-tasks/{task}/executions", "read", scheduledTasks)
			on("POST", "scheduled-tasks/{task}/execute", "deploy", scheduledTasks)
		}
		on("GET", "envs", "read", resourceVariables)
		on("POST", "envs", "write", resourceVariables)
		on("PATCH", "envs", "write", resourceVariables)
		on("PATCH", "envs/bulk", "write", bulkVariables)
		on("DELETE", "envs/{variable}", "delete", resourceVariables)
		on("GET", "tags", "read", resourceTags)
		on("POST", "tags", "write", resourceTags)
		on("DELETE", "tags/{tag}", "delete", resourceTags)
	}
}

func ServerBuiltin(scope, key string) bool {
	return scope == "server" && (key == "COOLIFY_SERVER_UUID" || key == "COOLIFY_SERVER_NAME")
}

func (c *Ctx) sharedVariables(kind string) (int, any) {
	var parent *store.Row
	switch kind {
	case "project":
		parent = c.Project(c.Param("uuid"))
	case "environment":
		parent = c.mustEnvironment(c.Project(c.Param("uuid")))
	case "server":
		parent = c.Server(c.Param("uuid"))
	case "team":
		parent = c.DB.Find("teams", c.Team)
	}
	const table = "shared_environment_variables"
	where := "team_id = ? AND type = ? AND " + kind + "_id = ?"
	args := []any{c.Team, kind, parent.ID()}
	show := func(v *store.Row) store.Show {
		s := c.Show(v, "team_id", "project_id", "environment_id", "server_id", "version")
		s.Secrets = c.CanReadSecrets(v) && !v.Bool("is_shown_once")
		if !s.Secrets {
			s.Except["value"] = true
		}
		return s
	}
	method := c.R.Method
	if method == "GET" {
		c.Authorize("viewSharedVariables", parent)
		out := []store.Show{}
		for _, v := range c.DB.All(table, where+" ORDER BY id", args...) {
			out = append(out, show(v))
		}
		return 200, out
	}
	var v *store.Row
	audit := func(action string) {
		c.Audit("api.shared_env."+action, map[string]any{"team_id": c.Team, "type": kind, "env_id": v.ID(), "env_key": v.Str("key")})
	}
	if ServerBuiltin(kind, c.Str("key")) {
		panic(app.Invalid("key", "This server variable is read-only."))
	}
	rules := maps.Clone(variableRules)
	if method != "POST" {
		c.Authorize("view", parent)
		v = c.need(c.DB.One(table, where+" AND id = ?", append(args, c.Param("id"))...), variableMissing)
		if ServerBuiltin(kind, v.Str("key")) {
			panic(app.Invalid("key", "This server variable is read-only."))
		}
		if method == "DELETE" {
			c.Authorize("delete", v)
			c.DB.Delete(v)
			audit("deleted")
			return 200, msg("Environment variable deleted.")
		}
		c.Authorize("update", v)
		if c.Session != nil {
			rules["new_locked_value"] = []any{"nullable|string"}
		}
		rules["key"] = []any{"nullable|string|max:255", valid.EnvKeyPattern}
	} else if kind == "project" || kind == "environment" {
		c.Authorize("update", parent)
	}
	c.NeedJSON()
	c.Check(slices.Collect(maps.Keys(rules)), rules, commonRequired)
	if v == nil && (kind == "team" || kind == "server") {
		c.AuthorizeCreate(table, nil)
	}
	if v != nil && c.Has("key") && v.Str("key") != c.Str("key") && c.DB.Exists(table, where+" AND key = ?", append(args, c.Str("key"))...) {
		c.Fail(409, "Environment variable already exists with this key.")
	}
	if v == nil {
		data := maps.Clone(c.In)
		data["type"], data["team_id"], data[kind+"_id"] = kind, c.Team, parent.ID()
		if err := c.DB.Tx(func(db *store.DB) error {
			if db.Exists(table, where+" AND key = ?", append(args, c.Str("key"))...) {
				return app.Fail(409, variableExists)
			}
			v = db.Create(table, data)
			return nil
		}); err != nil {
			panic(err)
		}
		audit("created")
		return 201, map[string]any{"id": v.ID()}
	}
	if c.Session != nil {
		lockedInput(v, c.In)
	}
	c.DB.Update(v, c.In)
	audit("updated")
	return 200, show(v)
}
