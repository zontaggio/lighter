package api

import (
	"maps"
	"slices"
	"strings"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/compose"
	"github.com/zontaggio/jangada/internal/env"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

const variableScope = "resourceable_type = ? AND resourceable_id = ?"

func resourceKind(r *store.Row) string {
	switch r.T.Name {
	case "applications":
		return "application"
	case "services":
		return "service"
	}
	return "database"
}

func (c *Ctx) showVariable(e *env.Env, v *store.Row) map[string]any {
	s := c.Show(v, "id", "resourceable_type", "resourceable_id", "uses_legacy_escaping")
	s.Secrets = c.CanReadSecrets(e.Resource) && !v.Bool("is_shown_once")
	out := s.ToMap()
	key := v.Str("key")
	out["is_shared"] = app.IsShared(v.Str("value"))
	out["is_coolify"] = strings.HasPrefix(key, "SERVICE_")
	out["is_buildpack_control"] = strings.HasPrefix(key, "NIXPACKS_") || strings.HasPrefix(key, "RAILPACK_")
	real := e.Real(v, false, c.Actor)
	out["is_really_required"] = v.Bool("is_required") && store.String(real) == ""
	if s.Secrets {
		out["real_value"] = real
	}
	return out
}

func resourceVariables(c *Ctx, r *store.Row) (int, any) {
	class := app.Class(r.T.Name)
	if c.R.Method == "GET" {
		c.Authorize("view", r)
		e := env.New(c.DB, r)
		list := []any{}
		for _, v := range c.DB.All("environment_variables", variableScope+" ORDER BY is_preview,id", class, r.ID()) {
			list = append(list, c.showVariable(e, v))
		}
		return 200, list
	}
	c.Authorize("manageEnvironment", r)
	if c.R.Method == "DELETE" {
		v := c.need(c.DB.One("environment_variables", variableScope+" AND uuid = ?", class, r.ID(), c.Param("variable")), variableMissing)
		if c.Session != nil && r.Has("docker_compose_raw") {
			_, inputs := compose.Environment(r.Str("docker_compose_raw"))
			if _, used := inputs[v.Str("key")]; used && !c.DB.Exists("environment_variables", variableScope+" AND key=? AND is_preview=? AND id<>?", class, r.ID(), v.Str("key"), v.Bool("is_preview"), v.ID()) {
				c.Fail(422, "Remove "+v.Str("key")+" from Docker Compose first.")
			}
		}
		c.DB.Delete(v)
		c.variableAudit(r, v, "deleted")
		return 200, msg("Environment variable deleted.")
	}
	if c.R.Method == "PATCH" && r.T.Name == "applications" {
		c.NeedJSON()
	}
	return 201, c.saveVariable(r, c.In, false)
}

func (c *Ctx) variableAudit(r, v *store.Row, action string) {
	kind := resourceKind(r)
	data := map[string]any{"team_id": c.Team, kind + "_uuid": r.UUID(), "env_uuid": v.UUID(), "env_key": v.Str("key")}
	if kind == "application" {
		data["is_preview"] = v.Bool("is_preview")
	}
	c.Audit("api."+kind+".env_"+action, data)
}

func bulkVariables(c *Ctx, r *store.Row) (int, any) {
	c.Authorize("manageEnvironment", r)
	if r.T.Name == "applications" {
		c.NeedJSON()
	}
	data, _ := c.In["data"].([]any)
	if len(data) == 0 {
		c.Fail(400, "Bulk data is required.")
	}
	out := []any{}
	for _, item := range data {
		values, _ := item.(map[string]any)
		out = append(out, c.saveVariable(r, values, true))
	}
	kind := resourceKind(r)
	c.Audit("api."+kind+".env_bulk_upserted", map[string]any{"team_id": c.Team, kind + "_uuid": r.UUID(), "env_count": len(out)})
	return 201, out
}

func (c *Ctx) saveVariable(r *store.Row, input map[string]any, bulk bool) any {
	application := r.T.Name == "applications"
	rules := maps.Clone(variableRules)
	if application {
		for _, k := range []string{"is_preview", "is_buildtime", "is_runtime"} {
			rules[k] = []any{"boolean"}
		}
	}
	if c.Session != nil && !bulk && c.R.Method == "PATCH" {
		rules["new_locked_value"] = []any{"nullable|string"}
	}
	if application && !bulk {
		c.Check(slices.Collect(maps.Keys(rules)), rules, commonRequired)
	} else if errs := valid.Check(input, rules, commonRequired); errs != nil {
		panic(app.InvalidAll(errs))
	}
	data := map[string]any{}
	for k := range rules {
		if v, ok := input[k]; ok {
			data[k] = v
		}
	}
	class := app.Class(r.T.Name)
	var v *store.Row
	created := false
	c.DB.Tx(func(d *store.DB) error {
		v = d.One("environment_variables", variableScope+" AND key = ? AND is_preview = ?", class, r.ID(), data["key"], store.ToBool(data["is_preview"]))
		if v == nil {
			if !bulk && c.R.Method == "PATCH" {
				c.Fail(404, variableMissing)
			}
			data["resourceable_type"], data["resourceable_id"] = class, r.ID()
			v = d.Create("environment_variables", data)
			created = true
		} else {
			if !bulk && c.R.Method == "POST" {
				c.Fail(409, variableExists)
			}
			if c.Session != nil && !bulk {
				lockedInput(v, data)
				// Browser empty strings arrive as nil. Only the explicit default
				// action should remove an existing Compose override.
				if value, supplied := data["value"]; supplied && value == nil && !v.Null("value") && r.Has("docker_compose_raw") && !r.Blank("docker_compose_raw") {
					data["value"] = ""
				}
				if v.Bool("is_required") && !v.Bool("is_shown_once") {
					value := v.Get("value")
					if supplied, ok := data["value"]; ok {
						value = supplied
					}
					if strings.TrimSpace(store.String(value)) == "" {
						panic(app.Invalid("value", "Required environment variables cannot be empty."))
					}
				}
			}
			d.Update(v, data)
		}
		return nil
	})
	if !bulk {
		if created {
			c.variableAudit(r, v, "created")
		} else {
			c.variableAudit(r, v, "updated")
		}
		if created && application {
			return map[string]any{"uuid": v.UUID()}
		}
	}
	out := c.showVariable(env.New(c.DB, r), v)
	// A freshly inserted model has only the attributes assigned by the controller.
	if created {
		for _, k := range []string{"order", "is_required", "preserve_compose_null"} {
			delete(out, k)
		}
		if !application {
			delete(out, "is_preview")
			if bulk {
				for k := range variableRules {
					if _, ok := data[k]; !ok {
						delete(out, k)
					}
				}
			}
		}
	}
	return out
}

// Browser forms never load the existing locked value. A blank replacement preserves it.
func lockedInput(v *store.Row, data map[string]any) {
	replacement := store.String(data["new_locked_value"])
	delete(data, "new_locked_value")
	if !v.Bool("is_shown_once") {
		return
	}
	delete(data, "value")
	delete(data, "is_shown_once")
	if replacement != "" {
		data["value"] = replacement
	} else if v.Has("is_required") && v.Bool("is_required") && v.Blank("value") {
		panic(app.Invalid("new_locked_value", "Required environment variables cannot be empty."))
	}
}
