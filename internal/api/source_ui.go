package api

import (
	"jangada/internal/account"
	"jangada/internal/app"
	"jangada/internal/git"
	"jangada/internal/store"
	"jangada/internal/valid"
	"strings"
)

func (s *Server) sourceActions() {
	s.UI("POST /sources/{provider}", Ready, saveUISource)
	s.UI("PATCH /sources/{provider}/{uuid}", Ready, saveUISource)
	s.UI("DELETE /sources/{provider}/{uuid}", Ready, saveUISource)
	s.UI("POST /sources/github/{uuid}/refresh-permissions", Ready, func(c *Ctx) (int, any) {
		r := c.need(c.DB.One("github_apps", "team_id=? AND uuid=?", c.Team, c.Param("uuid")), "Source not found.")
		c.Authorize("update", r)
		c.Jobs.Push("github_app_permission", map[string]any{"id": r.ID()})
		return 200, msg("Refresh queued.")
	})
}

func saveUISource(c *Ctx) (int, any) {
	provider := c.Param("provider")
	table := provider + "_apps"
	if sourceNames[table] == "" || !c.Actor.WholeTeam(c.Team) {
		c.Fail(404, "Source not found.")
	}
	create := c.R.Method == "POST"
	var r *store.Row
	if create {
		c.AuthorizeCreate(table, nil)
		r = c.DB.New(table, map[string]any{"team_id": c.Team})
	} else {
		r = c.need(c.DB.One(table, "team_id=? AND uuid=? AND is_public=0", c.Team, c.Param("uuid")), "Source not found.")
		if c.R.Method == "DELETE" {
			c.Authorize("delete", r)
			c.NeedPassword()
			if c.DB.Exists("applications", "source_id=? AND source_type=?", r.ID(), app.Class(table)) {
				c.Fail(409, "This source is being used by an application. Please delete all applications first.")
			}
			c.DB.Delete(r)
			return 200, map[string]any{"redirect": "/sources"}
		}
		c.Authorize("update", r)
	}
	group, secret := "organization", "webhook_secret"
	if provider == "gitlab" {
		group, secret = "group_name", "webhook_token"
	}
	rules := valid.Rules{"name": {"string|max:255"}, "html_url": {"string|url", sourceURL(c, "html_url", provider == "github")}, group: {"nullable|string|max:255"}, "client_id": {"nullable|string|max:255"}, "client_secret": {"nullable|string"}, secret: {"nullable|string"}, "custom_port": {"integer|min:1|max:65535"}, "custom_user": {"string|max:255"}}
	fields := []string{"name", "html_url", group, "client_id", "client_secret", secret, "custom_port", "custom_user"}
	if provider == "github" {
		rules[group] = []any{"nullable|string|max:255", organization}
	}
	if create {
		rules["name"] = []any{"required|string|max:255"}
		rules["html_url"] = append([]any{"required"}, rules["html_url"]...)
	}
	fields = append(fields, "is_system_wide")
	rules["is_system_wide"] = []any{"boolean"}
	c.Check(fields, rules)
	if c.Has("is_system_wide") && c.Bool("is_system_wide", false) != r.Bool("is_system_wide") && !c.Actor.InstanceAdmin() {
		c.Fail(403, "Only instance administrators can change system-wide sources.")
	}
	values := c.Only(fields...)
	if !create && c.Has("html_url") && strings.TrimRight(c.Str("html_url"), "/") != r.Str("html_url") {
		c.Fail(422, "Create a new source to change the Git host.")
	}
	if create {
		base := strings.TrimRight(c.Str("html_url"), "/")
		values["html_url"] = base
		values["api_url"] = git.GitHubAPI(base)
		if provider != "github" {
			values["api_url"] = base + map[string]string{"gitlab": "/api/v4", "gitea": "/api/v1"}[provider]
			values["redirect_uri"] = account.BaseURL(c.App) + "/webhooks/source/" + provider + "/redirect"
			if !c.Filled(secret) {
				values[secret] = app.Secret(32)
			}
		}
	}
	if !create && provider != "github" && (c.Has("client_id") && c.Str("client_id") != r.Str("client_id") || c.Filled("client_secret") && c.Str("client_secret") != r.Str("client_secret")) {
		values["access_token"] = nil
		values["refresh_token"] = nil
	}
	if !create && !c.Filled("client_secret") {
		delete(values, "client_secret")
	}
	r.Fill(values)
	c.DB.Save(r)
	return 200, map[string]any{"uuid": r.UUID(), "redirect": "/source/" + provider + "/" + r.UUID()}
}
