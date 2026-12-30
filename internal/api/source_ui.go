package api

import (
	"github.com/zontaggio/jangada/internal/account"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/git"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
	"strings"
)

func (s *Server) sourceActions() {
	s.UI("POST /sources/{provider}", Ready, saveUISource)
	s.UI("PATCH /sources/{provider}/{uuid}", Ready, saveUISource)
	s.UI("DELETE /sources/{provider}/{uuid}", Ready, saveUISource)
	s.UI("POST /sources/github/{uuid}/test", Ready, githubConnection)
	for _, provider := range []string{"gitlab", "gitea"} {
		s.UI("POST /sources/"+provider+"/{uuid}/test", Ready, func(c *Ctx) (int, any) {
			r := c.need(c.DB.One(provider+"_apps", "team_id=? AND uuid=? AND is_public=0", c.Team, c.Param("uuid")), "Source not found.")
			c.Authorize("update", r)
			user, err := git.API(c.R.Context(), c.App, r, "GET", "user", nil)
			if err != nil {
				c.Fail(422, "Connection failed. Check the source credentials.")
			}
			field := "login"
			if provider == "gitlab" {
				field = "username"
			}
			return 200, map[string]any{"toast": "Connection successful! Authenticated as: " + store.String(user.Get(field))}
		})
	}
	s.UI("POST /sources/github/{uuid}/sync-name", Ready, githubConnection)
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
	rules := valid.Rules{"name": {"string|max:255"}, "html_url": {"string|url", sourceURL(c, "html_url", true)}, group: {"nullable|string|max:255"}, "client_id": {"nullable|string|max:255"}, "client_secret": {"nullable|string"}, secret: {"nullable|string"}, "custom_port": {"integer|min:1|max:65535"}, "custom_user": {"string|max:255"}}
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
	base := strings.TrimRight(c.Str("html_url"), "/")
	move := !create && c.Has("html_url") && base != r.Str("html_url")
	if move && provider == "github" {
		c.Fail(422, "Create a new source to change the Git host.")
	}
	if move && !r.Blank("client_secret") && (!c.Filled("client_secret") || c.Str("client_secret") == r.Str("client_secret")) {
		c.Fail(422, "Enter a new client secret for this Git host.")
	}
	if create || move {
		values["html_url"] = base
		values["api_url"] = git.GitHubAPI(base)
		if provider != "github" {
			values["api_url"] = base + map[string]string{"gitlab": "/api/v4", "gitea": "/api/v1"}[provider]
			values["redirect_uri"] = account.BaseURL(c.App) + "/webhooks/source/" + provider + "/redirect"
			if create && !c.Filled(secret) {
				values[secret] = app.Secret(32)
			}
		}
	}
	if !create && provider != "github" && (move || c.Has("client_id") && c.Str("client_id") != r.Str("client_id") || c.Filled("client_secret") && c.Str("client_secret") != r.Str("client_secret")) {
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

func githubConnection(c *Ctx) (int, any) {
	r := c.need(c.DB.One("github_apps", "team_id=? AND uuid=? AND is_public=0", c.Team, c.Param("uuid")), "Source not found.")
	c.Authorize("update", r)
	if r.Blank("app_id") || r.Null("private_key_id") {
		c.Fail(422, "Set an App ID and a private key first.")
	}
	if strings.HasSuffix(c.R.URL.Path, "/test") {
		if r.Blank("installation_id") {
			c.Fail(422, "Install the GitHub App first.")
		}
		if token, err := git.Token(c.R.Context(), c.App, r, false); err != nil || token == "" {
			c.Fail(422, "Could not authenticate the GitHub App installation.")
		}
		return 200, msg("Connected.")
	}
	jwt, err := githubJWT(c.App, r)
	if err != nil {
		c.Fail(422, "Could not sign the request with this private key.")
	}
	res, err := git.Request(c.R.Context(), c.App, "GET", git.Base(r)+"/app", jwt, nil)
	slug := store.String(res.Get("slug"))
	if err != nil || slug == "" || len(slug) > 244 {
		c.Fail(422, "Could not fetch the GitHub App name.")
	}
	if err := c.DB.Tx(func(d *store.DB) error {
		source := d.One("github_apps", "id=? AND team_id=? AND private_key_id=? AND app_id=?", r.ID(), c.Team, r.Int("private_key_id"), r.Get("app_id"))
		key := d.One("private_keys", "id=? AND team_id=?", r.Int("private_key_id"), c.Team)
		if source == nil || key == nil {
			return app.Fail(409, "The GitHub App changed. Reload and try again.")
		}
		d.Update(source, map[string]any{"name": slug})
		d.Update(key, map[string]any{"name": "github-app-" + slug})
		return nil
	}); err != nil {
		panic(err)
	}
	return 200, msg("GitHub App name updated.")
}
