package web

import (
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

func (s *Server) tokenPages() {
	s.page("/security/api-tokens", s.tokensPage)
	ui := s.api.UI
	ui("POST /tokens", api.Ready, s.createToken)
	ui("PATCH /tokens/{id}", api.Ready, s.updateToken)
	ui("POST /tokens/{id}/pause", api.Ready, func(c *api.Ctx) (int, any) { return s.pauseToken(c, true) })
	ui("POST /tokens/{id}/resume", api.Ready, func(c *api.Ctx) (int, any) { return s.pauseToken(c, false) })
	ui("POST /tokens/{id}/roll", api.Ready, s.rollToken)
	ui("DELETE /tokens/{id}", api.Ready, func(c *api.Ctx) (int, any) {
		t := s.ownToken(c)
		c.DB.Delete(t)
		c.Audit("ui.api_token.revoked", body{"team_id": c.Team, "api_token_name": t.Str("name")})
		return 200, body{}
	})
}

var expiries = []Option{{Value: "7", Label: "7 days"}, {Value: "30", Label: "30 days"}, {Value: "60", Label: "60 days"}, {Value: "90", Label: "90 days"}, {Value: "365", Label: "1 year"}}

// abilities returns the permissions that the user can give a token.
func (s *Server) abilities(c *api.Ctx) []Option {
	all := []Option{{Value: "root", Label: "Root", Note: "Everything, also secrets and settings of the instance."}, {Value: "write", Label: "Write", Note: "Create and change resources. Includes deploy and read."},
		{Value: "delete", Label: "Delete", Note: "Delete resources."}, {Value: "deploy", Label: "Deploy", Note: "Start deployments."}, {Value: "read", Label: "Read", Note: "Read everything except secrets."},
		{Value: "read:sensitive", Label: "Read sensitive data", Note: "Read secrets too, such as passwords and variables."},
		{Value: "write:sensitive", Label: "Write sensitive settings", Note: "Change the mail settings of the instance."}}
	if c.Actor.Admin(c.Team) {
		return all
	}
	return slices.DeleteFunc(all, func(o Option) bool { return o.Value != "read" && !c.Actor.Somewhere(access.Level(o.Value), c.Team) })
}

type scope struct {
	Option
	parents []string // the scopes that include this one
}

// scopes lists what a token can be limited to.
func (s *Server) scopes(c *api.Ctx) []scope {
	var projects, environments, resources []scope
	for _, p := range s.DB.All("projects", "team_id = ? ORDER BY name COLLATE NOCASE", c.Team) {
		id := "project:" + p.UUID()
		if c.Actor.Can(access.Read, p) {
			projects = append(projects, scope{Option{Value: id, Label: p.Str("name")}, nil})
		}
		for _, e := range s.DB.All("environments", "project_id = ? ORDER BY name COLLATE NOCASE", p.ID()) {
			label, eid := p.Str("name")+" / "+e.Str("name"), "environment:"+e.UUID()
			if c.Actor.Can(access.Read, e) {
				environments = append(environments, scope{Option{Value: eid, Label: label}, []string{id}})
			}
			for _, t := range access.ResourceTables {
				where, args := c.Actor.Visible(t, c.Team)
				for _, r := range s.DB.All(t, "environment_id = ? AND "+where, append([]any{e.ID()}, args...)...) {
					resources = append(resources, scope{Option{Value: "resource:" + r.UUID(), Label: label + " / " + r.Str("name")}, []string{id, eid}})
				}
			}
		}
	}
	sort.SliceStable(resources, func(i, j int) bool { return strings.ToLower(resources[i].Label) < strings.ToLower(resources[j].Label) })
	var out []scope
	for _, g := range []struct {
		name string
		list []scope
	}{{"Projects", projects}, {"Environments", environments}, {"Resources", resources}} {
		if len(g.list) > 0 {
			out = append(append(out, scope{Option{Label: g.name, Header: true}, nil}), g.list...)
		}
	}
	return out
}

func (s *Server) tokenForm(c *api.Ctx, t *store.Row, options []scope) Form {
	f := Form{Action: "POST /ui/tokens", Submit: "Create token"}
	name, abilities, mode, expiry, chosen := "", []any{"read"}, "team", "30", []any{}
	list := expiries
	if t != nil {
		f = Form{Action: "PATCH /ui/tokens/" + t.Str("id"), Submit: "Save changes", All: true, Done: "API token updated."}
		name, abilities, expiry = t.Str("name"), t.List("abilities"), "keep"
		list = append([]Option{{Value: "keep", Label: "Do not change"}}, expiries...)
		if grants, limited := access.TokenGrants(t); limited {
			mode = "selected"
			for _, g := range grants {
				chosen = append(chosen, g.Scope+":"+g.UUID)
			}
		}
	}
	list = append(slices.Clone(list), Option{Value: "", Label: "Never"})
	modes := []Option{{Value: "team", Label: "All resources in the team"}, {Value: "selected", Label: "Selected projects, environments, or resources"}}
	if !c.Actor.WholeTeam(c.Team) {
		modes, mode = modes[1:], "selected"
	}
	flat := make([]Option, len(options))
	for i, o := range options {
		flat[i] = o.Option
	}
	f.Fields = []any{
		Field{Name: "description", Label: "Description", Value: name, Placeholder: "CI deployment token", Required: true},
		Field{Name: "expires_in", Label: "Expires in", Type: "select", Value: expiry, Options: list},
		HTML("<h3>Access</h3>"),
		Field{Name: "permissions", Label: "Permissions", Type: "abilities", Value: abilities, Options: s.abilities(c)},
		Field{Name: "scope_mode", Label: "Resources", Type: "select", Value: mode, Options: modes},
		Field{Name: "scopes", Label: "Selected", Type: "list", Value: chosen, Options: flat, When: "scope_mode=selected"},
	}
	return f
}

func apiNotice(c *api.Ctx) []any {
	if c.Settings().Bool("is_api_enabled") {
		return nil
	}
	notice := []any{Alert{Kind: "warn", Text: "API access is turned off. API tokens can still be used with MCP when it is enabled."}}
	if c.Actor.InstanceAdmin() {
		return append(notice, Button{Label: "Enable API access", URL: "/settings/advanced"})
	}
	return append(notice, Text("Ask an instance admin to enable API access."))
}

func (s *Server) tokensPage(c *api.Ctx) *Page {
	options := s.scopes(c)
	labels := map[string]string{}
	for _, o := range options {
		labels[o.Value] = o.Label
	}
	p := &Page{Title: "API tokens", Tabs: s.securityTabs(c), Heading: "Keys and tokens",
		Actions: []any{Button{Label: "New token", Kind: "primary", Opens: "new-token"}}}
	p.Body = append(p.Body, apiNotice(c)...)
	t := Table{Head: []string{"Description", "Permissions", "Access", "Last used", "Expires", ""}, Search: "Search tokens", Empty: "No API tokens yet."}
	for _, r := range s.DB.All("personal_access_tokens", "tokenable_type = ? AND tokenable_id = ? AND team_id = ? ORDER BY id DESC", app.Class("users"), c.Actor.User.ID(), c.Team) {
		id, name := r.Str("id"), r.Str("name")
		where := "All resources in the team"
		if grants, limited := access.TokenGrants(r); limited {
			var names []string
			for _, g := range grants {
				if l := labels[g.Scope+":"+g.UUID]; l != "" {
					names = append(names, l)
				}
			}
			where = strings.Join(names, ", ")
		}
		var perms []string
		for _, a := range r.List("abilities") {
			perms = append(perms, store.String(a))
		}
		expires := any(moment(r.Time("expires_at")))
		if r.Null("expires_at") {
			expires = "Never"
		} else if r.Time("expires_at").Before(store.Now()) {
			expires = Badge{"Expired", "bad"}
		}
		title := any(name)
		pause := Button{Label: "Pause", Action: "POST /ui/tokens/" + id + "/pause", Done: "API token paused."}
		if !r.Null("paused_at") {
			title = []any{HTML("<span>"), name, HTML("</span> "), Badge{"Paused", "warn"}}
			pause = Button{Label: "Resume", Action: "POST /ui/tokens/" + id + "/resume", Done: "API token resumed."}
		}
		used := moment(r.Time("last_used_at"))
		if r.Null("last_used_at") {
			used = "Never"
		}
		t.Rows = append(t.Rows, Row{Cells: []any{title, strings.Join(perms, ", "), where, used, expires, Menu{Label: "Actions", Name: "Actions for " + name, Items: []Button{
			{Label: "Edit", Opens: "token-" + id}, pause,
			{Label: "Roll", Action: "POST /ui/tokens/" + id + "/roll", Confirm: &Confirm{Title: "Roll API token?", Text: "The token gets a new value, and the old one stops working at once."}},
			{Label: "Revoke", Kind: "danger", Action: "DELETE /ui/tokens/" + id, Confirm: &Confirm{Title: "Confirm API Token Revocation?", Text: "Programs that use this token lose access at once.", Label: "Token description", Value: name, Button: "Revoke token"}},
		}}}})
		p.Body = append(p.Body, Dialog{ID: "token-" + id, Title: "Edit API token", Body: []any{s.tokenForm(c, r, options)}})
	}
	p.Body = append([]any{t}, p.Body...)
	p.Body = append(p.Body, Dialog{ID: "new-token", Title: "New API token", Body: []any{s.tokenForm(c, nil, options)}})
	return p
}

var scopePattern = regexp.MustCompile(`^(project|environment|resource):[A-Za-z0-9_-]+$`)

// tokenAccess checks the form and that the user may give a token this access.
func (s *Server) tokenAccess(c *api.Ctx, days ...string) (abilities []string, scopes any) {
	c.Check(nil, valid.Rules{"description": {"required", "min:3", "max:255"}, "expires_in": {"nullable", "in:" + strings.Join(append(days, "7", "30", "60", "90", "365"), ",")},
		"permissions": {"required", "array", "min:1"}, "permissions.*": {"required", "string", "in:read,read:sensitive,write,write:sensitive,deploy,delete,root"}, "scope_mode": {"required", "in:team,selected"}})
	for _, p := range c.In["permissions"].([]any) {
		abilities = append(abilities, store.String(p))
	}
	sort.Strings(abilities)
	if slices.Contains(abilities, "write:sensitive") && !c.Actor.Admin(c.Team) {
		c.Fail(400, "You do not have permission to give tokens write:sensitive permissions.")
	}
	levels := access.ParseLevels(c.In["permissions"].([]any))
	grants := []access.Grant{{Scope: "team", Levels: levels}}
	if c.Str("scope_mode") == "selected" {
		list, _ := c.In["scopes"].([]any)
		if len(list) == 0 {
			panic(app.Invalid("scopes", "Select at least one project, environment, or resource."))
		}
		parents := map[string][]string{}
		known := map[string]bool{}
		for _, o := range s.scopes(c) {
			parents[o.Value], known[o.Value] = o.parents, true
		}
		grants = nil
		out := []any{}
		for _, v := range list {
			text := store.String(v)
			if !scopePattern.MatchString(text) || !known[text] {
				c.Fail(400, "A selected project, environment, or resource does not exist in this team.")
			}
			if slices.ContainsFunc(parents[text], func(p string) bool { return slices.Contains(list, any(p)) }) {
				continue
			}
			kind, uuid, _ := strings.Cut(text, ":")
			grants = append(grants, access.Grant{Scope: kind, UUID: uuid, Levels: levels})
			out = append(out, body{"scope": kind, "uuid": uuid})
		}
		scopes = out
	}
	if !c.Actor.Holds(c.Team, grants) {
		c.Fail(400, "A token cannot have more access than you have. Choose fewer permissions or narrower projects, environments, or resources.")
	}
	return abilities, scopes
}

func expiry(c *api.Ctx) any {
	if !c.Filled("expires_in") {
		return nil
	}
	return store.Now().AddDate(0, 0, int(store.ToInt(c.In["expires_in"])))
}

func shown(v any) any {
	if t, ok := v.(time.Time); ok {
		return t.UTC().Format(time.RFC3339)
	}
	return v
}

func issued(token string) body {
	return body{"show": body{"title": "Copy your token", "label": "API token", "text": "Copy the token now. It is not shown again.", "value": token}}
}

func (s *Server) createToken(c *api.Ctx) (int, any) {
	abilities, scopes := s.tokenAccess(c)
	expires := expiry(c)
	text, _ := api.CreateToken(app.Mute(c.DB), c.Actor.User.ID(), c.Team, c.Str("description"), abilities, body{"expires_at": expires, "scopes": scopes})
	c.Audit("ui.api_token.created", body{"team_id": c.Team, "api_token_name": c.Str("description"), "abilities": abilities, "scopes": scopes, "expires_at": shown(expires)})
	return 201, issued(text)
}

func (s *Server) ownToken(c *api.Ctx) *store.Row {
	t := s.DB.One("personal_access_tokens", "id = ? AND tokenable_type = ? AND tokenable_id = ? AND team_id = ?", c.Param("id"), app.Class("users"), c.Actor.User.ID(), c.Team)
	if t == nil {
		c.Fail(404, "API token not found.")
	}
	return t
}

func (s *Server) updateToken(c *api.Ctx) (int, any) {
	t := s.ownToken(c)
	abilities, scopes := s.tokenAccess(c, "keep")
	state := func() body {
		return body{"abilities": t.List("abilities"), "scopes": t.Get("scopes"), "expires_at": t.Get("expires_at")}
	}
	before := state()
	changes := body{"name": c.In["description"], "abilities": abilities, "scopes": scopes}
	if c.Str("expires_in") != "keep" {
		changes["expires_at"], changes["api_token_expiration_warning_sent_at"] = expiry(c), nil
	}
	c.DB.Update(t, changes)
	c.Audit("ui.api_token.updated", body{"team_id": c.Team, "api_token_name": t.Str("name"), "before": before, "after": state()})
	return 200, body{}
}

func (s *Server) pauseToken(c *api.Ctx, pause bool) (int, any) {
	t := s.ownToken(c)
	if t.Null("paused_at") == pause {
		event, at := "ui.api_token.resumed", any(nil)
		if pause {
			event, at = "ui.api_token.paused", store.Now()
		}
		c.DB.Update(t, body{"paused_at": at})
		c.Audit(event, body{"team_id": c.Team, "api_token_name": t.Str("name")})
	}
	return 200, body{}
}

func (s *Server) rollToken(c *api.Ctx) (int, any) {
	t := s.ownToken(c)
	text := api.RollToken(c.DB, t)
	c.Audit("ui.api_token.rolled", body{"team_id": c.Team, "api_token_name": t.Str("name")})
	return 200, issued(text)
}

func (s *Server) securityTabs(c *api.Ctx) []Link {
	out := []Link{}
	tabs := [][2]string{{"API tokens", "/security/api-tokens"}}
	if admin(c) && whole(c) {
		tabs = append(tabs, [2]string{"Private keys", "/security/private-key"}, [2]string{"Cloud tokens", "/security/cloud-tokens"}, [2]string{"Cloud-init scripts", "/security/cloud-init-scripts"}, [2]string{"Integration tokens", integrationPath})
	}
	for _, t := range tabs {
		out = append(out, Link{t[0], t[1], c.R.URL.Path == t[1] || strings.HasPrefix(c.R.URL.Path, t[1]+"/")})
	}
	return out
}
