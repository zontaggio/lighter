package web

import (
	"github.com/zontaggio/jangada/internal/api"
	"github.com/zontaggio/jangada/internal/app"
)

func (s *Server) onboardingPage(c *api.Ctx) *Page {
	q := c.R.URL.Query()
	page := &Page{Title: "Welcome", Plain: true, Heading: "Welcome aboard"}
	skip := Button{Label: "Skip setup", Kind: "plain", Action: "POST /ui/onboarding/skip", Then: "/"}
	defer func() {
		page.Body = append(page.Body, []any{Button{Label: "Restart setup", Kind: "plain", URL: "/onboarding"}, skip})
	}()
	if !c.Actor.Admin(c.Team) || !c.Actor.WholeTeam(c.Team) {
		return page
	}
	if uuid := q.Get("project"); uuid != "" {
		p := c.Project(uuid)
		c.Authorize("view", p)
		page.Heading = "Create your first resource"
		for _, e := range s.visible(c, "environments", "project_id=?", p.ID()) {
			dest := environmentURL(p, e) + "/new"
			page.Body = append(page.Body, Section{Title: e.Str("name"), Body: []any{Button{Label: "New resource", Action: skip.Action, Then: dest}, Button{Label: "New service", Action: skip.Action, Then: dest + "?type=compose&server=" + q.Get("server") + "&destination=" + q.Get("destination")}}})
		}
		return page
	}
	if uuid := q.Get("server"); uuid != "" {
		r := c.Server(uuid)
		c.Authorize("view", r)
		page.Heading = r.Str("name")
		page.Body = []any{serverBadge(s.DB, r)}
		if !app.Functional(s.DB, r) {
			action := "POST /servers/" + uuid + "/validate"
			page.Body = append(page.Body, Text(r.Str("validation_logs")), Button{Label: "Validate server", Action: action, Done: "Validation started."}, Button{Label: "Install Docker and validate", Action: action, Body: body{"install": true}, Confirm: &Confirm{Title: "Install Docker?", Text: "Runs the installer on this server and starts the proxy.", Button: "Install"}}, Button{Label: "Refresh status", URL: "/onboarding?server=" + uuid})
			return page
		}
		next := "/onboarding?server=" + uuid + "&project="
		suffix := ""
		if d := s.DB.One("standalone_dockers", "server_id=?", r.ID()); d != nil {
			suffix = "&destination=" + d.UUID()
		}
		projects := Cards{}
		for _, p := range s.visible(c, "projects", "team_id=? ORDER BY name", c.Team) {
			projects.Items = append(projects.Items, Card{Logo: icon("folder"), Title: p.Str("name"), Note: p.Str("description"), URL: next + p.UUID() + suffix})
		}
		if len(projects.Items) > 0 {
			page.Body = append(page.Body, projects)
		}
		page.Body = append(page.Body, Form{Title: "Create a project", Action: "POST /projects", Fields: []any{Field{Name: "name", Label: "Project name", Required: true}}, Submit: "Create project", Then: next + "{uuid}" + suffix})
		return page
	}
	if !q.Has("new") {
		page.Note = Text("Select a server, then choose a project and create your first resource.")
		choices := Cards{}
		for _, r := range s.DB.All("servers", "team_id=? ORDER BY name", c.Team) {
			choices.Items = append(choices.Items, Card{Logo: icon("server"), Title: r.Str("name"), Note: r.Str("description"), URL: "/onboarding?server=" + r.UUID()})
		}
		choices.Items = append(choices.Items,
			Card{Logo: icon("plus"), Title: "Add a server", Note: "Any machine that you reach by SSH", URL: "/onboarding?new=manual"},
			Card{Logo: icon("cloud"), Title: "Cloud provider", Note: "Hetzner, DigitalOcean, Vultr, or Hostinger", URL: "/onboarding?new=cloud"})
		page.Body = append(page.Body, choices)
		return page
	}
	var keys []Option
	for _, k := range s.DB.All("private_keys", "team_id=? ORDER BY name", c.Team) {
		keys = append(keys, Option{Label: k.Str("name"), Value: k.UUID()})
	}
	key := Field{Name: "private_key_uuid", Label: "Private key", Type: "select", Options: keys, Value: q.Get("key"), Required: true}
	name := Field{Name: "name", Label: "Name", Required: true}
	mode := "manual"
	if q.Get("new") == "cloud" {
		mode = "cloud"
	}
	page.Body = append(page.Body, Form{Title: "Add a private key", Action: "POST /security/keys", Then: "/onboarding?new=" + mode + "&key={uuid}", Fields: []any{name, Field{Name: "private_key", Label: "SSH private key", Type: "code", Required: true}}, Submit: "Save key"})
	server := Form{Title: "Your server", Action: "POST /servers", Then: "/onboarding?server={uuid}", Submit: "Save and validate", Extra: body{"instant_validate": true}, Fields: []any{name, key}}
	if mode == "manual" {
		server.Fields = append(server.Fields, Field{Name: "ip", Label: "IP address or hostname", Required: true}, Field{Name: "port", Type: "number", Label: "Port", Value: 22}, Field{Name: "user", Label: "User", Value: "root"}, Field{Name: "proxy_type", Label: "Proxy", Type: "select", Value: "TRAEFIK", Options: []Option{{Label: "Traefik", Value: "TRAEFIK"}, {Label: "Caddy", Value: "CADDY"}, {Label: "Nginx", Value: "NGINX"}, {Label: "None", Value: "NONE"}}})
		page.Body = append(page.Body, server)
		return page
	}
	var providers []Option
	for _, provider := range []string{"hetzner", "digitalocean", "vultr", "hostinger"} {
		providers = append(providers, Option{Value: provider, Label: headline(provider)})
		for _, t := range s.visible(c, "cloud_provider_tokens", "team_id=? AND provider=?", c.Team, provider) {
			if q.Get("token") == t.UUID() {
				server.Title = headline(provider) + " · " + t.Str("name")
				server.Action += "/" + provider
				server.Extra = body{"cloud_provider_token_uuid": t.UUID()}
				server.Submit = "Provision server"
				cloudFields(c, page, provider, t, &server)
				page.Body = append(page.Body, server)
			} else {
				next := c.R.URL.Query()
				next.Set("token", t.UUID())
				page.Body = append(page.Body, Button{Label: headline(provider) + " · " + t.Str("name"), URL: "?" + next.Encode()})
			}
		}
	}
	page.Body = append(page.Body, Form{Title: "Cloud provider", Action: "POST /cloud-tokens", Fields: []any{name, Field{Name: "provider", Label: "Provider", Type: "select", Options: providers}, Field{Name: "token", Label: "Token", Type: "password"}}, Submit: "Add token", Then: "/onboarding?new=cloud&token={uuid}"})
	return page
}
