package web

import (
	"strings"

	"jangada/internal/api"
	"jangada/internal/app"
)

func (s *Server) onboardingPage(c *api.Ctx) *Page {
	q := c.R.URL.Query()
	page := &Page{Title: "Welcome", Plain: true, Heading: "Welcome aboard"}
	skip := Button{Label: "Skip setup", Action: "POST /ui/onboarding/skip", Then: "/"}
	defer func() { page.Body = append(page.Body, Button{Label: "Restart setup", URL: "/onboarding"}, skip) }()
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
		for _, p := range s.visible(c, "projects", "team_id=? ORDER BY name", c.Team) {
			page.Body = append(page.Body, Button{Label: p.Str("name"), URL: next + p.UUID() + suffix})
		}
		page.Body = append(page.Body, Form{Title: "Create a project", Action: "POST /projects", Fields: []any{Field{Name: "name", Label: "Project name", Required: true}}, Submit: "Create project", Then: next + "{uuid}" + suffix})
		return page
	}
	if !q.Has("new") {
		page.Note = Text("Select a server, then choose a project and create your first resource.")
		for _, r := range s.DB.All("servers", "team_id=? ORDER BY name", c.Team) {
			page.Body = append(page.Body, Button{Label: r.Str("name"), URL: "/onboarding?server=" + r.UUID()})
		}
		page.Body = append(page.Body, Button{Label: "Add a server", URL: "/onboarding?new=manual"}, Button{Label: "Cloud provider", URL: "/onboarding?new=cloud"})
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
		providers = append(providers, Option{Value: provider, Label: app.Headline(provider)})
		var tokens []Option
		for _, t := range s.DB.All("cloud_provider_tokens", "team_id=? AND provider=?", c.Team, provider) {
			tokens = append(tokens, Option{Label: t.Str("name"), Value: t.UUID()})
		}
		if len(tokens) == 0 {
			continue
		}
		f := server
		f.Action += "/" + provider
		f.Title = app.Headline(provider)
		f.Submit = "Provision server"
		f.Fields = append(f.Fields, Field{Name: "cloud_provider_token_uuid", Type: "select", Label: "Token", Options: tokens})
		fields := map[string]string{"hetzner": "location server_type image", "vultr": "region plan os_id", "hostinger": "item_id data_center_id template_id", "digitalocean": "region size image"}
		for _, k := range strings.Fields(fields[provider]) {
			v := Field{Name: k, Label: app.Headline(k), Required: true}
			if k == "image" && provider == "hetzner" || strings.HasSuffix(k, "_id") && k != "item_id" {
				v.Type = "number"
			}
			f.Fields = append(f.Fields, v)
		}
		page.Body = append(page.Body, f)
	}
	page.Body = append(page.Body, Form{Title: "Cloud provider", Action: "POST /cloud-tokens", Fields: []any{name, Field{Name: "provider", Label: "Provider", Type: "select", Options: providers}, Field{Name: "token", Label: "Token", Type: "password"}}, Submit: "Add token"})
	return page
}
