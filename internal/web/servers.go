package web

import (
	"html"
	"regexp"
	"strings"

	"jangada/internal/api"
	"jangada/internal/app"
	"jangada/internal/server"
	"jangada/internal/sshkey"
	"jangada/internal/store"
	"jangada/internal/valid"
)

func serverAdmin(x *place) bool { return x.can("update") }
func (s *Server) serverPages() {
	s.serverTabs()
	s.serverFiles()
	s.page("/servers", s.serversPage)
	s.page("/servers/new", s.connectPage)
	s.page("/servers/new/{provider}", s.connectPage)
	s.page("/destinations", s.destinationsPage)
	s.page("/destination/{uuid}/resources", func(c *api.Ctx) *Page {
		d := c.DB.ByUUID("standalone_dockers", c.Param("uuid"))
		if d == nil || !c.Actor.WholeTeam(c.Team) {
			c.Fail(404, "Destination not found.")
		}
		h := c.DB.One("servers", "team_id=? AND id=?", c.Team, d.Int("server_id"))
		if h == nil || !c.Actor.Allow("view", h) {
			c.Fail(404, "Destination not found.")
		}
		return &Page{Title: d.Str("name"), Crumbs: []Link{{Label: "Destinations", URL: "/destinations"}}, Body: []any{s.managedResources(&place{Ctx: c, Row: h}, d)}}
	})
	s.page("/registries", func(c *api.Ctx) *Page {
		if !admin(c) {
			c.Fail(403, "Access denied.")
		}
		page := &Page{Title: "Docker Registries"}
		var hosts []Option
		for _, h := range c.DB.All("servers", "team_id=? ORDER BY name", c.Team) {
			if c.Actor.Allow("update", h) {
				hosts = append(hosts, Option{Label: h.Str("name"), Value: h.UUID()})
				x := &place{Ctx: c, Kind: "server", Row: h, API: "/servers/" + h.UUID(), URL: "/server/" + h.UUID()}
				page.Body = append(page.Body, Section{Title: h.Str("name"), Body: s.hostRegistries(x)})
			}
		}
		if len(page.Body) == 0 {
			page.Body = []any{Alert{"info", "No servers available."}}
		} else {
			page.Body = append([]any{Section{Title: "Multi-server login", Body: []any{registryLogin("/ui/registries", Field{Name: "servers", Label: "Servers", Type: "list", Options: hosts})}}}, page.Body...)
		}
		return page
	})
	s.page("/fleet", s.fleet)
	s.page("/metrics", s.fleet)
	s.tab("server", config, "General", "", nil, s.serverGeneral)
	s.tab("server", config, "Destinations", "destinations", nil, func(x *place) []any { return s.serverDestinations(x.Ctx, x.Row) })
	s.api.UI("POST /server-key", api.Ready, func(c *api.Ctx) (int, any) {
		c.AuthorizeCreate("private_keys", nil)
		name := c.Str("name")
		key := c.Str("private_key")
		if c.Bool("generate", false) {
			var err error
			key, _, err = sshkey.Generate(0)
			if err != nil {
				panic(err)
			}
			name = "key-" + store.NewID()
		} else {
			c.Check(nil, valid.Rules{"name": {"required", "string", "max:255"}, "private_key": {"required", "string"}})
		}
		k := c.DB.Create("private_keys", map[string]any{"name": name, "private_key": key, "team_id": c.Team})
		return 201, map[string]any{"name": k.Str("name"), "uuid": k.UUID(), "toast": "Private key created successfully."}
	})
	s.api.UI("POST /server/{uuid}/validate", api.Ready, func(c *api.Ctx) (int, any) {
		h := s.placeOf(c, "server").Row
		c.Authorize("update", h)
		if server.Transferred(h) {
			c.Fail(422, "Server already transferred.")
		}
		if c.Bool("restore", false) && !server.RestoreIP(c.DB, h) {
			c.Fail(422, "Could not restore the previous IP address.")
		}
		if !h.Bool("is_validating") {
			c.ServerProgress.Delete("validation:" + h.UUID())
			c.DB.Update(h, map[string]any{"is_validating": true, "validation_logs": nil})
			c.Jobs.PushOnce("validate:"+h.UUID(), "validate_and_install_server", map[string]any{"server": h.ID()})
		}
		return 200, map[string]any{"progress": "/api/ui/server/" + h.UUID() + "/validation"}
	})
	s.api.UI("GET /server/{uuid}/validation", api.Ready, func(c *api.Ctx) (int, any) {
		h := s.placeOf(c, "server").Row
		c.Authorize("update", h)
		step, _ := c.ServerProgress.Load("validation:" + h.UUID())
		index, _ := step.(int)
		return 200, validationReport(h, index)
	})
}

var htmlTag = regexp.MustCompile("<[^>]*>")

func validationReport(h *store.Row, index int) map[string]any {
	steps := []string{"Server is reachable", "Supported OS type", "Prerequisites are installed", "Docker is installed", "Docker Compose is installed", "Minimum Docker version"}
	message := html.UnescapeString(htmlTag.ReplaceAllString(h.Str("validation_logs"), " "))
	pos := len(steps)
	if h.Bool("is_validating") {
		pos = index
	} else if message != "" {
		pos = 0
		for i, prefix := range []string{"Server is not reachable", "Server OS", "Prerequisites", "Docker Engine is not installed", "Docker Compose", "Docker Engine "} {
			if strings.HasPrefix(message, prefix) {
				pos = i
				break
			}
		}
		if strings.Contains(message, "no such host") || strings.Contains(message, "lookup ") {
			message += " Could not resolve hostname."
		}
		if strings.Contains(message, "unable to authenticate") {
			message += " Permission denied."
		}
	}
	states := []string{}
	for i := range steps {
		state := "Waiting"
		if i < pos {
			state = "Done"
		} else if i == pos {
			state = "Failed"
			if h.Bool("is_validating") {
				state = "In progress"
			}
		}
		states = append(states, state)
	}
	return map[string]any{"title": "Validate and configure", "label": "Validation checkpoints", "steps": steps, "states": states, "message": message, "finished": !h.Bool("is_validating")}
}
func (s *Server) serversPage(c *api.Ctx) *Page {
	if !c.Actor.WholeTeam(c.Team) {
		c.Fail(403, "Access denied.")
	}
	page := &Page{Title: "Servers", Live: true, Actions: []any{Button{Label: "Destinations", URL: "/destinations"}, Button{Label: "Fleet", URL: "/fleet"}}}
	if c.Actor.DenyCreate("servers", c.Team, nil) == "" {
		page.Actions = append(page.Actions, Button{Label: "Add server", Kind: "primary", URL: "/servers/new"})
	}
	cards := Cards{Empty: "No servers yet."}
	for _, h := range c.DB.All("servers", "team_id=? ORDER BY name COLLATE NOCASE", c.Team) {
		if c.Actor.Allow("view", h) {
			cards.Items = append(cards.Items, Card{Title: h.Str("name"), Note: h.Str("description"), URL: "/server/" + h.UUID(), Badges: []any{serverBadge(c.DB, h)}})
		}
	}
	page.Body = []any{cards}
	return page
}
func keyPicker(c *api.Ctx, value string) []any {
	field := Field{Name: "private_key_uuid", Label: "Private key", Type: "select", Value: value}
	for _, k := range c.DB.All("private_keys", "team_id=? ORDER BY name", c.Team) {
		field.Options = append(field.Options, Option{Value: k.UUID(), Label: k.Str("name")})
	}
	return []any{field, Menu{Label: "New key", Items: []Button{{Label: "Generate ED25519", Action: "POST /ui/server-key", Pick: field.Name, Body: map[string]any{"generate": true}}, {Label: "Add manually", Opens: "manual-key"}}}, Dialog{ID: "manual-key", Title: "Add Private Key Manually", Body: []any{Form{Action: "POST /ui/server-key", Pick: field.Name, Submit: "Continue", Fields: []any{Field{Name: "name", Label: "Name"}, Field{Name: "private_key", Label: "Private key", Type: "code"}}}}}}
}
func serverAddress(h *store.Row) []any {
	return []any{Field{Name: "ip", Label: "IP address or domain", Value: h.Str("ip")}, Field{Name: "name", Label: "Name", Value: h.Str("name")}, Fold{Label: "Advanced settings", Fields: []any{Field{Name: "user", Label: "User", Value: h.Str("user")}, Field{Name: "port", Type: "number", Label: "Port", Value: h.Int("port")}, Field{Name: "description", Label: "Description", Value: h.Str("description")}}}}
}
func (s *Server) connectPage(c *api.Ctx) *Page {
	c.AuthorizeCreate("servers", nil)
	page := &Page{Title: "New server", Crumbs: []Link{{Label: "Servers", URL: "/servers"}}}
	provider := c.Param("provider")
	providers := map[string]string{"manual": "Connect a server", "hetzner": "Hetzner", "digitalocean": "DigitalOcean", "vultr": "Vultr", "hostinger": "Hostinger"}
	if provider == "" {
		cards := Cards{}
		for _, k := range strings.Fields("manual hetzner digitalocean vultr hostinger") {
			cards.Items = append(cards.Items, Card{Title: providers[k], URL: "/servers/new/" + k})
		}
		page.Body = []any{cards}
		return page
	}
	if providers[provider] == "" {
		c.Fail(404, "Provider not found.")
	}
	form := Form{Action: "POST /servers", Submit: "Continue", Then: "/server/{uuid}", Fields: keyPicker(c, "")}
	if provider == "manual" {
		form.Fields = append(form.Fields, serverAddress(c.DB.New("servers", map[string]any{"user": "root", "port": 22}))...)
	} else {
		s.cloudForm(c, page, provider, &form)
	}
	form.Fields = append(form.Fields, Field{Name: "scan_images", Label: "Scan images", Type: "check", Value: c.DB.Find("teams", c.Team).Bool("scan_images_on_new_servers")})
	page.Body = append(page.Body, form)
	return page
}
func (s *Server) serverGeneral(x *place) []any {
	h := x.Row
	st := app.SettingsOf(x.DB, h)
	if !x.can("update") {
		return []any{Text(h.Str("description")), serverBadge(x.DB, h)}
	}
	if server.Transferred(h) {
		return []any{Alert{"warn", "This server is managed by another instance."}}
	}
	validate := Button{Label: "Validate connection", Kind: "primary", Action: "POST /ui/server/" + h.UUID() + "/validate"}
	if app.Functional(x.DB, h) {
		validate.Label = "Revalidate connection"
	}
	if h.Str("ip") == "1.2.3.4" && !h.Blank("ip_previous") {
		validate.Label = "Restore previous IP"
		validate.Body = map[string]any{"restore": true}
	}
	return []any{validate, Facts{{"Docker", st.Str("docker_version")}, {"Compose", st.Str("compose_version")}}, Form{Action: "PATCH " + x.API, Fields: serverAddress(h), Submit: "Save"}}
}
func (s *Server) destinationsPage(c *api.Ctx) *Page {
	if !c.Actor.WholeTeam(c.Team) {
		c.Fail(403, "Access denied.")
	}
	p := &Page{Title: "Destinations"}
	for _, h := range c.DB.All("servers", "team_id=?", c.Team) {
		if c.Actor.Allow("view", h) {
			p.Body = append(p.Body, Section{Title: h.Str("name"), Body: s.serverDestinations(c, h)})
		}
	}
	return p
}
func (s *Server) serverDestinations(c *api.Ctx, h *store.Row) []any {
	var out []any
	for _, kind := range []string{"standalone", "swarm"} {
		for _, d := range c.DB.All(kind+"_dockers", "server_id=?", h.ID()) {
			if kind == "standalone" {
				out = append(out, Link{Label: "Resources on " + d.Str("network"), URL: "/destination/" + d.UUID() + "/resources"})
			}
			if !c.Actor.Allow("update", h) {
				out = append(out, Text(d.Str("name")))
				continue
			}
			path := "/destinations/" + d.UUID()
			out = append(out, Form{Title: d.Str("network"), Action: "PATCH " + path, Fields: []any{Field{Name: "name", Label: "Name", Value: d.Str("name")}}, Submit: "Rename"}, Button{Label: "Delete", Action: "DELETE " + path, Confirm: &Confirm{Title: "Delete destination?"}})
		}
	}
	if c.Actor.Allow("update", h) {
		out = append(out, Form{Title: "New destination", Action: "POST /servers/" + h.UUID() + "/destinations", Fields: []any{Field{Name: "network", Label: "Network"}, Field{Name: "name", Label: "Name"}}, Submit: "Create"})
	}
	return out
}
