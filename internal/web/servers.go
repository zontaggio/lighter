package web

import (
	"fmt"
	"html"
	"regexp"
	"strings"
	"time"

	"github.com/zontaggio/jangada/internal/api"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/server"
	"github.com/zontaggio/jangada/internal/sshkey"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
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
	s.api.UI("POST /server/{uuid}/claim", api.Ready, func(c *api.Ctx) (int, any) {
		h := s.placeOf(c, "server").Row
		c.Authorize("transfer", h)
		if !server.Transferred(h) {
			c.Fail(422, "This server is already managed here.")
		}
		result, err := server.Claim(c.R.Context(), c.App, h)
		if err != nil {
			c.Fail(422, err.Error())
		}
		c.Audit("ui.server.claimed", body{"team_id": c.Team, "server_uuid": h.UUID()})
		return 200, result
	})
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
		report := validationReport(h, index)
		if warning, ok := step.(string); ok && !h.Bool("is_validating") && h.Blank("validation_logs") {
			report["message"] = warning
		}
		return 200, report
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
		if strings.HasPrefix(message, "Jangada could not read the Docker Engine version") {
			pos = 5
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
	var add any
	if c.Actor.DenyCreate("servers", c.Team, nil) == "" {
		add = Button{Label: "Add server", Kind: "primary", URL: "/servers/new"}
	}
	cards := Cards{Empty: "No servers yet."}
	var hosts []*store.Row
	counts := server.ResourceCounts(c.DB, c.Team)
	for _, h := range c.DB.All("servers", "team_id=? ORDER BY name COLLATE NOCASE", c.Team) {
		if c.Actor.Allow("view", h) {
			hosts = append(hosts, h)
			badges := []any{serverBadge(c.DB, h), Badge{plural(int64(counts[h.ID()]), "resource"), ""}}
			if c.Actor.Allow("update", h) {
				st := app.SettingsOf(c.DB, h)
				if !st.Blank("patch_check_error") {
					badges = append(badges, Badge{"Patch check failed", "warn"})
				} else if m := st.Map("patch_check_result"); m != nil {
					total, security := store.ToInt(m["total_updates"]), store.ToInt(m["security_updates"])
					label := "Up to date"
					if total > 0 || security > 0 {
						label = fmt.Sprintf("%d updates, %d security", total, security)
					}
					badges = append(badges, Badge{label, ""})
					if store.ToBool(m["reboot_required"]) {
						badges = append(badges, Badge{"Reboot required", "warn"})
					}
				}
			}
			cards.Items = append(cards.Items, Card{Title: h.Str("name"), Note: h.Str("description"), URL: "/server/" + h.UUID(), Badges: badges})
		}
	}
	view := c.R.URL.Query().Get("view")
	if view == "" {
		if old, err := c.R.Cookie("view_" + c.Actor.User.Str("id") + "_" + slug("/servers")); err == nil {
			view = old.Value
		}
	}
	if view != "grid" {
		view = "table"
	}
	dashboardCharts(c, hosts, cards.Items)
	page.cards(cards, "buoy", add)
	if len(cards.Items) > 0 {
		list := dashboardSection{view: view, controls: Query{Fields: []any{Field{Name: "view", Label: "View", Type: "select", Value: view, Options: []Option{{Value: "table", Label: "List"}, {Value: "grid", Label: "Grid"}}}}}}
		page.Body = []any{list.section(plural(int64(len(cards.Items)), "server"), cards, "buoy")}
	}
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
			card := Card{Logo: icon("cloud"), Title: providers[k], Note: "Rent a new machine with an API token", URL: "/servers/new/" + k}
			if k == "manual" {
				card.Logo, card.Note = icon("server"), "Any Linux machine that you reach by SSH"
			}
			cards.Items = append(cards.Items, card)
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
		if form.Submit == "" {
			return page
		}
	}
	form.Fields = append(form.Fields, Field{Name: "scan_images", Label: "Scan images", Type: "check", Value: c.DB.Find("teams", c.Team).Bool("scan_images_on_new_servers")})
	page.Body = append(page.Body, form)
	return page
}
func (s *Server) serverGeneral(x *place) []any {
	h := x.Row
	st := app.SettingsOf(x.DB, h)
	if !x.can("update") {
		out := []any{Text(h.Str("description")), serverBadge(x.DB, h)}
		if link, ok := traefikDashboard(h); ok && h.Map("proxy")["status"] == "running" {
			out = append(out, link)
		}
		return out
	}
	if server.Transferred(h) {
		transfer, _ := h.Map("server_metadata")["transfer"].(map[string]any)
		out := []any{Alert{"warn", "This server is managed by another instance. " + store.String(transfer["target_instance_url"])}}
		out = append(out, Form{Action: "PATCH " + x.API, Fields: []any{Field{Name: "name", Label: "Name", Value: h.Str("name")}, Field{Name: "description", Label: "Description", Value: h.Str("description")}}})
		if x.can("transfer") {
			out = append(out, Button{Label: "Take management", Action: "POST /ui" + x.URL + "/claim", Confirm: &Confirm{Title: "Take management of this server?", Text: "The previous instance will stop managing it when it reads the ownership marker."}})
		}
		return out
	}
	validate := Button{Label: "Validate connection", Kind: "primary", Action: "POST /ui/server/" + h.UUID() + "/validate"}
	if app.Functional(x.DB, h) {
		validate.Label = "Revalidate connection"
	}
	if h.Str("ip") == "1.2.3.4" && !h.Blank("ip_previous") {
		validate.Label = "Restore previous IP"
		validate.Body = map[string]any{"restore": true}
	}
	var details Facts
	var refresh any
	if app.Functional(x.DB, h) {
		meta := h.Map("server_metadata")
		label := "Fetch server details"
		if meta["arch"] != nil {
			label = "Refresh server details"
			details = Facts{{"Operating system", meta["os"]}, {"Architecture", meta["arch"]}, {"Kernel", meta["kernel"]}, {"CPUs", meta["cpus"]}, {"Memory in bytes", meta["memory_bytes"]}, {"Docker Engine", meta["docker_version"]}}
		}
		if h.ID() == 0 {
			refresh = hostButton(x, label, "server_connection_check")
		}
	}
	fields := serverAddress(h)
	if h.ID() != 0 {
		fields = append(fields, Field{Name: "public_ipv4", Label: "Public IPv4", Value: st.Str("public_ipv4")}, Field{Name: "public_ipv6", Label: "Public IPv6", Value: st.Str("public_ipv6")})
	}
	server.RefreshCloud(x.App, h)
	out := powerButton(x)
	out = append(out, validate, Facts{{"Docker", st.Str("docker_version")}, {"Compose", st.Str("compose_version")}}, Form{Action: "PATCH " + x.API, Fields: fields, Submit: "Save"})
	if len(details) > 0 {
		out = append(out, details)
	}
	if gpus, _ := h.Map("server_metadata")["gpus"].([]any); len(gpus) > 0 {
		out = append(out, Section{Title: "GPUs", Body: gpuList(h)})
	}
	if refresh != nil {
		out = append(out, refresh)
	}
	return out
}

// gpuList shows the GPUs that the last details of a server have.
func gpuList(h *store.Row) []any {
	meta := h.Map("server_metadata")
	gpus, checked := meta["gpus"].([]any)
	if !checked {
		return []any{Text("Not checked yet. Refresh to find GPUs.")}
	}
	if len(gpus) == 0 {
		return []any{Text("No NVIDIA GPU found (nvidia-smi is not installed or shows no GPU).")}
	}
	t := Table{Head: []string{"Index", "GPU", "Memory", "ID"}}
	for _, v := range gpus {
		gpu, _ := v.(map[string]any)
		t.Rows = append(t.Rows, Row{Cells: []any{gpu["index"], gpu["name"], fmt.Sprintf("%.1f GB", float64(store.ToInt(gpu["memory_mb"]))/1024), gpu["uuid"]}})
	}
	if store.ToBool(meta["nvidia_container_toolkit"]) {
		return []any{t}
	}
	return []any{t, Alert{"warn", "NVIDIA Container Toolkit not found. Containers cannot use these GPUs until you install it and restart Docker."}, Link{Label: "Install guide", URL: "https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/install-guide.html"}}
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
	table := Table{Head: []string{"Name", "Docker network", "Kind", ""}, Empty: "No destinations."}
	for _, kind := range []string{"standalone", "swarm"} {
		for _, d := range c.DB.All(kind+"_dockers", "server_id=?", h.ID()) {
			var actions []any
			if kind == "standalone" {
				actions = append(actions, Button{Label: "Resources", Name: "Resources on " + d.Str("network"), URL: "/destination/" + d.UUID() + "/resources"})
			}
			if c.Actor.Allow("update", h) {
				path, id := "/destinations/"+d.UUID(), "rename-"+d.UUID()
				out = append(out, Dialog{ID: id, Title: "Rename " + d.Str("name"), Body: []any{Form{Action: "PATCH " + path, Fields: []any{Field{Name: "name", Label: "Name", Value: d.Str("name"), Required: true}}, Submit: "Rename"}}})
				actions = append(actions, Button{Label: "Rename", Name: "Rename " + d.Str("name"), Opens: id}, Button{Label: "Delete", Name: "Delete " + d.Str("name"), Kind: "danger", Action: "DELETE " + path, Confirm: &Confirm{Title: "Delete destination?"}})
			}
			table.Rows = append(table.Rows, Row{Cells: []any{d.Str("name"), d.Str("network"), headline(kind), actions}})
		}
	}
	out = append(out, table)
	if c.Actor.Allow("update", h) {
		id := "destination-" + h.UUID()
		tools := []any{Button{Label: "New destination", Opens: id}}
		if app.Functional(c.DB, h) && !server.Transferred(h) {
			path := "/server/" + h.UUID() + "/destinations"
			tools = append(tools, Button{Label: "Scan networks", URL: path + "?scan=1"})
			if c.R.URL.Path == path && c.R.URL.Query().Get("scan") == "1" {
				networks, err := remote.Run(c.R.Context(), c.Remote, h, "docker network ls --format '{{.Name}}'")
				if err != nil {
					out = append(out, Text("Could not read Docker networks."))
				}
				for _, n := range strings.Fields(networks) {
					if !valid.NetworkPattern.MatchString(n) || n == "bridge" || n == "none" || n == "host" || c.DB.Exists("standalone_dockers", "server_id=? AND network=?", h.ID(), n) || c.DB.Exists("swarm_dockers", "server_id=? AND network=?", h.ID(), n) {
						continue
					}
					out = append(out, Button{Label: "Add " + n, Action: "POST /ui/server/" + h.UUID() + "/network", Body: body{"network": n}})
				}
			}
		}
		out = append(out, tools, Dialog{ID: id, Title: "New destination", Body: []any{Form{Action: "POST /servers/" + h.UUID() + "/destinations", Fields: []any{Field{Name: "network", Label: "Network"}, Field{Name: "name", Label: "Name"}}, Submit: "Create"}}})
	}
	return out
}

func serverNote(db *store.DB, h *store.Row) any {
	badge := serverBadge(db, h)
	st := app.SettingsOf(db, h)
	if !app.Functional(db, h) || !server.SentinelEnabled(h, st) {
		return badge
	}
	now := store.Now()
	sync := Badge{"Sentinel out of sync", "warn"}
	if h.Time("sentinel_updated_at").After(now.Add(-time.Duration(max(120, 3*st.Int("sentinel_push_interval_seconds"))) * time.Second)) {
		sync = Badge{"Sentinel in sync", "ok"}
	} else if h.Time("sentinel_waiting_since").After(now.Add(-time.Duration(st.Int("sentinel_push_interval_seconds")+30) * time.Second)) {
		sync = Badge{"Waiting for first report", "busy"}
	}
	return []any{badge, sync}
}
