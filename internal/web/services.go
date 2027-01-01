package web

import (
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/compose"
	"github.com/zontaggio/lighter/internal/database"
	"github.com/zontaggio/lighter/internal/dns"
	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/resource"
	"github.com/zontaggio/lighter/internal/service"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

func (s *Server) servicePages() {
	s.page("/project/{project}/environment/{environment}/service/{uuid}/{legacy...}", func(c *api.Ctx) *Page {
		x := s.placeOf(c, "service")
		id, sub, _ := strings.Cut(x.Param("legacy"), "/")
		if id == "import-backup" && sub == "" {
			goTo(x.URL + "/volume-backups")
		}
		if id == "import-backup" {
			id, sub = sub, "backups"
		}
		for _, part := range service.Parts(x.DB, x.Row) {
			if part.UUID() != id {
				continue
			}
			if tail, ok := strings.CutPrefix(sub, "backups/"); ok && part.T.Name == "service_databases" {
				schedule, view, _ := strings.Cut(tail, "/")
				if slices.Contains([]string{"", "executions", "danger"}, view) && x.DB.Exists("scheduled_database_backups", "team_id=? AND database_type=? AND database_id=? AND uuid=?", x.Team, app.Class(part.T.Name), part.ID(), schedule) {
					goTo(x.URL + "/database-backups")
				}
			}
			switch sub {
			case "", "advanced":
				goTo(x.URL)
			case "backups", "import":
				if part.T.Name == "service_databases" {
					goTo(x.URL + "/database-backups")
				}
			}
		}
		x.Fail(404, "Resource not found.")
		return nil
	})
	s.tab("service", config, "General", "", nil, s.serviceGeneral)
	s.tab("service", config, "Compose", "compose", func(x *place) bool { return x.can("viewSensitive") }, func(x *place) []any {
		return []any{Form{Action: "PATCH " + x.API, Fields: []any{composeField(x.Row.Str("docker_compose_raw"), !x.can("update"))}, Submit: "Save Compose", Then: x.URL}}
	})
	s.tab("service", config, "Domains", "domains", nil, s.serviceDomains)
	s.tab("service", config, "", "container/{part}", nil, s.serviceContainer)
	s.api.UI("POST /services/{uuid}/container/{part}/convert", api.Ready, changePart)
	s.api.UI("DELETE /services/{uuid}/container/{part}", api.Ready, changePart)
	s.api.UI("PATCH /services/{uuid}/fields", api.Ready, saveServiceFields)
	s.api.UI("POST /compose/check", api.Ready, func(c *api.Ctx) (int, any) {
		m, err := doc.ParseMap(c.Str("docker_compose_raw"))
		if err != nil {
			c.Fail(422, "Invalid YAML format: "+err.Error())
		}
		items := m.Map("services")
		if items.Len() == 0 {
			c.Fail(422, "Docker Compose file must contain a services section.")
		}
		for _, k := range items.Keys() {
			if items.Map(k) == nil {
				c.Fail(422, "Invalid service: "+k)
			}
		}
		return 200, body{"message": "Services: " + strings.Join(items.Keys(), ", ")}
	})
}

func composeField(value string, locked bool) Field {
	return Field{Name: "docker_compose_raw", Label: "Docker Compose", Type: "code", Value: value, ReadOnly: locked, Required: true, Base64: true, Check: "/api/ui/compose/check"}
}

func (s *Server) serviceGeneral(x *place) []any {
	r := x.Row
	fields := []any{Field{Name: "name", Label: "Name", Value: r.Str("name"), Required: true}, Field{Name: "description", Label: "Description", Value: r.Str("description")}}
	for _, k := range strings.Fields("connect_to_docker_network is_container_label_escape_enabled redact_all_env_values_in_logs include_coolify_default_variables") {
		fields = append(fields, Field{Name: k, Type: "check", Value: r.Bool(k)})
	}
	var out []any
	if x.can("update") {
		out = append(out, Form{Action: "PATCH " + x.API, Fields: fields, Submit: "Save changes"})
	}
	if x.can("viewSensitive") {
		groups := service.ExtraFields(s.DB, r)
		for _, title := range groups.Keys() {
			g := groups.Map(title)
			f := Form{Title: title, Action: "PATCH /ui" + x.API + "/fields", Extra: body{"group": title}, Locked: !x.can("manageEnvironment") || !x.can("update")}
			for _, label := range g.Keys() {
				v := g.Map(label)
				a := Field{Label: label, Name: v.Str("key"), Value: v.Get("value"), Disabled: v.Get("readonly") == true || v.Get("isLocked") == true}
				if v.Get("isPassword") == true {
					a.Type = "password"
				}
				f.Fields = append(f.Fields, a)
			}
			if len(f.Fields) > 0 {
				out = append(out, f)
			}
		}
	}
	table := Table{Head: []string{"Container", "Image", "Status", "Ports"}}
	for _, p := range service.Parts(s.DB, r) {
		table.Rows = append(table.Rows, Row{Cells: []any{Link{Label: p.Str("name"), URL: x.URL + "/container/" + p.UUID()}, Text(p.Str("image")), LiveStatus{p.UUID(), statusBadge(p.Str("status"))}, Text(p.Str("ports"))}})
	}
	return append(out, Section{Title: "Containers", Body: []any{table}})
}

func saveServiceFields(c *api.Ctx) (int, any) {
	r := c.Service(c.Param("uuid"))
	c.Authorize("update", r)
	c.Authorize("manageEnvironment", r)
	g := service.ExtraFields(c.DB, r).Map(c.Str("group"))
	if g == nil {
		c.Fail(404, "Unknown group.")
	}
	changes := doc.New()
	for _, label := range g.Keys() {
		v := g.Map(label)
		key := v.Str("key")
		if key == "" || !c.Has(key) || v.Get("readonly") == true || v.Get("isLocked") == true {
			continue
		}
		if strings.Contains(v.Str("rules"), "required") && !c.Filled(key) {
			panic(app.Invalid(key, label+" is required."))
		}
		changes.Set(label, v.Set("value", c.Str(key)))
	}
	if err := service.SaveExtraFields(c.DB, r, changes); err != nil {
		c.Fail(422, err.Error())
	}
	return 200, body{}
}

func partPath(x *place, p *store.Row) string {
	return x.API + "/" + strings.TrimPrefix(p.T.Name, "service_") + "/" + p.UUID()
}

func (s *Server) serviceDomains(x *place) []any {
	var out []any
	m, _ := doc.ParseMap(x.Row.Str("docker_compose_raw"))
	for _, p := range s.DB.All("service_applications", "service_id=?", x.Row.ID()) {
		auth := service.HasProxyBasicAuth(x.Row, p)
		port := compose.ServicePort(m.Map("services").Map(p.Str("name")), x.Row.Str("service_type"))
		id := "domains-" + p.UUID()
		list := valid.DomainList(p.Str("fqdn"))
		status := func(d string) body { state, _ := p.Map("domain_dns_statuses")[d].(body); return state }
		slices.SortStableFunc(list, func(a, b string) int {
			bad := func(d string) int {
				if status(d)["status"] == "failed" || status(d)["status"] == "mismatch" {
					return -1
				}
				return 0
			}
			return bad(a) - bad(b)
		})
		for _, d := range list {
			link := ServiceDomain{URL: d}
			if !auth {
				state, _ := p.Map("domain_dns_statuses")[d].(body)
				if strings.HasPrefix(d, "https://") {
					link.Icon = favicon(d, state)
				}
			}
			state := status(d)
			label := text(state["status"])
			if label == "" {
				label = "Unchecked"
			}
			if label == "checking" {
				out = append(out, HTML(`<span data-poll="3"></span>`))
			}
			if label != "ok" && state["message"] != nil {
				label += " " + text(state["message"])
			}
			internal := port
			if v := p.Map("domain_port_overrides")[d]; v != nil {
				internal = text(v)
			}
			if internal != "" {
				label += " · Internal port " + internal
			}
			out = append(out, link, Text(label))
			if x.can("update") {
				out = append(out, Button{Label: "Settings", Opens: id}, Button{Label: "Check DNS", Action: "POST /ui/dns/service/" + x.Row.UUID() + "/check", Body: body{"hostname": valid.SplitURL(d).Host}})
			}
		}
		if !x.can("update") {
			out = append(out, Section{Title: p.Str("name"), Note: Text(p.Str("fqdn"))})
			continue
		}
		help := "Separate URLs with commas."
		if port != "" {
			help += " Required port: " + port
		}
		if warning := domainWarning(p.Str("fqdn")); warning != "" {
			help += " " + warning
		}
		var domains []Option
		for _, d := range valid.DomainList(p.Str("fqdn")) {
			domains = append(domains, Option{Label: d, Value: d})
		}
		form := Form{Title: p.Str("name"), Action: "PATCH " + partPath(x, p), Submit: "Save domains", Fields: []any{
			Field{Name: "url", Label: "Domains", Help: help, Value: service.URL(p)},
			Field{Name: "force_domain_override", Label: "Allow conflicting domains", Type: "check"}, Field{Name: "override_port", Label: "Allow a different port", Type: "check"}, Field{Name: "redirect", Label: "Redirect", Type: "select", Value: p.Str("redirect"), Options: []Option{{Label: "Both", Value: "both"}, {Label: "www", Value: "www"}, {Label: "Non-www", Value: "non-www"}}},
			Field{Name: "noindex_domains", Label: "Prevent indexing", Type: "many", Options: domains, Value: p.List("noindex_domains")},
		}}
		if strings.Contains(p.Str("fqdn"), "https://") {
			for _, key := range []string{"is_force_https_enabled", "is_permanent_redirect_enabled"} {
				form.Fields = append(form.Fields, Field{Name: key, Type: "check", Value: p.Bool(key)})
			}
		}
		out = append(out, Button{Label: "Edit domains for " + p.Str("name"), Opens: id}, Dialog{ID: id, Title: p.Str("name"), Body: []any{form}})
		if domain := generated(x, ""); domain != "" {
			u := valid.SplitURL(domain)
			if port != "" {
				u.Port = port
			}
			value := strings.TrimLeft(text(service.URL(p))+","+u.String(), ",")
			form.All = true
			form.Fields = slices.Clone(form.Fields)
			form.Fields[0] = Field{Name: "url", Label: "Domains", Value: value, Help: help}
			out = append(out, Button{Label: "Generate Domain for " + p.Str("name"), Opens: id + "-new"}, Dialog{ID: id + "-new", Title: "Generate domain", Body: []any{form}})
		}
	}
	if len(out) == 0 {
		return []any{Text("No applications in this service.")}
	}
	return out
}

func (s *Server) serviceContainer(x *place) []any {
	for _, p := range service.Parts(s.DB, x.Row) {
		if p.UUID() != x.Param("part") {
			continue
		}
		path := partPath(x, p)
		keys := "human_name description image exclude_from_status is_log_drain_enabled "
		if p.T.Name == "service_databases" {
			keys += "is_public public_port public_port_timeout"
		} else {
			keys += "is_force_https_enabled is_permanent_redirect_enabled is_gzip_enabled is_stripprefix_enabled traefik_certificate_resolver max_restart_count"
		}
		f := Form{Title: p.Str("name"), Action: "PATCH " + path, Submit: "Save changes", Locked: !x.can("update")}
		for _, k := range strings.Fields(keys) {
			v := Field{Name: k, Value: p.Get(k)}
			if strings.HasPrefix(k, "is_") || k == "exclude_from_status" {
				v.Type = "check"
				v.Value = p.Bool(k)
			}
			if strings.HasPrefix(k, "public_port") || k == "max_restart_count" {
				v.Type = "number"
			}
			f.Fields = append(f.Fields, v)
		}
		out := []any{LiveStatus{p.UUID(), statusBadge(p.Str("status"))}, f}
		if p.T.Name == "service_databases" && p.Bool("is_public") && p.Int("public_port") > 0 && x.can("viewSensitive") {
			if host := app.ServerOf(s.DB, x.Row); host != nil {
				out = append(out, Facts{{"Public address", app.URLHost(host.Str("ip")) + ":" + p.Str("public_port")}})
			}
		}
		if x.can("deploy") {
			out = append(out, Button{Label: "Restart " + p.Str("name"), Action: "POST " + path + "/restart"}, Button{Label: "Pull latest and restart", Action: "POST " + path + "/restart", Body: body{"latest": true}})
		}
		action := "/ui" + x.API + "/container/" + p.UUID()
		if x.can("update") {
			label := "Convert to database"
			if p.T.Name == "service_databases" {
				label = "Convert to application"
			}
			out = append(out, Button{Label: label, Action: "POST " + action + "/convert", Then: x.URL, Confirm: &Confirm{Title: label + "?", Text: "Settings specific to the previous type are removed.", Button: "Convert"}})
		}
		if x.can("delete") {
			out = append(out, Button{Label: "Delete container", Kind: "danger", Action: "DELETE " + action, Then: x.URL, Confirm: &Confirm{Title: "Delete container?", Text: "The service may recreate it on the next deployment if it remains in the Compose file.", Password: true, Button: "Delete"}})
		}
		if !x.can("viewSensitive") {
			return out
		}
		out = append(out, Button{Label: "Container logs", URL: x.URL + "/logs?container=" + url.QueryEscape(p.Str("name")+"-"+x.Row.UUID())})
		out = append(out, Button{Label: "Persistent Storage", URL: x.URL + "/storages"})
		for _, v := range s.DB.All(resource.Files, resource.Scope, app.Class(p.T.Name), p.ID()) {
			out = append(out, mountPanel(x, p, v))
		}
		for _, v := range s.DB.All(resource.Volumes, resource.Scope, app.Class(p.T.Name), p.ID()) {
			out = append(out, Text("Persistent volume "+v.Str("name")+" at "+v.Str("mount_path")+". Removing the volume deletes its data."))
		}
		return out
	}
	x.Fail(404, "Container not found.")
	return nil
}

func changePart(c *api.Ctx) (int, any) {
	r := c.Service(c.Param("uuid"))
	for _, p := range service.Parts(c.DB, r) {
		if p.UUID() != c.Param("part") {
			continue
		}
		kind := strings.TrimSuffix(strings.TrimPrefix(p.T.Name, "service_"), "s")
		info := body{"team_id": c.Team, "service_uuid": r.UUID(), "uuid": p.UUID()}
		if c.R.Method == "DELETE" {
			c.Authorize("delete", p)
			c.NeedPassword()
			err := service.CleanupRemote(c.R.Context(), c.App, r, p, false, false, false)
			info["container_removed"] = err == nil
			c.DB.Delete(p)
			c.Audit("ui.service_"+kind+".deleted", info)
			text := headline(kind) + " deleted."
			if err != nil {
				text = headline(kind) + " deleted. The server does not respond, so its container is removed when the service starts again."
			}
			return 200, body{"toast": text}
		}
		c.Authorize("update", p)
		next := "database"
		if kind == "database" {
			next = "application"
		}
		table := "service_" + next + "s"
		if c.DB.Exists(table, "service_id=? AND name=?", r.ID(), p.Str("name")) {
			c.Fail(422, "A "+next+" with this name already exists.")
		}
		if kind == "database" && p.Bool("is_public") {
			if err := database.StopProxy(c.R.Context(), c.App, p); err != nil {
				c.Fail(422, err.Error())
			}
		}
		err := c.DB.Tx(func(d *store.DB) error {
			values := body{"is_migrated": true}
			for _, k := range strings.Fields("name human_name description exclude_from_status is_log_drain_enabled image service_id") {
				values[k] = p.Get(k)
			}
			fresh := d.Create(table, values)
			d.Delete(p)
			info["service_"+next+"_uuid"] = fresh.UUID()
			return nil
		})
		if err != nil {
			panic(err)
		}
		c.Audit("ui.service_"+kind+".converted_to_"+next, info)
		return 200, body{}
	}
	c.Fail(404, "Container not found.")
	return 404, nil
}

type ServiceDomain struct{ URL, Icon string }

var embeddedIP = regexp.MustCompile(`(?:^|\.)(\d{1,3}(?:[.-]\d{1,3}){3}|[0-9a-f]*-[0-9a-f-]*)\.(?:sslip|nip)\.io$`)

func favicon(raw string, state body) string {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil {
		return ""
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if state["status"] == "ok" && text(state["expected_ip"]) != "" {
		ip, _ := netip.ParseAddr(text(state["expected_ip"]))
		if !dns.PublicAddress(ip) {
			return ""
		}
	}
	if m := embeddedIP.FindStringSubmatch(host); m != nil {
		host = strings.ReplaceAll(m[1], "-", ".")
		if _, err := netip.ParseAddr(host); err != nil {
			host = strings.ReplaceAll(m[1], "-", ":")
		}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !dns.PublicAddress(ip) {
			return ""
		}
	} else {
		if !strings.Contains(host, ".") || strings.Contains(host, "*") {
			return ""
		}
		for _, suffix := range []string{".localhost", ".local", ".lan", ".internal", ".home.arpa", ".test"} {
			if strings.HasSuffix(host, suffix) {
				return ""
			}
		}
	}
	return u.Scheme + "://" + u.Host + "/favicon.ico"
}
