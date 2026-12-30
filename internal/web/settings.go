package web

import (
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // the container has no time zones

	"jangada/internal/api"
	"jangada/internal/app"
	"jangada/internal/store"
	"jangada/internal/valid"
)

func (s *Server) settingsPages() {
	s.page("/settings", s.settingsPage)
	s.page("/settings/advanced", s.advancedPage)
	s.api.UI("PATCH /settings", api.Ready, s.saveSettings)
	s.api.UI("PATCH /settings/advanced", api.Ready, s.saveAdvanced)
}

func needInstanceAdmin(c *api.Ctx) {
	if !c.Actor.InstanceAdmin() {
		c.Fail(403, "Only admins of the root team can change the settings of the instance.")
	}
}

func (s *Server) settingsTabs(c *api.Ctx, p *Page) *Page {
	needInstanceAdmin(c)
	for _, t := range [][2]string{{"General", "/settings"}, {"Advanced", "/settings/advanced"}, {"OAuth", "/settings/oauth"}, {"Backup", "/settings/backup"}} {
		p.Tabs = append(p.Tabs, Link{t[0], t[1], c.R.URL.Path == t[1]})
	}
	p.Title = "Settings"
	return p
}

func (s *Server) settingsPage(c *api.Ctx) *Page {
	r := s.Settings()
	return s.settingsTabs(c, &Page{Body: []any{Form{Action: "PATCH /ui/settings", Submit: "Save changes", Done: "Instance settings updated successfully!", Fields: []any{
		Field{Name: "fqdn", Label: "URL", Value: r.Str("fqdn"), Placeholder: "https://jangada.example.com", Help: "Where people open this interface. The proxy of this server gets a certificate for an https address."},
		Field{Name: "is_dashboard_force_https_enabled", Label: "Redirect HTTP to HTTPS", Type: "check", Value: r.Bool("is_dashboard_force_https_enabled")},
		Field{Name: "instance_name", Label: "Name", Value: r.Str("instance_name"), Placeholder: "Jangada"},
		Field{Name: "instance_timezone", Label: "Time zone", Value: r.Str("instance_timezone"), Required: true, Placeholder: "UTC", Help: "Schedules run in this zone, such as America/Sao_Paulo."},
		Field{Name: "public_ipv4", Label: "Public IPv4", Value: r.Str("public_ipv4")},
		Field{Name: "public_ipv6", Label: "Public IPv6", Value: r.Str("public_ipv6")},
		Fold{Label: "Ports for public databases", Fields: []any{
			Field{Name: "public_port_min", Label: "First port", Type: "number", Value: r.Str("public_port_min")},
			Field{Name: "public_port_max", Label: "Last port", Type: "number", Value: r.Str("public_port_max")}}},
	}}}})
}

func (s *Server) saveInstance(c *api.Ctx, section string, changes body) {
	row := s.DB.Find("instance_settings", 0)
	row.Fill(changes)
	changed := []any{}
	for k := range changes {
		if row.Dirty(k) {
			changed = append(changed, k)
		}
	}
	if len(changed) == 0 {
		return
	}
	slices.SortFunc(changed, func(a, b any) int { return strings.Compare(a.(string), b.(string)) })
	s.UpdateSettings(changes)
	c.Audit("ui.instance.settings.updated", body{"team_id": nil, "resource": "instance", "section": section, "changed_fields": changed})
}

func (s *Server) saveSettings(c *api.Ctx) (int, any) {
	needInstanceAdmin(c)
	port := []any{"required", "integer", "min:1025", "max:65535"}
	all := valid.Rules{"fqdn": {"nullable", "string", "max:255", "url"}, "is_dashboard_force_https_enabled": {"boolean"}, "public_port_min": port, "public_port_max": port,
		"instance_name": {"nullable", "string", "max:255"}, "public_ipv4": {"nullable", "ipv4"}, "public_ipv6": {"nullable", "ipv6"}, "instance_timezone": {"required", "string", valid.Func(timezone)}}
	changes := checkSent(c, all)
	first, last := s.Settings().Int("public_port_min"), s.Settings().Int("public_port_max")
	if c.Has("public_port_min") {
		first = store.ToInt(c.In["public_port_min"])
	}
	if c.Has("public_port_max") {
		last = store.ToInt(c.In["public_port_max"])
	}
	if first > last {
		panic(app.Invalid("public_port_min", "The minimum port must be lower than the maximum port."))
	}
	s.saveInstance(c, "general", changes)
	return 200, body{}
}

func timezone(v any) []string {
	if _, err := time.LoadLocation(store.String(v)); err != nil || v == "Local" {
		return []string{"Invalid timezone."}
	}
	return nil
}

func choice(name, label string, value bool, on, off, help string) Field {
	return Field{Name: name, Label: label, Type: "select", Value: strconv.FormatBool(value), Options: []Option{{Value: "true", Label: on}, {Value: "false", Label: off}}, Help: help}
}

func (s *Server) advancedPage(c *api.Ctx) *Page {
	needInstanceAdmin(c)
	r := s.Settings()
	flag := func(column, label, help string) Field {
		return choice(column, label, r.Bool(column), "Enabled", "Disabled", help)
	}
	auto := func(title string, fields ...any) Section {
		return Section{Title: title, Body: []any{Form{Action: "PATCH /ui/settings/advanced", Auto: true, Done: "Settings updated!", Fields: fields}}}
	}
	text := func(title string, fields ...any) Section {
		return Section{Title: title, Body: []any{Form{Action: "PATCH /ui/settings/advanced", Submit: "Save changes", Done: "Settings updated!", Fields: fields}}}
	}
	var hosts []string
	for _, h := range r.List("webhook_allowed_internal_hosts") {
		hosts = append(hosts, store.String(h))
	}
	storages := []Option{{Value: "local", Label: "Local storage"}}
	for _, x := range s.DB.All("s3_storages", "team_id = 0 AND is_usable = 1 ORDER BY name") {
		storages = append(storages, Option{Value: "s3:" + x.Str("id"), Label: x.Str("name") + " (S3)"})
	}
	avatars := "local"
	if r.Str("avatar_storage_type") == "s3" {
		avatars = "s3:" + r.Str("avatar_s3_storage_id")
	}
	return s.settingsTabs(c, &Page{Body: []any{
		auto("Accounts",
			choice("is_registration_enabled", "Registration", r.Bool("is_registration_enabled"), "Anyone can register", "Registration disabled", ""),
			flag("disable_registration_when_oauth_enabled", "Only register through a sign-in provider", "No password registration while a provider is enabled."),
			flag("is_passkey_enabled", "Passkeys", ""),
			choice("disable_two_step_confirmation", "Destructive action confirmation", r.Bool("disable_two_step_confirmation"), "One step", "Name and password", "What people must enter before something is deleted.")),
		auto("API", flag("is_api_enabled", "API access", ""), flag("is_mcp_server_enabled", "MCP server", "")),
		text("Allowed addresses", Field{Name: "allowed_ips", Label: "Addresses that can use the API", Value: r.Str("allowed_ips"), Placeholder: "192.168.1.0/24,10.0.0.5", Help: "IP addresses or ranges, separated by commas. Empty means every address."}),
		auto("DNS", flag("is_dns_validation_enabled", "Check the DNS of new domains", "")),
		text("DNS servers", Field{Name: "custom_dns_servers", Label: "DNS servers for the check", Value: r.Str("custom_dns_servers"), Placeholder: "1.1.1.1,8.8.8.8"}),
		auto("Webhooks and notifications", flag("webhook_allow_localhost", "Webhooks to this machine", "Notifications can call localhost. Every team can then reach services that only listen there.")),
		text("Internal hosts", Field{Name: "webhook_allowed_internal_hosts", Label: "Internal hosts that notifications can call", Value: strings.Join(hosts, ","), Placeholder: "10.0.0.0/8,alerts.internal"}),
		auto("Files", Field{Name: "avatar_storage", Label: "Pictures", Type: "select", Value: avatars, Options: storages}),
		text("Image CDN", Field{Name: "image_cdn_url", Label: "URL of the CDN for pictures", Value: r.Str("image_cdn_url")}),
	}})
}

var hostname = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

func isRange(entry string) bool {
	if p, err := netip.ParsePrefix(entry); err == nil {
		return p.IsValid()
	}
	_, err := netip.ParseAddr(entry)
	return err == nil
}

// entries splits a list, removes doubles, and returns the entries that are not valid.
func entries(text string, ok func(string) bool) (good, bad []string) {
	for _, e := range regexp.MustCompile(`[,\r\n]+`).Split(text, -1) {
		if e = strings.ToLower(strings.TrimSpace(e)); e == "" {
			continue
		}
		if !ok(e) {
			bad = append(bad, e)
		} else if !slices.Contains(good, e) {
			good = append(good, e)
		}
	}
	return good, bad
}

// withoutCovered removes ranges that are inside another one.
func withoutCovered(list []string) []string {
	prefix := func(s string) netip.Prefix {
		if s == "0.0.0.0" {
			s = "0.0.0.0/0"
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			return p.Masked()
		}
		a, _ := netip.ParseAddr(s)
		return netip.PrefixFrom(a, a.BitLen())
	}
	var out []string
	for i, e := range list {
		covered := slices.ContainsFunc(list, func(o string) bool {
			a, b := prefix(e), prefix(o)
			j := slices.Index(list, o)
			return i != j && b.Overlaps(a) && (b.Bits() < a.Bits() || b.Bits() == a.Bits() && j < i)
		})
		if !covered {
			out = append(out, e)
		}
	}
	return out
}

func (s *Server) saveAdvanced(c *api.Ctx) (int, any) {
	needInstanceAdmin(c)
	rules := valid.Rules{"custom_dns_servers": {"nullable", "string"}, "allowed_ips": {"nullable", "string"}, "webhook_allowed_internal_hosts": {"nullable", "string"}, "image_cdn_url": {"nullable", "url", "max:255"}, "avatar_storage": {"string"}}
	for _, k := range []string{"is_registration_enabled", "disable_registration_when_oauth_enabled", "do_not_track", "is_dns_validation_enabled", "is_api_enabled", "disable_two_step_confirmation", "is_passkey_enabled", "is_mcp_server_enabled", "webhook_allow_localhost"} {
		if v := c.Str(k); v == "true" || v == "false" { // from a list
			c.In[k] = v == "true"
		}
		rules[k] = []any{"boolean"}
	}
	changes := checkSent(c, rules)
	refuse := func(field, text string, bad []string) {
		if len(bad) > 0 {
			panic(app.Invalid(field, text+strings.Join(bad, ", ")))
		}
	}
	for field, v := range changes {
		text := store.String(v)
		switch field {
		case "allowed_ips":
			good, bad := entries(text, isRange)
			refuse(field, "The following entries are not valid IP addresses or CIDR notations: ", bad)
			changes[field] = strings.Join(withoutCovered(good), ",")
		case "custom_dns_servers":
			good, bad := entries(text, func(e string) bool { _, err := netip.ParseAddr(e); return err == nil })
			refuse(field, "The following entries are not valid DNS server IP addresses: ", bad)
			changes[field] = strings.Join(good, ",")
		case "webhook_allowed_internal_hosts":
			good, bad := entries(text, func(e string) bool { return isRange(e) || hostname.MatchString(strings.TrimSuffix(e, ".")) })
			refuse(field, "Invalid webhook internal allowlist entries: ", bad)
			list := []any{}
			for _, g := range good {
				list = append(list, strings.TrimSuffix(g, "."))
			}
			changes[field] = list
		case "image_cdn_url":
			if text != "" {
				changes[field] = strings.TrimRight(text, "/")
			}
		case "avatar_storage":
			delete(changes, field)
			changes["avatar_storage_type"], changes["avatar_s3_storage_id"] = "local", nil
			if id, ok := strings.CutPrefix(text, "s3:"); ok {
				if !s.DB.Exists("s3_storages", "id = ? AND team_id = 0 AND is_usable = 1", id) {
					c.Fail(400, "The selected avatar storage is not available.")
				}
				changes["avatar_storage_type"], changes["avatar_s3_storage_id"] = "s3", store.ToInt(id)
			}
		}
	}
	s.saveInstance(c, "advanced", changes)
	return 200, body{}
}

// checkSent validates the fields that the form sent, and returns them. Other fields are errors.
func checkSent(c *api.Ctx, all valid.Rules) body {
	rules, fields := valid.Rules{}, []string{}
	for k, r := range all {
		fields = append(fields, k)
		if c.Has(k) {
			rules[k] = r
		}
	}
	c.Check(fields, rules)
	return c.Only(fields...)
}
