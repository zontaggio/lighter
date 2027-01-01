package web

import (
	"cmp"
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/schedule"
	"github.com/zontaggio/lighter/internal/server"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

func (s *Server) serverTabs() {
	s.api.UI("POST /fleet/metrics", api.Ready, enableFleetMetrics)

	s.tab("server", "Security", "Host vulnerabilities", "security/host-vulnerabilities", serverAdmin, hostFindings)
	s.api.UI("PATCH /server/{uuid}/cloud-token", api.Ready, s.assignCloudToken)
	s.api.UI("PATCH /server/{uuid}/traffic", api.Ready, s.changeTraffic)
	for _, name := range []string{"proxy", "sentinel"} {
		label := headline(name) + " logs"
		s.tab("server", headline(name), label, name+"/logs", serverAdmin, func(x *place) []any {
			if !app.Functional(x.DB, x.Row) {
				return []any{Alert{Kind: "warn", Text: "Validate the server first."}}
			}
			if name == "sentinel" && !server.SentinelEnabled(x.Row, app.SettingsOf(x.DB, x.Row)) {
				return []any{Text("Sentinel is unavailable on this server.")}
			}
			return []any{logOf(label, "/logs?server="+x.Row.UUID()+"&container=coolify-"+name)}
		})
	}
	s.tab("server", "Security", "Security", "security", serverAdmin, func(x *place) []any {
		st := app.SettingsOf(x.DB, x.Row)
		return []any{Facts{{"Reachable", st.Bool("is_reachable")}, {"Usable", st.Bool("is_usable")}, {"Terminal access", st.Bool("is_terminal_enabled")}, {"Automatic security updates", st.Bool("is_auto_security_updates_enabled")}}, hostButton(x, "Check connection", "server_connection_check"), Link{Label: "SSH host key", URL: x.URL + "/security/host-key"}, Link{Label: "Terminal access", URL: x.URL + "/terminal-access"}}
	})
	s.api.UI("POST /server/{uuid}/host-key", api.Ready, s.changeHostKey)
	s.tab("server", "Security", "SSH host key", "security/host-key", serverAdmin, func(x *place) []any {
		st := app.SettingsOf(x.DB, x.Row)
		out := []any{Facts{{"Trusted since", st.Str("ssh_host_key_trusted_at")}, {"Source", st.Str("ssh_host_key_source")}, {"Pending key", st.Str("ssh_host_key_pending")}}, Form{Action: "POST " + x.API + "/host-key/reset", Fields: []any{Field{Name: "ssh_host_key", Label: "Trusted host key", Type: "code", Value: st.Str("ssh_host_key")}}, Submit: "Update host key"}}
		if server.Transferred(x.Row) {
			return out[:1]
		}
		action := "POST /ui" + x.URL + "/host-key"
		if pending := st.Str("ssh_host_key_pending"); pending != "" {
			out = append(out, Button{Label: "Trust pending key", Action: action, Body: body{"pending": fmt.Sprintf("%x", sha256.Sum256([]byte(pending)))}, Confirm: &Confirm{Title: "Trust the pending SSH host key?", Password: true}})
		}
		disabled := st.Bool("is_ssh_host_key_check_disabled")
		label := "Disable host key checking"
		if disabled {
			label = "Enable host key checking"
		} else {
			mode := "warn"
			if st.Bool("is_ssh_host_key_check_enforced") {
				mode = "enforce"
			}
			out = append(out, Form{Action: action, Fields: []any{Field{Name: "mode", Label: "Host key checking", Type: "select", Value: mode, Options: []Option{{Value: "warn", Label: "Warn"}, {Value: "enforce", Label: "Enforce"}}}}, Submit: "Save mode"})
		}
		return append(out, Button{Label: label, Action: action, Body: body{"disabled": !disabled}, Confirm: &Confirm{Title: label + "?", Password: true}})
	})
	s.tab("server", "Proxy", "Proxy", "proxy", serverAdmin, s.proxyPage)
	s.tab("server", config, "Private key", "private-key", serverAdmin, s.serverKey)
	s.tab("server", "", "Resources", "resources", nil, s.serverResources)
	s.tab("server", config, "Docker images", "images", serverAdmin, hostImages)
	s.api.UI("DELETE /server/{uuid}/images", api.Ready, s.deleteHostImage)
	s.tab("server", "Sentinel", "Metrics", "metrics", nil, s.metrics)
	for _, page := range []struct{ title, path, fields string }{
		{"Docker cleanup", "docker-cleanup", "docker_cleanup_frequency #docker_cleanup_threshold ?force_docker_cleanup ?delete_unused_volumes ?delete_unused_networks ?disable_application_image_retention"},
		{"Images", "image-scanning", "?is_image_scan_enabled #image_scan_memory_mb #image_scan_cpus #image_scan_syft_timeout #image_scan_grype_timeout"},
		{"Sentinel", "sentinel", "?is_metrics_enabled ?is_sentinel_debug_enabled !sentinel_token sentinel_custom_url #sentinel_metrics_refresh_rate_seconds #sentinel_metrics_history_days #sentinel_push_interval_seconds #traffic_topn #traffic_sample_threshold #traffic_retention_1h_days #traffic_retention_1d_days traffic_ip_mode ?is_geoip_enabled #geoip_refresh_days !geoip_maxmind_license_key"},
		{"Log drains", "log-drains", "?is_logdrain_newrelic_enabled !logdrain_newrelic_license_key logdrain_newrelic_base_uri ?is_logdrain_axiom_enabled logdrain_axiom_dataset_name !logdrain_axiom_api_key logdrain_axiom_domain ?is_logdrain_cloudwatch_enabled logdrain_cloudwatch_region logdrain_cloudwatch_group logdrain_cloudwatch_stream_prefix ?is_logdrain_custom_enabled :logdrain_custom_config :logdrain_custom_config_parser"},
		{"Cloudflare tunnel", "cloudflare-tunnel", "?is_cloudflare_tunnel"},
	} {
		group := config
		if page.title == "Sentinel" {
			group = page.title
		}
		s.tab("server", group, page.title, page.path, serverAdmin, func(x *place) []any {
			st := app.SettingsOf(x.DB, x.Row)
			path := x.API + "/" + page.path
			out := []any{Form{Action: "PATCH " + path, Fields: hostFields(st, page.fields), Submit: "Save"}}
			switch page.path {
			case "cloudflare-tunnel":
				if x.Row.ID() != 0 {
					out = tunnelControls(x)
					if !st.Bool("is_cloudflare_tunnel") && st.Blank("cloudflare_tunnel_id") {
						out = append(out, Form{Action: "PATCH " + path, Fields: hostFields(st, page.fields)})
					}
				}
			case "docker-cleanup":
				table := Table{Head: []string{"Started", "Finished", "Status", "Message", "Output"}, Empty: "No cleanup runs."}
				for _, r := range s.DB.All("docker_cleanup_executions", "server_id=? ORDER BY created_at DESC LIMIT 100", x.Row.ID()) {
					var output any
					if text := cleanupOutput(r); text != "" {
						output = Fold{Label: "Output", Fields: []any{Log{Label: "Cleanup output", Text: text, Tools: true}}}
					}
					table.Rows = append(table.Rows, Row{Cells: []any{moment(r.Time("created_at")), moment(r.Time("finished_at")), statusBadge(r.Str("status")), r.Str("message"), output}})
				}
				out = append(out, Button{Label: "Run cleanup", Action: "POST " + path + "/run", Confirm: &Confirm{Title: "Remove unused Docker data?", Checks: []Field{{Name: "delete_unused_volumes", Label: "Delete unused volumes"}, {Name: "delete_unused_networks", Label: "Delete unused networks"}}}}, table)
			case "image-scanning":
				out = append(out, scannerCard(x)...)
			case "sentinel":
				if !server.SentinelEnabled(x.Row, st) {
					return []any{Text("Sentinel is unavailable on this server.")}
				}
				if problem := server.SentinelProblem(x.App, x.Row); problem != "" {
					out = append(out, Alert{Kind: "warn", Text: store.String(problem)})
				}
				out = append(out, hostButton(x, "Start Sentinel", "start_sentinel"), hostButton(x, "Stop Sentinel", "stop_sentinel"), hostButton(x, "Restore defaults", "restore_sentinel"))
				interval := st.Int("sentinel_push_interval_seconds")
				waiting := !x.Row.Null("sentinel_waiting_since")
				switch {
				case waiting && time.Since(x.Row.Time("sentinel_waiting_since")) < time.Duration(max(30, interval+30))*time.Second:
					out = append(out, Text("Waiting for the first Sentinel report."))
				case waiting || time.Since(x.Row.Time("sentinel_updated_at")) > time.Duration(max(120, interval*3))*time.Second:
					out = append(out, Alert{Kind: "warn", Text: "Sentinel has not reported within the expected interval."}, Button{Label: "Open Sentinel logs", URL: x.URL + "/sentinel/logs"})
					if x.Row.ID() == 0 {
						out = append(out, Text("Sync Sentinel to recreate it on the Docker network of this instance."))
					} else if endpoint := st.Str("sentinel_custom_url"); endpoint != "" {
						out = append(out, Text("The remote server needs outbound access to this Lighter URL."), Text("curl -fsS "+remote.Quote(strings.TrimRight(endpoint, "/")+"/api/health")), Text("Check DNS, TLS certificates, outbound firewall rules, and proxy settings."))
					}
				default:
					out = append(out, Text("Sentinel is in sync."))
				}
				if x.Row.ID() != 0 && strings.HasPrefix(st.Str("sentinel_custom_url"), "http://") {
					out = append(out, Alert{Kind: "warn", Text: "Sentinel reports over plain HTTP."})
				}
			}
			return out
		})
	}
	s.tab("server", config, "Swarm", "swarm", serverAdmin, func(x *place) []any {
		if !usesSwarm(x.Ctx) {
			return []any{Text("Docker Swarm is deprecated and cannot be enabled for new teams.")}
		}
		return []any{hostSettings(x, "?is_swarm_manager ?is_swarm_worker")}
	})
	s.tab("server", config, "Advanced", "advanced", serverAdmin, s.hostAdvanced)
	s.tab("server", "Security", "Terminal access", "terminal-access", serverAdmin, func(x *place) []any { return []any{hostSettings(x, "?is_terminal_enabled")} })
	s.tab("server", "Security", "Security patches", "patches", serverAdmin, s.hostPatches)
	s.tab("server", config, "Transfer", "transfer", serverAdmin, s.hostTransfer)
	s.tab("server", config, "Registries", "registries", serverAdmin, s.hostRegistries)
	s.tab("server", config, "Cloud provider", "cloud", func(x *place) bool {
		return serverAdmin(x) && (server.CloudProvider(x.Row) != "" || x.Row.ID() != 0 && x.DB.Exists("cloud_provider_tokens", "team_id=?", x.Team))
	}, s.hostCloud)
	s.tab("server", config, "Sysbox", "sysbox", serverAdmin, func(x *place) []any {
		return []any{Text("Install the Sysbox runtime for isolated containers."), hostButton(x, "Install Sysbox", "install_sysbox")}
	})
	s.tab("server", config, "Delete", "delete", func(x *place) bool { return x.Row.ID() != 0 && x.can("delete") }, func(x *place) []any {
		confirm := &Confirm{Title: "Delete server?", Password: true, Label: "Server name", Value: x.Row.Str("name")}
		action := "DELETE " + x.API
		if !server.Transferred(x.Row) {
			for _, table := range access.ResourceTables {
				if len(server.Resources(x.DB, x.Row, table)) > 0 {
					action += "?force=true"
					confirm.Text = "All resources on this server will be deleted from Lighter."
					confirm.Checks = []Field{{Name: "remove_resources_from_server", Label: "Also remove the resources from the server.", Value: true}}
					break
				}
			}
		}
		return []any{Button{Kind: "danger", Label: "Delete server", Action: action, Then: "/servers", Confirm: confirm}}
	})
	s.api.UI("POST /server/{uuid}/finish", api.Ready, s.finishTransfer)
	s.api.UI("POST /server/{uuid}/private-key", api.Ready, s.changeKey)
	s.api.UI("POST /server/{uuid}/transfer-back", api.Ready, s.transferBack)
	s.api.UI("POST /server/{uuid}/jobs/{kind}", api.Ready, s.hostJob)
	s.api.UI("PATCH /server/{uuid}/settings", api.Ready, s.changeHostSettings)
}
func hostFields(r *store.Row, fields string) []any {
	var out []any
	for _, field := range strings.Fields(fields) {
		name := strings.TrimLeft(field, "?#:!")
		f := Field{Name: name, Type: map[byte]string{'?': "check", '#': "number", ':': "code", '!': "password"}[field[0]], Value: r.Get(name)}
		if f.Type == "password" {
			f.Value = nil
			if !r.Blank(name) {
				f.Placeholder = "Already set"
			}
		}
		out = append(out, f)
	}
	return out
}
func hostSettings(x *place, fields string) Form {
	return Form{Action: "PATCH /ui" + x.URL + "/settings", Fields: hostFields(app.SettingsOf(x.DB, x.Row), fields), Submit: "Save"}
}
func hostButton(x *place, label, kind string) Button {
	return Button{Label: label, Action: "POST /ui" + x.URL + "/jobs/" + kind, Confirm: &Confirm{Title: label + "?"}}
}
func (s *Server) hostJob(c *api.Ctx) (int, any) {
	h := s.placeOf(c, "server").Row
	c.Authorize("update", h)
	if server.Transferred(h) {
		c.Fail(422, "This server has been transferred.")
	}
	kind := c.Param("kind")
	args := map[string]any{"server": h.ID(), "manual": true}
	st := app.SettingsOf(c.DB, h)
	switch kind {
	case "start_proxy", "stop_proxy":
		args["force"] = kind == "start_proxy"
		args["team"] = h.Int("team_id")
		c.Authorize("manageProxy", h)
	case "server_connection_check", "start_sentinel", "server_cloud_provider_status_check", "install_sysbox", "get_containers_status":
	case "power_on":
		if err := server.PowerOn(c.R.Context(), c.App, h); err != nil {
			c.Fail(422, err.Error())
		}
		return 200, map[string]string{"toast": "The server is starting."}
	case "restore_sentinel":
		endpoint := server.SentinelEndpoint(c.App)
		if h.ID() == 0 {
			endpoint = "http://coolify:8080"
		}
		c.DB.Update(st, body{"sentinel_custom_url": endpoint, "sentinel_metrics_refresh_rate_seconds": 10, "sentinel_metrics_history_days": 7, "sentinel_push_interval_seconds": 60, "is_sentinel_debug_enabled": false, "is_sentinel_enabled": true})
		kind = "start_sentinel"
	case "stop_sentinel":
		s.DB.Update(st, map[string]any{"is_sentinel_enabled": false})
	case "reboot_server":
		if h.ID() == 0 {
			c.Fail(422, "Cannot reboot the local server.")
		}
		if !app.Functional(c.DB, h) {
			c.Fail(422, "Server is not reachable or not ready.")
		}
		c.Audit("ui.server.reboot_requested", body{"team_id": h.Int("team_id"), "server_uuid": h.UUID(), "server_name": h.Str("name"), "result": "started"})
	case "rotate_private_key":
		old := c.DB.One("private_keys", "team_id=? AND id=?", c.Team, h.Int("private_key_id"))
		next := c.DB.One("private_keys", "team_id=? AND uuid=?", c.Team, c.Str("private_key_uuid"))
		if old == nil || next == nil || old.ID() == next.ID() {
			c.Fail(422, "Choose a different private key.")
		}
		c.Authorize("update", old)
		c.Authorize("view", next)
		server.BeginRotation(c.DB, h, old, "Queued")
		args["old_private_key_id"] = old.ID()
		args["new_private_key_id"] = next.ID()
	case "update_packages":
		u := server.PackageUpdate{All: c.Bool("all", false), Unused: c.Bool("unused", false)}
		check := st.Map("patch_check_result")
		var wanted []string
		selected, _ := c.In["packages"].([]any)
		for _, name := range selected {
			wanted = append(wanted, store.String(name))
		}
		if name := c.Str("vulnerable"); name != "" {
			for _, fix := range server.FixingUpdates(name, check) {
				wanted = append(wanted, store.String(fix["package"]))
			}
		}
		updates, _ := check["updates"].([]any)
		for _, raw := range updates { // only what the last check found
			if m, _ := raw.(map[string]any); slices.Contains(wanted, store.String(m["package"])) {
				u.Packages = append(u.Packages, store.String(m["package"]))
			}
		}
		if (len(wanted) > 0 || c.Str("vulnerable") != "") && len(u.Packages) == 0 {
			c.Fail(422, "This package has no update in the last check.")
		}
		if err := server.QueuePackageUpdate(c.App, c.DB, h, u); err != nil {
			c.Fail(422, err.Error())
		}
		return 200, map[string]string{"toast": "The update runs. Its output is on the page of the security patches."}
	case "server_patch_check":
		server.QueuePatchCheck(c.App, h)
		return 200, map[string]string{"toast": "Queued."}
	default:
		c.Fail(404, "Unknown action.")
	}
	c.Jobs.Push(kind, args)
	if kind == "start_proxy" {
		c.Audit("ui.proxy.started", body{"team_id": c.Team, "server_uuid": h.UUID()})
	}
	return 200, map[string]string{"toast": "Queued."}
}
func usesSwarm(c *api.Ctx) bool {
	return c.DB.Exists("servers", "team_id=? AND (id IN (SELECT server_id FROM server_settings WHERE is_swarm_manager OR is_swarm_worker) OR id IN (SELECT server_id FROM swarm_dockers))", c.Team)
}
func (s *Server) changeHostSettings(c *api.Ctx) (int, any) {
	h := s.placeOf(c, "server").Row
	c.Authorize("update", h)
	if server.Transferred(h) {
		c.Fail(422, "This server has been transferred.")
	}
	if (c.Has("is_swarm_manager") || c.Has("is_swarm_worker")) && !usesSwarm(c) {
		c.Fail(422, "Docker Swarm is deprecated and cannot be enabled for new teams.")
	}
	fields := strings.Fields("is_swarm_manager is_swarm_worker is_terminal_enabled force_disabled concurrent_builds deployment_queue_limit connection_timeout dynamic_timeout server_disk_usage_notification_threshold server_disk_usage_check_frequency server_disk_usage_notification_interval_hours backup_compression_cpu_percentage wildcard_domain server_timezone is_auto_security_updates_enabled auto_security_updates_time patch_check_frequency")
	rules := valid.Rules{}
	for _, name := range fields {
		rules[name] = []any{"integer", "min:1", "max:86400"}
	}
	for _, name := range []string{"is_swarm_manager", "is_swarm_worker", "is_terminal_enabled", "force_disabled", "is_auto_security_updates_enabled"} {
		rules[name] = []any{"boolean"}
	}
	rules["server_disk_usage_notification_threshold"] = []any{"integer", "between:1,100"}
	rules["backup_compression_cpu_percentage"] = []any{"integer", "in:25,50,75,100"}
	rules["server_disk_usage_notification_interval_hours"] = []any{"integer", "between:1,720"}
	rules["server_disk_usage_check_frequency"] = []any{"string", "max:128"}
	rules["patch_check_frequency"] = []any{"nullable", "string", "max:128"}
	rules["server_timezone"] = []any{"string", "max:128", regexp.MustCompile("^[A-Za-z0-9_+/-]+$")}
	rules["wildcard_domain"] = []any{"nullable", "string", "url"}
	rules["auto_security_updates_time"] = []any{"string", regexp.MustCompile("^([01][0-9]|2[0-3]):[0-5][0-9]$")}
	c.Check(fields, rules)
	if c.Has("server_disk_usage_check_frequency") {
		if _, err := schedule.Parse(c.Str("server_disk_usage_check_frequency")); err != nil {
			panic(app.Invalid("server_disk_usage_check_frequency", "Invalid disk usage check frequency."))
		}
	}
	if c.Has("server_timezone") {
		if _, err := time.LoadLocation(c.Str("server_timezone")); err != nil {
			panic(app.Invalid("server_timezone", "Invalid timezone."))
		}
	}
	if c.Filled("patch_check_frequency") && !hourly(c.Str("patch_check_frequency")) {
		panic(app.Invalid("patch_check_frequency", "Invalid check frequency. Use a cron expression or a preset (daily, weekly, monthly) that runs at most once per hour."))
	}
	st := app.SettingsOf(c.DB, h)
	st.Fill(c.Only(fields...))
	if on := st.Bool("is_auto_security_updates_enabled"); st.Dirty("is_auto_security_updates_enabled") || on && st.Dirty("auto_security_updates_time") {
		manager := store.String(st.Map("patch_check_result")["package_manager"])
		if !server.AutomaticUpdates(manager) {
			c.Fail(422, "Automatic security updates are supported only on Debian, Ubuntu, and RHEL-family servers. Run \"Check for updates\" first, so Lighter knows the package manager.")
		}
		err := server.ConfigureAutomaticSecurityUpdates(c.R.Context(), c.App, h, manager, on, st.Str("auto_security_updates_time"))
		details, level := body{"team_id": c.Team, "server_uuid": h.UUID(), "server_name": h.Str("name"), "enabled": on, "time": st.Str("auto_security_updates_time"), "package_manager": manager, "result": "success"}, "info"
		if err != nil {
			details["result"], level = "failed", "error"
		}
		c.Audit("ui.server.auto_security_updates_updated", details, level)
		if err != nil {
			c.Fail(422, err.Error())
		}
	}
	var changed []string
	for _, field := range fields {
		if st.Dirty(field) {
			changed = append(changed, field)
		}
	}
	terminal := st.Dirty("is_terminal_enabled")
	if terminal {
		c.NeedPassword()
	}
	c.DB.Save(st)
	if len(changed) > 0 {
		c.Audit("ui.server.settings_updated", body{"team_id": c.Team, "server_uuid": h.UUID(), "changed_fields": changed})
	}
	if terminal {
		state := "disabled"
		if st.Bool("is_terminal_enabled") {
			state = "enabled"
		}
		c.Audit("ui.server.terminal_access."+state, body{"team_id": c.Team, "server_uuid": h.UUID()})
	}
	return 200, map[string]string{"toast": "Saved."}
}
func (s *Server) hostAdvanced(x *place) []any {
	st := app.SettingsOf(x.DB, x.Row)
	role := Menu{Label: "Server role"}
	for _, value := range []string{"deployment", "build", "both"} {
		if value != st.Str("server_role") {
			role.Items = append(role.Items, Button{Label: headline(value), Action: "PATCH " + x.API, Body: body{"server_role": value}, Confirm: &Confirm{Title: "Change server role to " + value + "?"}})
		}
	}
	return []any{Facts{{"Current role", st.Str("server_role")}}, role, hostSettings(x, "wildcard_domain server_timezone #concurrent_builds #deployment_queue_limit #connection_timeout #dynamic_timeout #server_disk_usage_notification_threshold server_disk_usage_check_frequency #server_disk_usage_notification_interval_hours #backup_compression_cpu_percentage ?force_disabled"), Button{Label: "Reset SSH host key", Action: "POST " + x.API + "/host-key/reset", Confirm: &Confirm{Title: "Forget the trusted SSH host key?", Password: true}}}
}
func (s *Server) serverKey(x *place) []any {
	k := x.DB.Find("private_keys", x.Row.Get("private_key_id"))
	if k == nil {
		return []any{Alert{Kind: "warn", Text: "No private key assigned."}}
	}
	facts := Facts{{"Fingerprint", k.Str("fingerprint")}}
	if status := server.Rotation(x.DB, x.Row, nil); status != "" {
		facts = append(facts, Fact{"Rotation", status})
	}
	return []any{facts, Form{Note: "The server must accept the key already. It is tested before it is saved.", Action: "POST /ui" + x.URL + "/private-key", Fields: keyPicker(x.Ctx, k.UUID()), Submit: "Save"}, Form{Title: "Rotate private key", Note: "Install the replacement on all eligible servers using this key. Each server must accept the new key before the old one is removed.", Action: "POST /ui" + x.URL + "/jobs/rotate_private_key", Fields: keyPicker(x.Ctx, "")[:1], Submit: "Rotate key"}}
}

// changeKey keeps the old key when the server does not accept the new one.
func (s *Server) changeKey(c *api.Ctx) (int, any) {
	h := s.placeOf(c, "server").Row
	c.Authorize("update", h)
	if server.Transferred(h) {
		c.Fail(422, "This server has been transferred.")
	}
	next := c.DB.One("private_keys", "team_id=? AND uuid=?", h.Int("team_id"), c.Str("private_key_uuid"))
	if next == nil {
		c.Fail(422, "Private key not found.")
	}
	c.Authorize("view", next)
	old := h.Get("private_key_id")
	c.DB.Update(h, body{"private_key_id": next.ID()})
	if _, err := remote.RunRaw(c.R.Context(), c.App.Remote, h, "uptime"); err != nil {
		c.DB.Update(h, body{"private_key_id": old})
		c.Fail(422, "The server does not accept this key, so the old key stays. "+err.Error())
	}
	c.Audit("ui.server.private_key_changed", body{"team_id": h.Int("team_id"), "server_uuid": h.UUID(), "private_key_uuid": next.UUID()})
	return 200, body{"message": "Private key updated."}
}
func (s *Server) managedResources(x *place, d *store.Row) Table {
	managed := Table{Head: []string{"Resource", "Type", "Status", "Project", "Environment"}, Empty: "No managed resources."}
	for _, t := range access.ResourceTables {
		for _, r := range server.Resources(x.DB, x.Row, t) {
			if d != nil && (r.Int("destination_id") != d.ID() || r.Str("destination_type") != app.Class(d.T.Name)) {
				continue
			}
			if !x.Actor.Allow("view", r) {
				continue
			}
			e := x.DB.Find("environments", r.Get("environment_id"))
			if e == nil {
				continue
			}
			p := x.DB.Find("projects", e.Get("project_id"))
			if p == nil {
				continue
			}
			managed.Rows = append(managed.Rows, Row{Cells: []any{[]any{resourceLogo(r), Link{Label: r.Str("name"), URL: resourceURL(p, e, r)}}, headline(t), marked(x.Ctx, r, s.resourceBadge(r), resourceURL(p, e, r)), p.Str("name"), e.Str("name")}})
		}
	}
	return managed
}
func (s *Server) serverResources(x *place) []any {
	q := x.R.URL.Query()
	if q.Get("sort") == "" {
		q.Set("sort", "name_asc")
	}
	var out []any
	var values [][]string
	if x.can("update") {
		out = append(out, Link{Label: "Managed", URL: x.URL + "/resources"}, Link{Label: "Unmanaged", URL: x.URL + "/resources?tab=unmanaged"}, hostButton(x, "Refresh status", "get_containers_status"))
		if q.Get("tab") == "unmanaged" {
			other := Table{Head: []string{"Unmanaged container", "Image", "Status"}, Empty: "No unmanaged containers."}
			rows, err := server.Unmanaged(x.R.Context(), x.App, x.Row)
			if err != nil {
				return append(out, Alert{Kind: "warn", Text: "Could not list unmanaged containers."})
			}
			for _, r := range rows {
				other.Rows = append(other.Rows, Row{Cells: []any{r.Names, r.Image, statusBadge(r.State)}})
				values = append(values, []string{r.Names, r.Image, r.State})
			}
			return append(out, inventory(q, other, strings.Fields("name image status"), values)...)
		}
	}
	managed := s.managedResources(x, nil)
	for _, r := range managed.Rows {
		status, ok := r.Cells[2].(Badge)
		if !ok {
			status = r.Cells[2].([]any)[0].(Badge)
		}
		values = append(values, []string{r.Cells[0].([]any)[1].(Link).Label, r.Cells[1].(string), status.Label, r.Cells[3].(string), r.Cells[4].(string)})
	}
	return append(out, inventory(q, managed, strings.Fields("name type status project environment"), values)...)
}

// hourly tells whether the schedule runs at most once per hour: every check runs the package manager.
func hourly(expr string) bool {
	cron, err := schedule.Parse(expr)
	if err != nil {
		return false
	}
	last := cron.Next(store.Now())
	for range 4 {
		next := cron.Next(last)
		if !next.IsZero() && next.Sub(last) < time.Hour {
			return false
		}
		last = next
	}
	return !last.IsZero()
}

func (s *Server) hostPatches(x *place) []any {
	if !app.Functional(x.DB, x.Row) {
		return []any{Alert{Kind: "warn", Text: "Lighter cannot reach this server. Validate it first."}}
	}
	st := app.SettingsOf(x.DB, x.Row)
	data := st.Map("patch_check_result")
	manager := store.String(data["package_manager"])
	updates, _ := data["updates"].([]any)
	sortUpdates(updates)
	checking := server.PatchCheckRuns(x.DB, x.Row)
	var out []any
	if checking {
		out = append(out, HTML(`<span data-poll="5" hidden></span>`), Alert{Text: "Lighter checks the installed packages. This can take several minutes."})
	} else {
		out = append(out, Button{Label: "Check for updates", Action: "POST /ui" + x.URL + "/jobs/server_patch_check"})
	}
	if st.Str("patch_check_error") != "" {
		out = append(out, Alert{Kind: "bad", Text: "Could not check for updates. " + st.Str("patch_check_error")})
	}
	facts := Facts{{"Last checked", moment(st.Time("patch_checked_at"))}, {"Updates", len(updates)}}
	if data["security_updates"] != nil {
		facts = append(facts, Fact{"Security updates", data["security_updates"]})
	}
	reboot := data["reboot_required"] == true
	if data["reboot_required"] != nil {
		facts = append(facts, Fact{"Reboot required", map[bool]string{true: "Yes", false: "No"}[reboot]})
	}
	out = append(out, facts)
	if release := store.String(data["newer_release"]); release != "" {
		out = append(out, Alert{Text: "Amazon Linux " + release + " is available. The server stays on its installed release, so the updates here come from that release only. Read the release notes, then run dnf upgrade --releasever=" + release + " on the server."})
	}
	out = append(out, Form{Action: "PATCH /ui" + x.URL + "/settings", Fields: []any{
		Field{Name: "patch_check_frequency", Label: "Check frequency", Placeholder: "weekly", Value: st.Str("patch_check_frequency"), Help: "A cron expression, or daily, weekly, monthly. Without a value the check runs every Sunday."},
		Field{Name: "auto_security_updates_time", Label: "Time of automatic security updates", Value: st.Str("auto_security_updates_time"), Placeholder: "03:00", Help: "In the time zone of the server. The server never reboots by itself."},
	}, Submit: "Save"})
	if server.AutomaticUpdates(manager) {
		toggle := Button{Label: "Turn on automatic security updates", Action: "PATCH /ui" + x.URL + "/settings", Body: body{"is_auto_security_updates_enabled": true}, Confirm: &Confirm{Title: "Turn on automatic security updates?", Points: []string{"The server installs security updates every day without asking.", "An update of Docker or a core library can restart services and containers.", "A new kernel starts only after a reboot, which stays your choice."}, Button: "Turn on"}}
		if st.Bool("is_auto_security_updates_enabled") {
			toggle = Button{Label: "Turn off automatic security updates", Action: toggle.Action, Body: body{"is_auto_security_updates_enabled": false}, Confirm: &Confirm{Title: "Turn off automatic security updates?", Points: []string{"Lighter removes its settings from the server.", "The server uses the default of its operating system again."}, Button: "Turn off"}}
		}
		out = append(out, toggle)
	}
	if activity := server.PackageActivity(x.DB, x.Row); activity != nil {
		p := activity.Map("properties")
		status := store.String(p["status"])
		if status == "queued" || status == "in_progress" {
			out = append(out, HTML(`<span data-poll="2" hidden></span>`))
		}
		out = append(out, Section{Title: "Last package update", Body: []any{statusBadge(status), Log{Label: "Package update", Text: activity.Str("description"), Tools: true}}})
	}
	if len(updates) > 0 {
		out = append(out, s.patchTable(x, updates, manager))
	} else if manager != "" && st.Blank("patch_check_error") {
		out = append(out, Text("The server is up to date."))
	}
	if held, _ := data["held_updates"].([]any); len(held) > 0 {
		table := Table{Head: []string{"Package", "Installed", "Available", "Reason"}}
		for _, raw := range held {
			m, _ := raw.(map[string]any)
			table.Rows = append(table.Rows, Row{Cells: []any{m["package"], m["current_version"], m["new_version"], map[string]string{"phased": "Phased rollout", "held": "Held"}[store.String(m["held_reason"])]}})
		}
		out = append(out, Section{Title: "Held back updates", Note: "The package manager does not install these. Ubuntu gives a phased update to a part of all servers at a time. A held package has a hold or a version pin on the server.", Body: []any{table}})
	}
	jobs := "POST /ui" + x.URL + "/jobs/"
	if manager == "apt" || manager == "dnf" || manager == "zypper" {
		out = append(out, Button{Label: "Remove unused packages", Action: jobs + "update_packages", Body: body{"unused": true}, Confirm: &Confirm{Title: "Remove unused packages?", Points: []string{"Lighter removes packages that nothing needs any more, and old kernels."}, Button: "Remove"}})
	}
	if x.Row.ID() != 0 {
		out = append(out, Button{Label: "Reboot server", Kind: "danger", Action: jobs + "reboot_server", Confirm: &Confirm{Title: "Reboot the server?", Points: []string{"All containers stop. Containers with a restart policy start again after the reboot.", "The server is away for a few minutes."}, Label: "Server name", Value: x.Row.Str("name"), Button: "Reboot"}})
	}
	return out
}

// sortUpdates puts security updates first, then the ones with a risk.
func sortUpdates(updates []any) {
	rank := func(v any) string {
		m, _ := v.(map[string]any)
		key := "2"
		if m["security"] == true {
			key = "0"
		} else if m["risk"] != nil {
			key = "1"
		}
		return key + store.String(m["package"])
	}
	slices.SortStableFunc(updates, func(a, b any) int { return strings.Compare(rank(a), rank(b)) })
}

func (s *Server) patchTable(x *place, updates []any, manager string) Section {
	action := "POST /ui" + x.URL + "/jobs/update_packages"
	single := manager != "pacman"
	table := Table{Head: []string{"Package", "Installed", "Available", "Notes"}, Search: "Search packages"}
	choices := Field{Name: "packages", Label: "Packages", Type: "many"}
	risky := 0
	const services = "Some services on the server can restart."
	for _, raw := range updates {
		m, _ := raw.(map[string]any)
		name, risk := store.String(m["package"]), server.RiskLabels[store.String(m["risk"])]
		var notes []any
		if m["security"] == true {
			notes = append(notes, Badge{"Security", "bad"})
		}
		if risk != "" {
			risky++
			notes = append(notes, Badge{risk, "warn"})
		}
		cells := []any{name, m["current_version"], m["new_version"], notes}
		if single {
			points := []string{services}
			if risk != "" {
				points = []string{risk + "."}
			}
			cells = append(cells, Button{Label: "Update", Name: "Update " + name, Action: action, Body: body{"packages": []string{name}}, Confirm: &Confirm{Title: "Update " + name + "?", Text: "Lighter cannot roll back a package update.", Points: points, Button: "Update"}})
			choices.Options = append(choices.Options, Option{Value: name, Label: name, Note: risk})
		}
		table.Rows = append(table.Rows, Row{Cells: cells})
	}
	points := []string{"All packages get their latest available version.", services}
	if risky > 0 {
		points[1] = plural(int64(risky), "update") + " can restart Docker, the containers, or core services, or need a reboot."
	}
	out := Section{Title: "Package updates", Body: []any{Button{Label: "Update all packages", Kind: "primary", Action: action, Body: body{"all": true}, Confirm: &Confirm{Title: "Update all packages?", Text: "Lighter cannot roll back a package update.", Points: points, Label: "Type this to confirm", Value: "Update All Packages", Button: "Update all packages"}}}}
	if single {
		table.Head = append(table.Head, "Action")
		out.Body = append(out.Body, Button{Label: "Update selected packages", Opens: "patch-selection"}, Dialog{ID: "patch-selection", Title: "Update selected packages", Body: []any{Text("Lighter cannot roll back a package update."), Form{Action: action, Fields: []any{choices}, Submit: "Update"}}})
	} else {
		out.Note = "Arch Linux does not support partial upgrades, so packages cannot be updated one by one."
	}
	out.Body = append(out.Body, table)
	return out
}
func (s *Server) hostTransfer(x *place) []any {
	if x.Row.ID() == 0 {
		return []any{Alert{Kind: "warn", Text: "The local server cannot be transferred."}}
	}
	meta := x.Row.Map("server_metadata")
	transfer, _ := meta["transfer"].(map[string]any)
	migration, _ := meta["migration"].(map[string]any)
	list := func(v any) []any { items, _ := v.([]any); return items }
	away := server.Transferred(x.Row)
	state := Badge{"Managed here", "ok"}
	switch {
	case migration["status"] == "running":
		state = Badge{"Transferring", "busy"}
	case away:
		state = Badge{"Transferred away", "warn"}
	}
	out := []any{state}
	if conflict, _ := transfer["owner_marker_conflict"].(map[string]any); conflict != nil && !away {
		owner := cmp.Or(store.String(conflict["instance_url"]), "an unknown instance")
		out = append(out, Alert{Kind: "warn", Text: "Another instance may claim this server. The owner file on the server names a claim of " + owner + ", but it is older than the claim of this instance or its URL is not valid, so this instance keeps managing the server. If you did not transfer the server, check who can write files on it."})
	}
	out = append(out, transferSteps(x)...)
	target := store.String(migration["target_url"])
	switch migration["status"] {
	case "running":
		out = append(out, Alert{Text: "The server is being transferred to " + target + ". You can leave this page; the transfer continues in the background."})
	case "failed":
		title := "Transfer failed. "
		if migration["phase"] == "checks" {
			title = "A check failed. The transfer did not start. "
		}
		out = append(out, Alert{Kind: "bad", Text: title + store.String(migration["error"])})
	case "unknown":
		out = append(out, Alert{Kind: "warn", Text: "Transfer result unknown. The transfer stopped before this instance could confirm the result. Check whether " + target + " manages this server. If it does, call POST /api/v1/servers/" + x.Row.UUID() + "/transfer/complete on this instance. If it does not, transfer again."})
	case "succeeded":
		out = append(out, Alert{Kind: "ok", Text: target + " now manages this server. Automations are disabled on this instance."})
		var steps []any
		if address := store.String(migration["target_server_url"]); server.Linkable(address) {
			steps = append(steps, Button{Label: "Open the server on the target", URL: address})
		}
		table := Table{Head: []string{"Finish on the target"}}
		for _, step := range list(migration["checklist"]) {
			table.Rows = append(table.Rows, Row{Cells: []any{step}})
		}
		if len(table.Rows) > 0 {
			steps = append(steps, table)
		}
		out = append(out, steps...)
	}
	for _, warning := range list(migration["warnings"]) {
		out = append(out, Alert{Kind: "warn", Text: store.String(warning)})
	}
	var lines strings.Builder
	for _, raw := range list(migration["log"]) {
		entry, _ := raw.(map[string]any)
		fmt.Fprintln(&lines, store.String(entry["at"]), store.String(entry["message"]))
	}
	if lines.Len() > 0 {
		out = append(out, Log{Label: "Transfer log", Text: lines.String()})
	}
	if !x.can("transfer") {
		return out
	}
	if away {
		if back, _ := transfer["transfer_back"].(map[string]any); back != nil {
			out = append(out, Alert{Text: store.String(back["from"]) + " started the transfer back at " + store.String(back["requested_at"]) + ". When it finishes, this instance manages the server again. If it does not, read the transfer log of the server on the other instance."})
		}
		// The transfer back sends a token of this team, so an address that was only read from the server is not suggested.
		manager := store.String(transfer["target_instance_url"])
		if store.ToBool(transfer["claimed_by_marker"]) || server.TargetError(manager) != "" {
			manager = ""
		}
		return append(out, Alert{Kind: "warn", Text: "This instance sends a new API token of your team to the other instance. Continue only if you trust it."}, Form{Title: "Transfer back", Note: "Undo the transfer. The instance that manages the server now transfers it back here, with all changes made there. This archive is replaced only when the import here succeeds, and the other instance keeps an archive. If the other instance is lost, use Take management on the server page.", Action: "POST /ui" + x.URL + "/transfer-back", Fields: []any{
			Field{Name: "manager_url", Label: "Instance that manages the server now", Value: manager, Placeholder: "https://lighter.example.com", Required: true},
			Field{Name: "manager_token", Label: "API token of that instance", Type: "password", Required: true, Help: "A token with root, or with read:sensitive and write, from an admin or owner of that instance."},
			Field{Name: "instance_url", Label: "URL of this instance", Value: s.instanceURL(), Required: true, Help: "The other instance reaches this instance here, with a token that expires in one hour."},
		}, Submit: "Transfer back"})
	}
	if migration["status"] == "running" {
		return out
	}
	return append(out, Alert{Kind: "warn", Text: "All secrets of this server and its resources are sent to the target instance: private keys, credentials, and every environment variable value, also locked ones. Continue only if you trust that instance."}, Form{Title: "Move to another instance", Note: "This exports the server with its resources and imports it on the target, which then manages it. The containers keep running, and this instance stops managing the server. The server, the target, and the token are checked first; if a check fails, nothing is changed.", Action: "POST " + x.API + "/migrate", Fields: []any{
		Field{Name: "target_url", Label: "Target URL", Placeholder: "https://lighter.example.com", Required: true, Help: "It must use https."},
		Field{Name: "target_token", Label: "Target API token", Type: "password", Required: true, Help: "A token of the target with root, or with write and deploy. It is used only for this transfer."},
	}, Submit: "Start transfer"})
}

func (s *Server) instanceURL() string {
	return strings.TrimRight(cmp.Or(s.Settings().Str("fqdn"), s.URL), "/")
}

func (s *Server) transferBack(c *api.Ctx) (int, any) {
	h := s.placeOf(c, "server").Row
	c.Authorize("transfer", h)
	if !server.Transferred(h) {
		c.Fail(422, "Only a server that was transferred to another instance can be transferred back.")
	}
	token, row := api.CreateToken(c.DB, c.Actor.User.ID(), h.Int("team_id"), server.TransferBackToken(h.UUID()), []string{"write", "deploy"}, body{"expires_at": store.Now().Add(time.Hour)})
	if err := server.TransferBack(c.R.Context(), c.App, h, c.Str("manager_url"), c.Str("manager_token"), c.Str("instance_url"), token); err != nil {
		c.DB.Delete(row)
		c.Fail(422, err.Error())
	}
	c.Audit("ui.server.transfer_back", body{"team_id": c.Team, "server_uuid": h.UUID(), "from": c.Str("manager_url")})
	return 200, body{"message": "The other instance started the transfer back."}
}
func (s *Server) hostCloud(x *place) []any {
	var details Facts
	for _, p := range strings.Fields("hetzner_server digitalocean_droplet hostinger_virtual_machine vultr_instance") {
		if !x.Row.Blank(p + "_id") {
			details = append(details, Fact{headline(p), x.Row.Str(p + "_id")}, Fact{"Status", x.Row.Str(p + "_status")})
		}
	}
	field := Field{Name: "cloud_provider_token_uuid", Type: "select", Label: "Cloud token", Required: true}
	provider := server.CloudProvider(x.Row)
	for _, token := range x.DB.All("cloud_provider_tokens", "team_id=? AND (?='' OR provider=?) ORDER BY name", x.Team, provider, provider) {
		if !x.Actor.Allow("view", token) {
			continue
		}
		field.Options = append(field.Options, Option{Label: strings.TrimSpace(token.Str("provider") + " " + token.Str("name") + " " + token.Str("description")), Value: token.UUID()})
		if token.ID() == x.Row.Int("cloud_provider_token_id") {
			field.Value = token.UUID()
		}
	}
	if provider == "" {
		return []any{Form{Action: "PATCH /ui" + x.URL + "/cloud-token", Fields: []any{field}, Submit: "Link by IP address"}}
	}
	server.RefreshCloud(x.App, x.Row)
	return append(powerButton(x), details, hostButton(x, "Refresh provider status", "server_cloud_provider_status_check"), Form{Action: "PATCH /ui" + x.URL + "/cloud-token", Fields: []any{field}, Submit: "Validate and save"})
}

// powerButton starts a machine that is off at its provider.
func powerButton(x *place) []any {
	if !server.PoweredOff(x.Row) || server.Transferred(x.Row) {
		return nil
	}
	return []any{Alert{Kind: "warn", Text: "This server is powered off at its cloud provider."}, hostButton(x, "Power on", "power_on")}
}

// traefikDashboard links to the dashboard when the saved proxy configuration opens it.
func traefikDashboard(h *store.Row) (Button, bool) {
	config := store.String(h.Map("proxy")["last_saved_proxy_configuration"])
	open := server.ProxyType(h) == "TRAEFIK" && strings.Contains(config, "--api.insecure=true") && strings.Contains(config, "--api.dashboard=true")
	return Button{Label: "Traefik dashboard", URL: "http://" + net.JoinHostPort(h.Str("ip"), "8080") + "/dashboard/"}, open
}
func (s *Server) hostRegistries(x *place) []any {
	path := x.API + "/registries"
	out := []any{registryLogin(path)}
	if !app.Functional(x.DB, x.Row) {
		return append(out, Alert{Kind: "warn", Text: "Validate the server to read its registry logins."})
	}
	raw, e := remote.Run(x.R.Context(), s.Remote, x.Row, `cat "$HOME/.docker/config.json" 2>/dev/null || true`)
	if e != nil {
		return append(out, Alert{Kind: "warn", Text: "Cannot read Docker configuration."})
	}
	table := Table{Head: []string{"Registry", "Username", "Actions"}, Empty: "No registry logins."}
	for _, r := range api.RegistryRows(raw) {
		m := r.(map[string]any)
		name := store.String(m["registry"])
		url := path + "/" + name
		table.Rows = append(table.Rows, Row{Cells: []any{name, m["username"], []any{Button{Label: "Check", Action: "POST " + url + "/check"}, Button{Label: "Log out", Action: "DELETE " + url, Confirm: &Confirm{Title: "Log out of " + name + "?"}}}}})
	}
	return append(out, table)
}

func (s *Server) proxyPage(x *place) []any {
	h := x.Row
	st := app.SettingsOf(x.DB, h)
	proxy := h.Map("proxy")
	path := x.API + "/proxy"
	kind := Field{Name: "proxy_type", Label: "Proxy type", Type: "select", Value: server.ProxyType(h)}
	for _, name := range strings.Fields("TRAEFIK CADDY NONE") {
		kind.Options = append(kind.Options, Option{Value: name, Label: name})
	}
	out := []any{Form{Action: "PATCH " + path, Fields: []any{kind}, Submit: "Save proxy type"}}
	if kind.Value == "NONE" {
		return out
	}
	for _, text := range server.TraefikWarnings(x.App, h) {
		out = append(out, Alert{Kind: "warn", Text: text})
	}
	config := store.String(proxy["last_saved_proxy_configuration"])
	if kind.Value == "CADDY" && server.OutdatedCaddy(config) {
		out = append(out, Alert{Kind: "warn", Text: "Update caddy-docker-proxy to version 2.9 or later."})
	}
	if link, ok := traefikDashboard(h); ok {
		out = append(out, link)
	}
	if config == "" {
		config = server.DefaultProxy(x.App, h)
	}
	out = append(out, Facts{{"Status", proxy["status"]}, {"Traefik version", h.Str("detected_traefik_version")}})
	switch proxy["status"] {
	case "running", "starting":
		if proxy["status"] == "running" {
			if saved := store.String(proxy["last_saved_settings"]); saved != "" && saved != store.String(proxy["last_applied_settings"]) {
				out = append(out, Alert{Kind: "warn", Text: "Restart the proxy to apply configuration changes."})
			}
			out = append(out, Button{Label: "Restart proxy", Action: "POST " + path + "/restart", Confirm: &Confirm{Title: "Restart proxy?"}})
		}
		out = append(out, hostButton(x, "Stop proxy", "stop_proxy"))
	default:
		out = append(out, hostButton(x, "Start proxy", "start_proxy"))
	}
	out = append(out,
		Form{Action: "PUT " + path + "/configuration", Fields: []any{Field{Name: "configuration", Label: "Proxy configuration", Value: config, Type: "code"}}, Submit: "Save configuration"},
		Form{Title: "Redirect", Action: "PATCH " + path, Fields: []any{Field{Name: "redirect_enabled", Label: "Enable redirect", Type: "check", Value: proxy["redirect_enabled"]}, Field{Name: "redirect_url", Label: "Redirect URL", Value: proxy["redirect_url"]}, Field{Name: "proxy_error_page", Label: "Error page", Type: "code", Value: h.Str("proxy_error_page")}, Field{Name: "generate_exact_labels", Label: "Generate exact labels", Type: "check", Value: st.Bool("generate_exact_labels")}, Field{Name: "traefik_certificate_resolver", Label: "Certificate resolver", Value: st.Str("traefik_certificate_resolver")}}, Submit: "Save"})

	return out
}
func (s *Server) metrics(x *place) []any {
	host, uuid := x.Row, ""
	if x.Kind != "server" {
		host, uuid = app.ServerOf(x.DB, x.Row), x.Row.UUID()
	}
	if host == nil || !app.SettingsOf(x.DB, host).Bool("is_metrics_enabled") {
		return []any{Text("Enable Sentinel metrics to view charts.")}
	}
	span := x.R.URL.Query().Get("span")
	minutes := map[string]int{"5m": 5, "1h": 60, "12h": 720, "24h": 1440, "7d": 10080, "30d": 43200}[span]
	if minutes == 0 {
		span, minutes = "24h", 1440
		if uuid != "" {
			span, minutes = "5m", 5
		}
	}
	out := []any{Query{Fields: []any{Field{Name: "span", Label: "Time range", Type: "select", Value: span, Options: []Option{{Label: "5 minutes", Value: "5m"}, {Label: "1 hour", Value: "1h"}, {Label: "12 hours", Value: "12h"}, {Label: "24 hours", Value: "24h"}, {Label: "7 days", Value: "7d"}, {Label: "30 days", Value: "30d"}}}}}}
	if x.Kind == "server" && x.can("update") && !server.Transferred(host) {
		out = append(out, Form{Title: "Metrics collection", Action: "PATCH " + x.API + "/sentinel", Fields: hostFields(app.SettingsOf(x.DB, host), "#sentinel_metrics_refresh_rate_seconds #sentinel_metrics_history_days #sentinel_push_interval_seconds")})
	}
	out = append(out, metricRefresh(x.R.URL, minutes <= 60)...)
	client := server.SentinelClient{App: x.App, Server: host}
	series, err := client.Charts(x.R.Context(), uuid, minutes)
	if err != nil {
		return append(out, Alert{Kind: "warn", Text: "Could not load metrics."})
	}
	charts := []Chart{{Label: "CPU", Unit: "%"}, {Label: "Memory", Unit: "%"}, {Label: "Root disk", Unit: "%"}, {Label: "Load"}, {Label: "Received", Unit: "bytes/s"}, {Label: "Sent", Unit: "bytes/s"}}
	if uuid != "" {
		charts = charts[:2]
		charts[1].Unit = "MB"
	}
	names := []string{"cpu", "memory", "disk", "load", "rx", "tx"}
	for i, chart := range charts {
		var ok bool
		if chart.Series, ok = series[names[i]]; ok {
			out = append(out, chart)
		} else {
			out = append(out, Alert{Kind: "warn", Text: "Could not load " + chart.Label + "."})
		}
	}
	return out
}
func metricRefresh(u *url.URL, short bool) []any {
	q := u.Query()
	live := q.Get("live") == "on" || short && q.Get("live") != "off"
	q.Set("live", "on")
	label := "Enable live refresh"
	var parts []any
	if live {
		q.Set("live", "off")
		label = "Pause live refresh"
		every := 60
		if short {
			every = 5
		}
		parts = append(parts, HTML(fmt.Sprintf(`<span data-poll="%d" hidden></span>`, every)))
	}
	return append(parts, Link{Label: label, URL: u.Path + "?" + q.Encode()})
}

// Sample the union once so a missing bucket leaves a gap on every KPI's common time axis.
func fleetSparks(series ...[][2]float64) []HTML {
	axis := server.MergeSeries(series, false)
	sparks := make([]HTML, len(series))
	for i, rows := range series {
		if len(rows) == 0 {
			continue
		}
		values := map[float64]float64{}
		peak := 0.0
		for _, p := range rows {
			values[p[0]] = p[1]
			peak = max(peak, p[1])
		}
		var svg strings.Builder
		svg.WriteString(`<svg width="100" height="24" aria-hidden="true" stroke="currentColor">`)
		n := min(40, len(axis))
		for j := 0; j < n; j++ {
			v, ok := values[axis[j*(len(axis)-1)/max(1, n-1)][0]]
			if ok {
				fmt.Fprintf(&svg, `<path d="M%.2f 24v-%.2f"/>`, 1+98*float64(j)/float64(max(1, n-1)), 1+22*v/max(1, peak))
			}
		}
		sparks[i] = HTML(svg.String() + "</svg>")
	}
	return sparks
}

func pressure(metric string, percent float64) string {
	switch {
	case percent >= 90:
		return "bad"
	case percent >= 80 || metric != "disk" && percent >= 70:
		return "warn"
	default:
		return "ok"
	}
}

func eligibleHosts(c *api.Ctx) []*store.Row {
	var hosts []*store.Row
	for _, h := range c.DB.All("servers", "team_id=?", c.Team) {
		st := app.SettingsOf(c.DB, h)
		if !st.Bool("is_metrics_enabled") && server.SentinelEnabled(h, st) && app.Functional(c.DB, h) && c.Actor.Allow("update", h) {
			hosts = append(hosts, h)
		}
	}
	return hosts
}

func enableFleetMetrics(c *api.Ctx) (int, any) {
	if !c.Actor.Admin(c.Team) {
		c.Fail(403, "Access denied.")
	}
	hosts := eligibleHosts(c)
	var failed []string
	for _, h := range hosts {
		if !enableHostMetrics(c, h) {
			failed = append(failed, h.Str("name"))
			continue
		}
		c.Audit("ui.server.sentinel.updated", body{"team_id": c.Team, "server_uuid": h.UUID(), "changed_fields": []string{"is_metrics_enabled"}})
	}
	message := fmt.Sprintf("Metrics enabled on %d servers.", len(hosts)-len(failed))
	if len(failed) > 0 {
		message += " Failed on " + strings.Join(failed, ", ") + "."
	}
	return 200, body{"toast": message}
}

// Each host commits independently. A failed settings write must not discard the other starts.
func enableHostMetrics(c *api.Ctx, h *store.Row) bool {
	defer func() {
		if v := recover(); v != nil {
			if err, ok := v.(error); !ok || !strings.HasPrefix(err.Error(), "store: ") {
				panic(v)
			}
		}
	}()
	return c.DB.Tx(func(d *store.DB) error {
		d.Update(app.SettingsOf(d, h), body{"is_metrics_enabled": true})
		c.Jobs.Enqueue(d, store.Now(), "start_sentinel:"+h.UUID(), "start_sentinel", body{"server": h.ID()})
		return nil
	}) == nil
}

// Resolve only the ids reported by Sentinel, scoped to this team even for instance owners.
func containerLabels(c *api.Ctx, table Table, values [][]string) {
	ids := make([]string, len(values))
	for i, v := range values {
		ids[i] = v[0]
	}
	labels := map[string]Link{}
	for _, resource := range append(slices.Clone(access.ResourceTables), "service_databases") {
		from := resource + " r"
		if resource == "service_databases" {
			from += " JOIN services s ON s.id=r.service_id"
		}
		query := "SELECT r.uuid,r.name,p.uuid,e.uuid FROM " + from + " JOIN environments e ON e.id=environment_id JOIN projects p ON p.id=e.project_id WHERE p.team_id=? AND r.uuid IN (SELECT value FROM json_each(?))"
		for _, row := range c.DB.Rows(query, c.Team, string(store.AppendJSON(nil, ids))) {
			id := store.String(row[0])
			link := Link{Label: store.String(row[1])}
			if resource == "applications" {
				link.URL = fmt.Sprintf("/project/%s/environment/%s/application/%s/metrics", row[2], row[3], id)
			}
			labels[id] = link
		}
	}
	for i, v := range values {
		if l, ok := labels[v[0]]; ok {
			v[0] = l.Label
			table.Rows[i].Cells[0] = l.Label
			if l.URL != "" {
				table.Rows[i].Cells[0] = l
			}
		}
	}
}

func (s *Server) fleet(c *api.Ctx) *Page {
	if team := c.R.Header.Get("X-Page-Team"); !c.Actor.WholeTeam(c.Team) || team != "" && team != strconv.FormatInt(c.Team, 10) {
		c.Fail(403, "Access denied.")
	}
	q := c.R.URL.Query()
	containers := q.Get("tab") == "containers"
	table := Table{Head: []string{"Server", "CPU", "Used memory", "Disk", "Load"}, Empty: "No servers with Sentinel metrics enabled."}
	columns := strings.Fields("name cpu memory disk load")
	if containers {
		table = Table{Head: []string{"Container", "Server", "CPU", "Memory", "Disk", "Network"}, Empty: "No running containers."}
		columns = strings.Fields("name server cpu memory disk network")
		if !slices.Contains(columns, strings.TrimSuffix(strings.TrimSuffix(q.Get("sort"), "_asc"), "_desc")) {
			q.Set("sort", "cpu_desc")
		}
	}
	var summaries []map[string]any
	var values [][]string
	histories := map[string][][][2]float64{}
	numeric := func(v any) string { n, _ := strconv.ParseFloat(store.String(v), 64); return fmt.Sprintf("%025.5f", n) }
	for _, h := range c.DB.All("servers", "team_id=? ORDER BY name", c.Team) {
		settings := app.SettingsOf(c.DB, h)
		if !c.Actor.Allow("view", h) || !settings.Bool("is_metrics_enabled") {
			continue
		}
		client := server.SentinelClient{App: c.App, Server: h}
		name := h.Str("name")
		link := Link{Label: name, URL: "/server/" + h.UUID() + "/metrics"}
		if !settings.Bool("is_reachable") {
			if !containers {
				table.Rows = append(table.Rows, Row{Cells: []any{link, Badge{"Offline", "warn"}, "", "", ""}})
				values = append(values, []string{name, "", "", "", ""})
			}
			continue
		}
		if containers {
			rows, _ := client.Containers(c.R.Context())
			for _, r := range rows {
				id := store.String(r["id"])
				table.Rows = append(table.Rows, Row{Cells: []any{id, link, r["cpu"], r["memUsed"], r["diskBytes"], r["net"]}})
				values = append(values, []string{id, name, numeric(r["cpu"]), numeric(r["memUsed"]), numeric(r["diskBytes"]), numeric(r["net"])})
			}
			continue
		}
		client.Prefetch(c.R.Context(), "24h")
		for _, metric := range strings.Fields("cpu memory disk network load") {
			data, _ := client.History(c.R.Context(), metric, "24h")
			for k, v := range data {
				histories[k] = append(histories[k], v)
			}
		}
		m, err := client.Summary(c.R.Context())
		cells := []any{link}
		if err != nil || m["cpu"] == nil {
			summaries = append(summaries, body{"online": true, "reporting": false})
			cells = append(cells, Badge{"No summary", "warn"}, "", "", "")
		} else {
			m["name"] = name
			summaries = append(summaries, m)
			memory := float64(0)
			if total := store.ToInt(m["memTotal"]); total > 0 {
				memory = 100 * float64(store.ToInt(m["memUsed"])) / float64(total)
			}
			cells = append(cells, Badge{fmt.Sprint(m["cpu"], "%"), pressure("cpu", float64(store.ToInt(m["cpu"])))}, Badge{store.String(m["memUsed"]), pressure("memory", memory)}, Badge{fmt.Sprint(m["diskPercent"], "%"), pressure("disk", float64(store.ToInt(m["diskPercent"])))}, m["load1"])
		}
		table.Rows = append(table.Rows, Row{Cells: cells})
		values = append(values, []string{name, numeric(m["cpu"]), numeric(m["memUsed"]), numeric(m["diskPercent"]), numeric(m["load1"])})
	}
	if containers && len(values) > 0 {
		containerLabels(c, table, values)
	}
	page := &Page{Title: "Metrics", Live: true, Tabs: []Link{{"Servers", "/metrics", !containers}, {"Containers", "/metrics?tab=containers", containers}}}
	var out []any
	if !containers && len(values) == 0 && c.Actor.Admin(c.Team) {
		if n := len(eligibleHosts(c)); n > 0 {
			out = append(out, Button{Label: fmt.Sprintf("Enable metrics on %d servers", n), Kind: "primary", Action: "POST /ui/fleet/metrics"})
		}
	}
	if !containers && len(values) > 0 {
		f := server.FleetSummary(summaries)
		facts := Facts{{"Online", fmt.Sprintf("%d / %d", f.Online, len(values))}, {"Needs attention", f.Attention}, {"Busiest server", f.Busiest}, {"Average CPU", fmt.Sprintf("%.1f%%", f.CPU)}, {"Memory", fmt.Sprintf("%.1f%%", f.Memory)}, {"Disk", fmt.Sprintf("%.1f%%", f.Disk)}, {"Average load", f.Load}, {"Peak load", f.PeakLoad}, {"Received (B/s)", f.RX}, {"Sent (B/s)", f.TX}}
		out = append(out, facts)
		var trends [][][2]float64
		for i, k := range strings.Fields("cpu memory disk load rx tx") {
			rows := server.MergeSeries(histories[k], i == 0 || i == 2 || i == 3)
			trends = append(trends, rows)
			if len(rows) > 0 {
				out = append(out, Chart{[]string{"Average CPU", "Used memory", "Disk", "Load", "Received", "Sent"}[i], []string{"%", "B", "%", "", "bytes/s", "bytes/s"}[i], rows})
			}
		}
		sparks := fleetSparks(trends[0], trends[1], trends[2], server.MergeSeries(trends[4:], false))
		for i, index := range []int{3, 4, 5, 8} {

			if sparks[i] != "" {
				facts[index].Value = []any{facts[index].Value, sparks[i]}
			}
		}
	}
	page.Body = append(append(out, inventory(q, table, columns, values)...), metricRefresh(c.R.URL, false)...)
	return page
}

func (s *Server) finishTransfer(c *api.Ctx) (int, any) {
	h := s.placeOf(c, "server").Row
	c.Authorize("transfer", h)
	if c.Str("action") == "check_all" {
		c.Jobs.PushOnce("transfer-check:"+h.UUID(), "check_transfer_finish_steps", map[string]any{"server": h.ID()})
	} else if err := server.FinishStep(c.R.Context(), c.App, h, c.Str("key"), c.Str("action"), c.Actor.User.ID()); err != nil {
		c.Fail(422, err.Error())
	}
	return 200, map[string]string{"toast": "Transfer updated."}
}

func transferSteps(x *place) []any {
	state := server.FinishState(x.Row)
	if state == nil || !x.can("transfer") {
		return nil
	}
	table := Table{Head: []string{"Transfer step", "Status", "Result", "Actions"}}
	path := "POST /ui" + x.URL + "/finish"
	action := func(label, kind, key string) Button {
		return Button{Label: label, Action: path, Body: map[string]any{"action": kind, "key": key}}
	}
	items, _ := state["items"].([]any)
	for _, v := range items {
		row, _ := v.(map[string]any)
		key, typ := store.String(row["key"]), store.String(row["type"])
		buttons := []any{}
		if state["finished_at"] == nil {
			if typ != "previous_ssh_key" && typ != "github_app_urls" {
				buttons = append(buttons, action("Check", "check", key))
			}
			if typ == "server_connection" || typ == "sentinel" || typ == "github_app_webhook" || typ == "dns_record" {
				buttons = append(buttons, action("Fix", "fix", key))
			}
			buttons = append(buttons, action("Mark done", "done", key))
		}
		table.Rows = append(table.Rows, Row{Cells: []any{row["label"], row["status"], row["message"], buttons}})
	}
	if state["finished_at"] != nil {
		return []any{table, Facts{{"Finished", state["finished_at"]}, {"Skipped", state["skipped"]}}}
	}
	done := action("Finish transfer", "finish", "")
	done.Confirm = &Confirm{Title: "Finish transfer?", Text: "Open steps will be recorded as skipped."}
	return []any{table, action("Check all", "check_all", ""), done}
}

func dashboardCharts(c *api.Ctx, hosts []*store.Row, cards []Card) {
	ctx, cancel := context.WithTimeout(c.R.Context(), 2*time.Second)
	defer cancel()
	var group sync.WaitGroup
	workers := make(chan struct{}, 8)
	for index, h := range hosts {
		if !app.Functional(c.DB, h) || server.Transferred(h) || !app.SettingsOf(c.DB, h).Bool("is_metrics_enabled") {
			continue
		}
		select {
		case workers <- struct{}{}:
		case <-ctx.Done():
			group.Wait()
			return
		}
		group.Go(func() {
			defer func() { <-workers }()
			client := server.SentinelClient{App: c.App, Server: h}
			series, err := client.Charts(ctx, "", 10)
			cpu, memory := series["cpu"], series["memory"]
			if err == nil && len(cpu) > 0 {
				cards[index].Badges = append(cards[index].Badges, Chart{"CPU", "%", cpu}, Chart{"Memory", "%", memory})
			}
		})
	}
	group.Wait()
}

func registryLogin(path string, extra ...any) Form {
	return Form{Action: "POST " + path, Fields: append(extra, Field{Name: "registry", Label: "Registry", Placeholder: "docker.io"}, Field{Name: "username", Label: "Username"}, Field{Name: "password", Label: "Password", Type: "password"}), Submit: "Log in"}
}

func (s *Server) changeHostKey(c *api.Ctx) (int, any) {
	h := s.placeOf(c, "server").Row
	c.Authorize("update", h)
	c.Check([]string{"pending", "disabled", "mode"}, valid.Rules{"mode": {"in:warn,enforce", "string"}, "disabled": {"boolean"}, "pending": {"string"}})
	if len(c.In) != 1 {
		c.Fail(422, "Choose one host key action.")
	}
	if !c.Has("mode") {
		c.NeedPassword()
	}
	err := c.DB.Tx(func(d *store.DB) error {
		h = d.Find("servers", h.ID())
		if h == nil || h.Int("team_id") != c.Team || server.Transferred(h) {
			c.Fail(422, "This server is no longer managed by this team.")
		}
		st := app.SettingsOf(d, h)
		var event string
		switch {
		case c.Has("pending"):
			key := st.Str("ssh_host_key_pending")
			if key == "" || fmt.Sprintf("%x", sha256.Sum256([]byte(key))) != c.Str("pending") {
				c.Fail(409, "The pending key changed. Review it again.")
			}
			st.Fill(body{"ssh_host_key": key, "ssh_host_key_pending": nil, "ssh_host_key_source": "manual", "ssh_host_key_trusted_at": store.Now()})
			event = "trusted"
		case c.Has("disabled"):
			disabled := c.Bool("disabled", false)
			st.Set("is_ssh_host_key_check_disabled", disabled)
			event = "check_enabled"
			if disabled {
				st.Set("is_ssh_host_key_check_enforced", false)
				event = "check_disabled"
			}
		default:
			if st.Bool("is_ssh_host_key_check_disabled") {
				c.Fail(409, "Host key checking is disabled.")
			}
			enforce := c.Str("mode") == "enforce"
			st.Set("is_ssh_host_key_check_enforced", enforce)
			event = "check_not_enforced"
			if enforce {
				event = "check_enforced"
			}
		}
		d.Save(st)
		c.App.Audit(d, "ui.server.ssh_host_key."+event, body{"team_id": c.Team, "server_uuid": h.UUID()})
		return nil
	})
	if err != nil {
		panic(err)
	}
	c.DropConnection(h.ID())
	c.Jobs.Push("server_connection_check", body{"server": h.ID()})
	return 200, body{"toast": "Host key settings saved. Checking the connection."}
}

func cleanupOutput(execution *store.Row) string {
	var out strings.Builder
	for _, raw := range execution.List("cleanup_log") {
		entry, _ := raw.(map[string]any)
		text := strings.TrimSpace(store.String(entry["output"]))
		if text == "" {
			text = "No output returned."
		}
		out.WriteString("$ " + store.String(entry["command"]) + "\n" + text + "\n\n")
	}
	return strings.TrimSpace(out.String())
}
