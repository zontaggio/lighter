package api

import (
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/imagescan"
	"github.com/zontaggio/jangada/internal/schedule"
	"github.com/zontaggio/jangada/internal/server"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
)

var settingRules = map[string]valid.Rules{
	"docker-cleanup":    {"docker_cleanup_frequency": {"string"}, "docker_cleanup_threshold": {"integer", "min:1", "max:99"}, "force_docker_cleanup": {"boolean"}, "delete_unused_volumes": {"boolean"}, "delete_unused_networks": {"boolean"}, "disable_application_image_retention": {"boolean"}},
	"image-scanning":    {"is_image_scan_enabled": {"required_without_all:image_scan_memory_mb,image_scan_syft_timeout,image_scan_grype_timeout,image_scan_cpus", "boolean"}, "image_scan_memory_mb": {"integer", "in:1024,2048,4096,8192"}, "image_scan_cpus": {"numeric", "in:0.5,1,2,4"}, "image_scan_syft_timeout": {"integer", "in:300,600,1200,1800,3600"}, "image_scan_grype_timeout": {"integer", "in:300,600,1200,1800,3600"}},
	"sentinel":          {"is_metrics_enabled": {"boolean"}, "is_sentinel_debug_enabled": {"boolean"}, "sentinel_token": {"string", "max:500", server.SentinelTokenPattern}, "sentinel_metrics_refresh_rate_seconds": {"integer", "min:1"}, "sentinel_metrics_history_days": {"integer", "min:1"}, "sentinel_push_interval_seconds": {"integer", "min:10"}, "sentinel_custom_url": {"nullable", "url"}, "traffic_topn": {"integer", "min:1", "max:1000"}, "traffic_sample_threshold": {"integer", "min:0"}, "traffic_retention_1h_days": {"integer", "min:1", "max:365"}, "traffic_retention_1d_days": {"integer", "min:1", "max:3650"}, "is_geoip_enabled": {"boolean"}, "geoip_refresh_days": {"integer", "min:1"}, "geoip_maxmind_license_key": {"nullable", "string", "max:255"}, "traffic_ip_mode": {"string", "in:full,anonymized,off"}},
	"cloudflare-tunnel": {"is_cloudflare_tunnel": {"required", "boolean"}},
	"log-drains":        {"is_logdrain_newrelic_enabled": {"boolean"}, "logdrain_newrelic_license_key": {"nullable", "string", drainValue}, "logdrain_newrelic_base_uri": {"nullable", "url"}, "is_logdrain_axiom_enabled": {"boolean"}, "logdrain_axiom_dataset_name": {"nullable", "string", drainValue}, "logdrain_axiom_api_key": {"nullable", "string", drainValue}, "logdrain_axiom_domain": {"nullable", "string", valid.Func(validHost)}, "is_logdrain_custom_enabled": {"boolean"}, "logdrain_custom_config": {"nullable", "string"}, "logdrain_custom_config_parser": {"nullable", "string"}, "is_logdrain_cloudwatch_enabled": {"boolean"}, "logdrain_cloudwatch_region": {"nullable", "string", "max:64", regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d+$`)}, "logdrain_cloudwatch_group": {"nullable", "string", regexp.MustCompile(`^[._/#A-Za-z0-9-]{1,512}$`)}, "logdrain_cloudwatch_stream_prefix": {"nullable", "string", "max:256", regexp.MustCompile(`^[A-Za-z0-9_./#-]*$`)}},
}

func joined(options []float64, sep string) string {
	var out []string
	for _, v := range options {
		out = append(out, store.String(v))
	}
	return strings.Join(out, sep)
}

func scannerEvents(c *Ctx, st *store.Row) (events []string) {
	for _, limit := range []string{"memory_mb", "syft_timeout", "grype_timeout", "cpus"} {
		if c.Has("image_scan_" + limit) {
			events = append(events, "image_scanner_"+strings.TrimSuffix(limit, "_mb")+"_changed")
		}
	}
	if c.Has("is_image_scan_enabled") {
		events = append(events, "image_scanning_"+map[bool]string{true: "enabled", false: "disabled"}[st.Bool("is_image_scan_enabled")])
	}
	return events
}

func optionalText(s string) any {
	if s == "" {
		return nil
	}
	return s
}

var drainValue = regexp.MustCompile("^[a-zA-Z0-9_.-]+$")

func (s *Server) serverSettingsRoutes() {
	for name, rules := range settingRules {
		path := "/servers/{uuid}/" + name
		fields := slices.Sorted(maps.Keys(rules))
		handle := func(c *Ctx) (int, any) {
			if c.R.Method != "GET" && (name == "log-drains" || name == "sentinel") {
				requireServerDeploy(c, "")
			}
			host := c.Server(c.Param("uuid"))
			st := app.SettingsOf(c.DB, host)
			if c.R.Method == "GET" {
				if name == "image-scanning" {
					c.Authorize("viewSecurity", host)
				} else {
					c.Authorize("view", host)
				}
			} else {
				c.Authorize("update", host)
				if name == "cloudflare-tunnel" && server.Transferred(host) {
					c.Fail(422, "This server is managed by another Jangada instance.")
				}
				if name == "cloudflare-tunnel" && host.ID() == 0 {
					c.Fail(422, "Cloudflare Tunnel cannot be configured on the localhost server.")
				}
				if c.R.Method == "POST" {
					c.In = map[string]any{"is_cloudflare_tunnel": strings.HasSuffix(c.R.URL.Path, "/enable")}
				} else {
					c.NeedJSON()
				}
				rules, memory, cpus := rules, imagescan.MemoryOptions(host), imagescan.CPUOptions(host)
				if name == "image-scanning" { // a container with more than the server has does not start
					rules = maps.Clone(rules)
					rules["image_scan_memory_mb"], rules["image_scan_cpus"] = []any{"integer", "in:" + joined(memory, ",")}, []any{"numeric", "in:" + joined(cpus, ",")}
				}
				c.Check(fields, rules, valid.Messages{"is_cloudflare_tunnel.required": "This field is required.", "image_scan_cpus.in": "This server allows: " + joined(cpus, ", ") + ". A higher limit is more than the CPU count of the server.", "image_scan_memory_mb.in": "This server allows: " + joined(memory, ", ") + ". A higher limit is more than the memory of the server."})
				if c.Has("docker_cleanup_frequency") {
					if _, e := schedule.Parse(c.Str("docker_cleanup_frequency")); e != nil {
						panic(app.Invalid("docker_cleanup_frequency", "Invalid Cron / Human expression for Docker Cleanup Frequency."))
					}
				}
				if name == "docker-cleanup" && !st.Bool("delete_unused_volumes") && c.Bool("delete_unused_volumes", false) {
					requireServerDeploy(c, "Deleting unused volumes removes data on the server, so it needs a token with the deploy permission.")
				}
				previous := server.DrainType(st)
				if name == "image-scanning" && server.Transferred(host) && (len(c.In) > 1 || !c.Has("is_image_scan_enabled") || c.Bool("is_image_scan_enabled", false)) {
					c.Fail(409, "This server is managed by another Jangada instance.")
				}
				st.Fill(c.Only(fields...))
				if name == "log-drains" {
					checkDrains(st)
				}
				var changed []string
				for _, field := range fields {
					if st.Dirty(field) {
						changed = append(changed, field)
					}
				}
				if c.Session != nil && name == "log-drains" && len(changed) > 0 && app.Functional(c.DB, host) && !server.Transferred(host) {
					if err := server.ApplyDrain(c.R.Context(), c.App, host, st); err != nil {
						c.Fail(422, "Could not apply log drain settings.")
					}
				}
				c.DB.Save(st)
				if len(changed) > 0 && name == "sentinel" && st.Bool("is_sentinel_enabled") && app.Functional(c.DB, host) && !server.Transferred(host) {
					c.Jobs.PushOnce("start_sentinel:"+host.UUID(), "start_sentinel", map[string]any{"server": host.ID()})
				}
				if c.Session == nil && name == "log-drains" && app.Functional(c.DB, host) && !server.Transferred(host) {
					kind := "start_log_drain"
					if server.DrainType(st) == "" {
						kind = "stop_log_drain"
					}
					c.Jobs.Push(kind, map[string]any{"server": host.ID()})
				}
				if name == "log-drains" && c.Session != nil && previous != server.DrainType(st) {
					for event, provider := range map[string]string{"enabled": server.DrainType(st), "disabled": previous} {
						if provider != "" {
							c.Audit("ui.server.log_drain."+event, map[string]any{"server_uuid": host.UUID(), "team_id": c.Team, "provider": provider})
						}
					}
				} else if len(changed) > 0 {
					events := []string{strings.ReplaceAll(name, "-", "_") + ".updated"}
					if name == "image-scanning" {
						events = scannerEvents(c, st)
					}
					for _, event := range events {
						c.Audit("api.server."+event, map[string]any{"server_uuid": host.UUID(), "server_name": host.Str("name"), "team_id": c.Team, "changed_fields": changed})
					}
				}
			}
			shown := pick([]*store.Row{st}, fields...)[0]
			shown.Secrets = c.ServerSensitive
			v := shown.ToMap()
			switch name {
			case "sentinel":
				v["sentinel_updated_at"] = cookedTime(host, "sentinel_updated_at")
				v["is_sentinel_enabled"] = st.Bool("is_sentinel_enabled")
			case "image-scanning":
				scanner := imagescan.ScannerOf(c.App, host)
				v["scanner_state"], v["scanner_failed_step"], v["scanner_built_at"], v["scanner_disk_used_bytes"] = optionalText(scanner.State), optionalText(scanner.Failed), nil, scanner.Disk
				if !scanner.Built.IsZero() {
					v["scanner_built_at"] = scanner.Built.Format(time.RFC3339)
				}
			case "cloudflare-tunnel":
				enabled := st.Bool("is_cloudflare_tunnel")
				message := "Cloudflare Tunnel enabled."
				if c.R.Method != "GET" && !enabled {
					message = "Cloudflare Tunnel disabled."
					if !host.Blank("ip_previous") {
						c.DB.Update(host, map[string]any{"ip": host.Get("ip_previous")})
						message += " Server IP restored to its previous IP address."
					} else {
						message += " Action required: Update the server IP address to its real IP address if needed."
					}
				}
				v["ip"] = host.Get("ip")
				v["ip_previous"] = host.Get("ip_previous")
				if c.R.Method == "POST" {
					v["message"] = message
				}
			}
			return 200, v
		}
		s.on("GET "+path, "read", handle)
		s.on("PATCH "+path, "write", handle)
		if name == "cloudflare-tunnel" {
			s.on("POST "+path+"/enable", "write", handle)
			s.on("POST "+path+"/disable", "write", handle)
		}
	}
	s.on("POST /servers/{uuid}/docker-cleanup/run", "write", runCleanup)
	s.on("GET /servers/{uuid}/docker-cleanup/executions", "read", func(c *Ctx) (int, any) {
		host := c.Server(c.Param("uuid"))
		c.Authorize("view", host)
		return 200, pick(c.DB.All("docker_cleanup_executions", "server_id=? ORDER BY created_at DESC LIMIT 100", host.ID()), "uuid", "status", "message", "finished_at", "created_at", "updated_at")
	})
}
func runCleanup(c *Ctx) (int, any) {
	requireServerDeploy(c, "")
	s := managedServer(c)
	c.Check([]string{"delete_unused_volumes", "delete_unused_networks"}, valid.Rules{"delete_unused_volumes": {"boolean"}, "delete_unused_networks": {"boolean"}})
	args := c.Only("delete_unused_volumes", "delete_unused_networks")
	args["server"] = s.ID()
	args["manual"] = true
	c.Jobs.Push("docker_cleanup", args)
	return 200, msg("Manual cleanup job started. Depending on the amount of data, this might take a while.")
}
func checkDrains(st *store.Row) {
	for _, k := range []string{"logdrain_custom_config", "logdrain_custom_config_parser"} {
		if e := server.FluentBitError(st.Str(k), strings.HasSuffix(k, "_parser")); e != "" {
			panic(app.InvalidAll(valid.Errors{k: {"The " + strings.ReplaceAll(k, "_", " ") + " is not allowed: " + e}}))
		}
	}
	if st.Bool("is_logdrain_cloudwatch_enabled") && server.DrainType(st) != "cloudwatch" {
		panic(app.InvalidAll(valid.Errors{"is_logdrain_cloudwatch_enabled": {"Amazon CloudWatch Logs cannot be enabled together with another log drain."}}))
	}
	errs := valid.Errors{}
	if st.Bool("is_logdrain_newrelic_enabled") && st.Blank("logdrain_newrelic_license_key") {
		errs.Add("logdrain_newrelic_license_key", "The New Relic license key is required when New Relic log drain is enabled.")
	}
	if st.Bool("is_logdrain_newrelic_enabled") && st.Blank("logdrain_newrelic_base_uri") {
		errs.Add("logdrain_newrelic_base_uri", "The New Relic base URI is required when New Relic log drain is enabled.")
	}
	if st.Bool("is_logdrain_axiom_enabled") && st.Blank("logdrain_axiom_dataset_name") {
		errs.Add("logdrain_axiom_dataset_name", "The Axiom dataset name is required when Axiom log drain is enabled.")
	}
	if st.Bool("is_logdrain_axiom_enabled") && st.Blank("logdrain_axiom_api_key") {
		errs.Add("logdrain_axiom_api_key", "The Axiom API key is required when Axiom log drain is enabled.")
	}
	if st.Bool("is_logdrain_custom_enabled") && st.Blank("logdrain_custom_config") {
		errs.Add("logdrain_custom_config", "The custom log drain config is required when custom log drain is enabled.")
	}
	if st.Bool("is_logdrain_cloudwatch_enabled") && st.Blank("logdrain_cloudwatch_region") {
		errs.Add("logdrain_cloudwatch_region", "The CloudWatch region is required when Amazon CloudWatch Logs is enabled.")
	}
	if st.Bool("is_logdrain_cloudwatch_enabled") && st.Blank("logdrain_cloudwatch_group") {
		errs.Add("logdrain_cloudwatch_group", "The CloudWatch log group is required when Amazon CloudWatch Logs is enabled.")
	}
	if len(errs) > 0 {
		panic(app.InvalidAll(errs))
	}
}
