package api

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/compose"
	"github.com/zontaggio/lighter/internal/dns"
	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/env"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/service"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

func servicePart(c *Ctx, kind, ability string) (*store.Row, *store.Row) {
	r := c.Service(c.Param("uuid"))
	part := c.DB.One("service_"+kind, "service_id = ? AND uuid = ?", r.ID(), c.Param("part"))
	if part == nil {
		c.Fail(404, "Service "+strings.TrimSuffix(kind, "s")+" not found.")
	}
	c.Authorize(ability, part)
	return r, part
}
func serviceAction(c *Ctx, kind, action string) (int, any) {
	args := map[string]any{"latest": c.Bool("latest", false), "force": c.Bool("force", false)}
	if kind != "" {
		r, part := servicePart(c, kind, "deploy")
		checkServiceServer(c, r)
		args["id"], args["table"] = part.ID(), part.T.Name
		if action == "start" {
			action = "deploy"
		}
		c.Jobs.Push(action+"_service_application", args)
		c.Audit("api.service_"+strings.TrimSuffix(kind, "s")+"."+action, map[string]any{"team_id": c.Team, "service_uuid": r.UUID(), "uuid": part.UUID()})
		return 200, msg("Service " + strings.TrimSuffix(kind, "s") + " " + action + " request queued.")
	}
	r := c.Service(c.Param("uuid"))
	if action == "stop" {
		c.Authorize("stop", r)
	} else {
		c.Authorize("deploy", r)
	}
	status := service.CurrentStatus(c.App, r, service.Parts(c.DB, r))
	if action == "start" && strings.Contains(status, "running") {
		c.Fail(400, "Service is already running.")
	}
	if action == "stop" && (strings.Contains(status, "exited") || strings.Contains(status, "stopped")) {
		c.Fail(400, "Service is already stopped.")
	}
	args["id"], args["table"] = r.ID(), "services"
	if action == "start" {
		args["latest"] = true
	}
	if action == "stop" {
		args["docker_cleanup"] = c.Bool("docker_cleanup", true)
	}
	c.Jobs.Push(action+"_service", args)
	c.Audit("api.service."+map[string]string{"start": "deployed", "stop": "stopped", "restart": "restarted"}[action], map[string]any{"team_id": c.Team, "service_uuid": r.UUID(), "service_name": r.Str("name")})
	if action == "stop" {
		action = "stopp"
	}
	return 200, msg("Service " + action + "ing request queued.")
}

func checkServiceServer(c *Ctx, r *store.Row) *store.Row {
	server := app.ServerOf(c.DB, r)
	if server == nil || !app.Functional(c.DB, server) {
		c.Fail(400, "Server is not functional.")
	}
	if app.SettingsOf(c.DB, server).Bool("is_swarm_manager") {
		c.Fail(400, "This operation is not supported on Docker Swarm.")
	}
	return server
}
func serviceLogs(c *Ctx) (int, any) {
	if !c.Filled("sub_service_name") {
		c.Fail(400, "Sub service name is required.")
	}
	r := c.Service(c.Param("uuid"))
	c.Authorize("viewSensitive", r)
	name := c.Str("sub_service_name") + "-" + r.UUID()
	rows := remote.Try(c.R.Context(), c.Remote, app.ServerOf(c.DB, r), "docker ps -a --filter "+remote.Quote("label=coolify.serviceUuid="+r.UUID())+` --format '{{.ID}} {{.Names}} {{json (.Label "coolify.name")}}'`)
	id := ""
	for line := range strings.Lines(rows) {
		candidate, fields, _ := strings.Cut(line, " ")
		container, label, ok := strings.Cut(fields, " ")
		if container == name {
			id = candidate
			break
		}
		var value string
		if ok && id == "" && json.Unmarshal([]byte(label), &value) == nil && value == name {
			id = candidate
		}
	}
	if c.mcpOrigin && !valid.ContainerPattern.MatchString(id) && valid.ContainerPattern.MatchString(name) {
		for _, table := range []string{"service_applications", "service_databases"} {
			if c.DB.Exists(table, "service_id=? AND name=?", r.ID(), c.Str("sub_service_name")) && remote.Try(c.R.Context(), c.Remote, app.ServerOf(c.DB, r), "docker inspect --format '{{json .State}}' -- "+remote.Quote(name)) != "" {
				id = name
				break
			}
		}
	}
	if !valid.ContainerPattern.MatchString(id) {
		c.Fail(404, "Container not found.")
	}
	return readServiceLogs(c, r, id, c.Bool("show_timestamps", false))
}
func partLogs(c *Ctx, kind string) (int, any) {
	r, part := servicePart(c, kind, "viewSensitive")
	server := checkServiceServer(c, r)
	cn := part.Str("name") + "-" + r.UUID()
	state := remote.Try(c.R.Context(), c.Remote, server, "docker inspect --format '{{json .State}}' "+remote.Quote(cn))
	var data map[string]any
	if json.Unmarshal([]byte(state), &data) != nil || data == nil {
		c.Fail(400, "Service "+strings.TrimSuffix(kind, "s")+" container is not running.")
	}
	return readServiceLogs(c, r, cn, false)
}

var logBound = regexp.MustCompile(`^(?:\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:\d{2})?)?|\d{1,10}(?:\.\d{1,9})?|(?:\d{1,6}(?:\.\d{1,6})?(?:ns|us|ms|s|m|h)){1,6})$`)
var logColor = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func serviceLogCommand(id, lines, since, until string, timestamps, swarm bool) string {
	switch lines {
	case "-1", "all":
		lines = "all"
	default:
		n, err := strconv.Atoi(lines)
		if err != nil || n < 0 {
			n = 100
		}
		lines = strconv.Itoa(min(n, 10000))
	}
	cmd := "docker logs"
	if swarm {
		cmd = "docker service logs"
	}
	if until == "" {
		cmd += " -n " + lines
	}
	if timestamps {
		cmd += " --timestamps"
	}
	errs := valid.Errors{}
	for _, bound := range []struct{ name, value string }{{"since", since}, {"until", until}} {
		if bound.value == "" {
			continue
		}
		if !logBound.MatchString(bound.value) {
			errs.Add(bound.name, bound.name+" must be a timestamp such as 2026-12-17T19:15:00Z, a Unix timestamp, or a duration before now such as 2h or 1h30m.")
		}
		cmd += " --" + bound.name + " " + remote.Quote(bound.value)
	}
	if len(errs) > 0 {
		panic(app.InvalidAll(errs))
	}
	cmd += " " + remote.Quote(id) + " 2>&1"
	if until != "" && lines != "all" {
		cmd += " | tail -n " + lines
	}
	return "timeout -k 5s 30s " + cmd
}
func readServiceLogs(c *Ctx, r *store.Row, id string, timestamps bool) (int, any) {
	server := app.ServerOf(c.DB, r)
	cmd := serviceLogCommand(id, c.Str("lines"), c.Str("since"), c.Str("until"), timestamps, app.SettingsOf(c.DB, server).Bool("is_swarm_manager"))
	logs, err := remote.Run(c.R.Context(), c.Remote, server, cmd)
	if err != nil {
		c.Fail(500, "Failed to get service logs.")
	}
	secrets, locked := env.New(c.DB, r).LogSecrets(c.DB.All("environment_variables", "resourceable_type = ? AND resourceable_id = ?", app.Class("services"), r.ID()), true)
	return 200, map[string]any{"logs": env.RedactText(logColor.ReplaceAllString(logs, ""), secrets, locked)}
}

var resolverPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func updatePart(c *Ctx, kind string) (int, any) {
	c.NeedJSON()
	r, part := servicePart(c, kind, "update")
	fields := strings.Fields("human_name description image exclude_from_status is_log_drain_enabled")
	rules := valid.Rules{"human_name": {"nullable", "string", "max:255"}, "description": {"nullable", "string"}, "image": {"string"}, "exclude_from_status": {"boolean"}, "is_log_drain_enabled": {"boolean"}}
	if kind == "applications" {
		fields = append(fields, strings.Fields("url noindex_domains is_gzip_enabled traefik_certificate_resolver is_stripprefix_enabled is_force_https_enabled is_permanent_redirect_enabled redirect max_restart_count")...)
		for _, k := range strings.Fields("is_gzip_enabled is_stripprefix_enabled is_force_https_enabled is_permanent_redirect_enabled") {
			rules[k] = []any{"boolean"}
		}
		rules["url"] = valid.Domains
		rules["image"] = []any{"nullable", "string"}
		rules["noindex_domains"] = []any{"nullable", "array"}
		rules["noindex_domains.*"] = []any{"string"}
		rules["redirect"] = []any{"in:www,non-www,both"}
		rules["max_restart_count"] = []any{"integer", "min:0"}
		rules["traefik_certificate_resolver"] = []any{"nullable", "string", "max:255", resolverPattern}
	} else {
		fields = append(fields, "is_public", "public_port", "public_port_timeout")
		rules["is_public"] = []any{"boolean"}
		rules["public_port"] = []any{"nullable", "integer", "min:1", "max:65535"}
		rules["public_port_timeout"] = []any{"nullable", "integer", "min:1"}
	}
	var previous []string
	force := false
	if kind == "applications" && c.Session != nil {
		previous = valid.DomainList(part.Str("fqdn"))
		if c.Has("image") && !part.Blank("image") && !c.Filled("image") {
			panic(app.Invalid("image", "The image field is required."))
		}
		if c.Str("redirect") == "www" || c.Str("redirect") == "non-www" {
			raw := store.String(service.URL(part))
			if c.Has("url") {
				raw = c.Str("url")
			}
			if paired := redirectPair(raw); paired != raw {
				if !c.Has("url") {
					c.In["override_port"] = true
				}
				c.In["url"] = paired
			}
		}
		if c.Has("url") && !c.Bool("override_port", false) {
			m, _ := doc.ParseMap(r.Str("docker_compose_raw"))
			port := compose.ServicePort(m.Map("services").Map(part.Str("name")), r.Str("service_type"))
			for _, u := range valid.DomainList(c.Str("url")) {
				domain, ports := valid.SplitPorts(u, nil)
				own := store.String(ports[domain]) // a domain without a port routes to the required one
				if port != "" && own != "" && own != port && own != store.String(part.Map("domain_port_overrides")[domain]) {
					panic(app.Invalid("url", "Required port: "+port+". Confirm to use a different port."))
				}
			}
		}
		delete(c.In, "override_port")
	}
	if kind == "applications" && (c.R.URL.Query().Has("force_domain_override") || c.Session != nil) {
		force = c.Bool("force_domain_override", false)
		delete(c.In, "force_domain_override")
	}
	c.Check(fields, rules)
	changes := c.Only(fields...)
	server := app.ServerOf(c.DB, r)
	proxy := ""
	if kind == "databases" && c.Has("is_public") && part.Bool("is_public") != c.Bool("is_public", false) {
		if !can(c.Actor.Token, "deploy") && !can(c.Actor.Token, "root") {
			c.Fail(403, "Missing required permissions: deploy. Making a database public or private starts or stops its proxy on the server, so it needs a token with the deploy permission.")
		}
		proxy = "stop_database_proxy"
		if c.Bool("is_public", false) {
			proxy = "start_database_proxy"
		}
	}
	if c.Bool("is_log_drain_enabled", false) {
		s := app.SettingsOf(c.DB, server)
		if !s.Bool("is_logdrain_axiom_enabled") && !s.Bool("is_logdrain_custom_enabled") && !s.Bool("is_logdrain_newrelic_enabled") && !s.Bool("is_logdrain_cloudwatch_enabled") {
			panic(app.Invalid("is_log_drain_enabled", "Log drain is not enabled on the server for this service."))
		}
	}
	if kind == "applications" {
		fqdn := part.Str("fqdn")
		if c.Has("url") {
			delete(changes, "url")
			var urls, duplicates []string
			for _, raw := range valid.DomainList(c.Str("url")) {
				u := strings.ToLower(raw)
				if slices.Contains(urls, u) {
					if !slices.Contains(duplicates, raw) {
						duplicates = append(duplicates, raw)
					}
				} else {
					urls = append(urls, u)
				}
			}
			if !force {
				if len(duplicates) > 0 {
					panic(&app.Problem{Status: 422, Body: map[string]any{"message": "Validation failed.", "errors": []string{"The current request contains duplicate URLs: " + strings.Join(duplicates, ", ") + ". Use force_domain_override=true to proceed."}}})
				}
				CheckResourceDomains(c, c.DB, part.UUID(), urls)
			}
			fqdn = strings.Join(urls, ",")
			changes["fqdn"] = fqdn
			changes["domain_port_overrides"] = nil
		}
		if c.Session != nil && c.Has("description") && !c.Has("url") {
			changes["fqdn"], changes["domain_port_overrides"] = valid.SplitPorts(store.String(service.URL(part)), nil)
		}
		if c.Has("noindex_domains") {
			flags, _ := c.In["noindex_domains"].([]any)
			changes["noindex_domains"] = valid.NoindexDomains(flags, valid.DomainList(fqdn))
		}
		if c.Has("max_restart_count") {
			changes["restart_count"] = 0
			changes["restart_limit_reached"] = false
		}
		if c.Str("redirect") == "www" || c.Str("redirect") == "non-www" {
			www, bare := false, false
			for _, d := range valid.DomainList(fqdn) {
				if strings.HasPrefix(valid.SplitURL(d).Host, "www.") {
					www = true
				} else {
					bare = true
				}
			}
			if !www || !bare {
				panic(app.Invalid("redirect", "The www and non-www redirects need both a www and a non-www domain in url."))
			}
		}
	} else if c.Bool("is_public", part.Bool("is_public")) && (c.Has("is_public") || c.Has("public_port")) {
		port := part.Int("public_port")
		if c.Has("public_port") {
			port = store.ToInt(c.In["public_port"])
		}
		if port == 0 {
			panic(app.Invalid("public_port", "A public port is required when the database is public."))
		}
		c.checkPort(server, part)
		if c.DB.Exists("service_databases", "id != ? AND is_public = 1 AND public_port = ? AND service_id IN (SELECT id FROM services WHERE server_id = ? AND deleted_at IS NULL)", part.ID(), port, server.ID()) {
			c.Fail(400, "Public port already used by another database.")
		}
	}
	before := map[string]string{}
	for _, col := range part.T.Cols {
		before[col.Name] = fmt.Sprint(part.Get(col.Name))
	}
	c.DB.Tx(func(db *store.DB) error {
		db.Update(part, changes)
		if c.Filled("image") {
			raw, _ := doc.ParseMap(r.Str("docker_compose_raw"))
			s := raw.Map("services").Map(part.Str("name"))
			if s != nil && s.Str("image") != part.Str("image") {
				s.Set("image", part.Str("image"))
				db.Update(r, map[string]any{"docker_compose_raw": doc.Dump(raw, 10, 2)})
			}
		}
		if c.Has("image") || c.Has("url") || c.Has("redirect") || c.Has("noindex_domains") || c.Has("is_force_https_enabled") || c.Has("is_permanent_redirect_enabled") {
			if result, err := compose.Parse(db, r, 0); err != nil {
				panic(app.Invalid("docker_compose_raw", err.Error()))
			} else if result.Map("services") == nil && !r.Blank("docker_compose_raw") {
				panic(app.Invalid("docker_compose_raw", "Invalid Compose services."))
			}
		}
		return nil
	})
	if c.Session != nil && c.Has("url") {
		for _, key := range valid.DomainList(part.Str("fqdn")) {
			if !slices.Contains(previous, key) {
				expected := ""
				if ips := dns.Addresses(c.R.Context(), c.App, server); len(ips) > 0 {
					expected = ips[0]
				}
				dns.QueueCheck(c.App, c.DB, part, server, key, key, expected, false)
			}
		}
	}
	if proxy != "" {
		c.Jobs.Push(proxy, map[string]any{"table": part.T.Name, "id": part.ID()})
	}
	var changed []string
	now := c.DB.Find(part.T.Name, part.ID())
	for _, col := range now.T.Cols {
		if name := col.Name; name != "updated_at" && fmt.Sprint(now.Get(name)) != before[name] {
			changed = append(changed, name)
		}
	}
	if len(changed) > 0 {
		one := "service_" + strings.TrimSuffix(kind, "s")
		details := map[string]any{"team_id": c.Team, "service_uuid": r.UUID(), "uuid": part.UUID(), one + "_uuid": part.UUID(), one + "_name": part.Str("name"), "changed_fields": changed}
		if slices.Contains(changed, "is_public") || slices.Contains(changed, "public_port") {
			details["is_public"], details["public_port"] = now.Bool("is_public"), now.Get("public_port")
		}
		c.Audit("api."+one+".updated", details)
	}
	return 200, showPart(c, part, false)
}
