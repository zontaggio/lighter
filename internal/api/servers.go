package api

import (
	"golang.org/x/crypto/ssh"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/schedule"
	"github.com/zontaggio/lighter/internal/server"
	"github.com/zontaggio/lighter/internal/service"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

func (s *Server) serverRoutes() {
	s.on("GET /servers", "read", listServers)
	s.on("POST /servers", "write", saveServer)
	s.on("PATCH /servers/{uuid}", "write", saveServer)
	s.on("DELETE /servers/{uuid}", "delete", deleteServer)
	s.on("GET /servers/{uuid}", "read", getServer)
	s.on("GET /servers/{uuid}/domains", "read", serverDomains)
	s.on("GET /servers/{uuid}/resources", "read", func(c *Ctx) (int, any) { return 200, serverResources(c, c.Server(c.Param("uuid"))) })
	s.on("GET /servers/{uuid}/validate", "write", func(c *Ctx) (int, any) { return 405, msg("This endpoint has changed to a POST request.") })
	s.on("POST /servers/{uuid}/validate", "write", validateServer)
	s.on("POST /servers/{uuid}/host-key/reset", "write", resetHostKey)
	s.on("POST /servers/{uuid}/previous-ip/restore", "write", restoreIP)
}
func hostKeys(text string) (string, []string) {
	keys, prints := []string{}, []string{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			return "", []string{}
		}
		key := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
		if !slices.Contains(keys, key) {
			keys = append(keys, key)
			prints = append(prints, ssh.FingerprintSHA256(k)+" ("+k.Type()+")")
		}
	}
	return strings.Join(keys, "\n"), prints
}
func serverSettings(c *Ctx, r *store.Row) store.Show {
	st := app.SettingsOf(c.DB, r)
	for _, key := range []string{"ssh_host_key", "ssh_host_key_pending"} {
		_, prints := hostKeys(st.Str(key))
		st.With(key+"_fingerprints", prints)
	}
	st.With("is_build_server", app.BuildOnly(st))
	return c.Show(st, "geoip_maxmind_license_key")
}
func listServers(c *Ctx) (int, any) {
	out := []any{}
	for _, r := range c.DB.All("servers", "team_id=?", c.Team) {
		st := serverSettings(c, r)
		v := pick([]*store.Row{r}, "name", "uuid", "ip", "user", "port", "description")[0].ToMap()
		v["settings"] = st
		v["is_coolify_host"] = r.ID() == 0
		v["proxy"] = map[string]any{"redirect_enabled": true}
		for _, k := range []string{"is_usable", "is_reachable"} {
			v[k] = st.Row.Bool(k)
		}
		out = append(out, v)
	}
	return 200, out
}
func getServer(c *Ctx) (int, any) {
	r := c.Server(c.Param("uuid"))
	c.Authorize("view", r)
	defaultProxy(r)
	if c.Filled("resources") && c.Str("resources") != "0" {
		r.With("resources", serverResources(c, r))
	}
	r.With("settings", serverSettings(c, r)).With("is_coolify_host", r.ID() == 0).With("unreachable_notification_sent", server.UnreachableSent(c.DB, r))
	return 200, c.Show(r, "id", "proxy_error_page")
}
func defaultProxy(r *store.Row) {
	if r.Null("proxy") {
		r.With("proxy", map[string]any{"redirect_enabled": true})
	}
}
func (c *Ctx) nestedServer(r *store.Row, settingsSecrets bool) store.Show {
	defaultProxy(r)
	st := c.Show(app.SettingsOf(c.DB, r), "is_build_server", "geoip_maxmind_license_key", "patch_check_error", "patch_check_result")
	st.Secrets = settingsSecrets && c.ServerSensitive
	r.With("settings", st).With("is_coolify_host", r.ID() == 0)
	v := c.Show(r, "proxy_error_page")
	v.Secrets = c.ServerSensitive
	return v
}
func serverResources(c *Ctx, s *store.Row) []any {
	out := []any{}
	for _, t := range append(append([]string{"applications"}, access.DatabaseTables...), "services") {
		rows := server.Resources(c.DB, s, t)
		if t == "applications" {
			rows = append(rows, c.DB.All(t, "id IN (SELECT application_id FROM additional_destinations WHERE server_id=?)", s.ID())...)
		}
		for _, r := range rows {
			v := pick([]*store.Row{r}, "id", "uuid", "name", "created_at", "updated_at", "status")[0].ToMap()
			v["type"] = strings.ReplaceAll(app.Snake(t), "_", "-")
			if t == "applications" {
				v["status"] = applicationStatus(c.DB, r)
			} else if t == "services" {
				v["status"] = service.Status(service.Parts(c.DB, r))
			} else if !strings.Contains(r.Str("status"), ":") {
				v["status"] = r.Str("status") + ":unhealthy"
			}
			out = append(out, v)
		}
	}
	return out
}
func serverDomains(c *Ctx) (int, any) {
	s := c.Server(c.Param("uuid"))
	if c.Filled("uuid") {
		return 200, app.Domains(c.Application(c.Str("uuid")))
	}
	rows := server.Resources(c.DB, s, "applications")
	for _, svc := range server.Resources(c.DB, s, "services") {
		rows = append(rows, c.DB.All("service_applications", "service_id=?", svc.ID())...)
	}
	var out = []any{}
	if len(rows) == 0 {
		return 200, out
	}
	domains := []string{}
	for _, r := range rows {
		for _, u := range valid.DomainList(r.Str("fqdn")) {
			if h := valid.SplitURL(u).Host; h != "" {
				domains = append(domains, h)
			}
		}
	}
	if s.Str("ip") == "host.docker.internal" {
		for _, k := range []string{"public_ipv4", "public_ipv6"} {
			if ip := c.Settings().Str(k); ip != "" {
				out = append(out, map[string]any{"ip": ip, "domains": domains})
			}
		}
	}
	if len(out) == 0 {
		out = append(out, map[string]any{"ip": s.Str("ip"), "domains": domains})
	}
	return 200, out
}

var hostLabel = regexp.MustCompile("^[A-Za-z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")

func validHost(v any) []string {
	host := store.String(v)
	addr := host
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		addr = host[1 : len(host)-1]
	}
	if ip, e := netip.ParseAddr(addr); e == nil && ip.Zone() == "" && (addr == host || ip.Is6()) {
		return nil
	}
	if len(host) <= 253 && !slices.ContainsFunc(strings.Split(host, "."), func(label string) bool { return !hostLabel.MatchString(label) }) {
		return nil
	}
	return []string{"The ip must be a valid IPv4 address, IPv6 address, or hostname."}
}
func hostKeyValues(key string) map[string]any {
	values := map[string]any{"ssh_host_key": nil, "ssh_host_key_pending": nil, "ssh_host_key_trusted_at": nil, "ssh_host_key_source": nil}
	if key != "" {
		values["ssh_host_key"] = key
		values["ssh_host_key_source"] = "manual"
		values["ssh_host_key_trusted_at"] = store.Now()
	}
	return values
}

const badHostKey = "The SSH host key must contain public key lines (\"type base64\") or known_hosts lines."

func requireServerDeploy(c *Ctx, why string) {
	if !can(c.Actor.Token, "root") && !can(c.Actor.Token, "deploy") {
		if why != "" {
			why = ". " + why
		}
		c.Fail(403, "Missing required permissions: deploy"+why)
	}
}
func saveServer(c *Ctx) (int, any) {
	create := c.R.Method == "POST"
	if create {
		c.AuthorizeCreate("servers", nil)
	}
	c.NeedJSON()
	rules := valid.Rules{"name": {valid.Not(regexp.MustCompile(`[\x00-\x1f\x7f]`)), "string", "min:3", "max:255", valid.NamePattern}, "description": valid.Description, "ip": {"nullable", "string", valid.Func(validHost)}, "port": {"nullable", "integer", "between:1,65535"}, "private_key_uuid": {"nullable", "string"}, "user": {"nullable", "string", "max:255", valid.ServerUserPattern}, "proxy_type": {"nullable", "string"}, "server_role": {"nullable", "string", "in:deployment,build,both"}, "is_build_server": {"nullable", "boolean"}, "instant_validate": {"nullable", "boolean"}}
	advanced := valid.Rules{"concurrent_builds": {"integer", "min:1"}, "dynamic_timeout": {"integer", "min:1"}, "deployment_queue_limit": {"integer", "min:1"}, "server_disk_usage_notification_threshold": {"integer", "min:1", "max:100"}, "server_disk_usage_check_frequency": {"string"}, "server_disk_usage_notification_interval_hours": {"integer", "min:1", "max:720"}, "connection_timeout": {"integer", "min:1", "max:300"}, "is_terminal_enabled": {"nullable", "boolean"}, "wildcard_domain": {"nullable", "url"}, "public_ipv4": {"nullable", "ipv4"}, "public_ipv6": {"nullable", "ipv6"}, "server_timezone": {"filled", "string", valid.Func(func(v any) []string {
		if _, e := time.LoadLocation(store.String(v)); e != nil {
			return []string{"The server_timezone must be a valid timezone."}
		}
		return nil
	})}, "backup_compression_cpu_percentage": {"integer", "in:25,50,75,100"}}
	if create {
		if c.Session != nil {
			rules["scan_images"] = []any{"boolean"}
		}
		rules["ip"][0] = "required"
		rules["private_key_uuid"][0] = "required"
		rules["ssh_host_key"] = []any{"nullable", "string", "max:16384"}
	} else {
		for k, v := range advanced {
			rules[k] = v
		}
	}
	fields := []string{}
	for k := range rules {
		fields = append(fields, k)
	}
	errs := c.Errors(fields, rules, valid.NameMessages, valid.Messages{"name.not_regex": "The name must not contain control characters such as new lines.", "user.regex": "The User may only contain letters, numbers, dots, hyphens, and underscores.", "private_key_uuid.required": "This field is required.", "ip.required": "This field is required."})
	key, _ := hostKeys(c.Str("ssh_host_key"))
	if create && c.Filled("ssh_host_key") && key == "" && len(errs["ssh_host_key"]) == 0 {
		if errs == nil {
			errs = valid.Errors{}
		}
		errs.Add("ssh_host_key", badHostKey)
	}
	if len(errs) > 0 {
		panic(app.InvalidAll(errs))
	}
	if c.Has("server_disk_usage_check_frequency") {
		if _, err := schedule.Parse(c.Str("server_disk_usage_check_frequency")); err != nil {
			panic(app.Invalid("server_disk_usage_check_frequency", "Invalid Cron / Human expression for Disk Usage Check Frequency."))
		}
	}
	values := c.Only("name", "description", "ip", "user", "port")
	settings := map[string]any{}
	ip, port := c.Str("ip"), store.ToInt(c.In["port"])
	var r *store.Row
	if create {
		values["team_id"] = c.Team
		if !c.Filled("name") {
			values["name"] = "server-" + store.NewID()
		}
		if !c.Filled("user") {
			values["user"] = "root"
		}
		if port == 0 {
			port = 22
			values["port"] = port
		}
		settings = hostKeyValues(key)
	} else {
		r = c.Server(c.Param("uuid"))
		c.Authorize("update", r)
		if server.Transferred(r) {
			for _, k := range []string{"ip", "port", "user", "private_key_uuid"} {
				if !c.Filled(k) {
					continue
				}
				if k == "private_key_uuid" && c.DB.Exists("private_keys", "id=? AND team_id=? AND uuid=?", r.Int("private_key_id"), c.Team, c.Str(k)) {
					continue
				}
				if k == "private_key_uuid" || r.Str(k) != c.Str(k) {
					panic(app.Invalid(k, "This field cannot be changed on a transferred server."))
				}
			}
		}
		if ip == "" {
			ip = r.Str("ip")
			delete(values, "ip")
		}
		if port == 0 {
			port = r.Int("port")
			delete(values, "port")
		}
		for k := range advanced {
			if c.Has(k) && !(r.ID() == 0 && strings.HasPrefix(k, "public_ip")) {
				settings[k] = c.In[k]
			}
		}
	}
	role := c.Str("server_role")
	if c.Filled("is_build_server") {
		build := c.Bool("is_build_server", false)
		if role != "" && (role == "build") != build {
			panic(app.Invalid("is_build_server", "is_build_server is deprecated and conflicts with server_role. Send only server_role."))
		}
		if build {
			role = "build"
		} else if role == "" && !create && app.BuildOnly(app.SettingsOf(c.DB, r)) {
			role = "both"
		}
	}
	if create && role == "" {
		role = "both"
	}
	if role != "" {
		if !create && role == "deployment" && c.DB.Exists("github_runner_configs", "server_id=? AND is_enabled=1", r.ID()) {
			panic(app.Invalid("server_role", "Disable GitHub Actions runners before changing to deployments only."))
		}
		if !create && role == "build" && !app.BuildOnly(app.SettingsOf(c.DB, r)) && len(serverResources(c, r)) > 0 {
			panic(app.Invalid("server_role", "A server with existing resources cannot be configured as build only."))
		}
		settings["server_role"] = role
		settings["is_build_server"] = role == "build"
	}
	proxy := strings.ToUpper(c.Str("proxy_type"))
	if proxy != "" && !slices.Contains([]string{"TRAEFIK", "CADDY", "NONE", "NGINX"}, proxy) {
		c.Fail(422, "Invalid proxy type.")
	}
	if c.Filled("private_key_uuid") {
		k := c.need(c.DB.One("private_keys", "team_id=? AND uuid=?", c.Team, c.Str("private_key_uuid")), "Private key not found.")
		values["private_key_id"] = k.ID()
	}
	ip = app.NormalizeHost(ip)
	if existing := c.DB.One("servers", "ip=? AND port=?", ip, port); existing != nil && (create || r.ID() != existing.ID()) {
		c.Fail(400, "A server with this IP/Domain and SSH port is already in use.")
	}
	event := "updated"
	if create {
		if proxy == "" {
			proxy = "TRAEFIK"
		}
		values["proxy"] = map[string]any{"type": proxy, "status": "exited"}
		r = c.DB.Create("servers", values)
		if c.Session != nil && c.Bool("scan_images", false) {
			settings["is_image_scan_enabled"] = true
		}
		event = "created"
	} else {
		if proxy != "" && proxy != server.ProxyType(r) {
			requireServerDeploy(c, "Changing the proxy type starts the new proxy on the server, so it needs a token with the deploy permission.")
			values["proxy"] = map[string]any{"type": proxy, "status": "exited"}
		}
		c.DB.Update(r, values)
	}
	if len(settings) > 0 {
		c.DB.Update(app.SettingsOf(c.DB, r), settings)
	}
	if c.Bool("instant_validate", false) {
		c.Jobs.Push("validate_server", map[string]any{"server": r.ID()})
	}
	c.Audit("api.server."+event, map[string]any{"team_id": c.Team, "server_uuid": r.UUID(), "server_name": r.Str("name")})
	return 201, map[string]any{"uuid": r.UUID()}
}
func managedServer(c *Ctx) *store.Row {
	r := c.Server(c.Param("uuid"))
	c.Authorize("update", r)
	if server.Transferred(r) {
		c.Fail(422, "This server was transferred to another Lighter instance.")
	}
	return r
}
func validateServer(c *Ctx) (int, any) {
	r := managedServer(c)
	c.Check(nil, valid.Rules{"install": {"boolean"}})
	kind, message := "validate_server", "Validation started."
	if c.Bool("install", false) {
		requireServerDeploy(c, "Installing the server runs commands on it and starts the proxy, so it needs a token with the deploy permission.")
		kind, message = "validate_and_install_server", "Validation and installation started."
	}
	c.Jobs.Push(kind, map[string]any{"server": r.ID()})
	return 201, msg(message)
}
func resetHostKey(c *Ctx) (int, any) {
	r := managedServer(c)
	c.NeedPassword()
	c.Check(nil, valid.Rules{"ssh_host_key": {"nullable", "string", "max:16384"}})
	key, prints := hostKeys(c.Str("ssh_host_key"))
	if c.Filled("ssh_host_key") && key == "" {
		panic(app.Invalid("ssh_host_key", badHostKey))
	}
	c.DB.Update(app.SettingsOf(c.DB, r), hostKeyValues(key))
	c.DropConnection(r.ID())
	c.Jobs.Push("server_connection_check", map[string]any{"server": r.ID()})
	return 200, map[string]any{"message": "Host key reset.", "ssh_host_key_fingerprints": prints}
}
func restoreIP(c *Ctx) (int, any) {
	r := c.Server(c.Param("uuid"))
	c.Authorize("update", r)
	if !server.RestoreIP(c.DB, r) {
		c.Fail(422, "The previous IP address cannot be restored. Set the IP address manually.")
	}
	c.Jobs.Push("validate_server", map[string]any{"server": r.ID()})
	return 200, msg("Previous IP address restored. Validation started.")
}
func deleteServer(c *Ctx) (int, any) {
	r := c.Server(c.Param("uuid"))
	c.Authorize("delete", r)
	c.NeedPassword()
	for _, k := range []string{"remove_ssh_key", "delete_from_provider", "remove_resources_from_server"} {
		if _, ok := c.In[k].(bool); ok {
			continue
		}
		if c.Has(k) && !slices.Contains([]string{"true", "false", "0", "1"}, c.Str(k)) {
			c.Fail(422, k+" must be a boolean.")
		}
	}
	cloud, remove, force := c.Bool("delete_from_provider", false), c.Bool("remove_ssh_key", false), c.Bool("force", false)
	archive := server.Transferred(r)
	if archive && (cloud || remove) {
		c.Fail(422, "This server is managed by another Lighter instance. Delete its cloud server or SSH key from that instance.")
	}
	hasResources := false
	for _, table := range access.ResourceTables {
		if len(server.Resources(c.DB, r, table)) > 0 {
			hasResources = true
			break
		}
	}
	if hasResources && !force && !archive {
		c.Fail(400, "Server has resources. Use ?force=true to delete all resources and the server, or delete resources manually first.")
	}
	if r.ID() == 0 {
		c.Fail(400, "Local server cannot be deleted.")
	}
	if cloud {
		if _, e := server.CloudDeletionToken(c.DB, r); e != nil {
			c.Fail(422, e.Error())
		}
	}
	if !archive && (force || cloud) {
		requireServerDeploy(c, "Deleting the resources or the cloud server needs a token with the deploy permission.")
	}
	if remove && !cloud {
		if hasResources {
			c.Fail(422, "Delete the resources of the server first, then delete the server with remove_ssh_key.")
		}
		if !app.SettingsOf(c.DB, r).Bool("is_reachable") {
			c.Fail(422, "The server is not reachable, so the SSH key cannot be removed from it. Delete the server without remove_ssh_key.")
		}
		if e := server.RemoveServerKey(c.R.Context(), c.App, r); e != nil {
			c.Fail(422, "The SSH key was not removed from the server, so the server was not deleted: "+e.Error())
		}
	}
	if archive && !hasResources {
		c.DB.Purge(r)
	} else {
		c.DB.Delete(r)
		c.Jobs.Push("delete_server", map[string]any{"server": r.ID(), "delete_from_provider": cloud, "local_only": archive || !c.Bool("remove_resources_from_server", true)})
	}
	c.Audit("api.server.deleted", map[string]any{"team_id": c.Team, "server_uuid": r.UUID(), "archive": archive, "force": force, "delete_from_provider": cloud, "remove_ssh_key": remove})
	return 200, msg("Server deleted.")
}
