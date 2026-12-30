package api

import (
	"fmt"
	"maps"
	"net"
	"net/url"
	"strings"
	"time"

	"jangada/internal/app"
	"jangada/internal/server"
	"jangada/internal/store"
	"jangada/internal/valid"
)

func (s *Server) transferRoutes() {
	s.on("GET /servers/{uuid}/transfer", "read write", transferStatus)
	s.on("POST /servers/{uuid}/transfer/complete", "write", completeTransfer)
	s.on("POST /servers/{uuid}/migrate", "write", migrateServer)
	s.on("GET /servers/import/check", "write", checkImport)
	s.on("POST /servers/import", "write", importServer)
}
func transferStatus(c *Ctx) (int, any) {
	h := c.Server(c.Param("uuid"))
	c.Authorize("view", h)
	meta := h.Map("server_metadata")
	migration := meta["migration"]
	if m, ok := migration.(map[string]any); ok && !c.Actor.Allow("update", h) {
		m = maps.Clone(m)
		delete(m, "log")
		delete(m, "error")
		migration = m
	}
	t, _ := meta["transfer"].(map[string]any)
	info := map[string]any{}
	for _, k := range strings.Fields("status export_id imported_at claimed_at transferred_at target_instance_url") {
		if v, ok := t[k]; ok {
			info[k] = v
		}
	}
	var transfer any = info
	if len(info) == 0 {
		transfer = []any{}
	}
	return 200, map[string]any{"server_uuid": h.UUID(), "transfer": transfer, "migration": migration}
}
func targetError(address string) string {
	u, e := url.Parse(address)
	if e != nil || u.Hostname() == "" || u.Scheme == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "A valid target instance URL is required (e.g. https://coolify.example.com)."
	}
	if u.Scheme != "https" {
		return "The target instance URL must use https, because the transfer sends credentials."
	}
	ip := net.ParseIP(u.Hostname())
	if strings.EqualFold(u.Hostname(), "localhost") || ip != nil && (!ip.IsGlobalUnicast() || ip.IsPrivate()) {
		return "The target URL must be a public address."
	}
	return ""
}
func completeTransfer(c *Ctx) (int, any) {
	h := c.Server(c.Param("uuid"))
	c.Authorize("update", h)
	c.Check(nil, valid.Rules{"export_id": {"nullable", "string"}, "target_instance_url": {"nullable", "string"}})
	address := strings.TrimRight(c.Str("target_instance_url"), "/")
	if address != "" {
		if e := targetError(address); e != "" {
			panic(app.InvalidAll(valid.Errors{"target_instance_url": {e}}))
		}
	}
	if h.ID() == 0 {
		c.Fail(422, "Cannot transfer the Jangada host itself.")
	}
	server.MarkTransferred(c.App, h, address, c.Str("export_id"), false)
	c.Audit("api.server.transfer_completed", map[string]any{"server_uuid": h.UUID(), "team_id": c.Team})
	return 200, map[string]any{"server_uuid": h.UUID(), "message": "Server marked as transferred. Automations disabled on this instance."}
}
func migrateServer(c *Ctx) (int, any) {
	if !c.Sensitive || c.Actor.Role(c.Team) != "owner" {
		c.Fail(403, "Migrating a server requires a token with read:sensitive (or root) ability and the owner team role.")
	}
	h := c.Server(c.Param("uuid"))
	c.Authorize("transfer", h)
	c.NeedJSON()
	c.Check([]string{"target_url", "target_token"}, valid.Rules{"target_url": {"required", "string", "url"}, "target_token": {"required", "string"}}, valid.Messages{"target_url.required": "This field is required.", "target_token.required": "This field is required."})
	if e := targetError(c.Str("target_url")); e != "" {
		c.Fail(422, e)
	}
	m, e := server.StartMigration(c.R.Context(), c.App, h, c.Str("target_url"), c.Str("target_token"))
	if e != nil {
		c.Fail(422, e.Error())
	}
	return 202, map[string]any{"server_uuid": h.UUID(), "migration": m, "message": "Transfer started. Follow it with GET /api/v1/servers/" + h.UUID() + "/transfer."}
}
func checkImport(c *Ctx) (int, any) {
	requireServerDeploy(c, "")
	c.AuthorizeCreate("servers", nil)
	c.Check(nil, valid.Rules{"server_uuid": {"required", "string"}, "ip": {"required", "string", valid.Func(validHost)}, "port": {"nullable", "integer", "between:1,65535"}, "schema_version": {"nullable", "integer"}, "system_github_apps": {"nullable", "array", "max:100"}, "system_gitlab_apps": {"nullable", "array", "max:100"}, "system_github_apps.*": {"string", "max:64"}, "system_gitlab_apps.*": {"string", "max:64"}}, valid.Messages{"server_uuid.required": "This field is required.", "ip.required": "This field is required."})
	missing := map[string][]string{}
	for _, provider := range []string{"github", "gitlab"} {
		missing[provider] = []string{}
		ids, _ := c.In["system_"+provider+"_apps"].([]any)
		for _, id := range ids {
			if !c.DB.Exists(provider+"_apps", "is_system_wide=1 AND uuid=?", id) {
				missing[provider] = append(missing[provider], store.String(id))
			}
		}
	}
	ip := c.Str("ip")
	port := c.Str("port")
	if port == "" {
		port = "22"
	}
	version := c.Str("schema_version")
	uuid := c.Str("server_uuid")
	var checks []any
	var failures []string
	add := func(label string, ok bool, reason string) {
		var message any
		if !ok {
			failures = append(failures, reason)
			message = reason
		}
		checks = append(checks, map[string]any{"label": label, "message": message, "ok": ok})
	}
	add("the transfer bundle version is supported", version == "" || version == "1", "This instance reads transfer bundle version 1, but the source sends version "+version+". Upgrade both instances to the same Jangada version.")
	add("the team can have one more server", true, "")
	except := int64(-1)
	if archive := server.Archive(c.DB, c.Team, uuid); archive != nil {
		except = archive.ID()
		add("the archived copy of this server on this instance is replaced", true, "")
	} else {
		add("no server with the same UUID exists", !c.DB.Exists("servers", "uuid=?", uuid), "A server with UUID "+uuid+" already exists on this instance. Delete/transfer it first, or import with preserve_uuids=false.")
	}
	add("no server with the same IP and SSH port exists", !c.DB.Exists("servers", "ip=? AND port=? AND id<>?", ip, port, except), "A server with IP/domain "+ip+" and SSH port "+port+" already exists on this instance. Remove it first.")
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, e := dialer.DialContext(c.R.Context(), "tcp", net.JoinHostPort(ip, port))
	if e == nil {
		conn.Close()
	}
	add("the target can reach the SSH port of the server ("+ip+":"+port+")", e == nil, "This instance cannot reach the server at "+ip+":"+port+". Allow SSH from this instance to the server, then transfer again.")
	status, message := 200, "This instance can import the server."
	if len(failures) > 0 {
		status, message = 422, strings.Join(failures, " ")
	}
	return status, map[string]any{"message": message, "checks": checks, "missing_system_sources": missing}
}
func importServer(c *Ctx) (status int, response any) {
	defer func() {
		if problem := recover(); problem != nil {
			if err, ok := problem.(error); ok && strings.HasPrefix(err.Error(), "store: ") {
				status, response = 422, msg("A database error occurred.")
				return
			}
			panic(problem)
		}
	}()
	requireServerDeploy(c, "")
	c.AuthorizeCreate("servers", nil)
	c.NeedJSON()
	c.Check([]string{"bundle", "dry_run", "preserve_uuids", "adopt_mode"}, valid.Rules{"bundle": {"required", "array"}, "dry_run": {"boolean", "nullable"}, "preserve_uuids": {"boolean", "nullable"}, "adopt_mode": {"boolean", "nullable"}}, valid.Messages{"bundle.required": "This field is required."})
	b, _ := c.In["bundle"].(map[string]any)
	if errs := server.BundleErrors(b); len(errs) > 0 {
		message := errs[0]
		if len(errs) > 1 {
			message += fmt.Sprintf(" (and %d more errors)", len(errs)-1)
		}
		return 422, map[string]any{"message": message, "errors": valid.Errors{"bundle": errs}}
	}
	h := b["server"].(map[string]any)
	if errs := valid.Check(h, valid.Rules{"uuid": {"required", "string"}, "name": {"nullable", "string", "max:255"}, "ip": {"required", "string", valid.Func(validHost)}, "port": {"required", "integer", "between:1,65535"}, "user": {"nullable", "string", "max:255", valid.ServerUserPattern}}); len(errs) > 0 {
		panic(app.InvalidAll(errs))
	}
	if settings, ok := h["settings"].(map[string]any); ok && settings["ssh_host_key"] != nil {
		raw := store.String(settings["ssh_host_key"])
		keys, _ := hostKeys(raw)
		if raw != "" && keys == "" {
			c.Fail(422, "Invalid SSH host key.")
		}
		settings["ssh_host_key"] = keys
	}
	if c.Bool("adopt_mode", true) && !c.Bool("preserve_uuids", true) {
		panic(app.InvalidAll(valid.Errors{"preserve_uuids": {"Adopt mode keeps the running containers, so it needs the original UUIDs. Import with preserve_uuids=true."}}))
	}
	if c.Bool("dry_run", false) {
		return 200, server.PreviewBundle(c.DB, b, c.Bool("preserve_uuids", true))
	}
	result, e := server.ImportHost(c.R.Context(), c.App, c.Team, b, c.Bool("preserve_uuids", true))
	if e != nil {
		c.Fail(422, e.Error())
	}
	c.Audit("api.server.imported", map[string]any{"team_id": c.Team, "server_uuid": result["server_uuid"], "export_id": result["export_id"]})
	return 201, result
}
