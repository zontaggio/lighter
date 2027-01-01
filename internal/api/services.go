package api

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/compose"
	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/env"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/service"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

func (s *Server) serviceRoutes() {
	imports := "/services/{uuid}/databases/{part}/imports"
	s.on("POST "+imports+"/uploads", "write", serviceImport)
	s.on("POST "+imports, "write", serviceImport)
	s.on("GET "+imports+"/{activity}", "read", serviceImport)
	s.on("GET /services", "read", listServices)
	s.on("POST /services", "write", saveService)
	s.on("GET /services/{uuid}", "read", getService)
	s.on("PATCH /services/{uuid}", "write", saveService)
	s.on("DELETE /services/{uuid}", "delete", deleteService)
	s.on("GET /services/{uuid}/logs", "read:sensitive", serviceLogs)
	for _, kind := range []string{"", "applications", "databases"} {
		base := "/services/{uuid}"
		if kind != "" {
			base += "/" + kind
			s.on("GET "+base, "read", func(c *Ctx) (int, any) {
				r := c.Service(c.Param("uuid"))
				c.Authorize("view", r)
				rows := c.DB.All("service_"+kind, "service_id = ? ORDER BY id", r.ID())
				shown := make([]store.Show, len(rows))
				for i, row := range rows {
					shown[i] = showPart(c, row, false)
				}
				return 200, shown
			})
			base += "/{part}"
			s.on("GET "+base, "read", func(c *Ctx) (int, any) { _, part := servicePart(c, kind, "view"); return 200, showPart(c, part, false) })
			s.on("PATCH "+base, "write", func(c *Ctx) (int, any) { return updatePart(c, kind) })
			s.on("GET "+base+"/logs", "read:sensitive", func(c *Ctx) (int, any) { return partLogs(c, kind) })
			if kind == "applications" {
				s.on("POST "+base+"/logs", "read:sensitive", func(c *Ctx) (int, any) { return partLogs(c, kind) })
			}
		}
		for _, action := range []string{"start", "stop", "restart"} {
			if kind != "databases" {
				s.on("GET "+base+"/"+action, "deploy", func(c *Ctx) (int, any) {
					c.W.Header().Set("Allow", "POST")
					return 405, msg("This endpoint has changed to a POST request.")
				})
			}
			s.on("POST "+base+"/"+action, "deploy", func(c *Ctx) (int, any) { return serviceAction(c, kind, action) })
		}
	}
}

func showPart(c *Ctx, r *store.Row, nested bool) store.Show {
	except := []string{"is_domain_removed", "domain_port_overrides", "domain_dns_statuses"}
	if r.Has("fqdn") {
		r.With("url", service.URL(r))
	} else if !nested {
		except = append(except, "service_id")
	}
	if !nested {
		except = append(except, "id")
	}
	return c.Show(r, except...)
}
func showService(c *Ctx, r *store.Row) store.Show {
	parts := service.Parts(c.DB, r)
	apps, dbs := []store.Show{}, []store.Show{}
	for _, part := range parts {
		if part.T.Name == "service_applications" {
			apps = append(apps, showPart(c, part, true))
		} else {
			dbs = append(dbs, showPart(c, part, true))
		}
	}
	r.With("applications", apps).With("databases", dbs).With("status", service.CurrentStatus(c.App, r, parts))
	server := app.ServerOf(c.DB, r)
	r.With("server_status", server != nil && app.Functional(c.DB, server))
	if server != nil {
		shown := c.nestedServer(server, false)
		r.With("server", shown)
		if c.ServerSensitive {
			if dest := app.Morph(c.DB, r, "destination"); dest != nil {
				r.With("destination", c.Show(dest.With("server", c.nestedServer(c.DB.Find("servers", server.ID()), true))))
			}
		}
	}
	view := c.Show(r, "id")
	view.Secrets = c.CanReadSecrets(r)
	return view
}
func listServices(c *Ctx) (int, any) {
	where, args := c.Actor.Visible("services", c.Team)
	rows := c.DB.All("services", "environment_id IN (SELECT e.id FROM environments e JOIN projects p ON p.id=e.project_id WHERE p.team_id=?) AND "+where, append([]any{c.Team}, args...)...)
	out := make([]store.Show, len(rows))
	for i, r := range rows {
		r.With("laravel_through_key", c.DB.Find("environments", r.Get("environment_id")).Int("project_id"))
		out[i] = showService(c, r)
	}
	return 200, out
}
func getService(c *Ctx) (int, any) {
	r := c.Service(c.Param("uuid"))
	c.Authorize("view", r)
	return 200, showService(c, r)
}

func saveService(c *Ctx) (int, any) {
	create := c.R.Method == "POST"
	deploy := c.Bool("instant_deploy", false)
	if create && deploy {
		c.requireDatabaseDeploy()
	}
	c.NeedJSON()
	var r *store.Row
	if !create {
		r = c.Service(c.Param("uuid"))
		c.Authorize("update", r)
		if c.Has("redact_all_env_values_in_logs") || c.Has("include_coolify_default_variables") {
			c.Authorize("manageEnvironment", r)
		}
		if deploy {
			c.requireDatabaseDeploy()
			c.Authorize("deploy", r)
		}
	}
	fields := strings.Fields("name description instant_deploy docker_compose_raw connect_to_docker_network urls force_domain_override is_container_label_escape_enabled redact_all_env_values_in_logs")
	rules := valid.Rules{"name": valid.OptionalName[1:], "description": valid.Description, "instant_deploy": {"boolean"}, "docker_compose_raw": {"nullable", "string"}, "connect_to_docker_network": {"boolean"}, "urls": {"nullable", "array"}, "urls.*": {"array:name,url"}, "urls.*.name": {"required", "string"}, "urls.*.url": valid.Domains, "force_domain_override": {"boolean"}, "is_container_label_escape_enabled": {"boolean"}, "redact_all_env_values_in_logs": {"boolean"}}
	if create {
		if c.Session != nil {
			fields = append(fields, "submission")
			rules["submission"] = []any{"string|size:24"}
		}
		fields = append(fields, strings.Fields("type project_uuid server_uuid destination_uuid environment_name environment_uuid tags")...)
		rules["type"] = []any{"string", "required_without:docker_compose_raw"}
		rules["docker_compose_raw"] = []any{"string", "required_without:type"}
		for _, k := range []string{"project_uuid", "server_uuid"} {
			rules[k] = []any{"required", "string"}
		}
		for _, k := range []string{"environment_name", "environment_uuid", "destination_uuid"} {
			rules[k] = []any{"nullable", "string"}
		}
		rules["tags"] = []any{"nullable", "array"}
		rules["tags.*"] = []any{"string", "min:2"}
	} else {
		fields = append(fields, "include_coolify_default_variables")
		rules["include_coolify_default_variables"] = []any{"boolean"}
	}
	c.Check(fields, rules, valid.NameMessages, valid.Messages{"urls.*.array": "An item in the urls array has invalid fields. Only name and url fields are supported."})
	values := c.Only("name", "description", "connect_to_docker_network", "is_container_label_escape_enabled", "redact_all_env_values_in_logs", "include_coolify_default_variables")
	if create {
		if c.Filled("type") && c.Filled("docker_compose_raw") {
			c.Fail(422, "You cannot provide both service type and docker_compose_raw. Use one or the other.")
		}
		if !c.Filled("environment_name") && !c.Filled("environment_uuid") {
			c.Fail(422, "You need to provide at least one of environment_name or environment_uuid.")
		}
		project := c.Project(c.Str("project_uuid"))
		e := c.Environment(project, c.Str("environment_name"))
		if e == nil {
			e = c.Environment(project, c.Str("environment_uuid"))
		}
		if e == nil {
			c.Fail(404, "Environment not found.")
		}
		c.AuthorizeCreate("services", e)
		server := c.Server(c.Str("server_uuid"))
		c.Authorize("placeResource", server)
		if app.BuildOnly(app.SettingsOf(c.DB, server)) {
			panic(app.Invalid("server_uuid", "The specified server is configured as a build server and cannot host resources."))
		}
		dests := append(c.DB.All("standalone_dockers", "server_id = ?", server.ID()), c.DB.All("swarm_dockers", "server_id = ?", server.ID())...)
		if len(dests) == 0 {
			c.Fail(400, "Server has no destinations.")
		}
		dest := dests[0]
		if len(dests) > 1 {
			if !c.Has("destination_uuid") {
				c.Fail(400, "Server has multiple destinations and you do not set destination_uuid.")
			}
			i := slices.IndexFunc(dests, func(d *store.Row) bool { return d.UUID() == c.Str("destination_uuid") })
			if i < 0 {
				panic(app.Invalid("destination_uuid", "Provided destination_uuid does not belong to the specified server."))
			}
			dest = dests[i]
		}
		values["environment_id"], values["server_id"], values["destination_id"], values["destination_type"] = e.ID(), server.ID(), dest.ID(), app.Class(dest.T.Name)
		if c.Filled("type") {
			key, t, ok := service.Lookup(c.Str("type"))
			if !ok {
				return 404, map[string]any{"message": "Invalid service type.", "valid_service_types": service.Templates()}
			}
			values["service_type"], values["docker_compose_raw"] = key, t.Compose
			if !c.Filled("name") {
				id := store.NewID()
				values["uuid"], values["name"] = id, key+"-"+id
			}
			if key == "pgadmin" || key == "databasus" || key == "redis-insight" {
				values["connect_to_docker_network"] = true
			}
		} else if !c.Filled("name") {
			values["name"] = "service-" + app.Secret(10)
		}
	}
	if c.Has("docker_compose_raw") {
		b, err := base64.StdEncoding.DecodeString(c.Str("docker_compose_raw"))
		if err != nil || !utf8.Valid(b) {
			panic(app.Invalid("docker_compose_raw", "The docker_compose_raw should be base64 encoded."))
		}
		m, err := doc.ParseMap(string(b))
		if err != nil {
			panic(app.Invalid("docker_compose_raw", "Invalid YAML format: "+err.Error()))
		}
		if m.Map("services") == nil || create && c.Session != nil && m.Map("services").Len() == 0 {
			panic(app.Invalid("docker_compose_raw", `Docker Compose file must contain a "services" section`))
		}
		if !create && !can(c.Actor.Token, "deploy") && !can(c.Actor.Token, "root") && newServiceFileContent(c, r, m.Map("services")) {
			c.Fail(403, "Missing required permissions: deploy. Lighter writes the file content on the server immediately, so it needs a token with the deploy permission.")
		}
		values["docker_compose_raw"] = string(b)
	}
	if create && values["uuid"] == nil {
		values["uuid"] = store.NewID()
	}
	// Give retries of the same browser form the same identity, including
	// concurrent requests that both pass the remote Compose check.
	retry := create && c.Session != nil && c.Filled("submission")
	if retry {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%d/%d/%v/%s", c.Team, c.Session.User, values["environment_id"], c.Str("submission"))))
		values["uuid"] = fmt.Sprintf("%x", sum[:12])
	}
	var repeated bool
	var checked *remote.Error
	trial := errors.New("trial")
	save := func(db *store.DB, try bool) error {
		old := ""
		if create {
			if retry {
				if existing := db.ByUUID("services", values["uuid"].(string)); existing != nil {
					r = existing
					repeated = true
					return nil
				}
			}
			r = db.Create("services", values)
		} else {
			r = db.Find("services", r.ID())
			old = r.Str("docker_compose_raw")
			db.Update(r, values)
		}
		env.Authorize(db, r, old, r.Str("docker_compose_raw"), "docker_compose_raw")
		if _, err := compose.Parse(db, r, 0); err != nil {
			return err
		}
		if try && old != r.Str("docker_compose_raw") {
			return trial
		}
		if create {
			applyServiceURLs(c, db, r)
			c.creationTags(db, r)
		}
		return nil
	}
	server := app.ServerOf(c.DB, c.DB.New("services", values))
	if !create {
		server = app.ServerOf(c.DB, r)
	}
	try := c.Has("docker_compose_raw") && server != nil && app.Functional(c.DB, server)
	err := c.DB.Tx(func(db *store.DB) error { return save(db, try) })
	if err == trial { // Docker on the server checks the file, which takes too long for a transaction
		cmd := "docker compose --project-directory " + remote.Quote(service.Workdir(c.App, r)) + " -f - config --no-interpolate --no-path-resolution -q"
		if server.Str("user") != "root" {
			cmd = "sudo " + cmd
		}
		err = remote.Input(c.R.Context(), c.Remote, server, cmd, r.Str("docker_compose"))
		if errors.As(err, &checked) && checked.Code != 124 && checked.Code != 255 {
			err = errors.New("Docker Compose rejected the file, so it was not saved.\n" + checked.Error())
		} else {
			err = c.DB.Tx(func(db *store.DB) error { return save(db, false) })
		}
	}
	if err != nil {
		panic(app.Invalid("docker_compose_raw", err.Error()))
	}
	if !create {
		applyServiceURLs(c, c.DB, r)
	}
	if deploy && !repeated {
		c.Jobs.Push("start_service", map[string]any{"id": r.ID()})
	}
	domains := []string{}
	for _, part := range c.DB.All("service_applications", "service_id = ? AND fqdn IS NOT NULL ORDER BY fqdn", r.ID()) {
		if !part.Blank("fqdn") {
			domains = append(domains, part.Str("fqdn"))
		}
	}
	status, event := 200, "updated"
	if create {
		status, event = 201, "created"
	}
	if !repeated {
		c.Audit("api.service."+event, map[string]any{"team_id": c.Team, "service_uuid": r.UUID(), "service_name": r.Str("name")})
	}
	return status, map[string]any{"uuid": r.UUID(), "domains": domains}
}

func applyServiceURLs(c *Ctx, db *store.DB, r *store.Row) {
	items, _ := c.In["urls"].([]any)
	var errs []string
	seen := map[string]bool{}
	for _, v := range items {
		item, _ := v.(map[string]any)
		for _, d := range valid.DomainList(valid.NormalizeDomains(store.String(item["url"]))) {
			if seen[d] && !c.Bool("force_domain_override", false) {
				errs = append(errs, "The current request contains conflicting URLs across containers: "+d+". Use force_domain_override=true to proceed.")
			}
			seen[d] = true
		}
	}
	if len(errs) == 0 {
		for _, v := range items {
			item, _ := v.(map[string]any)
			name := store.String(item["name"])
			part := db.One("service_applications", "service_id = ? AND name = ?", r.ID(), name)
			if part == nil {
				errs = append(errs, "Service container with '"+name+"' not found.")
				continue
			}
			fqdn := valid.NormalizeDomains(store.String(item["url"]))
			if !c.Bool("force_domain_override", false) {
				CheckResourceDomains(c, db, part.UUID(), valid.DomainList(fqdn))
			}
			db.Update(part, map[string]any{"fqdn": fqdn})
		}
	}
	if len(errs) > 0 {
		panic(&app.Problem{Status: 422, Body: map[string]any{"message": "Validation failed.", "errors": errs}})
	}
	if len(items) > 0 {
		if _, err := compose.Parse(db, r, 0); err != nil {
			panic(app.Invalid("docker_compose_raw", err.Error()))
		}
	}
}

func deleteService(c *Ctx) (int, any) {
	r := c.Service(c.Param("uuid"))
	c.Authorize("delete", r)
	c.NeedPassword()
	if c.Bool("delete_from_coolify_only", false) {
		c.Fail(422, "The delete_from_coolify_only parameter is no longer supported. Nothing was deleted. Send the request without it: Lighter removes the service also when the server is not reachable.")
	}
	c.DB.Delete(r)
	args := map[string]any{"table": "services", "id": r.ID()}
	for _, k := range strings.Fields("delete_volumes delete_connected_networks delete_configurations docker_cleanup delete_backups") {
		args[k] = c.Bool(k, k != "delete_backups")
	}
	c.Jobs.Push("delete_resource", args)
	c.Audit("api.service.deleted", map[string]any{"team_id": c.Team, "service_uuid": r.UUID(), "service_name": r.Str("name")})
	return 200, msg("Service deletion request queued.")
}

func newServiceFileContent(c *Ctx, r *store.Row, services *doc.Map) bool {
	for _, name := range services.Keys() {
		for _, item := range services.Map(name).List("volumes") {
			v, ok := item.(*doc.Map)
			if !ok || v.Str("content") == "" {
				continue
			}
			source := v.Str("source")
			if !path.IsAbs(source) {
				source = path.Join(service.Workdir(c.App, r), source)
			}
			stored := false
			for _, table := range []string{"service_applications", "service_databases"} {
				part := c.DB.One(table, "service_id = ? AND name = ?", r.ID(), name)
				if part == nil {
					continue
				}
				file := c.DB.One("local_file_volumes", "resource_type = ? AND resource_id = ? AND fs_path = ? AND mount_path = ?", app.Class(table), part.ID(), source, v.Str("target"))
				stored = file != nil && file.Str("content") == v.Str("content")
				break
			}
			if !stored {
				return true
			}
		}
	}
	return false
}
