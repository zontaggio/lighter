package api

import (
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/env"
	"github.com/zontaggio/jangada/internal/server"
	"github.com/zontaggio/jangada/internal/service"
	"github.com/zontaggio/jangada/internal/store"
)

func mcpRange(name string, args card) (int64, int64) {
	page := min(int64(1<<31), max(1, store.ToInt(args["page"])))
	per := int64(50)
	if name == "list_unhealthy_resources" {
		per = 20
	}
	if args["per_page"] != nil {
		per = min(100, max(1, store.ToInt(args["per_page"])))
	}
	return page, per
}
func mcpPage[T any](name string, args card, items []T) mcpResponse {
	page, per := mcpRange(name, args)
	total := int64(len(items))
	start := min(total, (page-1)*per)
	return mcpResponse{Data: items[start:min(total, start+per)], Pagination: mcpPagination(name, args, total)}
}
func mcpPagination(name string, args card, total int64) any {
	page, per := mcpRange(name, args)
	pages := (total + per - 1) / per

	type pagination struct {
		Page    int64 `json:"page"`
		PerPage int64 `json:"per_page"`
		Total   int64 `json:"total"`
		Pages   int64 `json:"total_pages"`
		Next    card  `json:"next,omitempty"`
	}
	meta := pagination{page, per, total, pages, nil}
	if page < pages {
		next := card{}
		for k, v := range args {
			if slices.Contains([]string{"project_uuid", "environment_uuid", "server_uuid", "application_uuid", "status", "name", "tag", "type", "search", "reachable", "resource", "uuid", "storage_uuid", "task_uuid", "database_uuid", "scheduled_backup_uuid"}, k) {
				next[k] = v
			}
		}
		next["page"] = page + 1
		next["per_page"] = per
		meta.Next = card{"tool": name, "args": next}
	}
	return meta
}
func mcpFields(r *store.Row, fields string) card {
	m := card{}
	for _, k := range strings.Fields(fields) {
		if r.Has(k) {
			m[k] = r.Get(k)
		}
	}
	return m
}
func (c *Ctx) mcpRead(name string, args card) (mcpResponse, string) {
	str := func(k string) string { v, _ := args[k].(string); return v }
	uuid, kind := str("uuid"), str("resource")
	ok := func(v any) (mcpResponse, string) { return mcpResponse{Data: v}, "" }
	fail := func(m string) (mcpResponse, string) { return mcpResponse{}, m }
	page := func(v []card) (mcpResponse, string) { return mcpPage(name, args, v), "" }
	list := []card{}
	switch name {
	case "coolify_help":
		return c.mcpHelp(args)
	case "get_current_team":
		r := c.DB.Find("teams", c.Team)
		type teamInfo struct {
			Name        string `json:"name"`
			Description any    `json:"description"`
			Personal    bool   `json:"personal_team"`
			Count       int    `json:"member_count"`
			Enabled     bool   `json:"is_mcp_server_enabled"`
		}
		return ok(teamInfo{r.Str("name"), r.Get("description"), r.Bool("personal_team"), len(c.members()), true})
	case "list_team_members":
		for _, m := range c.DB.All("team_user", "team_id = ?", c.Team) {
			u := c.DB.Find("users", m.Int("user_id"))
			if u != nil {
				item := mcpFields(u, "name email")
				item["role"] = m.Str("role")
				list = append(list, item)
			}
		}
		return mcpPage(name, args, orderedRows(list, "name email role")), ""
	case "list_tags":
		for _, r := range c.DB.All("tags", "team_id = ? ORDER BY name", c.Team) {
			list = append(list, mcpFields(r, "uuid name"))
		}
		return mcpPage(name, args, orderedRows(list, "uuid name")), ""
	case "list_github_apps":
		for _, r := range c.DB.All("github_apps", "team_id = ? OR is_system_wide = 1 ORDER BY name", c.Team) {
			v := mcpFields(r, "uuid name organization api_url html_url is_system_wide is_public")
			v["type"] = "github"
			list = append(list, v)
		}
		return mcpPage(name, args, orderedRows(list, "uuid name organization api_url html_url is_system_wide is_public type")), ""
	case "list_service_templates":
		search := strings.ToLower(strings.TrimSpace(str("search")))
		for _, key := range service.Templates() {
			_, item, _ := service.Lookup(key)
			fields := key + " " + item.Slogan + " " + item.Category + " " + strings.Join(item.Tags, " ")
			if !strings.Contains(strings.ToLower(fields), search) {
				continue
			}
			entry := card{"type": key, "tags": append([]string{}, item.Tags...)}
			for field, value := range map[string]string{"slogan": item.Slogan, "category": item.Category, "documentation": item.Documentation, "port": item.Port} {
				if value == "" {
					entry[field] = nil
				} else {
					entry[field] = value
				}
			}
			list = append(list, entry)
		}
		return mcpPage(name, args, orderedRows(list, "type slogan category tags documentation port")), ""
	case "list_servers":
		return mcpPage(name, args, orderedRows(c.mcpServers(args), "uuid name ip is_reachable is_usable")), ""
	case "list_projects":
		projects := []mcpObject{}
		for _, p := range c.mcpProjects() {
			projects = append(projects, mcpObject{"uuid", p["uuid"], "name", p["name"], "description", p["description"]})
		}
		return mcpPage(name, args, projects), ""
	case "list_resources", "list_applications", "list_databases", "list_services", "list_unhealthy_resources", "search_resources", "get_infrastructure_overview":
		return c.mcpResources(name, args)
	case "list_destinations", "get_destination":
		if name == "get_destination" && uuid == "" {
			return fail("uuid argument is required.")
		}
		if str("server_uuid") != "" && !c.DB.Exists("servers", "team_id = ? AND uuid = ?", c.Team, str("server_uuid")) {
			return fail("Server [" + str("server_uuid") + "] not found.")
		}
		for _, typ := range []string{"standalone", "swarm"} {
			for _, r := range c.DB.All(typ+"_dockers", "server_id IN (SELECT id FROM servers WHERE team_id = ?)", c.Team) {
				s := c.DB.Find("servers", r.Int("server_id"))
				if str("server_uuid") != "" && s.UUID() != str("server_uuid") {
					continue
				}
				v := mcpFields(r, "uuid name network")
				v["type"] = typ
				v["server_uuid"] = s.UUID()
				if name == "get_destination" && uuid == r.UUID() {
					v["created_at"], v["updated_at"] = r.Get("created_at"), r.Get("updated_at")
					return ok(ordered(v, "uuid name network type server_uuid created_at updated_at"))
				}
				list = append(list, v)
			}
		}
		if name == "get_destination" {
			return fail("Destination [" + uuid + "] not found.")
		}
		return mcpPage(name, args, orderedRows(list, "uuid name network type server_uuid")), ""
	case "list_deployments", "get_deployment":
		if name == "get_deployment" && uuid == "" {
			return fail("uuid argument is required.")
		}
		if store.ToBool(args["include_log_summary"]) && !c.mcpCan("read:sensitive") {
			return fail("Missing required permissions: read:sensitive")
		}
		if str("application_uuid") != "" && c.find(str("application_uuid"), "applications") == nil {
			return fail("Application [" + str("application_uuid") + "] not found.")
		}
		where, values := c.Actor.Visible("applications", c.Team)
		for _, r := range c.DB.All("application_deployment_queues", "application_id IN (SELECT CAST(applications.id AS TEXT) FROM applications JOIN environments e ON applications.environment_id=e.id JOIN projects p ON p.id=e.project_id WHERE p.team_id=? AND "+where+") ORDER BY id DESC", append([]any{c.Team}, values...)...) {
			a := c.DB.Find("applications", r.Int("application_id"))
			if a == nil || str("application_uuid") != "" && str("application_uuid") != a.UUID() || str("status") != "" && str("status") != r.Str("status") {
				continue
			}
			v := mcpFields(r, "deployment_uuid application_name server_name status commit commit_message pull_request_id force_rebuild is_webhook is_api is_mcp created_at updated_at")
			v["application_uuid"] = a.UUID()
			if name == "get_deployment" && r.Str("deployment_uuid") == uuid {
				return ok(v)
			}
			list = append(list, v)
		}
		if name == "get_deployment" {
			return fail("Deployment [" + uuid + "] not found.")
		}
		return page(list)
	case "deploy":
		if (uuid == "") == (str("tag") == "") {
			return fail("Give exactly one of uuid or tag.")
		}
		if !slices.Contains([]string{"", "none", "queued", "building"}, str("cancel_previous")) {
			return fail("cancel_previous must be one of: none, queued, building.")
		}
		if str("tag") != "" && !mcpConfirmed(args) {
			return fail("deploy by tag requires confirm=true.")
		}
		if v := store.ToInt(args["pull_request_id"]); v < 0 || v > 2147483647 {
			return fail("pull_request_id must be between 0 and 2147483647.")
		}
	case "control", "get_logs", "list_env_keys", "list_resource_tags", "list_scheduled_tasks", "list_scheduled_task_executions", "list_storages":
		types := []string{"application", "database", "service"}
		if strings.HasPrefix(name, "list_scheduled") {
			types = []string{"application", "service"}
		}
		if name == "control" || name == "get_logs" {
			types = append(types, "service_application", "service_database")
		}
		if !slices.Contains(types, kind) {
			if name == "control" {
				return fail("resource must be application, database, service, service_application, or service_database.")
			}
			return fail("resource must be one of: " + strings.Join(types, ", ") + ".")
		}
		if name == "control" && !slices.Contains([]string{"start", "stop", "restart"}, str("action")) {
			return fail("action must be start, stop, or restart.")
		}
	case "list_shared_env_keys":
		if !slices.Contains([]string{"project", "environment"}, str("scope")) {
			return fail("scope must be project or environment.")
		}
	case "list_backup_executions":
		if kind == "" && str("database_uuid") == "" {
			return fail("database_uuid argument is required. For a volume backup, pass resource, uuid, and storage_uuid instead.")
		}
		if kind == "" && str("scheduled_backup_uuid") == "" {
			return fail("scheduled_backup_uuid argument is required.")
		}
		if kind != "" && !slices.Contains([]string{"application", "database", "service"}, kind) {
			return fail("resource must be one of: application, database, service.")
		}
	}
	for _, tool := range mcp.Tools {
		if tool.Name == name {
			fields, _ := object(tool.Schema["inputSchema"])["required"].([]any)
			for _, field := range fields {
				k := store.String(field)
				if str(k) == "" {
					return fail(k + " argument is required.")
				}
			}
			break
		}
	}
	if name == "control" && str("action") == "stop" && !mcpConfirmed(args) {
		return fail("stop requires confirm=true.")
	}
	if name == "get_server_metrics" {
		minutes := int(store.ToInt(args["minutes"]))
		if args["minutes"] == nil {
			minutes = 60
		}
		if minutes <= 0 {
			return fail("minutes must be a positive integer.")
		}
		r := c.DB.One("servers", "uuid = ? AND team_id = ?", str("server_uuid"), c.Team)
		if r == nil {
			return fail("Server [" + str("server_uuid") + "] not found.")
		}
		settings := c.DB.One("server_settings", "server_id = ?", r.ID())
		if settings == nil || !settings.Bool("is_metrics_enabled") {
			return fail("Metrics are not enabled for this server. Enable Sentinel metrics in the server settings first.")
		}
		client := server.SentinelClient{App: c.App, Server: r}
		return ok(client.Report(c.R.Context(), min(43200, minutes)))
	}
	if name == "get_project" || name == "get_environment" || name == "list_shared_env_keys" {
		scope := str("scope")
		if name == "get_environment" {
			uuid = str("project_uuid")
		}
		where, values := c.Actor.Visible("projects", c.Team)
		p := c.DB.One("projects", "team_id = ? AND uuid = ? AND "+where, append([]any{c.Team, uuid}, values...)...)
		if name == "list_shared_env_keys" && scope == "environment" {
			p = c.DB.One("environments", "uuid = ? AND project_id IN (SELECT id FROM projects WHERE team_id = ?)", uuid, c.Team)
			if p == nil && str("project_uuid") != "" {
				if project := c.DB.One("projects", "team_id=? AND uuid=? AND "+where, append([]any{c.Team, str("project_uuid")}, values...)...); project != nil {
					p = c.Environment(project, uuid)
				}
			}
			if p == nil || !c.Actor.Allow("viewSharedVariables", p) {
				return fail("Environment [" + uuid + "] not found.")
			}
		}
		if p == nil {
			return fail("Project [" + uuid + "] not found.")
		}
		if name == "list_shared_env_keys" {
			if !c.Actor.Allow("viewSharedVariables", p) {
				return fail("Project [" + uuid + "] not found.")
			}
			for _, v := range sources(c, scope, p) {
				list = append(list, mcpFields(v, "key is_literal is_multiline is_shown_once comment type"))
			}
			return ok(mcpObject{"scope", scope, "uuid", p.UUID(), "keys", orderedRows(list, "key is_literal is_multiline is_shown_once comment type")})
		}
		if name == "get_project" {
			return c.mcpProject(p), ""
		}
		key := str("environment_name_or_uuid")
		e := c.Environment(p, key)
		if e == nil {
			return fail("Environment [" + key + "] not found.")
		}
		return ok(c.mcpEnvironment(p, e, args))
	}
	if name == "list_env_keys" || name == "list_resource_tags" {
		r := c.find(uuid, access.ResourceTables...)
		if r == nil || mcpResourceKind(r) != kind {
			return fail(strings.ToUpper(kind[:1]) + kind[1:] + " [" + uuid + "] not found.")
		}
		if name == "list_env_keys" {
			for _, v := range c.DB.All("environment_variables", "resourceable_type = ? AND resourceable_id = ? ORDER BY key", app.Class(r.T.Name), r.ID()) {
				list = append(list, mcpFields(v, "uuid key is_preview is_literal is_multiline is_runtime is_buildtime is_shown_once comment"))
			}
			return ok(mcpObject{"resource", kind, "uuid", uuid, "keys", orderedRows(list, "uuid key is_preview is_literal is_multiline is_runtime is_buildtime is_shown_once comment")})
		}
		for _, t := range c.DB.All("tags", "team_id = ? AND id IN (SELECT tag_id FROM taggables WHERE taggable_type = ? AND taggable_id = ?)", c.Team, app.Class(r.T.Name), r.ID()) {
			list = append(list, mcpFields(t, "uuid name"))
		}
		return ok(mcpObject{"resource", kind, "uuid", uuid, "tags", orderedRows(list, "uuid name")})
	}
	method := "GET"
	path := map[string]string{
		"get_environment": "projects/{project_uuid}/{environment_name_or_uuid}",
		"get_server":      "servers/{uuid}", "get_server_domains": "servers/{uuid}/domains", "get_server_resources": "servers/{uuid}/resources",
		"get_application": "applications/{uuid}", "list_application_previews": "applications/{uuid}/previews", "get_database": "databases/{uuid}", "list_database_backups": "databases/{uuid}/backups",
		"list_backup_executions": "databases/{database_uuid}/backups/{scheduled_backup_uuid}/executions", "get_service": "services/{uuid}",
		"list_service_applications": "services/{uuid}/applications", "list_service_databases": "services/{uuid}/databases", "get_service_application": "services/{service_uuid}/applications/{uuid}", "get_service_database": "services/{service_uuid}/databases/{uuid}",
		"cancel_deployment": "deployments/{uuid}/cancel", "deploy": "deploy",
	}[name]
	data := card{}
	switch name {
	case "control", "deploy", "cancel_deployment":
		method = "POST"
		if name == "control" {
			path = kind + "s/{uuid}/" + str("action")
			if strings.HasPrefix(kind, "service_") {
				path = "services/{service_uuid}/" + strings.TrimPrefix(kind, "service_") + "s/{uuid}/" + str("action")
			}
		}
		if name == "deploy" {
			for _, k := range []string{"uuid", "tag", "pull_request_id", "force", "cancel_previous"} {
				if args[k] != nil {
					data[k] = args[k]
				}
			}
		}
	case "get_logs":
		return c.mcpLogs(kind, uuid, args)
	case "list_storages":
		path = kind + "s/{uuid}/storages"
	case "list_scheduled_tasks", "list_scheduled_task_executions":
		path = kind + "s/{uuid}/scheduled-tasks"
		if name == "list_scheduled_task_executions" {
			path += "/{task_uuid}/executions"
		}
	case "list_backup_executions":
		if kind != "" {
			path = kind + "s/{uuid}/storages/{storage_uuid}/backups/executions"
			data["page"], data["per_page"] = mcpRange(name, args)
		}
	case "list_github_repositories", "list_github_branches":
		return c.mcpGithub(str("github_app_uuid"), str("owner"), str("repo"), name == "list_github_branches")
	}
	if path == "" {
		return fail("Not found.")
	}
	v, err := c.mcpREST(method, path, args, data, false)
	if err != "" {
		if name == "list_backup_executions" && kind == "" {
			if err == "Database not found." {
				return fail("Database [" + str("database_uuid") + "] not found. For a volume backup of an application, database, or service, pass resource, uuid, and storage_uuid instead.")
			}
			if err == "Backup configuration not found." {
				return fail("Backup schedule [" + str("scheduled_backup_uuid") + "] not found.")
			}
		}
		for _, noun := range []string{"Service", "Database", "Service application", "Service database"} {
			if err == noun+" not found." && uuid != "" && (strings.HasPrefix(name, "get_") || strings.HasPrefix(name, "list_")) {
				return fail(noun + " [" + uuid + "] not found.")
			}
		}
		if name == "get_server" && err == "Server not found." {
			return fail("Server [" + uuid + "] not found.")
		}
		if name == "get_application" && err == "Application not found." {
			return fail("Application [" + uuid + "] not found.")
		}
		return fail(err)
	}
	rows, _ := v.([]any)
	switch name {
	case "get_database", "get_service":
		r := object(v)
		for _, k := range strings.Fields("destination server source environment applications databases serviceApplications serviceDatabases environment_variables environment_variables_preview server_status laravel_through_key") {
			delete(r, k)
		}
		return mcpResponse{Data: r, Actions: resourceActions(strings.TrimPrefix(name, "get_"), uuid, store.String(r["status"]))}, ""
	case "list_service_applications", "list_service_databases":
		key := strings.TrimPrefix(name, "list_service_")
		fields := "uuid name human_name status image"
		if key == "applications" {
			fields = "uuid name human_name status fqdn image"
		}
		return ok(mcpObject{"service_uuid", uuid, key, projectRows(rows, fields)})
	case "get_service_application", "get_service_database":
		r := object(v)
		r["service_uuid"] = str("service_uuid")
		fields := "uuid service_uuid name human_name description status fqdn ports exposes image exclude_from_status "
		if name == "get_service_application" {
			fields += "required_fqdn is_log_drain_enabled is_include_timestamps is_gzip_enabled is_stripprefix_enabled"
		} else {
			fields += "public_port is_public is_log_drain_enabled is_include_timestamps is_gzip_enabled is_stripprefix_enabled custom_type"
		}
		fields += " last_online_at created_at updated_at"
		ref := mcpObject{"resource", strings.TrimPrefix(name, "get_"), "uuid", uuid, "parent_uuid", str("service_uuid")}
		return mcpResponse{Data: projectFields(r, fields), Actions: []suggestion{{"get_logs", ref, "Container logs"}}}, ""
	case "list_database_backups":
		return ok(mcpObject{"database_uuid", uuid, "backups", projectRows(rows, "uuid enabled frequency database_backup_retention_amount_locally save_s3 s3_storage_uuid s3_storage_uuids created_at updated_at")})
	case "list_backup_executions":
		body := object(v)
		if kind != "" {
			return mcpResponse{Data: mcpObject{"resource", kind, "uuid", uuid, "storage_uuid", str("storage_uuid"), "scheduled_backup_uuid", body["uuid"], "message_included", body["message_included"], "executions", body["executions"]}, Pagination: mcpPagination(name, args, store.ToInt(body["total"]))}, ""
		}
		include := c.mcpCan("read:sensitive")
		fields := "uuid status message_included size filename created_at updated_at"
		if include {
			fields += " message"
		}
		runs, _ := body["executions"].([]any)
		for _, run := range runs {
			object(run)["message_included"] = include
		}
		page := mcpPage(name, args, projectRows(runs, fields))
		page.Data = mcpObject{"database_uuid", str("database_uuid"), "scheduled_backup_uuid", str("scheduled_backup_uuid"), "message_included", include, "executions", page.Data}
		return page, ""
	case "get_server":
		r := object(v)
		settings := object(r["settings"])
		for _, key := range []string{"is_reachable", "is_usable", "connection_timeout"} {
			r[key] = settings[key]
		}
		r["settings"] = ordered(settings, serverSettingsDetails)
		if proxy := object(r["proxy"]); proxy != nil {
			r["proxy"] = ordered(proxy, "redirect_enabled type status")
		}
		id := card{"uuid": uuid}
		return mcpResponse{Data: ordered(r, serverDetails), Actions: []suggestion{
			{"get_server", id, "Full details"}, {"get_server_domains", id, "Domains on this server"}, {"get_server_resources", id, "Resources on this server"}, {"list_destinations", card{"server_uuid": uuid}, "Docker destinations"},
		}}, ""
	case "get_application":
		r := object(v)
		if repo, ok := r["git_repository"].(string); ok {
			r["git_repository"] = withoutGitCredentials(repo)
		}
		return mcpResponse{Data: ordered(r, applicationDetails), Actions: applicationActions(uuid, store.String(r["status"]))}, ""
	case "list_application_previews":
		for _, row := range rows {
			r := object(row)
			r["fqdn"] = r["domains"]
		}
		page := mcpPage(name, args, projectRows(rows, "uuid pull_request_id pull_request_html_url fqdn status git_type docker_registry_image_tag last_online_at created_at updated_at"))
		page.Data = mcpObject{"application_uuid", uuid, "previews", page.Data}
		page.Actions = []suggestion{{"get_application", card{"uuid": uuid}, "Parent application"}, {"list_deployments", card{"application_uuid": uuid}, "Deployments (includes PR deploys)"}}
		return page, ""
	case "list_storages":
		volumes, _ := object(v)["persistent_storages"].([]any)
		files, _ := object(v)["file_storages"].([]any)
		fields := "uuid name mount_path host_path is_directory"
		if kind == "service" {
			fields = "uuid name mount_path host_path owner"
			for _, item := range volumes {
				r := object(item)
				r["owner"] = "service_" + store.String(r["resource_type"]) + ":" + store.String(r["resource_uuid"])
			}
			files = nil
		}
		return ok(mcpObject{"resource", kind, "uuid", uuid, "persistent_storages", projectRows(volumes, fields), "file_storages", projectRows(files, "uuid name mount_path is_directory")})
	case "list_scheduled_task_executions":
		include := c.mcpCan("read:sensitive")
		executions := []mcpObject{}
		for _, row := range rows {
			r := object(row)
			r["message_included"] = include
			if !include {
				delete(r, "message")
			}
			executions = append(executions, ordered(r, "uuid status message_included created_at updated_at message"))
		}
		page := mcpPage(name, args, executions)
		page.Data = mcpObject{"resource", kind, "uuid", uuid, "task_uuid", str("task_uuid"), "message_included", include, "executions", page.Data}
		return page, ""
	case "list_scheduled_tasks":
		include := c.mcpCan("read:sensitive")
		tasks := []mcpObject{}
		for _, row := range rows {
			r := object(row)
			r["command_included"] = include
			if !include {
				delete(r, "command")
			}
			tasks = append(tasks, ordered(r, "uuid name enabled frequency container timeout use_shell command_included command"))
		}
		return ok(mcpObject{"resource", kind, "uuid", uuid, "tasks", tasks, "command_included", include})
	case "get_server_resources":
		resources := []mcpObject{}
		for _, row := range rows {
			r := object(row)
			normalizeStatus(r)
			resources = append(resources, ordered(r, "uuid name type status created_at updated_at"))
		}
		return ok(mcpObject{"server_uuid", uuid, "resources", resources})
	case "get_server_domains":
		domains := []mcpObject{}
		for _, r := range c.mcpRows(card{"server_uuid": uuid, "type": "application"}) {
			var hosts []string
			for _, domain := range strings.Split(store.String(r["fqdn"]), ",") {
				if !strings.Contains(domain, "://") {
					domain = "//" + domain
				}
				if u, err := url.Parse(domain); err == nil && u.Hostname() != "" {
					host := u.Hostname()
					if strings.Contains(host, ":") {
						host = "[" + host + "]"
					}
					hosts = append(hosts, host)
				}
			}
			if len(hosts) > 0 {
				domains = append(domains, mcpObject{"resource_type", "application", "resource_uuid", r["uuid"], "resource_name", r["name"], "domains", hosts})
			}
		}
		return ok(mcpObject{"server_uuid", uuid, "domains", domains})
	}
	return ok(v)
}

func normalizeStatus(r card) {
	if status, ok := r["status"].(string); ok && r["type"] == "application" && !strings.Contains(status, ":") {
		r["status"] = status + ":unhealthy"
	}
}

func mcpResourceKind(r *store.Row) string {
	switch r.T.Name {
	case "applications":
		return "application"
	case "services":
		return "service"
	}
	return "database"
}
func (c *Ctx) mcpServers(args card) []card {
	rows := []card{}
	if !c.Actor.WholeTeam(c.Team) {
		return rows
	}
	for _, s := range c.DB.All("servers", "team_id = ? ORDER BY name", c.Team) {
		v := mcpFields(s, "uuid name ip")
		if st := c.DB.One("server_settings", "server_id = ?", s.ID()); st != nil {
			v["is_reachable"] = st.Bool("is_reachable")
			v["is_usable"] = st.Bool("is_usable")
		}
		if args["reachable"] != nil && v["is_reachable"] != store.ToBool(args["reachable"]) {
			continue
		}
		rows = append(rows, v)
	}
	return rows
}
func (c *Ctx) mcpProjects() []card {
	rows := []card{}
	where, values := c.Actor.Visible("projects", c.Team)
	for _, p := range c.DB.All("projects", "team_id = ? AND "+where+" ORDER BY name", append([]any{c.Team}, values...)...) {
		rows = append(rows, mcpFields(p, "uuid name description"))
	}
	return rows
}
func (c *Ctx) mcpRows(args card) []card {
	rows := []card{}
	for _, table := range access.ResourceTables {
		where, values := c.Actor.Visible(table, c.Team)
		for _, r := range c.DB.All(table, "environment_id IN (SELECT e.id FROM environments e JOIN projects p ON e.project_id=p.id WHERE p.team_id=?) AND "+where, append([]any{c.Team}, values...)...) {
			e := c.DB.Find("environments", r.Int("environment_id"))
			p := c.DB.Find("projects", e.Int("project_id"))
			if id := args["server_uuid"]; id != nil {
				if s := app.ServerOf(c.DB, r); s == nil || s.UUID() != id {
					continue
				}
			}
			if tag := args["tag"]; tag != nil && !c.DB.Exists("tags", "team_id = ? AND name = ? AND id IN (SELECT tag_id FROM taggables WHERE taggable_id = ? AND taggable_type = ?)", c.Team, tag, r.ID(), app.Class(table)) {
				continue
			}
			v := mcpFields(r, "uuid name status fqdn")
			if table == "services" {
				v["status"] = service.CurrentStatus(c.App, r, service.Parts(c.DB, r))
			}
			v["project_uuid"] = p.UUID()
			v["project_name"] = p.Str("name")
			v["environment_uuid"] = e.UUID()
			v["environment_name"] = e.Str("name")
			v["type"] = mcpResourceKind(r)
			if r.Has("git_repository") {
				if u, err := url.Parse(r.Str("git_repository")); err == nil {
					u.User = nil
					u.RawQuery = ""
					u.Fragment = ""
					v["git_repository"] = u.String()
				}
			}
			if args["project_uuid"] != nil && args["project_uuid"] != p.UUID() || args["environment_uuid"] != nil && args["environment_uuid"] != e.UUID() || args["type"] != nil && args["type"] != v["type"] {
				continue
			}
			if !strings.Contains(strings.ToLower(r.Str("name")), strings.ToLower(store.String(args["name"]))) || !strings.Contains(strings.ToLower(store.String(v["status"])), strings.ToLower(store.String(args["status"]))) {
				continue
			}
			normalizeStatus(v)
			rows = append(rows, v)
		}
	}
	slices.SortStableFunc(rows, func(a, b card) int { return strings.Compare(store.String(a["name"]), store.String(b["name"])) })
	return rows
}
func (c *Ctx) mcpResources(name string, args card) (mcpResponse, string) {
	if name == "list_services" {
		for _, key := range []string{"project_uuid", "environment_uuid", "server_uuid", "status", "name"} {
			if v, ok := args[key]; ok && v != nil {
				if text, ok := v.(string); !ok || strings.TrimSpace(text) == "" {
					if key == "name" {
						key += " argument"
					}
					return mcpResponse{}, key + " must be a non-empty string."
				}
			}
		}
	}
	if name == "search_resources" && store.String(args["query"]) == "" {
		return mcpResponse{}, "query argument is required."
	}
	rows := c.mcpRows(args)
	items := []card{}
	if strings.HasPrefix(name, "list_") && name != "list_unhealthy_resources" {
		for _, r := range rows {
			if name != "list_resources" && "list_"+store.String(r["type"])+"s" != name {
				continue
			}
			if name == "list_resources" && r["type"] == "application" {
				r["status"] = strings.TrimSuffix(store.String(r["status"]), ":unhealthy")
			}
			items = append(items, r)
		}
		keys := map[string]string{"list_resources": "uuid name type status project_uuid project_name", "list_applications": "uuid name status fqdn git_repository project_uuid project_name environment_name environment_uuid", "list_services": "uuid name status project_uuid project_name environment_name environment_uuid", "list_databases": "uuid name status type project_uuid project_name environment_name environment_uuid"}
		return mcpPage(name, args, orderedRows(items, keys[name])), ""
	}
	servers := c.mcpServers(nil)
	projects := c.mcpProjects()
	if name == "search_resources" {
		query := strings.TrimSpace(store.String(args["query"]))
		if query == "" {
			return mcpResponse{}, "query argument is required."
		}
		needle := strings.ToLower(query)
		limit := int64(25)
		if args["limit"] != nil {
			limit = max(1, min(50, store.ToInt(args["limit"])))
		}
		allowed := []string{"project", "server", "application", "service", "database"}
		types := allowed
		if raw := args["types"]; raw != nil {
			var fields []string
			switch v := raw.(type) {
			case string:
				fields = strings.Split(v, ",")
			case []any:
				for _, item := range v {
					fields = append(fields, store.String(item))
				}
			default:
				return mcpResponse{}, "types must be a comma-separated string or omitted."
			}
			types = nil
			for _, field := range fields {
				if t := strings.TrimSpace(field); slices.Contains(allowed, t) {
					types = append(types, t)
				}
			}
			if len(types) == 0 {
				return mcpResponse{}, "types must include application, service, database, server, and/or project."
			}
		}
		for _, p := range projects {
			p["type"] = "project"
		}
		for _, s := range servers {
			s["type"] = "server"
		}
		for _, r := range slices.Concat(projects, servers, rows) {
			if !slices.Contains(types, store.String(r["type"])) {
				continue
			}
			keys, match := "name uuid", "name_or_uuid"
			switch r["type"] {
			case "application":
				keys += " fqdn git_repository"
				match = "name_domain_repo_or_uuid"
			case "server":
				keys += " ip"
				match = "name_ip_or_uuid"
			}
			r["match"] = match
			for _, key := range strings.Fields(keys) {
				if strings.Contains(strings.ToLower(store.String(r[key])), needle) {
					items = append(items, r)
					break
				}
			}
		}
		rank := func(r card) int {
			if strings.EqualFold(store.String(r["uuid"]), needle) || strings.EqualFold(store.String(r["name"]), needle) {
				return 0
			}
			return 1
		}
		slices.SortStableFunc(items, func(a, b card) int { return rank(a) - rank(b) })
		if int64(len(items)) > limit {
			items = items[:limit]
		}
		return mcpResponse{Data: mcpObject{"query", query, "results", orderedRows(items, "type uuid name ip status fqdn project_uuid project_name match"), "count", len(items)}}, ""
	}
	type totals struct {
		Total        int `json:"total"`
		Servers      int `json:"servers"`
		Applications int `json:"applications"`
		Services     int `json:"services"`
		Databases    int `json:"databases"`
	}
	summary := totals{}
	for _, s := range servers {
		if s["is_reachable"] != true || s["is_usable"] != true {
			s["type"] = "server"
			items = append(items, s)
			summary.Servers++
		}
	}
	counts := map[string]int{"servers": len(servers), "projects": len(projects), "applications": 0, "services": 0, "databases": 0, "open_deployments": 0}
	for _, p := range projects {
		p["counts"] = map[string]int{"applications": 0, "services": 0, "databases": 0}
		delete(p, "description")
	}
	for _, r := range rows {
		k := store.String(r["type"]) + "s"
		counts[k]++
		for _, p := range projects {
			if p["uuid"] == r["project_uuid"] {
				p["counts"].(map[string]int)[k]++
			}
		}
		if strings.HasPrefix(store.String(r["status"]), "running:healthy") {
			continue
		}
		r["reason"] = "status_not_running"
		items = append(items, r)
		switch k {
		case "applications":
			summary.Applications++
		case "services":
			summary.Services++
		case "databases":
			summary.Databases++
		}
	}
	summary.Total = len(items)
	if name == "get_infrastructure_overview" {
		where, values := c.Actor.Visible("applications", c.Team)
		counts["open_deployments"] = int(store.ToInt(c.DB.Value(`SELECT count(*) FROM application_deployment_queues q JOIN applications a ON q.application_id=a.id JOIN environments e ON a.environment_id=e.id JOIN projects p ON p.id=e.project_id WHERE p.team_id=? AND a.deleted_at IS NULL AND q.status IN ('queued','in_progress') AND a.id IN (SELECT id FROM applications WHERE `+where+")", append([]any{c.Team}, values...)...)))
		for _, p := range projects {
			m := p["counts"].(map[string]int)
			p["counts"] = mcpObject{"applications", m["applications"], "services", m["services"], "databases", m["databases"]}
		}
		unreachable := 0
		for _, s := range servers {
			if s["is_reachable"] == false {
				unreachable++
			}
		}
		next := suggestion{"list_unhealthy_resources", card{"sample_only": true}, "Sample unhealthy resources + full counts"}
		return mcpResponse{Data: mcpObject{"coolify_version", app.Version, "servers", orderedRows(servers, "uuid name ip is_reachable is_usable"), "projects", orderedRows(projects, "uuid name counts"), "counts", mcpObject{"servers", len(servers), "projects", len(projects), "applications", counts["applications"], "services", counts["services"], "databases", counts["databases"], "open_deployments", counts["open_deployments"]}, "health_hints", mcpObject{"unreachable_servers", unreachable, "applications_not_running", summary.Applications, "services_not_running", summary.Services, "databases_not_running", summary.Databases, "next", next}}}, ""
	}
	if store.ToBool(args["sample_only"]) {
		n := int64(5)
		if args["sample_per_type"] != nil {
			n = max(1, min(20, store.ToInt(args["sample_per_type"])))
		}
		samples := map[string][]card{"servers": {}, "applications": {}, "services": {}, "databases": {}}
		for _, item := range items {
			key := store.String(item["type"]) + "s"
			if int64(len(samples[key])) < n {
				samples[key] = append(samples[key], item)
			}
		}
		next := card{"tool": name, "args": card{"sample_only": false, "page": 1, "per_page": 20}, "hint": "Full paginated unhealthy list"}
		return mcpResponse{Data: card{"sample_only": true, "sample_per_type": n, "summary": summary, "samples": samples, "next": next}}, ""
	}
	page := mcpPage(name, args, orderedRows(items, "type uuid name status project_uuid project_name reason"))
	page.Data = struct {
		Unhealthy any    `json:"unhealthy"`
		Summary   totals `json:"summary"`
	}{page.Data, summary}
	return page, ""
}
func (c *Ctx) mcpHelp(args card) (mcpResponse, string) {
	tools := map[string]mcpTool{}
	var summaries [2]mcpObject
	search := strings.ToLower(store.String(args["search"]))
	start := []string{}
	for _, t := range mcp.Tools {
		if !t.visible(c) {
			continue
		}
		tools[t.Name] = t
		desc, _, _ := strings.Cut(store.String(t.Schema["description"]), ". ")
		desc += "."
		if !strings.Contains(t.Name, search) && !strings.Contains(strings.ToLower(desc), search) {
			continue
		}
		if slices.Contains([]string{"get_infrastructure_overview", "search_resources", "list_unhealthy_resources"}, t.Name) {
			start = append(start, t.Name)
		}
		i := 1
		if object(t.Schema["annotations"])["readOnlyHint"] == true {
			i = 0
		}
		desc = strings.TrimRight(desc, ".") + "."
		if runes := []rune(desc); len(runes) > 140 {
			desc = string(runes[:140]) + "..."
		}
		summaries[i] = append(summaries[i], t.Name, desc)
	}
	recipes := mcpObject{}
	var names []string
	for _, r := range mcp.Recipes {
		k := store.String(r["topic"])
		names = append(names, k)
		recipes = append(recipes, k, r["description"])
		if args["topic"] != k {
			continue
		}
		out := maps.Clone(r)
		steps := []card{}
		for _, raw := range r["steps"].([]any) {
			step := maps.Clone(object(raw))
			tool, exists := tools[store.String(step["tool"])]
			step["available"] = exists && (step["action"] == nil || slices.ContainsFunc(tool.Actions, func(a mcpAction) bool { return a.Name == step["action"] && c.mcpCan(a.Ability) }))
			steps = append(steps, step)
		}
		out["steps"] = steps
		return mcpResponse{Data: out}, ""
	}
	if args["topic"] != nil {
		return mcpResponse{}, "Unknown topic. Use: " + strings.Join(names, ", ") + "."
	}
	collection := func(v mcpObject) any {
		if len(v) == 0 {
			return []any{}
		}
		return v
	}
	return mcpResponse{Data: mcpObject{"start_here", start, "read_tools", collection(summaries[0]), "change_tools", collection(summaries[1]), "recipes", recipes, "workflow", mcp.Workflow}}, ""
}

var dockerTime = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z) `)

func (c *Ctx) mcpLogs(kind, uuid string, args card) (mcpResponse, string) {
	fail := func(text string) (mcpResponse, string) { return mcpResponse{}, text }
	if args["service_name"] != nil {
		if name, _ := args["service_name"].(string); strings.TrimSpace(name) == "" {
			return fail("service_name must be a non-empty string.")
		}
		if kind != "application" {
			return fail("service_name is only supported for resource=application.")
		}
	}
	path := kind + "s/{uuid}/logs"
	limit := min(500, store.ToInt(args["lines"]))
	if limit <= 0 {
		limit = 100
	}
	data := card{"show_timestamps": true, "lines": limit + 1}
	for _, k := range []string{"since", "until", "service_name"} {
		if args[k] != nil {
			data[k] = args[k]
		}
	}
	var r *store.Row
	if strings.HasPrefix(kind, "service_") {
		table := kind + "s"
		child := c.DB.ByUUID(table, uuid)
		if child != nil {
			if parent := c.DB.Find("services", child.Int("service_id")); parent != nil && (args["parent_uuid"] == nil || args["parent_uuid"] == parent.UUID()) {
				r = c.find(parent.UUID(), "services")
				args = maps.Clone(args)
				args["parent_uuid"] = parent.UUID()
				path = "services/{parent_uuid}/databases/{uuid}/logs"
				if kind == "service_application" {
					path = "services/{parent_uuid}/logs"
					data["sub_service_name"] = child.Str("name")
				}
			}
		}
	} else {
		r = c.find(uuid, access.ResourceTables...)
		if r != nil && mcpResourceKind(r) != kind {
			r = nil
		}
	}
	if r == nil {
		return fail(strings.ToUpper(kind[:1]) + strings.ReplaceAll(kind[1:], "_", " ") + " [" + uuid + "] not found.")
	}
	if !c.mcpCan("read:sensitive") || !c.Actor.Allow("viewSensitive", r) {
		return fail("Unauthorized")
	}
	known, locked := env.New(c.DB, r).LogSecrets(c.DB.All("environment_variables", "resourceable_type = ? AND resourceable_id = ?", app.Class(r.T.Name), r.ID()), false)
	var server card
	unavailable := func(reason, message string, choices any) (mcpResponse, string) {
		out := card{"ok": false, "reason": reason, "message": env.RedactText(message, known, locked), "resource": kind, "uuid": uuid, "server": server, "next_tools": c.logSuggestions(kind, uuid)}
		if r.T.Name == "services" {
			out["status"] = service.CurrentStatus(c.App, r, service.Parts(c.DB, r))
		} else {
			out["status"] = r.Get("status")
		}
		if choices != nil {
			out["choices"] = choices
		}
		if server != nil {
			out["server"] = ordered(server, "uuid name is_reachable")
		}
		return mcpResponse{Data: ordered(out, "ok reason message resource uuid status server next_tools choices")}, ""
	}
	host := app.ServerOf(c.DB, r)
	if host == nil {
		return unavailable("no_server", "Resource has no server destination; cannot fetch logs.", nil)
	}
	server = card{"uuid": host.UUID(), "name": host.Str("name"), "is_reachable": nil}
	if settings := app.SettingsOf(c.DB, host); settings != nil {
		server["is_reachable"] = settings.Bool("is_reachable")
		if !settings.Bool("is_reachable") {
			return unavailable("server_unreachable", "Destination server is not reachable from Jangada; cannot fetch live logs.", nil)
		}
	}
	if kind == "service" {
		children := append(c.DB.All("service_applications", "service_id = ?", r.ID()), c.DB.All("service_databases", "service_id = ?", r.ID())...)
		if len(children) == 0 {
			return unavailable("log_fetch_failed", "Service has no containers.", nil)
		}
		if len(children) > 1 {
			choices := []card{}
			for _, child := range children {
				choices = append(choices, card{"resource": app.Snake(child.T.Name), "uuid": child.UUID(), "name": child.Str("name")})
			}
			return unavailable("multiple_containers", "Service has multiple containers. Call get_logs with resource=service_application or service_database and the child uuid.", choices)
		}
		data["sub_service_name"] = children[0].Str("name")
	}
	value, err := c.mcpREST("GET", path, args, data, false)
	if err == "Container not found." {
		return unavailable("no_container", err, nil)
	}
	if err == "Database is not running." {
		return unavailable("no_container", "Database has no container on the server.", nil)
	}
	if err == "Application is not running." {
		return unavailable("no_container", "Application has no container on the server.", nil)
	}
	if err != "" {
		return unavailable("log_fetch_failed", err, nil)
	}
	if v, ok := value.(card); ok {
		return unavailable(store.String(v["reason"]), store.String(v["message"]), v["choices"])
	}
	raw := strings.TrimRight(store.String(value), "\n")
	lines := []string{}
	if raw != "" {
		lines = strings.Split(raw, "\n")
	}
	truncated := int64(len(lines)) > limit
	if truncated {
		lines = lines[int64(len(lines))-limit:]
	}
	var first, last any
	for i, line := range lines {
		if m := dockerTime.FindStringSubmatch(line); m != nil {
			if first == nil {
				first = m[1]
			}
			last = m[1]
			if !store.ToBool(args["show_timestamps"]) {
				lines[i] = line[len(m[0]):]
			}
		}
	}

	out := card{"ok": true, "resource": kind, "uuid": uuid, "lines": limit, "since": args["since"], "until": args["until"], "returned_lines": len(lines), "truncated": truncated, "first_timestamp": first, "last_timestamp": last, "logs": env.RedactText(strings.Join(lines, "\n"), known, locked), "redacted": true}
	if args["service_name"] != nil {
		out["service_name"] = args["service_name"]
	}
	return mcpResponse{Data: ordered(out, "ok resource uuid service_name lines since until returned_lines truncated first_timestamp last_timestamp logs redacted")}, ""
}

func composeLogChoices(r *store.Row, items []appContainer, service string) card {
	if r.Str("build_pack") != "dockercompose" && service == "" {
		return nil
	}
	names := []string{}
	for _, item := range items {
		for _, label := range strings.Split(item.Labels, ",") {
			if name, ok := strings.CutPrefix(label, "com.docker.compose.service="); ok && name != "" {
				if name == service {
					return nil
				}
				names = append(names, name)
			}
		}
	}
	slices.Sort(names)
	choices := []card{}
	for _, name := range slices.Compact(names) {
		choices = append(choices, card{"resource": "application", "uuid": r.UUID(), "service_name": name})
	}
	if service != "" {
		return card{"reason": "service_not_found", "message": "No container found for service_name '" + service + "'.", "choices": choices}
	}
	if len(choices) > 1 {
		return card{"reason": "multiple_containers", "message": "Application has multiple compose services. Call get_logs with resource=application, the uuid, and service_name.", "choices": choices}
	}
	return nil
}

func (c *Ctx) logSuggestions(kind, uuid string) []card {
	out := []card{}
	add := func(name string, args card, hint string) {
		for _, tool := range mcp.Tools {
			if tool.Name == name && tool.visible(c) {
				out = append(out, card{"tool": name, "args": args, "hint": hint})
				return
			}
		}
	}
	add("list_unhealthy_resources", card{}, "See all unhealthy resources")
	filter := card{}
	if kind == "application" {
		filter["application_uuid"] = uuid
	}
	add("list_deployments", filter, "Check deploy history")
	if kind == "application" || kind == "database" || kind == "service" {
		add("get_"+kind, card{"uuid": uuid}, "Refresh "+kind+" status")
		hint := "Start if token has deploy ability"
		if kind == "application" {
			add("get_deployment", card{"uuid": "{deployment_uuid}", "include_log_summary": true}, "If a failed deploy exists, use its UUID")
			hint = "Start/deploy if token has deploy ability"
		}
		add("control", card{"resource": kind, "action": "start", "uuid": uuid}, hint)
	}
	return out
}
