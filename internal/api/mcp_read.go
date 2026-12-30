package api

import (
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"jangada/internal/access"
	"jangada/internal/app"
	"jangada/internal/env"
	"jangada/internal/service"
	"jangada/internal/store"
)

// ServerMetrics supplies Sentinel measurements for a server already checked for ownership.
var ServerMetrics func(*Ctx, *store.Row, int) (any, error)

func mcpPage(name string, args card, items []card) mcpResponse {
	page := min(int64(1<<31), max(1, store.ToInt(args["page"])))
	per := int64(50)
	if name == "list_unhealthy_resources" {
		per = 20
	}
	if args["per_page"] != nil {
		per = min(100, max(1, store.ToInt(args["per_page"])))
	}
	total := int64(len(items))
	pages := (total + per - 1) / per
	start := min(total, (page-1)*per)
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
			if slices.Contains([]string{"project_uuid", "environment_uuid", "server_uuid", "application_uuid", "status", "name", "tag", "type", "search", "reachable"}, k) {
				next[k] = v
			}
		}
		next["page"] = page + 1
		next["per_page"] = per
		meta.Next = card{"tool": name, "args": next}
	}
	return mcpResponse{Data: items[start:min(total, start+per)], Pagination: meta}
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
		return page(list)
	case "list_tags":
		for _, r := range c.DB.All("tags", "team_id = ? ORDER BY name", c.Team) {
			list = append(list, mcpFields(r, "uuid name"))
		}
		return page(list)
	case "list_github_apps":
		for _, r := range c.DB.All("github_apps", "team_id = ? OR is_system_wide = 1 ORDER BY name", c.Team) {
			v := mcpFields(r, "uuid name organization api_url html_url is_system_wide is_public")
			v["type"] = "github_app"
			list = append(list, v)
		}
		return page(list)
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
		return page(list)
	case "list_servers":
		return page(c.mcpServers(args))
	case "list_projects":
		return page(c.mcpProjects())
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
					return ok(v)
				}
				list = append(list, v)
			}
		}
		if name == "get_destination" {
			return fail("Destination [" + uuid + "] not found.")
		}
		return page(list)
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
		if settings == nil || !settings.Bool("is_metrics_enabled") || ServerMetrics == nil {
			return fail("Metrics are not enabled for this server. Enable Sentinel metrics in the server settings first.")
		}
		v, err := ServerMetrics(c, r, minutes)
		if err != nil {
			return fail(err.Error())
		}
		return ok(v)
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
			return ok(card{"scope": scope, "uuid": uuid, "keys": list})
		}
		if name == "get_project" {
			v := mcpFields(p, "uuid name description")
			where, values := c.Actor.Visible("environments", c.Team)
			for _, e := range c.DB.All("environments", "project_id = ? AND "+where+" ORDER BY name", append([]any{p.ID()}, values...)...) {
				list = append(list, mcpFields(e, "uuid name"))
			}
			v["environments"] = list
			counts := map[string]int{"applications": 0, "services": 0, "databases": 0}
			for _, r := range c.mcpRows(card{"project_uuid": uuid}) {
				counts[store.String(r["type"])+"s"]++
			}
			v["counts"] = counts
			return ok(v)
		}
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
			return ok(card{"resource": kind, "uuid": uuid, "keys": list})
		}
		for _, t := range c.DB.All("tags", "team_id = ? AND id IN (SELECT tag_id FROM taggables WHERE taggable_type = ? AND taggable_id = ?)", c.Team, app.Class(r.T.Name), r.ID()) {
			list = append(list, mcpFields(t, "uuid name"))
		}
		return ok(card{"resource": kind, "uuid": uuid, "tags": list})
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
		}
	case "list_github_repositories", "list_github_branches":
		return c.mcpGithub(str("github_app_uuid"), str("owner"), str("repo"), name == "list_github_branches")
	}
	if path == "" {
		return fail("Not found.")
	}
	v, err := c.mcpREST(method, path, args, data, false)
	if err != "" {
		return fail(err)
	}
	return ok(v)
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
			if !strings.Contains(strings.ToLower(r.Str("name")), strings.ToLower(store.String(args["name"]))) || !strings.Contains(store.String(v["status"]), store.String(args["status"])) {
				continue
			}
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
			if name == "list_resources" {
				delete(r, "environment_uuid")
				delete(r, "environment_name")
				delete(r, "git_repository")
				delete(r, "fqdn")
			} else if "list_"+store.String(r["type"])+"s" != name {
				continue
			} else if name != "list_databases" {
				delete(r, "type")
			}
			items = append(items, r)
		}
		return mcpPage(name, args, items), ""
	}
	servers := c.mcpServers(nil)
	projects := c.mcpProjects()
	if name == "search_resources" {
		needle := strings.ToLower(store.String(args["query"]))
		limit := store.ToInt(args["limit"])
		if limit <= 0 {
			limit = 20
		}
		for _, p := range projects {
			p["type"] = "project"
		}
		for _, s := range servers {
			s["type"] = "server"
		}
		for _, r := range slices.Concat(projects, servers, rows) {
			if types := store.String(args["types"]); types != "" && !slices.Contains(strings.Split(types, ","), store.String(r["type"])) {
				continue
			}
			if strings.Contains(strings.ToLower(fmt.Sprint(r)), needle) {
				items = append(items, r)
				if int64(len(items)) >= limit {
					break
				}
			}
		}
		return mcpResponse{Data: card{"query": needle, "results": items, "count": len(items)}}, ""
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
		return mcpResponse{Data: card{"coolify_version": app.Version, "servers": servers, "projects": projects, "counts": counts, "health_hints": card{"unreachable_servers": summary.Servers, "applications_not_running": summary.Applications, "services_not_running": summary.Services, "databases_not_running": summary.Databases}}}, ""
	}
	page := mcpPage(name, args, items)
	page.Data = struct {
		Unhealthy any    `json:"unhealthy"`
		Summary   totals `json:"summary"`
	}{page.Data, summary}
	return page, ""
}
func (c *Ctx) mcpHelp(args card) (mcpResponse, string) {
	tools := map[string]mcpTool{}
	summaries := []card{{}, {}}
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
		summaries[i][t.Name] = desc
	}
	recipes := card{}
	var names []string
	for _, r := range mcp.Recipes {
		k := store.String(r["topic"])
		names = append(names, k)
		recipes[k] = r["description"]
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
	return mcpResponse{Data: card{"start_here": start, "read_tools": summaries[0], "change_tools": summaries[1], "recipes": recipes, "workflow": mcp.Workflow}}, ""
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
	if !c.Actor.Allow("viewSensitive", r) {
		return fail("Unauthorized")
	}
	if kind == "service" {
		children := append(c.DB.All("service_applications", "service_id = ?", r.ID()), c.DB.All("service_databases", "service_id = ?", r.ID())...)
		if len(children) != 1 {
			return fail("Select a service application or service database to read logs.")
		}
		data["sub_service_name"] = children[0].Str("name")
	}
	value, err := c.mcpREST("GET", path, args, data, false)
	if err != "" {
		return fail(err)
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
	known, locked := env.New(c.DB, r).LogSecrets(c.DB.All("environment_variables", "resourceable_type = ? AND resourceable_id = ?", app.Class(r.T.Name), r.ID()), false)
	out := card{"ok": true, "resource": kind, "uuid": uuid, "lines": limit, "since": args["since"], "until": args["until"], "returned_lines": len(lines), "truncated": truncated, "first_timestamp": first, "last_timestamp": last, "logs": env.RedactText(strings.Join(lines, "\n"), known, locked), "redacted": true}
	if args["service_name"] != nil {
		out["service_name"] = args["service_name"]
	}
	return mcpResponse{Data: out}, ""
}
