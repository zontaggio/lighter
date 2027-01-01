package web

import (
	"slices"
	"strings"

	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/database"
	"github.com/zontaggio/lighter/internal/deploy"
	"github.com/zontaggio/lighter/internal/env"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/service"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/terminal"
	"github.com/zontaggio/lighter/internal/valid"
)

// place is what a page of an application, a database, a service, or a server shows.
type place struct {
	*api.Ctx
	Kind string     // "application", "database", "service", or "server"
	Row  *store.Row // the record
	P, E *store.Row // the project and the environment; nil for a server
	URL  string     // of the first page
	API  string     // the path of the record in the API, such as "/applications/{uuid}"
}

// can is for buttons and fields: the API checks again.
func (x *place) can(ability string) bool { return x.Actor.Allow(ability, x.Row) }

// tab is one page of a record. The tabs of a group are the entries of a menu beside the page.
type tab struct {
	Group, Label, Path string // no label: other pages link to it
	Kinds              []string
	Show               func(x *place) bool
	View               func(x *place) []any
}

// tab adds a page to the kinds of records that are in kinds, such as "application service". The path can have
// parameters, such as "deployment/{deployment}". Only show may be nil.
func (s *Server) tab(kinds, group, label, path string, show func(*place) bool, view func(*place) []any) {
	t := &tab{group, label, path, strings.Fields(kinds), show, view}
	s.tabs = append(s.tabs, t)
	for _, kind := range t.Kinds {
		base := "/project/{project}/environment/{environment}/" + kind + "/{uuid}"
		if kind == "server" {
			base = "/server/{uuid}"
		}
		s.page(strings.TrimSuffix(base+"/"+path, "/"), func(c *api.Ctx) *Page { return s.tabPage(c, kind, t) })
	}
}

// tabOrder is the order of the tabs of all kinds. Tabs that are not here come before the last one.
var tabOrder = strings.Split("General|Compose|Domains|Environment Variables|Persistent Storage|Healthcheck|Connect Application|"+
	"Backups|Import|Database Backups|Volume Backups|Scheduled Tasks|Git Source|Git host keys|Webhooks|Preview Deployments|Rollback|"+
	"Deployments|Logs|Terminal|Files|Analytics|"+
	"Destinations|Private key|Proxy|Dynamic configurations|Proxy certificates|Proxy logs|Sentinel|Metrics|Sentinel logs|Resources|Security|SSH host key|Security patches|Vulnerabilities|Host vulnerabilities|CA certificate|"+
	"Terminal access|Cloud provider|Cloudflare tunnel|Docker cleanup|Docker images|Images|Log drains|Registries|GitHub Runners|Sysbox|"+
	"Servers|DNS Records|Resource Limits|Swarm|Advanced|Maintenance|Tags|Resource Operations|Transfer|Delete|Danger zone", "|")

// sideGroups gives the long menu of a record some order. The first group needs no heading.
var sideGroups = []struct {
	name string
	tabs []string
}{
	{"", strings.Split("General|Compose|Domains|Environment Variables|Persistent Storage|Git Source|Connect Application|Private key|Destinations", "|")},
	{"Reliability", strings.Split("Healthcheck|Backups|Import|Database Backups|Volume Backups|Rollback|Resource Limits|Servers", "|")},
	{"Automation", strings.Split("Scheduled Tasks|Webhooks|Preview Deployments|DNS Records|Git host keys", "|")},
	{"Docker", strings.Split("Docker cleanup|Docker images|Images|Registries|Sysbox", "|")},
	{"Connections", strings.Split("Cloudflare tunnel|Cloud provider|Terminal access|Log drains|GitHub Runners", "|")},
	{"More", strings.Split("Swarm|Advanced|Maintenance|Tags|Resource Operations|Transfer|Resource details|Delete|Danger zone", "|")},
}

func grouped(side []Link) []Link {
	if len(side) < 8 {
		return side
	}
	var out, rest []Link
	placed := map[string]bool{}
	for i, g := range sideGroups {
		var part []Link
		for _, label := range g.tabs {
			for _, l := range side {
				if l.Label == label {
					part, placed[label] = append(part, l), true
				}
			}
		}
		if i == len(sideGroups)-1 {
			for _, l := range side {
				if !placed[l.Label] {
					rest = append(rest, l)
				}
			}
			part = append(rest, part...)
		}
		if len(part) > 0 && g.name != "" {
			out = append(out, Link{Label: g.name})
		}
		out = append(out, part...)
	}
	return out
}

func (s *Server) sortTabs() {
	rank := func(t *tab) int {
		if i := slices.Index(tabOrder, t.Label); i >= 0 {
			return 2 * i
		}
		return 2*len(tabOrder) - 3
	}
	slices.SortStableFunc(s.tabs, func(a, b *tab) int { return rank(a) - rank(b) })
}

func (s *Server) placeOf(c *api.Ctx, kind string) *place {
	x := &place{Ctx: c, Kind: kind}
	id := c.Param("uuid")
	switch kind {
	case "server":
		if !c.Actor.WholeTeam(c.Team) {
			c.Fail(404, "Server not found.")
		}
		x.Row, x.API, x.URL = c.Server(id), "/servers/"+id, "/server/"+id
		c.Authorize("view", x.Row)
		return x
	case "application":
		x.Row = c.Application(id)
	case "database":
		x.Row = c.Database(id)
	case "service":
		x.Row = c.Service(id)
	}
	c.Authorize("view", x.Row)
	x.E = s.DB.Find("environments", x.Row.Get("environment_id"))
	if x.E == nil {
		c.Fail(404, "Environment not found.")
	}
	x.P = s.DB.Find("projects", x.E.Get("project_id"))
	x.API = "/" + kind + "s/" + id
	x.URL = resourceURL(x.P, x.E, x.Row)
	return x
}

func (s *Server) tabPage(c *api.Ctx, kind string, now *tab) *Page {
	x := s.placeOf(c, kind)
	if x.E != nil && (c.Param("environment") != x.E.UUID() || c.Param("project") != x.P.UUID()) { // it moved
		if (now.Path == "deployment" || now.Path == "deployment/{deployment}" || now.Path == "backups") && !s.DB.Exists("environments", "uuid=? AND project_id=?", c.Param("environment"), x.P.ID()) {
			c.Fail(404, "Environment not found.")
		}
		goTo(x.URL)
	}
	if now.Show != nil && !now.Show(x) {
		c.Fail(404, "This page does not exist.")
	}
	page := &Page{Title: x.Row.Str("name"), Heading: x.Row.Str("name"), Live: true, Body: now.View(x)}
	if kind == "service" && now.Group == config {
		page.Body = requiredVariables(x, page.Body)
	}
	if kind == "application" && now.Group == config && now.Path != "details" {
		page.Body = applicationChanges(x, page.Body)
	}
	if now.Path == "analytics" {
		page.Refresh = 60
	}
	if now.Label != "" {
		page.Title = now.Label + " · " + page.Heading
	}
	seen := map[string]bool{}
	for _, t := range s.tabs {
		if t.Label == "" || !slices.Contains(t.Kinds, kind) || t.Show != nil && !t.Show(x) {
			continue
		}
		link := Link{t.Label, strings.TrimSuffix(x.URL+"/"+t.Path, "/"), t == now || now.Label == "" && t.Path != "" && strings.HasPrefix(now.Path, t.Path+"/")}
		if t.Group == "" {
			page.Tabs = append(page.Tabs, link)
			continue
		}
		if !seen[t.Group] { // the tab of a group opens its first page
			seen[t.Group] = true
			page.Tabs = append(page.Tabs, Link{t.Group, link.URL, t.Group == now.Group})
		}
		if t.Group == now.Group {
			page.Side = append(page.Side, link)
		}
	}
	page.Side = grouped(page.Side)
	page.Actions = []any{starButton(x)}
	if kind == "server" {
		page.Logo = icon("server")
		page.Crumbs = []Link{{Label: "Servers", URL: "/servers"}, {Label: page.Heading, URL: x.URL}}
		page.Note = LiveStatus{x.Row.UUID(), serverNote(s.DB, x.Row)}
		return page
	}
	page.Crumbs = append(projectCrumbs(x.P, x.E), Link{Label: page.Heading, URL: x.URL})
	page.Logo = resourceLogo(x.Row)
	note := Meta{LiveStatus{x.Row.UUID(), s.resourceBadge(x.Row)}, addresses(s.DB, x.Row)}
	if kind == "application" {
		if host := app.ServerOf(x.DB, x.Row); host != nil && !app.Functional(x.DB, host) {
			badge := serverBadge(x.DB, host)
			badge.Label = "Server " + strings.ToLower(badge.Label)
			note = append(note, badge)
		}
		if rows := x.DB.Rows(`SELECT "commit",commit_message FROM application_deployment_queues WHERE application_id=? AND status='finished' AND pull_request_id=0 ORDER BY id DESC LIMIT 1`, x.Row.ID()); len(rows) > 0 {
			if commit := text(rows[0][0]); commit != "" && commit != "HEAD" {
				note = append(note, []any{icon("git-commit-horizontal"), commitLink(x, commit)}, strings.SplitN(text(rows[0][1]), "\n", 2)[0])
			}
		}
		if x.DB.Exists(deploymentTable, "application_id=? AND status IN ('queued','in_progress')", x.Row.ID()) {
			note = append(note, Link{Label: "Deploying", URL: x.URL + "/deployment"})
		}
	}
	page.Note = note
	if kind == "application" && x.Row.Str("build_pack") == "nixpacks" && now.Group == config {
		old := Alert{Kind: "warn", Text: "Nixpacks is deprecated and receives maintenance updates only. Railpack is its recommended successor."}
		if x.can("update") {
			old.Action = Button{Label: "Switch to Railpack", Action: "PATCH " + x.API, Body: body{"build_pack": "railpack"}, Done: "Build pack changed to Railpack."}
		}
		page.Body = append([]any{old}, page.Body...)
	}
	if kind == "application" && x.Row.Bool("restart_limit_reached") {
		page.Body = append([]any{Alert{Kind: "warn", Text: "Restart limit reached. Check the application logs before retrying."}}, page.Body...)
	}
	if x.can("deploy") {
		page.Actions = append(s.lifecycle(x), page.Actions...)
	}
	return page
}

// lifecycle are the buttons that start and stop a resource.
func (s *Server) lifecycle(x *place) []any {
	verb := map[string]string{"application": "Deploy", "database": "Start", "service": "Deploy"}[x.Kind]
	stopped := strings.HasPrefix(s.status(x.Row), "exited") || s.status(x.Row) == ""
	action := func(label, name string, body map[string]any) Button {
		return Button{Label: label, Action: "POST " + x.API + "/" + name, Body: body, Done: label + " requested."}
	}
	first := action(verb, "start", nil)
	first.Kind = "primary"
	var more []Button
	if !stopped {
		first = action("Restart", "restart", nil)
		stop := action("Stop", "stop", nil)
		stop.Confirm = &Confirm{Title: "Confirm " + headline(x.Kind) + " Stopping?", Text: "The " + x.Kind + " will not be reachable until you start it again.",
			Points: []string{"All data that is not in a persistent storage will be deleted."}, Button: "Stop"}
		if x.Kind == "service" {
			more = append(more, action("Pull latest images and restart", "restart", map[string]any{"latest": true}))
		}
		more = append(more, stop)
	}
	if x.Kind == "application" {
		compose := x.Row.Str("build_pack") == "dockercompose"
		if compose && x.Row.Blank("docker_compose_raw") {
			first.Off = "Load the Compose file before you deploy."
			if x.can("update") && x.can("viewSensitive") {
				return []any{loadCompose(x), first}
			}
			return []any{first}
		}
		if !stopped {
			stop := more[0]
			stop.Confirm.Checks = []Field{{Name: "docker_cleanup", Label: "Run Docker cleanup.", Value: true}}
			first = action("Redeploy", "start", nil)
			switch {
			case swarmApp(x) && compose:
				return []any{stop}
			case swarmApp(x):
				first.Label = "Update Service"
			case !compose:
				restart := action("Restart", "restart", nil)
				restart.Then = x.URL + "/deployment/{deployment_uuid}"
				restart.Confirm = &Confirm{Title: "Restart application?", Plan: "/api/ui" + x.API + "/restart-plan", Button: "Restart"}
				more = []Button{restart, stop}
			}
		} else {
			if x.Row.Bool("restart_limit_reached") {
				first.Label = "Retry deployment"
			}
			if x.Row.Null("container_present") || x.Row.Bool("container_present") {
				remove := action("Remove container", "stop", nil)
				remove.Confirm = &Confirm{Title: "Remove container?", Text: "Data outside persistent storage will be deleted."}
				more = append(more, remove)
			}
		}
		first.Kind, first.Then = "primary", x.URL+"/deployment/{deployment_uuid}"
		if !swarmApp(x) {
			force := action(first.Label+" (without cache)", "start", body{"force": true})
			force.Then = first.Then
			more = append([]Button{force}, more...)
		}
	}
	if more == nil {
		return []any{first}
	}
	return []any{first, Menu{Label: "More", Name: "More actions", Items: more}}
}

const config = "Configuration"

func (s *Server) resourcePages() {
	const all = "application database service"
	admin := func(x *place) bool { return x.Actor.Admin(x.Team) && x.Actor.WholeTeam(x.Team) }
	s.tab(all, "", "Metrics", "metrics", nil, s.metrics)
	s.tab(all, "", "Logs", "logs", func(x *place) bool { return x.can("viewSensitive") }, s.logsTab)
	s.tab(all+" server", "", "Terminal", "terminal", admin, s.terminalTab)
	s.tab(all, config, "Resource details", "details", nil, s.resourceDetails)
	s.tab(all, config, "Danger zone", "danger", nil, s.dangerTab)
}

// ---- containers

// container is a container of a resource on one of its servers.
type container struct {
	Server         *store.Row
	Name, ID       string
	Preview        string // the pull request
	Service, State string
}

// containers asks the servers of a resource for its running containers.
func (s *Server) containers(x *place) ([]container, []any) { return s.resourceContainers(x, "files") }
func (s *Server) resourceContainers(x *place, purpose string) (out []container, problems []any) {
	logs := purpose == "logs"
	servers := []*store.Row{app.ServerOf(s.DB, x.Row)}
	if x.Kind == "application" {
		servers = append(servers, s.DB.All("servers", "id IN (SELECT server_id FROM additional_destinations WHERE application_id = ?)", x.Row.ID())...)
	}
	for _, server := range servers {
		if server == nil || server.Int("team_id") != x.Team || !app.Functional(s.DB, server) {
			problems = append(problems, Alert{Kind: "warn", Text: "The server is not reachable, so its containers are not in the list."})
			continue
		}
		if purpose == "terminal" && (!terminal.Allowed(s.DB, x.Actor, server) || !terminal.Enabled(s.DB, server)) {
			problems = append(problems, Alert{Kind: "warn", Text: "Terminal access is disabled on this server."})
			continue
		}
		ps := "docker ps"
		if logs {
			ps += " -a"
		}
		if logs && app.SettingsOf(s.DB, server).Bool("is_swarm_manager") {
			out = append(out, container{Server: server, Name: x.Row.UUID() + "_" + x.Row.UUID(), Preview: "0", State: "running"})
			continue
		}
		format := `'{{.Names}} {{.Label "coolify.pullRequestId"}}|{{.Label "com.docker.compose.service"}}|{{.Label "coolify.name"}}|{{.State}}'`
		if purpose == "files" {
			format = strings.TrimSuffix(format, "'") + "|{{.ID}}'"
		}
		list, err := remote.Run(x.R.Context(), s.Remote, server, containerLists(x, ps, format)...)
		if err != nil {
			message := server.Str("name") + ": " + err.Error()
			if logs {
				message = "Could not load containers on " + message
			}
			problems = append(problems, Alert{Kind: "bad", Text: message})
			continue
		}
		for line := range strings.Lines(list) {
			fields := strings.Split(strings.TrimSpace(line), "|")
			name, preview, _ := strings.Cut(fields[0], " ")
			if !valid.ContainerPattern.MatchString(name) || slices.ContainsFunc(out, func(c container) bool { return c.Server == server && c.Name == name }) {
				continue
			}
			c := container{Server: server, Name: name, Preview: preview, State: "running"}
			if len(fields) == 5 {
				c.ID = fields[4]
				if !valid.ContainerPattern.MatchString(c.ID) {
					continue
				}
			}
			if len(fields) >= 4 {
				c.Service, c.State = fields[1], fields[3]
				if c.Service == "" {
					c.Service = fields[2]
				}
			}
			if c.Preview == "" || x.Kind != "application" || store.ToInt(c.Preview) <= 0 {
				c.Preview = "0"
			}
			if purpose == "files" && (c.Preview != "0" || c.State != "running") {
				continue
			}
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b container) int { return strings.Compare(a.Name, b.Name) })
	return out, problems
}

// containerLists are the commands that list the containers of a resource, also those that older versions made.
func containerLists(x *place, ps, format string) []string {
	key, id := "label=coolify."+x.Kind, x.Row.UUID()
	var out []string
	for _, filters := range [][]string{{key + "Uuid=" + id}, {key + "Id", "label=com.docker.compose.project=" + id}, {key + "Id", "name=" + id}} {
		command := ps
		for _, filter := range filters {
			command += " --filter " + remote.Quote(filter)
		}
		out = append(out, command+" --format "+format)
	}
	return out
}

func (s *Server) terminalTab(x *place) []any {
	if x.Kind == "server" {
		if !terminal.Enabled(s.DB, x.Row) {
			return []any{Alert{Kind: "warn", Text: "Terminal access is disabled on this server."}}
		}
		return []any{terminalOf(x.Row.UUID(), []Option{{Value: x.Row.UUID(), Label: x.Row.Str("name")}}, false)}
	}
	list, body := s.resourceContainers(x, "terminal")
	var options []Option
	for _, c := range list {
		options = append(options, Option{Value: c.Server.UUID() + ":" + c.Name, Label: c.Name + " · " + c.Server.Str("name")})
	}
	if options == nil {
		return append(body, Text("No container is running."))
	}
	value := ""
	if len(options) == 1 {
		value = options[0].Value
	}
	return append(body, terminalOf(value, options, false))
}

// ---- danger zone

func (s *Server) dangerTab(x *place) []any {
	name := x.Row.Str("name")
	var body []any
	if server := app.ServerOf(s.DB, x.Row); server == nil || !app.Functional(s.DB, server) {
		body = append(body, Alert{Kind: "warn", Text: "The server is not reachable, so nothing on it can be stopped or removed. Its containers, volumes, networks, and files stay there and can start again when the server is back."})
	}
	remove := Button{Label: "Delete " + x.Kind, Kind: "danger", Action: "DELETE " + x.API, Then: environmentURL(x.P, x.E), Done: "The " + x.Kind + " is being deleted.", Confirm: &Confirm{
		Title: "Delete " + x.Kind + "?", Text: "This cannot be undone.", Points: []string{"The containers stop.", "This resource and the Docker resources selected below will be deleted."},
		Label: "Resource Name", Value: name, Button: "Permanently Delete", Password: true, Checks: []Field{
			{Name: "delete_volumes", Label: "Permanently delete all volumes.", Value: true},
			{Name: "delete_connected_networks", Label: "Permanently delete all non-predefined networks.", Value: true},
			{Name: "delete_configurations", Label: "Permanently delete all configuration files from the server.", Value: true},
			{Name: "docker_cleanup", Label: "Run Docker cleanup.", Value: true},
			{Name: "delete_backups", Label: "Permanently delete all backups, also from S3."}}}}
	if !x.can("delete") {
		remove.Off = "You do not have permission to delete this resource."
	}
	return append(body, Section{Title: "Delete " + x.Kind, Kind: "danger", Note: Text("Deletes " + name + ", its containers, and the data that you select."), Body: []any{remove}})
}

func (s *Server) resourceDetails(x *place) []any {
	t := Table{Head: []string{"Resource", "Name", "UUID"}}
	add := func(label string, r *store.Row) {
		if r == nil {
			return
		}
		name := r.Str("name")
		if r.Has("human_name") && !r.Blank("human_name") {
			name = r.Str("human_name")
		}
		t.Rows = append(t.Rows, Row{Cells: []any{label, name, r.UUID()}})
	}
	add(app.Headline(x.Kind), x.Row)
	add("Environment", x.E)
	add("Project", x.P)
	host := app.ServerOf(x.DB, x.Row)
	add("Server", host)
	var out []any
	if x.Kind == "database" && database.ConfigurationChanged(x.App, x.Row, false) || x.Kind == "service" && service.ConfigurationChanged(x.App, x.Row, false) {
		out = append(out, Alert{Kind: "warn", Text: "Configuration changed since the last deployment."})
	}
	if x.Kind == "service" {
		for _, part := range service.Parts(x.DB, x.Row) {
			add("Stack resource", part)
		}
	}
	if x.Kind == "application" {
		hostname := "No deployed container found"
		if host != nil && app.Functional(x.DB, host) {
			rows := remote.Try(x.R.Context(), x.Remote, host, containerLists(x, "docker ps -a --filter 'label=coolify.pullRequestId=0'", "'{{.Names}} {{.State}}'")...)
			for line := range strings.Lines(rows) {
				name, state, _ := strings.Cut(strings.TrimSpace(line), " ")
				if !valid.ContainerPattern.MatchString(name) {
					continue
				}
				if hostname == "No deployed container found" || state == "running" {
					hostname = name
				}
				if state == "running" {
					break
				}
			}
		}
		out = append(out, Facts{{"Internal hostname", hostname}, {"Network aliases", x.Row.Str("custom_network_aliases")}, {"Exposed ports", x.Row.Str("ports_exposes")}})
		out = applicationChanges(x, out)
	}
	return append([]any{t}, out...)
}

func applicationChanges(x *place, out []any) []any {
	if last := x.DB.One(deploymentTable, "application_id=? AND status='finished' AND pull_request_id=0 ORDER BY id DESC", x.Row.ID()); last != nil && last.Map("configuration_snapshot") != nil {
		diff := deploy.Diff(last.Map("configuration_snapshot"), deploy.Snapshot(x.App, x.DB, x.Row))
		if diff["changed"] == true {
			return append(out, configurationChanges(diff, x.can("viewSensitive")))
		}
	}
	return out
}

func requiredVariables(x *place, out []any) []any {
	var missing []string
	e := env.New(x.DB, x.Row)
	for _, v := range x.DB.All("environment_variables", "resourceable_type=? AND resourceable_id=? AND is_required=1 ORDER BY key", app.Class("services"), x.Row.ID()) {
		if text(e.Real(v, true, nil)) == "" {
			missing = append(missing, v.Str("key"))
		}
	}
	if len(missing) > 0 {
		out = append(out, Alert{Kind: "warn", Text: "Missing required variables: " + strings.Join(missing, ", ")})
	}
	return out
}
