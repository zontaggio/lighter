package web

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/account"
	"github.com/zontaggio/jangada/internal/api"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/service"
	"github.com/zontaggio/jangada/internal/store"
)

func (s *Server) projectPages() {
	s.page("/{$}", s.dashboard)
	s.page("/projects", s.projectsPage)
	s.page("/project/{project}", s.projectPage)
	s.page("/project/{project}/edit", s.projectEditPage)
	s.page("/project/{project}/environment/{environment}", s.environmentPage)
	s.page("/project/{project}/environment/{environment}/edit", s.environmentEditPage)
	s.api.UI("GET /search", api.Ready, s.search)
	s.api.UI("POST /star/{kind}/{uuid}", api.Ready, s.toggleStar)
}

func (s *Server) visible(c *api.Ctx, table, where string, args ...any) []*store.Row {
	more, extra := c.Actor.Visible(table, c.Team)
	return s.DB.All(table, "("+more+") AND "+where, append(extra, args...)...)
}

// ---- dashboard

func (s *Server) dashboard(c *api.Ctx) *Page {
	p := &Page{Title: "Dashboard", Live: true}
	all := s.resourcesOf(c)
	var fleet []*store.Row
	var body, aside []any
	if c.Actor.WholeTeam(c.Team) {
		p.Actions = append(p.Actions, Button{Label: "Canvas", URL: "/dashboard/canvas"})
		if summary := traffic(c, nil, true); len(summary) > 0 {
			p.Refresh = 60
			body = append(body, Section{Title: "Traffic", Body: summary})
		}
		servers := Cards{Empty: "No servers yet."}
		list := dashboardList(c, "servers", "status")
		hosts := s.DB.All("servers", "team_id = ? ORDER BY name COLLATE NOCASE", c.Team)
		fleet = hosts
		hosts = list.first(slices.Clone(hosts), func(h *store.Row) string {
			set := app.SettingsOf(s.DB, h)
			switch {
			case set.Bool("force_disabled"):
				return "Disabled"
			case app.Functional(s.DB, h):
				return "Ready"
			case set.Bool("is_reachable"):
				return "Not ready"
			case set.Bool("is_usable"):
				return "Unreachable"
			default:
				return "Unavailable"
			}
		})
		for _, r := range hosts {
			servers.Items = append(servers.Items, Card{Title: r.Str("name"), URL: "/server/" + r.UUID(), Note: r.Str("description"), Badges: []any{serverBadge(s.DB, r)}})
		}
		dashboardCharts(c, hosts, servers.Items)
		var actions []any
		if len(servers.Items) == 0 && !s.DB.Exists("private_keys", "team_id=?", c.Team) {
			actions = append(actions, Text("A private key is required to add a server."))
			if c.Actor.DenyCreate("private_keys", c.Team, nil) == "" {
				actions = append(actions, Button{Label: "Add private key", URL: "/security/private-key"})
			}
		} else if c.Actor.DenyCreate("servers", c.Team, nil) == "" {
			actions = append(actions, Button{Label: "Add server", URL: "/servers/new/manual"})
		}
		body = append(body, list.section("Servers", servers, "buoy", actions...))
	}
	list := dashboardList(c, "projects", "resources")
	cards := s.projectCards(c, &list, all)
	add := s.newProject(c)
	if len(cards.Items) > 0 && add != nil {
		p.Actions = append(p.Actions, add)
		add = nil
	}
	body = append([]any{list.section("Projects", cards, "raft", add)}, body...)
	if stars := s.starred(c); len(stars.Items) > 0 {
		body = append([]any{Section{Title: "Starred", Body: []any{stars}}}, body...)
	}
	aside = s.dashboardDeployments(c)
	state := s.overview(c, all, fleet)
	if len(all) == 0 && c.Actor.WholeTeam(c.Team) && c.Actor.DenyCreate("projects", c.Team, nil) == "" {
		state = append(state, s.guide(c, fleet, s.visible(c, "projects", "team_id=? ORDER BY id", c.Team)))
	}
	p.Body = append(updateNotice(c), state...)
	if len(aside) > 0 {
		p.Body = append(p.Body, Columns{body, aside})
	} else {
		p.Body = append(p.Body, body...)
	}
	if u := c.Actor.User; !account.NeedsLink(u) {
		for _, inv := range s.DB.All("team_invitations", "email=? ORDER BY id", u.Str("email")) {
			if team := s.DB.Find("teams", inv.Int("team_id")); team != nil && !c.Actor.Member(team.ID()) && !account.Expired(inv) {
				p.Body = append([]any{Section{Title: team.Str("name") + " invited you as " + headline(inv.Str("role")) + ".", Body: []any{Button{Label: "Review invitation", URL: "/invitations/" + inv.UUID()}}}}, p.Body...)
			}
		}
	}
	p.Body = append(p.Body, s.reminders(c)...)
	return p
}

type dashboardSection struct {
	name, order, view string
	controls          Query
	more              bool
}

func dashboardList(c *api.Ctx, name, extra string) dashboardSection {
	choice := func(key string, opts []Option) string {
		key = name + "_" + key
		cookie := "dashboard_" + c.Actor.User.Str("id") + "_" + key
		value := c.R.URL.Query().Get(key)
		old, _ := c.R.Cookie(cookie)
		selected := opts[0].Value
		for _, o := range opts {
			if value == o.Value {
				http.SetCookie(c.W, &http.Cookie{Name: cookie, Value: value, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 31536000})
				return value
			}
			if old != nil && old.Value == o.Value {
				selected = o.Value
			}
		}
		return selected
	}
	var sorts []Option
	for _, col := range []string{"name", "description", extra} {
		sorts = append(sorts, Option{Value: col + "-asc", Label: headline(col) + " ↑"}, Option{Value: col + "-desc", Label: headline(col) + " ↓"})
	}
	views := []Option{{Value: "table", Label: "List"}, {Value: "grid", Label: "Grid"}}
	order, view := choice("sort", sorts), choice("view", views)
	return dashboardSection{name: name, order: order, view: view, controls: Query{Fields: []any{
		Field{Name: name + "_sort", Label: "Sort " + name, Type: "select", Options: sorts, Value: order},
		Field{Name: name + "_view", Label: "View", Type: "select", Options: views, Value: view},
	}}}
}

func (l *dashboardSection) first(rows []*store.Row, extra func(*store.Row) string) []*store.Row {
	col, direction, _ := strings.Cut(l.order, "-")
	if l.order != "name-asc" {
		values := map[int64]string{}
		for _, r := range rows {
			if col == "name" || col == "description" {
				values[r.ID()] = strings.ToLower(r.Str(col))
			} else {
				values[r.ID()] = extra(r)
			}
		}
		slices.SortStableFunc(rows, func(a, b *store.Row) int {
			if direction == "desc" {
				a, b = b, a
			}
			return strings.Compare(values[a.ID()], values[b.ID()])
		})
	}
	l.more = len(rows) > 8
	return rows[:min(8, len(rows))]
}

func (l dashboardSection) section(title string, cards Cards, scene string, actions ...any) Section {
	if len(cards.Items) == 0 {
		return Section{Title: title, Body: cards.withActions(scene, actions...)}
	}
	cards.Grid = l.view == "grid"
	if l.more {
		actions = append(actions, Button{Label: "All " + l.name, URL: "/" + l.name})
	}
	return Section{Title: title, Tools: l.controls, Body: append([]any{cards}, actions...)}
}

func serverBadge(db *store.DB, r *store.Row) Badge {
	set := app.SettingsOf(db, r)
	switch {
	case set.Bool("force_disabled"):
		return Badge{"Disabled", "warn"}
	case app.Functional(db, r):
		return Badge{"Reachable", "ok"}
	case set.Bool("is_reachable"):
		return Badge{"Not usable", "warn"}
	}
	return Badge{"Not reachable", "bad"}
}

func (s *Server) deploymentRows(c *api.Ctx, dashboard bool) [][]any {
	where, args := c.Actor.Visible("applications", c.Team)
	const active = "q.status IN ('in_progress','queued')"
	query := `SELECT q.deployment_uuid, COALESCE(q.application_name,a.name), q.server_name, q.status, a.uuid, e.uuid, p.uuid, a.deleted_at, p.name || ' / ' || e.name, q.created_at,json_extract(q.scan_gate_result,'$.blocked')
 FROM application_deployment_queues q JOIN applications a ON a.id=q.application_id
 JOIN environments e ON e.id=a.environment_id JOIN projects p ON p.id=e.project_id
 WHERE p.team_id=? AND a.id IN (SELECT id FROM applications WHERE ` + where + ")"
	values := append([]any{c.Team}, args...)
	if !dashboard {
		return s.DB.Rows(query+" AND a.deleted_at IS NULL AND "+active+" ORDER BY q.id", values...)
	}
	running := s.DB.Rows(query+" AND "+active+" ORDER BY q.status,q.id LIMIT 5", values...)
	recent := s.DB.Rows(query+" AND NOT ("+active+") ORDER BY q.id DESC LIMIT 5", values...)
	return append(running, recent...)
}

func deploymentLink(r []any) string {
	return fmt.Sprintf("/project/%v/environment/%v/application/%v/deployment/%v", r[6], r[5], r[4], r[0])
}

func (s *Server) deploymentMenu(c *api.Ctx) any {
	rows := s.deploymentRows(c, false)
	if len(rows) == 0 {
		return nil
	}
	menu := Menu{Label: fmt.Sprintf("Deployments (%d)", len(rows))}
	onlyCurrent := true
	for _, r := range rows {
		onlyCurrent = onlyCurrent && c.Param("uuid") == store.String(r[4]) && strings.Contains(c.R.URL.Path, "/application/")
		menu.Items = append(menu.Items, Button{Label: store.String(r[1]) + " · " + store.String(r[3]), URL: deploymentLink(r)})
	}
	if onlyCurrent {
		return nil
	}
	return menu
}
func (s *Server) dashboardDeployments(c *api.Ctx) []any {
	var running, recent Feed
	for _, r := range s.deploymentRows(c, true) {
		var name any = store.String(r[1])
		if r[7] == nil {
			name = Link{Label: store.String(r[1]), URL: deploymentLink(r)}
		}
		status := store.String(r[3])
		target := &recent
		badge := statusBadge(status)
		if store.ToBool(r[10]) {
			badge.Label = "Blocked"
		}
		switch status {
		case "in_progress":
			badge.Label = "In progress"
			target = &running
		case "queued":
			target = &running
		case "finished":
			badge.Label = "Success"
		}
		note := badge.Label + " · " + store.String(r[8])
		if server := store.String(r[2]); server != "" {
			note += " · " + server
		}
		*target = append(*target, Happened{badge, name, note, ago(store.ParseTime(store.String(r[9])))})
	}
	var sections []any
	if len(running) > 0 {
		sections = append(sections, Section{Title: "Running or queued right now", Body: []any{running}})
	}
	if len(recent) > 0 {
		sections = append(sections, Section{Title: "Recent deployments", Body: []any{recent}})
	}
	return sections
}

// ---- projects

func (s *Server) projectCards(c *api.Ctx, list *dashboardSection, all map[int64][]running) Cards {
	cards := Cards{Empty: "No projects yet."}
	inside := map[int64][]running{}
	for _, r := range s.DB.Rows("SELECT e.project_id,e.id FROM environments e JOIN projects p ON p.id=e.project_id WHERE p.team_id=? ORDER BY e.id", c.Team) {
		id := store.ToInt(r[0])
		inside[id] = append(inside[id], all[store.ToInt(r[1])]...)
	}
	projects := s.visible(c, "projects", "team_id = ? ORDER BY name COLLATE NOCASE", c.Team)
	if list != nil {
		projects = list.first(projects, func(p *store.Row) string {
			if !c.Actor.WholeTeam(c.Team) {
				return ""
			}
			return fmt.Sprintf("%020d", len(inside[p.ID()]))
		})
	}
	for _, p := range projects {
		envs := s.visible(c, "environments", `project_id = ? ORDER BY CASE lower(name)
 WHEN 'production' THEN 0 WHEN 'staging' THEN 1 WHEN 'development' THEN 2 ELSE 3 END, name COLLATE NOCASE`, p.ID())
		url := "/project/" + p.UUID()
		if len(envs) == 1 {
			url += "/environment/" + envs[0].UUID()
		}
		note := p.Str("description")
		if n := len(inside[p.ID()]); n > 0 && c.Actor.WholeTeam(c.Team) {
			note = strings.TrimPrefix(note+" · "+plural(int64(n), "resource"), " · ")
		} else if n == 0 && note == "" && c.Actor.WholeTeam(c.Team) {
			note = "Empty"
		}
		card := Card{Logo: icon("folder"), Marks: marks(inside[p.ID()]), Image: pictureURL(c, p), Title: p.Str("name"), Name: "Open " + p.Str("name"), URL: url, Note: note}
		if len(envs) > 0 && c.Actor.DenyCreate("applications", c.Team, envs[0]) == "" {
			target := url
			if len(envs) == 1 {
				target += "/new"
			}
			card.Badges = []any{Button{Label: "Add resource", Kind: "plain", Name: "Add resource to " + p.Str("name"), URL: target}}
		}
		cards.Items = append(cards.Items, card)
	}
	return cards
}

func plural(n int64, word string) string {
	if n != 1 {
		word += "s"
	}
	return fmt.Sprintf("%d %s", n, word)
}

func (s *Server) newProject(c *api.Ctx) any {
	if c.Actor.DenyCreate("projects", c.Team, nil) != "" {
		return nil
	}
	return []any{Button{Label: "New project", Kind: "primary", Opens: "new-project"}, Dialog{ID: "new-project", Title: "New Project", Body: []any{
		Form{Action: "POST /projects", Submit: "Create project", Then: "/project/{uuid}?first", Fields: []any{
			Field{Name: "name", Label: "Name", Required: true}, Field{Name: "description", Label: "Description"}}}}}}
}

func (s *Server) projectsPage(c *api.Ctx) *Page {
	cards := s.projectCards(c, nil, s.resourcesOf(c))
	page := &Page{Title: "Projects", Live: true, Actions: []any{Button{Label: "Canvas", URL: "/projects/canvas"}}}
	page.cards(cards, "raft", s.newProject(c))
	return page
}

func projectCrumbs(p, e *store.Row) []Link {
	out := []Link{{Label: "Projects", URL: "/projects"}, {Label: p.Str("name"), URL: "/project/" + p.UUID()}}
	if e != nil {
		out = append(out, Link{Label: e.Str("name"), URL: environmentURL(p, e)})
	}
	return out
}

func environmentURL(p, e *store.Row) string {
	return "/project/" + p.UUID() + "/environment/" + e.UUID()
}

func (s *Server) projectPage(c *api.Ctx) *Page {
	p := c.Project(c.Param("project"))
	c.Authorize("view", p)
	envs := s.visible(c, "environments", `project_id = ? ORDER BY CASE lower(name)
 WHEN 'production' THEN 0 WHEN 'staging' THEN 1 WHEN 'development' THEN 2 ELSE 3 END, name COLLATE NOCASE`, p.ID())
	if c.R.URL.Query().Has("first") && len(envs) > 0 {
		goTo(environmentURL(p, envs[0]))
	}
	cards := Cards{Empty: "No environments."}
	for _, e := range envs {
		n := int64(0)
		for _, t := range access.ResourceTables {
			n += int64(len(s.visible(c, t, "environment_id = ?", e.ID())))
		}
		cards.Items = append(cards.Items, Card{Title: e.Str("name"), Name: "Open " + e.Str("name"), URL: environmentURL(p, e), Note: plural(n, "resource")})
	}
	page := &Page{Title: p.Str("name"), Note: Text(p.Str("description")), Crumbs: projectCrumbs(p, nil), Live: true, Body: []any{Section{Title: "Environments", Body: []any{cards}}}}
	if c.Actor.Allow("update", p) {
		page.Actions = []any{Button{Label: "Settings", URL: "/project/" + p.UUID() + "/edit"}, Button{Label: "New environment", Kind: "primary", Opens: "new-environment"}}
		page.Body = append(page.Body, Dialog{ID: "new-environment", Title: "New Environment", Body: []any{Form{Action: "POST /projects/" + p.UUID() + "/environments", Submit: "Create environment",
			Then: "/project/" + p.UUID() + "/environment/{uuid}", Fields: []any{Field{Name: "name", Label: "Name", Required: true}}}}})
	}
	page.Actions = append(page.Actions, Button{Label: "Canvas", URL: "/project/" + p.UUID() + "/canvas"})
	return page
}

func (s *Server) projectEditPage(c *api.Ctx) *Page {
	p := c.Project(c.Param("project"))
	c.Authorize("update", p)
	danger := Section{Title: "Danger zone", Kind: "danger"}
	empty := !slices.ContainsFunc(s.DB.All("environments", "project_id = ?", p.ID()), func(e *store.Row) bool { return !api.EnvironmentEmpty(s.DB, e) })
	remove := Button{Label: "Delete Project", Kind: "danger", Action: "DELETE /projects/" + p.UUID(), Then: "/projects", Confirm: &Confirm{Title: "Confirm Project Deletion?",
		Text: "This cannot be undone.", Points: []string{"The project and its environments will be deleted."}, Label: "Project Name", Value: p.Str("name"), Button: "Permanently Delete"}}
	if !empty {
		remove.Off = "Project has resources, so it cannot be deleted."
		danger.Note = Text(remove.Off)
	}
	if c.Actor.Allow("delete", p) {
		danger.Body = []any{remove}
	}
	return &Page{Title: p.Str("name"), Crumbs: projectCrumbs(p, nil), Body: []any{pictureEditor(c, p, "/project/"+p.UUID()+"/icon"), Form{Action: "PATCH /projects/" + p.UUID(), Submit: "Save changes", Done: "Project updated.", Fields: []any{
		Field{Name: "name", Label: "Name", Value: p.Str("name"), Required: true}, Field{Name: "description", Label: "Description", Value: p.Str("description")}}}, danger}}
}

// environment returns the project and the environment of the URL.
func (s *Server) environment(c *api.Ctx) (p, e *store.Row) {
	p = c.Project(c.Param("project"))
	if e = c.Environment(p, c.Param("environment")); e == nil {
		c.Fail(404, "Environment not found.")
	}
	return p, e
}

// kinds are the resource tables with the word in their URL and the heading of their group.
var kinds = func() map[string][2]string {
	out := map[string][2]string{"applications": {"application", "Applications"}, "services": {"service", "Services"}}
	for _, t := range access.DatabaseTables {
		out[t] = [2]string{"database", "Databases"}
	}
	return out
}()

func resourceURL(p, e, r *store.Row) string {
	return environmentURL(p, e) + "/" + kinds[r.T.Name][0] + "/" + r.UUID()
}

// resourceBadge shows the status of an application, a database, or a service.
func (s *Server) resourceBadge(r *store.Row) Badge {
	status := s.status(r)
	if state, _, _ := strings.Cut(status, ":"); state == "exited" || state == "" {
		status = "stopped"
	}
	return statusBadge(status)
}

// statusBadge shows a status such as running:healthy, exited, or in_progress.
func statusBadge(status string) Badge {
	parts := strings.Split(status, ":")
	state := parts[0]
	if strings.HasPrefix(state, "Proxy") {
		return Badge{app.Headline(status), ""}
	}
	var words strings.Builder
	for i, r := range state {
		if i > 0 && r >= 'A' && r <= 'Z' {
			words.WriteByte(' ')
		}
		words.WriteRune(r)
	}
	label := app.Headline(words.String())
	health := ""
	if len(parts) > 1 {
		health = parts[1]
		if strings.HasSuffix(status, ":excluded") {
			if len(parts) == 3 {
				health += ", excluded"
			} else {
				health = "excluded"
			}
		}
		label += " (" + health + ")"
	}
	switch {
	case state == "running" && parts[len(parts)-1] == "excluded":
		return Badge{label, ""}
	case state == "running" && health == "unhealthy":
		return Badge{label, "warn"}
	case state == "running" || state == "finished" || state == "success":
		return Badge{label, "ok"}
	case strings.HasPrefix(state, "in") || state == "queued" || state == "starting" || state == "restarting":
		return Badge{label, "busy"}
	case state == "degraded":
		return Badge{label, "warn"}
	case state == "failed":
		return Badge{label, "bad"}

	}
	return Badge{label, ""}
}

func (s *Server) environmentPage(c *api.Ctx) *Page {
	p, e := s.environment(c)
	c.Authorize("view", e)
	page := &Page{Title: e.Str("name"), Heading: p.Str("name") + " / " + e.Str("name"), Note: Text(e.Str("description")), Crumbs: projectCrumbs(p, e), Live: true}
	groups := map[string][]Row{}
	for _, t := range access.ResourceTables {
		for _, r := range s.visible(c, t, "environment_id = ? ORDER BY name COLLATE NOCASE", e.ID()) {
			url := resourceURL(p, e, r)
			var logs any
			if c.Actor.Allow("viewSensitive", r) {
				logs = Button{Label: "Logs", Kind: "plain", Name: "Logs of " + r.Str("name"), URL: url + "/logs"}
			}
			g := kinds[t][1]
			groups[g] = append(groups[g], Row{Cells: []any{[]any{resourceLogo(r), Link{Label: r.Str("name"), URL: url}}, marked(c, r, s.resourceBadge(r), url), addresses(s.DB, r), serverName(s.DB, r), logs}})
		}
	}
	list := Table{Head: []string{"Name", "Status", "Address", "Server", ""}}
	for _, g := range []string{"Applications", "Databases", "Services"} {
		if len(groups[g]) > 0 {
			list.Rows = append(append(list.Rows, Row{Group: g}), groups[g]...)
		}
	}
	if len(list.Rows) > 0 {
		page.Body = append(page.Body, list)
	}
	var add any
	if c.Actor.Allow("update", e) {
		add = Button{Label: "New resource", Kind: "primary", URL: environmentURL(p, e) + "/new"}
		page.Actions = []any{Button{Label: "Settings", URL: environmentURL(p, e) + "/edit"}}
		if len(page.Body) > 0 {
			page.Actions = append(page.Actions, add)
		}
		if c.Actor.Allow("update", p) {
			page.Actions = append(page.Actions, Button{Label: "Clone", URL: environmentURL(p, e) + "/clone"})
		}
	}
	if len(page.Body) == 0 {
		message := Text("This environment is empty. Deploy a Git repository, a Docker image, a database, or a ready-made service.")
		page.Body = []any{Empty{"net", []any{message, add}}}
	}
	page.Actions = append(page.Actions, Button{Label: "Canvas", URL: environmentURL(p, e) + "/canvas"})
	return page
}

func serverName(db *store.DB, r *store.Row) string {
	if server := app.ServerOf(db, r); server != nil {
		return server.Str("name")
	}
	return "No server"
}

// status is the state of a resource. A service has the state of its parts.
func (s *Server) status(r *store.Row) string {
	if r.T.Name != "services" {
		return r.Str("status")
	}
	parts := service.Parts(s.DB, r)
	if len(parts) == 0 {
		return "exited"
	}
	return service.Status(parts)
}

func addresses(db *store.DB, r *store.Row) any {
	var list []string
	switch {
	case r.T.Name == "applications":
		list = app.Domains(r)
	case r.T.Name == "services":
		for _, x := range db.All("service_applications", "service_id = ?", r.ID()) {
			list = append(list, app.Domains(x)...)
		}
	case r.Bool("is_public"):
		return "Port " + r.Str("public_port")
	}
	var out []any
	for _, d := range list {
		out = append(out, Site{d})
	}
	return out
}

func (s *Server) environmentEditPage(c *api.Ctx) *Page {
	p, e := s.environment(c)
	c.Authorize("update", e)
	danger := Section{Title: "Danger zone", Kind: "danger"}
	remove := Button{Label: "Delete", Kind: "danger", Action: "DELETE /projects/" + p.UUID() + "/environments/" + e.UUID(), Then: "/project/" + p.UUID(), Confirm: &Confirm{Title: "Confirm Environment Deletion?",
		Text: "This cannot be undone.", Points: []string{"The environment and its variables will be deleted."}, Label: "Environment Name", Value: e.Str("name"), Button: "Permanently Delete"}}
	if !api.EnvironmentEmpty(s.DB, e) {
		remove.Off = "Environment has resources, so it cannot be deleted."
		danger.Note = Text(remove.Off)
	}
	if c.Actor.Allow("delete", e) {
		danger.Body = []any{remove}
	}
	return &Page{Title: e.Str("name"), Crumbs: projectCrumbs(p, e), Body: []any{Form{Action: "PATCH /projects/" + p.UUID() + "/environments/" + e.UUID(), Submit: "Save changes", Done: "Environment updated.", Fields: []any{
		Field{Name: "name", Label: "Name", Value: e.Str("name"), Required: true}, Field{Name: "description", Label: "Description", Value: e.Str("description")}}}, danger}}
}

// ---- search

var vulnerabilityID = regexp.MustCompile(`(?i)^(cve|ghsa)-[a-z0-9-]+$`)

func (s *Server) search(c *api.Ctx) (int, any) {
	q := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(c.Str("q")) + "%"
	items := []body{}
	add := func(name, note, url string) { items = append(items, body{"name": name, "note": note, "url": url}) }
	query := strings.ToLower(strings.TrimSpace(c.Str("q")))
	if id := strings.TrimSpace(c.Str("q")); vulnerabilityID.MatchString(id) {
		prefix, rest, _ := strings.Cut(id, "-")
		id = strings.ToUpper(prefix) + "-" + rest
		add("Find "+id+" in your images", "Search the Security page", "/vulnerabilities?search="+url.QueryEscape(id))
	}
	for _, n := range menu {
		if n.url != "" && n.show(c) && query != "" && strings.Contains(strings.ToLower(n.label)+" "+n.url, query) {
			add(n.label, "Page", n.url)
		}
	}
	for _, n := range []nav{
		{"Profile", "/profile", everyone, []string{"password passkeys two-factor account"}},
		{"Appearance", "/profile/appearance", everyone, []string{"theme console"}},
		{"Members", "/team/members", everyone, []string{"invitation access roles"}},
		{"Private keys", "/security/private-key", admin, []string{"ssh"}},
		{"Cloud tokens", "/security/cloud-tokens", admin, []string{"hetzner vultr hostinger digitalocean"}},
		{"Advanced settings", "/settings/advanced", root, []string{"registration api allowed ips mcp dns telemetry sponsorship"}},
		{"Authentication settings", "/settings/oauth", root, []string{"sso login providers github google gitlab azure"}},
		{"Instance backup", "/settings/backup", root, []string{"restore database settings"}},
		{"Update settings", "/settings/updates", root, []string{"channel version changelog"}},
		{"Email settings", "/settings/email", root, []string{"smtp resend"}},
		{"Image scanning settings", "/settings/image-scanning", root, []string{"vulnerabilities"}},
		{"Team image scanning", "/team/image-scanning", admin, []string{"vulnerabilities"}},
		{"Server variables", "/shared-variables/servers", whole, []string{"shared"}},
		{"Cloud init scripts", "/security/cloud-init-scripts", admin, []string{"provisioning"}},
		{"Integration tokens", integrationPath, admin, []string{"dns cloudflare"}},
		{"Team audit log", "/team/audit", admin, []string{"events"}},
		{"Team danger zone", "/team/danger", admin, []string{"delete team"}},
		{"Docker registries", "/registries", admin, []string{"login registry"}},
	} {
		if query != "" && n.show(c) && strings.Contains(strings.ToLower(n.label)+" "+n.also[0], query) {
			add(n.label, "Page", n.url)
		}
	}
	if whole(c) && query != "" {
		for _, channel := range []string{"email", "discord", "slack", "telegram", "pushover", "webhook"} {
			if strings.Contains(channel+" notifications", query) {
				add(app.Headline(channel)+" notifications", "Page", "/notifications/"+channel)
			}
		}
	}
	category := map[string]string{"app": "applications", "apps": "applications", "application": "applications", "applications": "applications", "db": "database", "databases": "database", "database": "database", "service": "services", "services": "services", "server": "servers", "servers": "servers", "project": "projects", "projects": "projects", "environments": "environments"}[query]
	pattern := func(kind string) string {
		if category == kind || category == "database" && strings.HasPrefix(kind, "standalone_") {
			return "%"
		}
		return q
	}
	const match = `name LIKE ? ESCAPE '\' ORDER BY name COLLATE NOCASE LIMIT 8`
	for _, p := range s.visible(c, "projects", "team_id = ? AND "+match, c.Team, pattern("projects")) {
		add(p.Str("name"), "Project", "/project/"+p.UUID())
	}
	if c.Actor.WholeTeam(c.Team) {
		for _, r := range s.DB.All("servers", "team_id = ? AND "+match, c.Team, pattern("servers")) {
			add(r.Str("name"), "Server", "/server/"+r.UUID())
		}
	}
	for _, t := range access.ResourceTables {
		where := "environment_id IN (SELECT e.id FROM environments e JOIN projects p ON p.id = e.project_id WHERE p.team_id = ?) AND "
		args := []any{c.Team, q, q, pattern(t)}
		where += "(uuid LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\' OR name LIKE ? ESCAPE '\\'"
		if t == "applications" {
			where += " OR fqdn LIKE ? ESCAPE '\\'"
			args = append(args, q)
		}
		if t == "services" {
			where += " OR id IN (SELECT service_id FROM service_applications WHERE deleted_at IS NULL AND fqdn LIKE ? ESCAPE '\\')"
			args = append(args, q)
		}
		for _, r := range s.visible(c, t, where+") ORDER BY name LIMIT 8", args...) {
			e := s.DB.Find("environments", r.Get("environment_id"))
			p := s.DB.Find("projects", e.Get("project_id"))
			add(r.Str("name"), p.Str("name")+" / "+e.Str("name"), resourceURL(p, e, r))
		}
	}
	for _, e := range s.visible(c, "environments", "project_id IN (SELECT id FROM projects WHERE team_id=?) AND "+match, c.Team, pattern("environments")) {
		p := s.DB.Find("projects", e.Int("project_id"))
		add(e.Str("name"), p.Str("name")+" / Environment", environmentURL(p, e))
	}
	if query == "new" || strings.HasPrefix(query, "new ") {
		term := strings.TrimSpace(strings.TrimPrefix(query, "new"))
		for _, item := range []nav{
			{"canvas", "/canvas", everyone, nil}, {"team", "#new-team", everyone, nil}, {"private key", "/security/private-key", admin, nil}, {"storage", "/storages", admin, nil}, {"source", "/sources", admin, nil},
		} {
			if item.show(c) && strings.Contains(item.label, term) {
				add("New "+item.label, "Create", item.url)
			}
		}
		if strings.HasPrefix("project", term) && c.Actor.DenyCreate("projects", c.Team, nil) == "" {
			add("New project", "Projects", "/projects")
		}
		if strings.HasPrefix("server", term) && c.Actor.Admin(c.Team) && c.Actor.WholeTeam(c.Team) && c.Actor.DenyCreate("servers", c.Team, nil) == "" {
			add("New server", "Setup", "/onboarding?new=manual")
		}
		servers := targets(c)
		for _, e := range s.visible(c, "environments", "project_id IN (SELECT id FROM projects WHERE team_id=?) ORDER BY name", c.Team) {
			if c.Actor.DenyCreate("applications", c.Team, e) != "" {
				continue
			}
			p := c.DB.Find("projects", e.Int("project_id"))
			note := p.Str("name") + " / " + e.Str("name")
			link := environmentURL(p, e) + "/new"
			if term == "" || term == "resource" || term == "service" || term == "database" || term == "application" {
				add("New resource", note, link)
				continue
			}
			for _, o := range resourceKinds(c, e) {
				if strings.Contains(strings.ToLower(o.Label), term) || strings.Contains(o.Value, strings.ReplaceAll(term, " ", "-")) {
					add("New "+o.Label, note, link+"?type="+o.Value)
					if slices.Contains(databaseNames, o.Label) {
						if choice := databaseChoice(c, p, e, servers); choice != nil {
							items = append(items, body{"name": "Create " + o.Label + " on " + servers[0].Str("name"), "note": note, "url": link + "?type=" + o.Value, "create": "/api/v1/databases/" + o.Value, "body": choice, "then": environmentURL(p, e) + "/database/{uuid}"})
						}
					}
				}
			}
			count := 0
			for _, key := range service.Templates() {
				if !strings.Contains(key, term) {
					continue
				}
				count++
				if count > 8 {
					break
				}
				add("New "+headline(key), note, link+"?type=service&template="+url.QueryEscape(key))
			}
		}
	}
	return 200, body{"items": items}
}

const starScope = "user_id=? AND starrable_type=? AND starrable_id=?"

func starButton(x *place) Button {
	label := "Star"
	if x.DB.Exists("stars", starScope, x.Actor.User.ID(), app.Class(x.Row.T.Name), x.Row.ID()) {
		label = "Unstar"
	}
	return Button{Label: label, Title: label, Kind: "icon", Action: "POST /ui/star/" + x.Kind + "/" + x.Row.UUID()}
}

func (s *Server) toggleStar(c *api.Ctx) (int, any) {
	kind := c.Param("kind")
	if !slices.Contains([]string{"server", "application", "database", "service"}, kind) {
		c.Fail(404, "Unknown resource.")
	}
	r := s.placeOf(c, kind).Row
	user, model := c.Actor.User.ID(), app.Class(r.T.Name)
	err := c.DB.Tx(func(d *store.DB) error {
		if star := d.One("stars", starScope, user, model, r.ID()); star != nil {
			d.Delete(star)
		} else {
			d.Create("stars", body{"user_id": user, "starrable_type": model, "starrable_id": r.ID(), "position": d.Value("SELECT COALESCE(MAX(position),-1)+1 FROM stars WHERE user_id=?", user)})
		}
		return nil
	})
	if err != nil {
		panic(err)
	}
	return 200, body{}
}

func (s *Server) starred(c *api.Ctx) Cards {
	var cards Cards
	for _, star := range s.DB.All("stars", "user_id=? ORDER BY position", c.Actor.User.ID()) {
		table := app.TableOf(star.Str("starrable_type"))
		id := star.Int("starrable_id")
		if table == "servers" {
			if c.Actor.WholeTeam(c.Team) {
				if r := s.DB.One(table, "team_id=? AND id=?", c.Team, id); r != nil {
					cards.Items = append(cards.Items, Card{Title: r.Str("name"), URL: "/server/" + r.UUID(), Badges: []any{serverBadge(s.DB, r)}})
				}
			}
			continue
		}
		if _, ok := kinds[table]; !ok {
			continue
		}
		r := s.DB.Find(table, id)
		if r == nil || !c.Actor.Allow("view", r) {
			continue
		}
		e := s.DB.Find("environments", r.Int("environment_id"))
		if e == nil {
			continue
		}
		p := s.DB.One("projects", "id=? AND team_id=?", e.Int("project_id"), c.Team)
		if p != nil {
			cards.Items = append(cards.Items, Card{Logo: resourceLogo(r), Title: r.Str("name"), URL: resourceURL(p, e, r), Note: p.Str("name") + " / " + e.Str("name"), Badges: []any{s.resourceBadge(r)}})
		}
	}
	return cards
}
