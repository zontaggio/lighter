package web

import (
	"fmt"
	"slices"
	"strings"

	"jangada/internal/access"
	"jangada/internal/api"
	"jangada/internal/app"
	"jangada/internal/store"
)

func (s *Server) projectPages() {
	s.page("/{$}", s.dashboard)
	s.page("/projects", s.projectsPage)
	s.page("/project/{project}", s.projectPage)
	s.page("/project/{project}/edit", s.projectEditPage)
	s.page("/project/{project}/environment/{environment}", s.environmentPage)
	s.page("/project/{project}/environment/{environment}/edit", s.environmentEditPage)
	s.api.UI("GET /search", api.Ready, s.search)
}

func (s *Server) visible(c *api.Ctx, table, where string, args ...any) []*store.Row {
	more, extra := c.Actor.Visible(table, c.Team)
	return s.DB.All(table, "("+more+") AND "+where, append(extra, args...)...)
}

// ---- dashboard

func (s *Server) dashboard(c *api.Ctx) *Page {
	p := &Page{Title: "Dashboard", Live: true}
	if c.Actor.WholeTeam(c.Team) {
		servers := Cards{Empty: "No servers yet."}
		for _, r := range s.DB.All("servers", "team_id = ? ORDER BY name COLLATE NOCASE", c.Team) {
			servers.Items = append(servers.Items, Card{Title: r.Str("name"), URL: "/server/" + r.UUID(), Note: r.Str("description"), Badges: []any{serverBadge(s.DB, r)}})
		}
		section := Section{Title: "Servers", Body: []any{servers}}
		if c.Actor.DenyCreate("servers", c.Team, nil) == "" {
			section.Body = append(section.Body, Button{Label: "Add server", URL: "/servers/new/manual"})
		}
		p.Body = append(p.Body, section)
	}
	p.Body = append([]any{Section{Title: "Projects", Body: []any{s.projectCards(c), s.newProject(c)}}}, p.Body...)
	if running := s.runningDeployments(c); running != nil {
		p.Body = append([]any{running}, p.Body...)
	}
	return p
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

func (s *Server) runningDeployments(c *api.Ctx) any {
	where, args := c.Actor.Visible("applications", c.Team)
	t := Table{}
	for _, r := range s.DB.Rows(`SELECT q.deployment_uuid, q.application_name, q.server_name, q.status, a.uuid, e.uuid, p.uuid FROM application_deployment_queues q
		JOIN applications a ON a.id = q.application_id JOIN environments e ON e.id = a.environment_id JOIN projects p ON p.id = e.project_id
		WHERE q.status IN ('in_progress','queued') AND p.team_id = ? AND a.id IN (SELECT id FROM applications WHERE `+where+`) ORDER BY q.id`, append([]any{c.Team}, args...)...) {
		url := fmt.Sprintf("/project/%v/environment/%v/application/%v/deployment/%v", r[6], r[5], r[4], r[0])
		t.Rows = append(t.Rows, Row{Cells: []any{Link{Label: store.String(r[1]), URL: url}, r[2], statusBadge(store.String(r[3]))}})
	}
	if len(t.Rows) == 0 {
		return nil
	}
	return Section{Title: "Deployments in progress", Body: []any{t}}
}

// ---- projects

func (s *Server) projectCards(c *api.Ctx) Cards {
	cards := Cards{Empty: "No projects yet."}
	counts := map[int64]int64{}
	for _, t := range access.ResourceTables {
		for _, r := range s.DB.Rows("SELECT e.project_id, count(*) FROM " + t + " x JOIN environments e ON e.id = x.environment_id WHERE x.deleted_at IS NULL GROUP BY 1") {
			counts[store.ToInt(r[0])] += store.ToInt(r[1])
		}
	}
	for _, p := range s.visible(c, "projects", "team_id = ? ORDER BY name COLLATE NOCASE", c.Team) {
		envs := s.visible(c, "environments", "project_id = ? ORDER BY id", p.ID())
		url := "/project/" + p.UUID()
		if len(envs) == 1 {
			url += "/environment/" + envs[0].UUID()
		}
		note := p.Str("description")
		if n := counts[p.ID()]; n > 0 && c.Actor.WholeTeam(c.Team) {
			note = strings.TrimPrefix(note+" · "+plural(n, "resource"), " · ")
		}
		cards.Items = append(cards.Items, Card{Image: pictureURL(c, p), Title: p.Str("name"), Name: "Open " + p.Str("name"), URL: url, Note: note})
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
	return &Page{Title: "Projects", Live: true, Actions: []any{s.newProject(c)}, Body: []any{s.projectCards(c)}}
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
	envs := s.visible(c, "environments", "project_id = ? ORDER BY id", p.ID())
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

// statusBadge shows a status such as running:healthy, exited, or in_progress.
func statusBadge(status string) Badge {
	state, health, _ := strings.Cut(status, ":")
	state = strings.TrimSuffix(state, "(excluded)")
	label := app.Headline(strings.NewReplacer("-", " ", "_", " ").Replace(state))
	switch {
	case state == "running" && health == "unhealthy":
		return Badge{"Running (unhealthy)", "warn"}
	case state == "running" || state == "finished" || state == "success":
		return Badge{label, "ok"}
	case strings.HasPrefix(state, "in") || state == "queued" || state == "starting" || state == "restarting":
		return Badge{label, "busy"}
	case state == "degraded":
		return Badge{label, "warn"}
	case state == "failed":
		return Badge{label, "bad"}
	case state == "exited" || state == "":
		return Badge{"Stopped", ""}
	}
	return Badge{label, ""}
}

func (s *Server) environmentPage(c *api.Ctx) *Page {
	p, e := s.environment(c)
	c.Authorize("view", e)
	page := &Page{Title: e.Str("name"), Heading: p.Str("name") + " / " + e.Str("name"), Note: Text(e.Str("description")), Crumbs: projectCrumbs(p, e), Live: true}
	groups := map[string]*Table{}
	for _, t := range access.ResourceTables {
		for _, r := range s.visible(c, t, "environment_id = ? ORDER BY name COLLATE NOCASE", e.ID()) {
			g := kinds[t][1]
			if groups[g] == nil {
				groups[g] = &Table{Head: []string{"Name", "Status", "Address", "Server"}}
			}
			groups[g].Rows = append(groups[g].Rows, Row{Cells: []any{Link{Label: r.Str("name"), URL: resourceURL(p, e, r)}, statusBadge(s.status(r)), addresses(s.DB, r), serverName(s.DB, r)}})
		}
	}
	for _, g := range []string{"Applications", "Databases", "Services"} {
		if groups[g] != nil {
			page.Body = append(page.Body, Section{Title: g, Body: []any{*groups[g]}})
		}
	}
	add := Button{Label: "New resource", Kind: "primary", URL: environmentURL(p, e) + "/new"}
	if c.Actor.Allow("update", e) {
		page.Actions = []any{Button{Label: "Settings", URL: environmentURL(p, e) + "/edit"}, add}
		if c.Actor.Allow("update", p) {
			page.Actions = append(page.Actions, Button{Label: "Clone", URL: environmentURL(p, e) + "/clone"})
		}
	}
	if len(page.Body) == 0 {
		page.Body = []any{Text("This environment is empty. Deploy a Git repository, a Docker image, a database, or a ready-made service.")}
	}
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
	var states []string
	for _, t := range []string{"service_applications", "service_databases"} {
		for _, x := range s.DB.All(t, "service_id = ? AND exclude_from_status = 0", r.ID()) {
			states = append(states, x.Str("status"))
		}
	}
	running := 0
	for _, x := range states {
		if strings.HasPrefix(x, "running") {
			running++
		}
	}
	switch {
	case running == 0:
		return "exited"
	case running < len(states):
		return "degraded"
	case slices.ContainsFunc(states, func(x string) bool { return strings.HasSuffix(x, "unhealthy") }):
		return "running:unhealthy"
	}
	return "running"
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
	for i, d := range list {
		if i > 0 {
			out = append(out, HTML("<br>"))
		}
		out = append(out, Link{Label: d, URL: d})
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

func (s *Server) search(c *api.Ctx) (int, any) {
	q := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(c.Str("q")) + "%"
	items := []body{}
	add := func(name, note, url string) { items = append(items, body{"name": name, "note": note, "url": url}) }
	const match = `name LIKE ? ESCAPE '\' ORDER BY name COLLATE NOCASE LIMIT 8`
	for _, p := range s.visible(c, "projects", "team_id = ? AND "+match, c.Team, q) {
		add(p.Str("name"), "Project", "/project/"+p.UUID())
	}
	if c.Actor.WholeTeam(c.Team) {
		for _, r := range s.DB.All("servers", "team_id = ? AND "+match, c.Team, q) {
			add(r.Str("name"), "Server", "/server/"+r.UUID())
		}
	}
	for _, t := range access.ResourceTables {
		for _, r := range s.visible(c, t, "environment_id IN (SELECT e.id FROM environments e JOIN projects p ON p.id = e.project_id WHERE p.team_id = ?) AND "+match, c.Team, q) {
			e := s.DB.Find("environments", r.Get("environment_id"))
			p := s.DB.Find("projects", e.Get("project_id"))
			add(r.Str("name"), p.Str("name")+" / "+e.Str("name"), resourceURL(p, e, r))
		}
	}
	for _, n := range menu {
		if n.url != "" && n.show(c) && c.Str("q") != "" && strings.Contains(strings.ToLower(n.label), strings.ToLower(c.Str("q"))) {
			add(n.label, "Page", n.url)
		}
	}
	return 200, body{"items": items}
}
