package web

import (
	"cmp"
	"net/url"
	"slices"
	"strings"

	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/api"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/store"
)

const commonKinds = "application database service"

func (s *Server) commonPages() {
	s.tab("application service", config, "DNS Records", "dns", nil, dnsTab)
	s.api.UI("POST /dns/{kind}/{uuid}/check", api.Ready, checkDNS)
	s.api.UI("POST /dns/{kind}/{uuid}/{record}/adopt", api.Ready, adoptDNS)
	s.operationPages()
	s.tab("application database", config, "Persistent Storage", "persistent-storage", nil, storageTab)
	s.tab("service", config, "Persistent Storage", "storages", nil, storageTab)
	s.api.UI("POST /storage/{kind}/{uuid}/{file}/{action}", api.Ready, fileAction)
	s.tab(commonKinds, config, "Tags", "tags", nil, tagTab)
	s.api.UI("POST /tags/{kind}/{uuid}/{tag}", api.Ready, func(c *api.Ctx) (int, any) {
		r := commonResource(c, c.Param("kind"))
		c.Authorize("update", r)
		tag := c.DB.One("tags", "uuid=? AND team_id=?", c.Param("tag"), c.Team)
		if tag == nil {
			c.Fail(404, "Tag not found.")
		}
		c.DB.Exec("INSERT OR IGNORE INTO taggables (tag_id,taggable_type,taggable_id) SELECT id,?,? FROM tags WHERE team_id=? AND id=?", app.Class(r.T.Name), r.ID(), c.Team, tag.ID())
		return 200, body{}
	})
	s.tab("application database", config, "Resource Limits", "resource-limits", nil, limitsTab)
	for _, kind := range []string{"application", "service"} {
		s.page("/project/{project}/environment/{environment}/"+kind+"/{uuid}/tasks/{task}", func(c *api.Ctx) *Page {
			x := s.placeOf(c, kind)
			if !x.DB.Exists("scheduled_tasks", kind+"_id=? AND uuid=?", x.Row.ID(), c.Param("task")) {
				c.Fail(404, "Scheduled task not found.")
			}
			goTo(x.URL + "/scheduled-tasks?task_uuid=" + url.QueryEscape(c.Param("task")))
			return nil
		})
	}
	s.tab("application service", config, "Scheduled Tasks", "scheduled-tasks", nil, taskTab)
	s.page("/tags", s.tagsPage)
	s.page("/tags/{name}", s.tagsPage)
}

func removeButton(label, action string) Button {
	return Button{Label: label, Kind: "danger", Action: action, Confirm: &Confirm{Title: label + "?", Button: label}}
}

func tagTab(x *place) []any {
	t := Table{Head: []string{"Tag", ""}, Empty: "No tags."}
	for _, r := range x.DB.All("tags", "team_id = ? AND id IN (SELECT tag_id FROM taggables WHERE taggable_type = ? AND taggable_id = ?) ORDER BY name", x.Team, app.Class(x.Row.T.Name), x.Row.ID()) {
		var action any
		if x.can("update") {
			action = removeButton("Detach", "DELETE "+x.API+"/tags/"+r.UUID())
		}
		var name any = r.Str("name")
		if x.Actor.WholeTeam(x.Team) {
			name = Link{Label: r.Str("name"), URL: "/tags/" + url.PathEscape(r.Str("name"))}
		}
		t.Rows = append(t.Rows, Row{Cells: []any{name, action}})
	}
	out := []any{Section{Title: "Tags", Body: []any{t}}}
	if x.can("update") {
		for _, tag := range x.DB.All("tags", "team_id=? AND id NOT IN (SELECT tag_id FROM taggables WHERE taggable_type=? AND taggable_id=?) ORDER BY name", x.Team, app.Class(x.Row.T.Name), x.Row.ID()) {
			out = append(out, Button{Label: "Add " + tag.Str("name"), Action: "POST /ui/tags/" + x.Kind + "/" + x.Row.UUID() + "/" + tag.UUID()})
		}
		out = append(out, Form{Title: "Add Tag", Action: "POST " + x.API + "/tags", Fields: []any{Field{Name: "tag_name", Label: "Tag name", Required: true}}, Submit: "Add"})
	}
	return out
}

func (s *Server) tagsPage(c *api.Ctx) *Page {
	wholeTeam(c)
	p := &Page{Title: "Tags", Live: true}
	var selected *store.Row
	for _, r := range c.DB.All("tags", "team_id = ? ORDER BY name", c.Team) {
		name := r.Str("name")
		active := name == c.Param("name")
		if active {
			selected = r
		}
		p.Tabs = append(p.Tabs, Link{name, "/tags/" + url.PathEscape(name), active})
	}
	if c.Param("name") == "" {
		if c.Actor.CanTeam(access.Write, c.Team) {
			p.Body = append(p.Body, Form{Title: "Create Tag", Action: "POST /tags", Fields: []any{Field{Name: "name", Label: "Name", Required: true}}, Submit: "Create"})
		}
		if len(p.Tabs) == 0 {
			p.Body = append(p.Body, Text("No tags."))
		}
		return p
	}
	if selected == nil {
		return goTo("/tags")
	}
	name := selected.Str("name")
	p.Heading = name
	var active []*store.Row
	linked := map[string]bool{}
	paths := map[int64]string{}
	t := Table{Head: []string{"Resource", "Status", "Deployments"}, Empty: "No resources."}
	for _, pair := range c.DB.Rows("SELECT taggable_type,taggable_id FROM taggables WHERE tag_id = ?", selected.ID()) {
		table := app.TableOf(text(pair[0]))
		if _, ok := kinds[table]; !ok {
			continue
		}
		r := c.DB.Find(table, pair[1])
		if r == nil || !c.Actor.Allow("view", r) {
			continue
		}
		e := c.DB.Find("environments", r.Int("environment_id"))
		if e == nil {
			continue
		}
		project := c.DB.Find("projects", e.Int("project_id"))
		if project == nil || project.Int("team_id") != c.Team {
			continue
		}
		at := resourceURL(project, e, r)
		linked[r.UUID()] = true
		var jobs []any
		if table == "applications" {
			for _, q := range c.DB.All("application_deployment_queues", "application_id = ? AND status IN ('queued','in_progress')", r.ID()) {
				active = append(active, q)
				paths[q.ID()] = at + "/deployment/" + q.Str("deployment_uuid")
				jobs = append(jobs, Link{Label: q.Str("status"), URL: at + "/deployment/" + q.Str("deployment_uuid")})
			}
		}
		t.Rows = append(t.Rows, Row{Cells: []any{Link{Label: r.Str("name"), URL: at}, s.resourceBadge(r), jobs}})
	}
	p.Body = []any{t, Facts{{"Webhook", strings.TrimRight(s.URL, "/") + "/api/v1/deploy?tag=" + url.QueryEscape(name)}}}
	if len(active) > 0 {
		order := c.R.URL.Query().Get("sort")
		field, dir, _ := strings.Cut(order, "-")
		column := map[string]string{"resource": "application_name", "server": "server_name", "status": "status"}[field]
		slices.SortFunc(active, func(a, b *store.Row) int {
			if column != "" && (dir == "asc" || dir == "desc") {
				n := strings.Compare(strings.ToLower(a.Str(column)), strings.ToLower(b.Str(column)))
				if dir == "desc" {
					n = -n
				}
				if n != 0 {
					return n
				}
			}
			return cmp.Compare(a.ID(), b.ID())
		})
		list := Table{Head: []string{"Resource", "Server", "Status"}}
		for _, q := range active {
			list.Rows = append(list.Rows, Row{Cells: []any{Link{Label: q.Str("application_name"), URL: paths[q.ID()]}, q.Str("server_name"), q.Str("status")}})
		}
		options := []Option{{Label: "Default"}}
		for _, key := range []string{"resource", "server", "status"} {
			options = append(options, Option{Label: app.Headline(key) + " ascending", Value: key + "-asc"}, Option{Label: app.Headline(key) + " descending", Value: key + "-desc"})
		}
		p.Body = append([]any{Section{Title: "Active deployments", Body: []any{Query{Fields: []any{Field{Name: "sort", Label: "Sort by", Type: "select", Options: options, Value: order}}}, list}}}, p.Body...)
	}
	if c.Actor.CanTeam(access.Deploy, c.Team) {
		p.Actions = []any{Button{Label: "Deploy", Action: "POST /deploy", Body: body{"tag": name}, Confirm: &Confirm{Title: "Deploy all resources with this tag?", Button: "Deploy"}}}
	}
	if c.Actor.Allow("update", selected) {
		base := "/tags/" + url.PathEscape(name)
		if c.R.URL.Query().Get("connect") == "1" {
			table := Table{Head: []string{"Project / Environment", "Resource", ""}, Empty: "No resources."}
			for _, kind := range access.ResourceTables {
				for _, r := range s.visible(c, kind, "environment_id IN (SELECT id FROM environments WHERE project_id IN (SELECT id FROM projects WHERE team_id=?)) ORDER BY name", c.Team) {
					if !c.Actor.Allow("update", r) {
						continue
					}
					e := c.DB.Find("environments", r.Int("environment_id"))
					if e == nil {
						continue
					}
					project := c.DB.Find("projects", e.Int("project_id"))
					if project == nil {
						continue
					}
					action := Button{Label: "Connect", Action: "POST /ui/tags/" + kinds[kind][0] + "/" + r.UUID() + "/" + selected.UUID()}
					if linked[r.UUID()] {
						action = Button{Label: "Disconnect", Action: "DELETE /" + kinds[kind][0] + "s/" + r.UUID() + "/tags/" + selected.UUID()}
					}
					table.Rows = append(table.Rows, Row{Cells: []any{project.Str("name") + " / " + e.Str("name"), r.Str("name"), action}})
				}
			}
			p.Body = append(p.Body, Section{Title: "Connect resources", Body: []any{table, Button{Label: "Done", URL: base}}})
		} else {
			p.Actions = append(p.Actions, Button{Label: "Connect resources", URL: base + "?connect=1"})
		}
		del := removeButton("Delete Tag", "DELETE /tags/"+selected.UUID())
		del.Then = "/tags"
		p.Body = append(p.Body, Form{Action: "PATCH /tags/" + selected.UUID(), Fields: []any{Field{Name: "name", Label: "Name", Value: name}}, Then: "/tags", Done: "Tag renamed."}, del)
	}
	return p
}

func limitsTab(x *place) []any {
	f := Form{Title: "Resource Limits", Action: "PATCH " + x.API, Done: "Resource limits saved.", Locked: !x.can("update")}
	for _, key := range strings.Fields("limits_cpus limits_cpuset limits_cpu_shares limits_memory limits_memory_swap limits_memory_swappiness limits_memory_reservation") {
		if !x.Row.Has(key) {
			continue
		}
		field := Field{Name: key, Value: x.Row.Get(key)}
		if key == "limits_cpu_shares" || key == "limits_memory_swappiness" {
			field.Type = "number"
		}
		f.Fields = append(f.Fields, field)
	}
	return []any{f}
}

func taskTab(x *place) []any {
	base := x.API + "/scheduled-tasks"
	out := []any{}
	edit := func(task *store.Row) Form {
		f := Form{Title: "New Scheduled Task", Action: "POST " + base, Submit: "Add"}
		if task != nil {
			f.Title = task.Str("name")
			f.Action = "PATCH " + base + "/" + task.UUID()
			f.Submit = "Save"
		}
		for _, k := range strings.Fields("name command frequency container timeout enabled use_shell") {
			field := Field{Name: k, Required: k == "name" || k == "frequency" || k == "command"}
			switch k {
			case "enabled", "use_shell":
				field.Type = "check"
			case "timeout":
				field.Type = "number"
				field.Value = 3600
			case "command":
				field.Type = "area"
			case "frequency":
				field.Value = "daily"
			}
			if task != nil {
				field.Value = task.Get(k)
			}
			f.Fields = append(f.Fields, field)
		}
		return f
	}
	for _, task := range x.DB.All("scheduled_tasks", x.Kind+"_id = ? ORDER BY name", x.Row.ID()) {
		at := base + "/" + task.UUID()
		section := Section{Title: task.Str("name"), Note: task.Str("frequency")}
		if x.can("update") && x.can("viewSensitive") {
			id := "task-" + task.UUID()
			fields := []any{edit(task)}
			if x.can("delete") {
				fields = append(fields, removeButton("Delete Task", "DELETE "+at))
			}
			section.Body = append(section.Body, Button{Label: "Edit", Opens: id}, Dialog{ID: id, Title: task.Str("name"), Body: fields})
		}
		if x.can("deploy") && x.can("update") {
			section.Body = append(section.Body, Button{Label: "Run Now", Action: "POST " + at + "/execute"})
		}
		if x.can("delete") && !(x.can("update") && x.can("viewSensitive")) {
			section.Body = append(section.Body, removeButton("Delete Task", "DELETE "+at))
		}
		t := Table{Head: []string{"Execution", "Status", "Logs"}, Empty: "No executions yet."}
		for _, log := range x.DB.All("scheduled_task_executions", "scheduled_task_id = ? ORDER BY id DESC LIMIT 100", task.ID()) {
			var content any
			if x.can("viewSensitive") {
				content = Log{Label: "Logs", Text: log.Str("message")}
			}
			t.Rows = append(t.Rows, Row{Cells: []any{moment(log.Time("created_at")), statusBadge(log.Str("status")), content}})
		}
		section.Body = append(section.Body, t)
		out = append(out, section)
	}
	if x.can("update") {
		out = append(out, edit(nil))
	}
	return out
}
