package web

import (
	"cmp"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"jangada/internal/access"
	"jangada/internal/api"
	"jangada/internal/app"
	"jangada/internal/doc"
	"jangada/internal/env"
	"jangada/internal/store"
	"jangada/internal/valid"
)

type variableSet struct {
	*api.Ctx
	owner                 *store.Row
	kind, endpoint, table string
	fields                body
	write, read           bool
}

func (s *Server) variablePages() {
	s.tab(commonKinds, config, "Environment Variables", "environment-variables", nil, func(x *place) []any {
		v := variables(x.Ctx, x.Kind, x.Row, x.API+"/envs")
		out := []any{v.filters()}
		group := x.R.URL.Query().Get("environment")
		if x.Kind != "application" || group != "preview" {
			out = append(out, v.panel(false))
		}
		if x.Kind == "application" && group != "production" {
			out = append(out, v.panel(true))
		}
		if v.write {
			settings := x.Row
			if x.Kind == "application" {
				settings = x.DB.One("application_settings", "application_id = ?", x.Row.ID())
			}
			f := Form{Title: "Settings", Action: "PATCH " + x.API, Auto: true, Done: "Settings updated."}
			for _, k := range strings.Fields("is_env_sorting_enabled use_build_secrets include_coolify_default_variables redact_all_env_values_in_logs") {
				if settings.Has(k) {
					f.Fields = append(f.Fields, Field{Name: k, Type: "check", Value: settings.Bool(k)})
				}
			}
			out = append(out, f)
			if v.read {
				out = append(out, secretPanel(x))
			}
		}
		if v.read && x.Row.Has("docker_compose_raw") {
			out = append(out, composeAssignments(x))
			if !x.Row.Blank("docker_compose") {
				out = append(out, Fold{Label: "Generated Docker Compose", Fields: []any{Field{Label: "Generated Docker Compose", Type: "area", ReadOnly: true, Value: env.New(x.DB, x.Row).DisplayCompose(x.Actor)}}})
			}
		}
		return out
	})
	for _, kind := range []string{"team", "project", "environment", "server"} {
		path := "/shared-variables/" + kind + "/{uuid}"
		if kind == "environment" {
			path = "/shared-variables/environments/project/{project}/environment/{uuid}"
		}
		if kind == "team" {
			path = "/shared-variables/team"
		} else {
			s.page("/shared-variables/"+kind+"s", func(c *api.Ctx) *Page { return s.sharedIndex(c, kind) })
		}
		if kind != "team" {
			s.page(path+"/canvas", func(c *api.Ctx) *Page {
				v := variableScope(c, kind)
				return canvasPage(c, v.owner.Str("name")+" shared variables", "shared-variables/"+kind+"/"+v.owner.UUID())
			})
		}
		s.page(path, func(c *api.Ctx) *Page {
			v := variableScope(c, kind)
			return &Page{Title: "Shared Variables", Heading: v.owner.Str("name"), Actions: []any{Button{Label: "Canvas", URL: c.R.URL.Path + "/canvas"}}, Tabs: sharedTabs(c), Body: []any{v.filters(), v.panel(false)}}
		})
	}
	s.page("/shared-variables", func(c *api.Ctx) *Page {
		return &Page{Title: "Shared Variables", Tabs: sharedTabs(c), Body: []any{Text("Choose a scope to manage shared variables."), s.sharedUsage(c)}}
	})
	s.api.UI("PATCH /variables/{kind}/{uuid}/secret-manager", api.Ready, func(c *api.Ctx) (int, any) {
		v := variableScope(c, c.Param("kind"))
		if v.table != "environment_variables" || !v.read {
			c.Fail(403, "Forbidden.")
		}
		settings := c.In
		token := c.Str("integration_token_uuid")
		delete(settings, "integration_token_uuid")
		c.In = body{"integration_token_uuid": token, "settings": settings}
		return api.SecretSource(c, v.owner)
	})
	s.api.UI("POST /variables/{kind}/{uuid}/compose-value", api.Ready, copyAssignment)
	s.api.UI("POST /variables/{kind}/{uuid}/copy/{variable}", api.Ready, func(c *api.Ctx) (int, any) {
		r := commonResource(c, c.Param("kind"))
		c.Authorize("viewSensitive", r)
		v := c.DB.One("environment_variables", "resourceable_type=? AND resourceable_id=? AND uuid=? AND is_shown_once=0", app.Class(r.T.Name), r.ID(), c.Param("variable"))
		if v == nil {
			c.Fail(404, "Variable not found.")
		}
		value := env.New(c.DB, r).Real(v, false, c.Actor)
		return 200, body{"show": body{"title": "Environment variable", "label": v.Str("key"), "value": value}}
	})
	s.api.UI("POST /variables/{kind}/{uuid}", api.Ready, saveDeveloperView)
}

func sharedTabs(c *api.Ctx) []Link {
	links := []Link{}
	for _, k := range []string{"team", "projects", "environments", "servers"} {
		if (k == "team" || k == "servers") && !c.Actor.WholeTeam(c.Team) {
			continue
		}
		path := "/shared-variables/" + k
		links = append(links, Link{headline(k), path, c.R.URL.Path == path})
	}
	return links
}

func (s *Server) sharedIndex(c *api.Ctx, k string) *Page {
	cards := Cards{Empty: "No " + k + "s."}
	if k == "server" {
		wholeTeam(c)
	}
	for _, r := range s.visible(c, k+"s", "1=1 ORDER BY name") {
		team, ok := s.TeamOf(c.DB, r)
		if !ok || team != c.Team || !c.Actor.Allow("viewSharedVariables", r) {
			continue
		}
		path := "/shared-variables/" + k + "/" + r.UUID()
		label := r.Str("name")
		if k == "environment" {
			p := c.DB.Find("projects", r.Int("project_id"))
			path = "/shared-variables/environments/project/" + p.UUID() + "/environment/" + r.UUID()
			label = p.Str("name") + " / " + label
		}
		cards.Items = append(cards.Items, Card{Title: label, URL: path})
	}
	return &Page{Title: "Shared Variables", Tabs: sharedTabs(c), Body: []any{cards}}
}

func variableScope(c *api.Ctx, k string) variableSet {
	id := c.Param("uuid")
	var owner *store.Row
	endpoint := "/" + k + "s/" + id + "/envs"
	switch k {
	case "team":
		wholeTeam(c)
		owner = c.DB.Find("teams", c.Team)
		endpoint = "/team/envs"
	case "project":
		owner = c.Project(id)
	case "server":
		wholeTeam(c)
		owner = c.Server(id)
	case "environment":
		e := c.DB.ByUUID("environments", id)
		if e == nil {
			c.Fail(404, "Environment not found.")
		}
		p := c.DB.Find("projects", e.Int("project_id"))
		if p == nil || p.Int("team_id") != c.Team || c.Param("project") != "" && c.Param("project") != p.UUID() {
			c.Fail(404, "Environment not found.")
		}
		owner = c.Environment(c.Project(p.UUID()), id)
		endpoint = "/projects/" + p.UUID() + "/environments/" + id + "/envs"
	case "application":
		owner = c.Application(id)
	case "service":
		owner = c.Service(id)
	case "database":
		owner = c.Database(id)
	}
	if owner == nil {
		c.Fail(404, "Not found.")
	}
	return variables(c, k, owner, endpoint)
}

func variables(c *api.Ctx, k string, r *store.Row, endpoint string) variableSet {
	v := variableSet{Ctx: c, owner: r, kind: k, endpoint: endpoint}
	if _, ok := kinds[r.T.Name]; ok {
		c.Authorize("view", r)
		v.table = "environment_variables"
		v.fields = body{"resourceable_type": app.Class(r.T.Name), "resourceable_id": r.ID()}
		v.read = c.Actor.Allow("viewSensitive", r)
		v.write = c.Actor.Allow("manageEnvironment", r)
	} else {
		c.Authorize("viewSharedVariables", r)
		v.table = "shared_environment_variables"
		v.fields = body{"type": k, "team_id": c.Team, k + "_id": r.ID()}
		target := c.DB.New(v.table, v.fields)
		v.read = c.Actor.Allow("viewSensitive", target)
		v.write = c.Actor.Allow("update", target)
	}
	return v
}

func (v variableSet) rows(d *store.DB, preview bool) []*store.Row {
	if v.table == "shared_environment_variables" {
		return d.All(v.table, "team_id = ? AND type = ? AND "+v.kind+"_id = ? ORDER BY key", v.Team, v.kind, v.owner.ID())
	}
	order := `"order",id`
	if v.kind == "application" && d.Exists("application_settings", "application_id = ? AND is_env_sorting_enabled = 1", v.owner.ID()) {
		order = "key"
	}
	return d.All(v.table, "resourceable_type = ? AND resourceable_id = ? AND is_preview = ? ORDER BY "+order, app.Class(v.owner.T.Name), v.owner.ID(), preview)
}

func (v variableSet) panel(preview bool) Section {
	title := "Environment Variables"
	if preview {
		title = "Preview Deployments"
	}
	shared := v.table == "shared_environment_variables"
	if shared {
		title = "Shared Variables"
	}
	section := Section{Title: title}
	t := Table{Head: []string{"Key", "Value", "Comment", ""}, Search: "Search variables", Empty: "No environment variables."}
	var refs []string
	if v.write {
		ids := map[string]int64{"team": v.Team}
		if !shared {
			ids = env.New(v.DB, v.owner).IDs()
		}
		for _, scope := range []string{"team", "project", "environment", "server"} {
			id, ok := ids[scope]
			if !ok {
				continue
			}
			for _, row := range v.DB.All("shared_environment_variables", "team_id=? AND type=? AND "+scope+"_id=? ORDER BY key", ids["team"], scope, id) {
				if v.Actor.Allow("viewSensitive", row) {
					refs = append(refs, "{{"+scope+"."+row.Str("key")+"}}")
				}
			}
		}
	}
	var lines []string
	form := func(r *store.Row) Form {
		f := Form{Action: "POST " + v.endpoint, Submit: "Add", Extra: body{}}
		if v.kind == "application" {
			f.Extra["is_preview"] = preview
		}
		if r == nil {
			f.Fields = append(f.Fields, Field{Name: "key", Label: "Key", Required: true})
			r = v.DB.New(v.table)
		} else {
			f.Action = "PATCH " + v.endpoint
			f.Submit = ""
			if shared {
				f.Action += "/" + r.Str("id")
				f.Fields = append(f.Fields, Field{Name: "key", Label: "Key", Value: r.Str("key")})
			} else {
				f.Extra["key"] = r.Str("key")
			}
		}
		if r.Bool("is_shown_once") {
			f.Fields = append(f.Fields, Field{Name: "new_locked_value", Type: "password", Complete: "new-password", Label: "Replace locked value", Help: "Leave blank to keep the existing value."})
		} else if v.read || !r.Stored {
			f.Fields = append(f.Fields, Field{Name: "value", Type: "area", Suggestions: refs, Label: "Value", Value: r.Get("value"), Help: "Use {{team.KEY}}, {{project.KEY}}, {{environment.KEY}} or {{server.KEY}}."}, Field{Name: "is_shown_once", Label: "Lock permanently", Type: "check"})
		}
		f.Fields = append(f.Fields, Field{Name: "comment", Label: "Comment", Value: r.Get("comment")})
		for _, k := range []string{"is_literal", "is_multiline", "is_buildtime", "is_runtime"} {
			if !r.Has(k) || v.kind != "application" && (k == "is_buildtime" || k == "is_runtime") {
				continue
			}
			f.Fields = append(f.Fields, Field{Name: k, Type: "check", Value: r.Bool(k)})
		}
		return f
	}
	rows := v.rows(v.DB, preview)
	for _, r := range rows {
		if v.read && v.write && (shared || !protectedKey(r.Str("key"))) {
			lines = append(lines, developerLine(r))
		}
	}
	q := v.R.URL.Query()
	rows = slices.DeleteFunc(rows, func(r *store.Row) bool {
		if !strings.Contains(strings.ToLower(r.Str("key")+" "+r.Str("comment")), strings.ToLower(q.Get("search"))) {
			return true
		}
		if !shared {
			managed := protectedKey(r.Str("key"))
			if q.Get("type") == "managed" && !managed || q.Get("type") == "user" && managed {
				return true
			}
		}
		for _, key := range []string{"literal", "multiline", "buildtime", "runtime"} {
			if q.Get(key) != "" && r.Has("is_"+key) && !r.Bool("is_"+key) {
				return true
			}
		}
		return false
	})
	switch v.R.URL.Query().Get("sort") {
	case "asc":
		slices.SortStableFunc(rows, func(a, b *store.Row) int { return strings.Compare(a.Str("key"), b.Str("key")) })
	case "desc":
		slices.SortStableFunc(rows, func(a, b *store.Row) int { return strings.Compare(b.Str("key"), a.Str("key")) })
	}
	size := within(q.Get("per_page"), 1, 100, 10)
	pages := max(1, (len(rows)+size-1)/size)
	param := "page"
	if preview {
		param = "preview_page"
	}
	page := within(q.Get(param), 1, pages, 1)
	for _, r := range rows[(page-1)*size : min(len(rows), page*size)] {
		key := r.Str("key")
		cells := []any{key}
		managed := !shared && protectedKey(key)
		if managed {
			cells = append(cells, Badge{"Managed", ""})
		}
		if shared {
			cells = append(cells, " {{"+v.kind+"."+key+"}}")
		}
		var val any = "Hidden"
		if r.Bool("is_shown_once") {
			val = "Locked"
		} else if v.read {
			val = Field{Label: key, Type: "password", Value: r.Get("value"), ReadOnly: true}
			if !shared {
				e := env.New(v.DB, v.owner)
				for _, ref := range env.Refs(r.Str("value")) {
					if item := e.Shared(ref); item != nil && v.Actor.Allow("viewSensitive", item) {
						cells = append(cells, Badge{ref.Type + "." + ref.Key, "ok"})
					} else {
						cells = append(cells, Badge{"Unresolved reference", "warn"})
					}
				}
				resolved := text(e.Real(r, false, v.Actor))
				if len(env.Refs(r.Str("value"))) > 0 {
					val = []any{val, Field{Label: "Resolved value", Type: "password", Value: resolved, ReadOnly: true}}
				}
				if r.Bool("is_required") && resolved == "" {
					cells = append(cells, Badge{"Required", "bad"})
				}
			}
		}
		var buttons []any
		if v.write && !managed {
			id := slug(title, r.ID())
			suffix := r.Str("id")
			if !shared {
				suffix = r.UUID()
			}
			buttons = []any{Button{Label: "Edit", Opens: id}, Dialog{ID: id, Title: key, Body: []any{form(r)}}, removeButton("Delete", "DELETE "+v.endpoint+"/"+suffix)}
		}
		if v.read && !shared && !r.Bool("is_shown_once") {
			buttons = append(buttons, Button{Label: "Copy value", Action: "POST /ui/variables/" + v.kind + "/" + v.owner.UUID() + "/copy/" + r.UUID(), Then: "-"})
		}
		t.Rows = append(t.Rows, Row{Cells: []any{cells, val, r.Str("comment"), buttons}, Find: key})
	}
	section.Body = []any{t}
	if pages > 1 {
		link := func(n int, label string) Link {
			q.Set(param, strconv.Itoa(n))
			return Link{Label: label, URL: "?" + q.Encode()}
		}
		if page > 1 {
			section.Body = append(section.Body, link(page-1, "Previous"))
		}
		section.Body = append(section.Body, Text(fmt.Sprintf("Page %d of %d", page, pages)))
		if page < pages {
			section.Body = append(section.Body, link(page+1, "Next"))
		}
	}
	if v.write {
		id := slug(title, "-add")
		section.Body = append(section.Body, Button{Label: "Add", Opens: id}, Dialog{ID: id, Title: "New Variable", Body: []any{form(nil)}})
		if v.read {
			idOwner := "current"
			if v.kind != "team" {
				idOwner = v.owner.UUID()
			}
			section.Body = append(section.Body, Form{Title: "Developer View", Action: "POST /ui/variables/" + v.kind + "/" + idOwner, Extra: body{"preview": preview}, Fields: []any{Field{Name: "variables", Label: title, Type: "code", Value: strings.Join(lines, "\n")}, Field{Name: "delete_missing", Type: "check", Label: "Delete missing variables"}}})
		}
	}
	return section
}

func protectedKey(key string) bool {
	return strings.HasPrefix(key, "SERVICE_FQDN_") || strings.HasPrefix(key, "SERVICE_URL_") || strings.HasPrefix(key, "SERVICE_NAME_")
}

const locked = "(Locked Secret, delete and add again to change)"
const multi = "(Multiline environment variable, edit in normal view)"

func developerLine(r *store.Row) string {
	key := r.Str("key") + "="
	if r.Bool("is_shown_once") {
		return key + locked
	}
	value := r.Str("value")
	if r.Bool("is_multiline") || strings.ContainsAny(value, "\r\n") {
		return key + multi
	}
	var flags []string
	if r.Bool("is_literal") {
		flags = append(flags, "literal")
	}
	for _, flag := range []string{"buildtime", "runtime"} {
		if r.Has("is_"+flag) && !r.Bool("is_"+flag) {
			flags = append(flags, flag+"=false")
		}
	}
	if len(flags) > 0 {
		key = "# coolify: " + strings.Join(flags, " ") + "\n" + key
	}
	if strings.ContainsAny(value, " #\t\"'\\") {
		value = strconv.Quote(value)
	}
	return key + value
}

func parseDeveloper(raw string, shared bool) []body {
	var out []body
	flags := body{}
	seen := map[string]bool{}
	for i, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n")+"\n", "\n") {
		line = strings.TrimSpace(line)
		bad := func(message string) { panic(app.Invalid("variables", fmt.Sprintf("Line %d: %s", i+1, message))) }
		if len(flags) > 0 && (strings.HasPrefix(line, "#") || !strings.Contains(line, "=")) {
			panic(app.Invalid("variables", fmt.Sprintf("Line %d: a \"# coolify:\" line must be directly above a KEY=value line.", i)))
		}
		if rest, ok := strings.CutPrefix(line, "# coolify:"); ok {
			for _, word := range strings.Fields(rest) {
				k, value, has := strings.Cut(word, "=")
				if k != "literal" && (shared || k != "runtime" && k != "buildtime") || has && value != "true" && value != "false" {
					bad("Invalid flag " + word)
				}
				flags["is_"+k] = value != "false"
			}
			if len(flags) == 0 {
				bad("Missing flags.")
			}
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if !ok || !valid.EnvKeyPattern.MatchString(key) || seen[key] || len(key) > 255 {
			bad("Invalid or duplicate key.")
		}
		seen[key] = true
		// Only whitespace followed by a hash outside the quoted value starts a comment.
		var quote byte
		if len(value) > 0 && (value[0] == 39 || value[0] == 34) {
			quote = value[0]
		}
		for j := 1; j < len(value); j++ {
			if quote != 0 {
				if value[j] == 92 && quote == 34 {
					j++
					continue
				}
				if value[j] == quote {
					quote = 0
				}
			} else if value[j] == '#' && (value[j-1] == ' ' || value[j-1] == '\t') {
				if comment := strings.TrimSpace(value[j+1:]); comment != "" {
					flags["comment"] = comment
				}
				value = strings.TrimSpace(value[:j])
				break
			}
		}
		if strings.HasPrefix(value, "\"") {
			unquoted, err := strconv.Unquote(value)
			if err != nil {
				bad("Invalid quoted value.")
			}
			value = unquoted
		} else if len(value) >= 2 && value[0] == '\'' && value[len(value)-1] == '\'' {
			value = value[1 : len(value)-1]
		}
		flags["key"] = key
		flags["value"] = value
		out = append(out, flags)
		flags = body{}
	}
	return out
}

func saveDeveloperView(c *api.Ctx) (int, any) {
	v := variableScope(c, c.Param("kind"))
	if !v.write || !v.read {
		c.Fail(403, "You cannot edit these variables.")
	}
	preview := c.Bool("preview", false)
	if preview && v.kind != "application" {
		c.Fail(422, "Invalid preview.")
	}
	shared := v.table == "shared_environment_variables"
	c.Check([]string{"variables", "delete_missing", "preview"}, valid.Rules{"variables": {"present|nullable|string"}, "delete_missing": {"boolean"}, "preview": {"boolean"}})
	if !c.Has("variables") {
		c.Fail(422, "Variables are required.")
	}
	entries := parseDeveloper(c.Str("variables"), shared)
	err := c.DB.Tx(func(d *store.DB) error {
		existing := map[string][]*store.Row{}
		for _, r := range v.rows(d, preview) {
			key := r.Str("key")
			existing[key] = append(existing[key], r)
		}
		for i, data := range entries {
			key := text(data["key"])
			copies := existing[key]
			delete(existing, key)
			if !shared && protectedKey(key) || data["value"] == locked || data["value"] == multi {
				continue
			}
			if !shared {
				data["is_preview"] = preview
				data["order"] = i
			}
			if len(copies) > 0 {
				for _, r := range copies {
					if !r.Bool("is_shown_once") && !r.Bool("is_multiline") && !strings.ContainsAny(r.Str("value"), "\r\n") {
						d.Update(r, data)
					}
				}
			} else {
				maps.Copy(data, v.fields)
				d.Create(v.table, data)
			}
		}
		if c.Bool("delete_missing", false) {
			used := map[string]bool{}
			if v.owner.Has("docker_compose_raw") {
				eachAssignment(v.owner, func(_, key, value string) {
					used[key] = true
					for _, part := range composeRef.FindAllStringSubmatch(value, -1) {
						used[part[1]] = true
					}
				})
			}
			for key, copies := range existing {
				if !shared && protectedKey(key) {
					continue
				}
				for _, r := range copies {
					if r.Bool("is_shown_once") {
						continue
					}
					if used[key] {
						return app.Invalid("variables", "Remove "+key+" from Docker Compose first.")
					}
					d.Delete(r)
				}
			}
		}
		return nil
	})
	if err != nil {
		panic(err)
	}
	return 200, body{"toast": "Environment variables saved."}
}

var composeRef = regexp.MustCompile(`\$\{?([A-Za-z_][A-Za-z0-9_]*)`)

func eachAssignment(r *store.Row, visit func(string, string, string)) {
	if !r.Has("docker_compose_raw") {
		return
	}
	root, err := doc.ParseMap(r.Str("docker_compose_raw"))
	if err != nil {
		return
	}
	for _, name := range root.Map("services").Keys() {
		service := root.Map("services").Map(name)
		m := service.Map("environment")
		for _, key := range m.Keys() {
			visit(name, key, m.Str(key))
		}
		for _, line := range service.List("environment") {
			k, val, _ := strings.Cut(text(line), "=")
			visit(name, k, val)
		}
	}
}

func assignmentLocked(c *api.Ctx, r *store.Row, key string) bool {
	return c.DB.Exists("environment_variables", "resourceable_type = ? AND resourceable_id = ? AND key = ? AND is_shown_once = 1", app.Class(r.T.Name), r.ID(), key)
}

func copyAssignment(c *api.Ctx) (int, any) {
	r := commonResource(c, c.Param("kind"))
	c.Authorize("update", r)
	c.Authorize("viewSensitive", r)
	var value string
	eachAssignment(r, func(service, key, val string) {
		if service == c.Str("service") && key == c.Str("key") && !assignmentLocked(c, r, key) {
			value = val
		}
	})
	if value == "" {
		c.Fail(404, "Variable not found.")
	}
	value = env.New(c.DB, r).Resolve(value, func(item *store.Row) bool { return !item.Bool("is_shown_once") && c.Actor.Allow("viewSensitive", item) })
	return 200, body{"show": body{"title": "Docker Compose", "label": c.Str("key"), "value": value}}
}

func composeAssignments(x *place) any {
	table := Table{Head: []string{"Service", "Key", "Value", ""}}
	eachAssignment(x.Row, func(name, key, val string) {
		if val == "" || val == "$"+key || val == "${"+key+"}" {
			return
		}
		var button any
		if assignmentLocked(x.Ctx, x.Row, key) {
			val = "Locked"
		} else if x.can("update") {
			button = Button{Label: "Copy value", Action: "POST /ui/variables/" + x.Kind + "/" + x.Row.UUID() + "/compose-value", Body: body{"service": name, "key": key}, Then: "-"}
		}
		table.Rows = append(table.Rows, Row{Cells: []any{name, key, Field{Type: "password", Label: key, Value: val, ReadOnly: true}, button}})
	})
	if len(table.Rows) == 0 {
		return nil
	}
	return Section{Title: "Hardcoded in Docker Compose", Body: []any{table}}
}

func secretPanel(x *place) Section {
	s := Section{Title: "Secret Manager"}
	link := env.New(x.DB, x.Row).Link()
	path := x.API + "/secret-manager"
	if link != nil {
		s.Body = append(s.Body, Form{Action: "POST " + path + "/references", Fields: []any{Field{Name: "key", Label: "Key", Required: true, Browse: "/api" + path + "/keys"}}, Submit: "Add reference"}, Button{Label: "Import references", Action: "POST " + path + "/import"}, removeButton("Disconnect", "DELETE "+path))
	}
	if x.Actor.DenyCreate("credentials", x.Team, nil) == "" {
		action := "PATCH /ui/variables/" + x.Kind + "/" + x.Row.UUID() + "/secret-manager"
		selector := Field{Name: "integration_token_uuid", Label: "Source", Type: "select", Options: []Option{{Label: "Choose a token"}}}
		var fields []any
		for _, token := range x.DB.All("integration_tokens", "team_id = ? AND provider IN ('vault','doppler','infisical') ORDER BY name", x.Team) {
			if !slices.Contains(token.List("capabilities"), any("secrets")) {
				continue
			}
			selector.Options = append(selector.Options, Option{Value: token.UUID(), Label: token.Str("name")})
			if link == nil || link.Int("integration_token_id") != token.ID() {
				continue
			}
			selector.Value = token.UUID()
			keys := "mount path"
			switch token.Str("provider") {
			case "infisical":
				keys = "project_id environment secret_path"
			case "doppler":
				if !strings.HasPrefix(token.Str("token"), "dp.sa.") {
					continue
				}
				keys = "project config"
			}
			for _, key := range strings.Fields(keys) {
				fields = append(fields, Field{Name: key, Label: app.Headline(key), Value: link.Map("settings")[key], Required: key != "secret_path"})
			}
		}
		if len(selector.Options) > 1 {
			s.Body = append(s.Body, Form{Action: action, Auto: true, Fields: []any{selector}})
		}
		if len(fields) > 0 {
			s.Body = append(s.Body, Form{Action: action, Auto: true, All: true, Fields: fields, Extra: body{"integration_token_uuid": selector.Value}})
		}
	}
	if len(s.Body) == 0 {
		s.Note = "No secret manager connected."
	}
	return s
}

func (v variableSet) filters() Query {
	q := v.R.URL.Query()
	fields := []any{Field{Name: "search", Label: "Search variables", Value: q.Get("search")}, appSelect("sort", "Order", cmp.Or(q.Get("sort"), "default"), "default asc desc"), Field{Name: "per_page", Type: "number", Label: "Per page", Value: within(q.Get("per_page"), 1, 100, 10)}}
	if v.kind == "application" {
		fields = append(fields, appSelect("environment", "Environment", q.Get("environment"), "all production preview"))
	}
	flags := "literal multiline"
	if v.table == "environment_variables" {
		fields = append(fields, appSelect("type", "Type", q.Get("type"), "all managed user"))
		flags += " buildtime runtime"
	}
	for _, flag := range strings.Fields(flags) {
		fields = append(fields, Field{Name: flag, Type: "check", Label: app.Headline(flag), Value: q.Get(flag) != ""})
	}
	return Query{Fields: fields}
}

func (s *Server) sharedUsage(c *api.Ctx) Table {
	out := Table{Head: []string{"Variable", "Scope", "Used by"}, Search: "Search variables"}
	used := map[int64]int{}
	missing := 0
	for _, table := range access.ResourceTables {
		for _, r := range s.visible(c, table, "1=1") {
			seen := map[int64]bool{}
			e := env.New(c.DB, r)
			for _, v := range c.DB.All("environment_variables", "resourceable_type=? AND resourceable_id=? AND is_preview=0", app.Class(table), r.ID()) {
				for _, ref := range env.Refs(v.Str("value")) {
					if shared := e.Shared(ref); shared == nil {
						missing++
					} else if !seen[shared.ID()] {
						seen[shared.ID()] = true
						used[shared.ID()]++
					}
				}
			}
		}
	}
	for _, v := range c.DB.All("shared_environment_variables", "team_id=? ORDER BY type,key", c.Team) {
		kind := v.Str("type")
		if !slices.Contains([]string{"team", "project", "environment", "server"}, kind) {
			continue
		}
		owner := c.DB.Find(kind+"s", v.Int(kind+"_id"))
		if owner == nil || !c.Actor.Allow("viewSharedVariables", owner) {
			continue
		}
		n := used[v.ID()]
		label := fmt.Sprintf("%d resources", n)
		if n == 1 {
			label = "1 resource"
		}
		out.Rows = append(out.Rows, Row{Cells: []any{kind + "." + v.Str("key"), owner.Str("name"), label}})
	}
	if missing > 0 {
		out.Rows = append(out.Rows, Row{Cells: []any{fmt.Sprintf("%d missing references", missing), "", ""}})
	}
	return out
}
