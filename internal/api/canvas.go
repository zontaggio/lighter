package api

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/env"
	"github.com/zontaggio/jangada/internal/imagescan"
	"github.com/zontaggio/jangada/internal/server"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

type card = map[string]any

func canvasPath(path string) string {
	if rest, ok := strings.CutPrefix(path, "/api/ui/canvas/"); ok {
		return "/" + rest
	}
	return strings.TrimPrefix(path, "/canvas/api")
}

// ServeCanvas uses the same session, setup checks and CSRF header as page actions.
func (s *Server) ServeCanvas(w http.ResponseWriter, r *http.Request) {
	c := s.Open(w, r)
	defer func() {
		if e := recover(); e != nil {
			c.write(problem(e))
		}
	}()
	if r.Method != "GET" && !c.fromPage() {
		c.Fail(403, "Unauthorized")
	}
	s.SignIn(c)
	if c.Session == nil || c.Session.User < 0 {
		c.Fail(401, "Your session has ended. Log in again.")
	}
	// An open canvas can belong to a different team than the active tab.
	// Re-check membership and setup for this request without switching the session.
	if target := r.Header.Get("X-Canvas-Team"); target != "" {
		id, err := strconv.ParseInt(target, 10, 64)
		if err != nil || id < 0 || !c.Actor.Member(id) {
			c.Fail(401, "Unauthorized")
		}
		c.setTeam(id)
	}
	if team := r.URL.Query().Get("team"); team != "" && team != fmt.Sprint(c.Team) {
		c.Fail(403, "The current team changed. Reload the page.")
	}
	if why := c.Blocked(); why != "" {
		c.Fail(403, why)
	}
	rt, params, _ := canvasRoutes.find(r.Method, canvasPath(r.URL.Path))
	if rt == nil {
		c.Fail(404, "Not found.")
	}
	c.params = params
	c.read()
	delete(c.In, "team")
	c.write(rt.run(c))
}

var canvasRoutes = func() router {
	routes := Server{}
	routes.on("GET /projects", "", listProjects)
	routes.on("POST /projects", "", createProject)
	for _, path := range []string{"/projects", "/servers", "/dashboard", "/projects/{uuid}", "/servers/{uuid}", "/projects/{uuid}/environments/{environment}", "/tags", "/shared-variables/team", "/shared-variables/{scope}/{uuid}"} {
		p := path + "/canvas"
		routes.on("GET "+p, "", canvas)
		if strings.Contains(path, "environments") || !strings.Contains(path, "{") && path != "/tags" && path != "/shared-variables/team" {
			routes.on("PATCH "+p+"/positions", "", canvas)
		}
		if strings.Contains(path, "environments") || strings.HasPrefix(path, "/shared-variables") || path == "/tags" {
			routes.on("POST "+p+"/links", "", canvas)
			routes.on("DELETE "+p+"/links/{link}", "", canvas)
			if strings.Contains(path, "environments") {
				routes.on("PATCH "+p+"/links/{link}", "", canvas)
			}
		}
	}
	for _, data := range []string{"usage", "containers"} {
		routes.on("GET /servers/{uuid}/canvas/"+data, "", func(c *Ctx) (int, any) {
			h := c.Server(c.Param("uuid"))
			c.Authorize("view", h)
			if data == "usage" {
				client := server.SentinelClient{App: c.App, Server: h}
				return 200, client.Usage(c.R.Context())
			}
			nodes := []card{}
			link := "/server/" + h.UUID() + "/resources"
			containers, _ := server.Unmanaged(c.R.Context(), c.App, h)
			for _, r := range containers {
				nodes = append(nodes, card{"id": "container:" + r.ID, "type": "container", "name": r.Names, "status": r.State, "zone": h.UUID(), "extra_zones": []string{}, "urls": []string{}, "subtitle": r.Image, "children": []card{}, "link": link, "context": "Unmanaged containers", "context_link": link})
			}
			return 200, card{"nodes": nodes}
		})
	}
	return routes.routes
}()

func canvas(c *Ctx) (int, any) {
	section, _, _ := strings.Cut(strings.TrimPrefix(canvasPath(c.R.URL.Path), "/"), "/")
	scope := c.Param("scope")
	if section != "projects" && (scope == "" || scope == "server") && !c.Actor.WholeTeam(c.Team) {
		c.Fail(403, "Unauthorized")
	}
	var project, environment, server, owner *store.Row
	if id := c.Param("uuid"); id != "" {
		switch {
		case section == "projects":
			project = c.Project(id)
			if c.Param("environment") != "" {
				environment = c.mustEnvironment(project)
			}
		case section == "servers":
			server = c.Server(id)
		case scope == "server":
			owner = c.Server(id)
		case scope == "project":
			owner = c.Project(id)
		case scope == "environment":
			owner = c.need(c.DB.One("environments", "uuid = ? AND project_id IN (SELECT id FROM projects WHERE team_id = ?)", id, c.Team), "Environment not found.")
		default:
			c.Fail(404, "Not found.")
		}
	}
	if section == "shared-variables" {
		if owner == nil {
			scope = "team"
			owner = c.DB.Find("teams", c.Team)
		}
		c.Authorize("viewSharedVariables", owner)
	}
	if section == "tags" {
		scope = "tag"
		owner = c.DB.Find("teams", c.Team)
	}
	if strings.HasSuffix(c.R.URL.Path, "/positions") && environment == nil {
		table := "servers"
		if section == "projects" {
			table = "projects"
		}
		return positions(c, nil, c.DB.All(table, "team_id = ?", c.Team))
	}
	edit := c.Actor.Admin(c.Team)
	if project != nil {
		edit = c.Actor.Allow("update", project)
	}
	if section == "projects" && project == nil {
		edit = c.Actor.CanTeam(access.Write, c.Team)
	}
	if environment != nil {
		edit = c.Actor.Allow("update", environment)
		if c.R.Method != "GET" {
			c.Authorize("update", environment)
		}
	}
	if owner != nil {
		edit = c.Actor.Allow("update", owner)
	}
	var resources []*store.Row
	index := map[string]*store.Row{}
	for _, r := range Resources(c) {
		if environment != nil && r.Int("environment_id") != environment.ID() || project != nil && !c.DB.Exists("environments", "id = ? AND project_id = ?", r.Int("environment_id"), project.ID()) {
			continue
		}
		if server != nil {
			if s := app.ServerOf(c.DB, r); s == nil || s.ID() != server.ID() {
				continue
			}
		}
		if owner != nil && scope != "tag" {
			id, ok := env.New(c.DB, r).IDs()[scope]
			if !ok || id != owner.ID() {
				continue
			}
		}
		resources = append(resources, r)
		index[r.UUID()] = r
	}
	if c.R.Method != "GET" {
		if owner != nil {
			return connectCanvas(c, scope, owner, index)
		}
		if strings.HasSuffix(c.R.URL.Path, "/positions") {
			return positions(c, environment, resources)
		}
		return environmentLink(c, environment, index)
	}
	return 200, canvasPayload(c, section, scope, edit, project, environment, server, owner, resources)
}

func positions(c *Ctx, e *store.Row, rows []*store.Row) (int, any) {
	c.NeedJSON()
	positions, _ := c.In["positions"].(card)
	coord := []any{"required", "integer", "between:-100000,100000"}
	if e != nil {
		c.Check([]string{"positions"}, valid.Rules{"positions": {"present", "array", "max:1000"}})
		kept := card{}
		for _, r := range rows {
			if v, ok := positions[r.UUID()]; ok {
				kept[r.UUID()] = v
			}
		}
		c.In["positions"] = kept
	} else {
		c.Check(nil, valid.Rules{"positions": {"required", "array", "max:1000"}})
	}
	c.Check(nil, valid.Rules{"positions.*": {"required", "array"}, "positions.*.x": coord, "positions.*.y": coord})
	if e == nil {
		for _, r := range rows {
			if _, ok := positions[r.UUID()]; ok {
				c.Authorize("update", r)
			}
		}
	}
	saved := card{}
	c.DB.Tx(func(d *store.DB) error {
		if e != nil {
			e = d.Find("environments", e.ID())
		}
		for _, r := range rows {
			pos, ok := positions[r.UUID()].(card)
			if !ok {
				if e != nil {
					if v := e.Map("canvas_positions")[r.UUID()]; v != nil {
						saved[r.UUID()] = v
					}
				}
				continue
			}
			clean := card{"x": store.ToInt(pos["x"]), "y": store.ToInt(pos["y"])}
			if e == nil {
				d.Update(r, card{"canvas_position": clean})
			}
			saved[r.UUID()] = clean
		}
		if e != nil {
			d.Update(e, card{"canvas_positions": saved})
		}
		return nil
	})
	return 200, card{"positions": saved}
}
func canvasLink(l *store.Row, src, dst string) card {
	return card{"id": l.UUID(), "source": src, "target": dst, "label": l.Get("label")}
}
func environmentLink(c *Ctx, e *store.Row, index map[string]*store.Row) (int, any) {
	if e == nil {
		c.Fail(404, "Environment not found.")
	}
	if c.R.Method == "POST" {
		c.NeedJSON()
		c.Check([]string{"source", "target", "label"}, valid.Rules{"source": {"required", "string", "max:255"}, "target": {"required", "string", "max:255"}, "label": {"nullable", "string", "max:64"}})
		if c.Str("source") == c.Str("target") {
			panic(app.Invalid("target", "The target field and source must be different."))
		}
		errs := valid.Errors{}
		v := card{"environment_id": e.ID(), "label": c.In["label"], "created_by": c.Actor.User.ID()}
		for _, k := range []string{"source", "target"} {
			r := index[c.Str(k)]
			if r == nil {
				errs.Add(k, "The "+k+" must be a resource of this environment.")
				continue
			}
			v[k+"_type"] = app.Class(r.T.Name)
			v[k+"_id"] = r.ID()
		}
		if len(errs) > 0 {
			panic(app.InvalidAll(errs))
		}
		var l *store.Row
		c.DB.Tx(func(d *store.DB) error {
			if d.Exists("resource_links", "environment_id = ? AND source_type = ? AND source_id = ? AND target_type = ? AND target_id = ?", e.ID(), v["source_type"], v["source_id"], v["target_type"], v["target_id"]) {
				panic(app.Invalid("target", "These resources are already linked."))
			}
			l = d.Create("resource_links", v)
			return nil
		})
		return 201, canvasLink(l, c.Str("source"), c.Str("target"))
	}
	l := c.need(c.DB.One("resource_links", "environment_id = ? AND uuid = ?", e.ID(), c.Param("link")), "Link not found.")
	src, dst := app.Morph(c.DB, l, "source"), app.Morph(c.DB, l, "target")
	if src == nil || dst == nil || index[src.UUID()] == nil || index[dst.UUID()] == nil {
		c.Fail(404, "Link not found.")
	}
	if c.R.Method == "DELETE" {
		c.DB.Delete(l)
		return 200, msg("Link deleted.")
	}
	c.NeedJSON()
	c.Check([]string{"label"}, valid.Rules{"label": {"present", "nullable", "string", "max:64"}})
	c.DB.Update(l, card{"label": c.In["label"]})
	return 200, canvasLink(l, src.UUID(), dst.UUID())
}
func sources(c *Ctx, scope string, owner *store.Row) []*store.Row {
	if scope == "tag" {
		return c.DB.All("tags", "team_id = ? ORDER BY name", c.Team)
	}
	rows := c.DB.All("shared_environment_variables", "team_id = ? AND type = ? AND "+scope+"_id = ? ORDER BY key", c.Team, scope, owner.ID())
	return slices.DeleteFunc(rows, func(v *store.Row) bool { return ServerBuiltin(scope, v.Str("key")) })
}
func sourceKey(s *store.Row) (string, string) {
	if s.T.Name == "tags" {
		return "tag:" + s.UUID(), s.Str("name")
	}
	return "variable:" + s.Str("id"), s.Str("key")
}
func referenceLink(source, target, key string) card {
	return card{"id": source + "|" + target, "source": source, "target": target, "key": key, "keys": []string{}, "label": nil, "missing": false, "removable": true}
}
func connectCanvas(c *Ctx, scope string, owner *store.Row, index map[string]*store.Row) (int, any) {
	remove := c.R.Method == "DELETE"
	src, dst, _ := strings.Cut(c.Param("link"), "|")
	if !remove {
		c.NeedJSON()
		c.Check(nil, valid.Rules{"source": {"required", "string", "max:255"}, "target": {"required", "string", "max:255"}})
		src, dst = c.Str("source"), c.Str("target")
	}
	var source *store.Row
	key := ""
	for _, s := range sources(c, scope, owner) {
		if id, k := sourceKey(s); id == src {
			source, key = s, k
			break
		}
	}
	if scope != "tag" && remove && strings.HasPrefix(src, "missing:") {
		key = strings.TrimPrefix(src, "missing:")
	}
	target := index[dst]
	tag := scope == "tag"
	if remove && (target == nil || key == "" || ServerBuiltin(scope, key)) {
		c.Fail(404, "Link not found.")
	}
	errs := valid.Errors{}
	if key == "" {
		errs.Add("source", map[bool]string{true: "The source must be a tag of this team.", false: "The source must be a shared variable of this scope."}[tag])
	}
	if target == nil {
		errs.Add("target", map[bool]string{true: "The target must be a resource of this team.", false: "The target must be a resource that can use this shared variable."}[tag])
	}
	if len(errs) > 0 {
		panic(app.InvalidAll(errs))
	}
	if tag {
		c.Authorize("update", target)
	} else {
		c.Authorize("manageEnvironment", target)
	}
	duplicate := func(m string) (int, any) { return 422, card{"message": m, "errors": valid.Errors{"target": {m}}} }
	class := app.Class(target.T.Name)
	link := referenceLink(src, dst, key)
	if tag {
		cond := "tag_id = ? AND taggable_type = ? AND taggable_id = ?"
		args := []any{source.ID(), class, target.ID()}
		exists := c.DB.Exists("taggables", cond, args...)
		if remove {
			if !exists {
				c.Fail(404, "Link not found.")
			}
			c.DB.Exec("DELETE FROM taggables WHERE "+cond, args...)
			return 200, msg("Link removed.")
		}
		if exists {
			return duplicate(fmt.Sprintf("%s already has the %s tag.", target.Str("name"), key))
		}
		c.DB.Exec("INSERT INTO taggables (tag_id,taggable_type,taggable_id) VALUES (?,?,?)", args...)
		return 201, link
	}
	ref := "{{" + scope + "." + key + "}}"
	var rows []*store.Row
	found := false
	var embedded []string
	for _, v := range c.DB.All("environment_variables", "resourceable_type = ? AND resourceable_id = ?", class, target.ID()) {
		refs := env.Refs(v.Str("value"))
		uses := slices.ContainsFunc(refs, func(r env.Ref) bool { return r.Type == scope && r.Key == key })
		if !remove && !v.Bool("is_preview") && v.Str("key") == key {
			if uses {
				return duplicate(target.Str("name") + " already uses " + key + ".")
			}
			return duplicate(target.Str("name") + " already has a variable named " + key + ". Rename or remove it first.")
		}
		if !uses {
			continue
		}
		found = found || !v.Bool("is_preview")
		if len(refs) != 1 || strings.TrimSpace(v.Str("value")) != refs[0].Text {
			if !slices.Contains(embedded, v.Str("key")) {
				embedded = append(embedded, v.Str("key"))
			}
		}
		rows = append(rows, v)
	}
	if remove {
		if !found {
			c.Fail(404, "Link not found.")
		}
		if len(embedded) > 0 && len(embedded) == len(rows) {
			c.Fail(422, strings.Join(embedded, ", ")+" on "+target.Str("name")+" uses "+ref+" inside a longer value. Edit it on the resource.")
		}
		c.DB.Tx(func(d *store.DB) error {
			for _, v := range rows {
				if slices.Contains(embedded, v.Str("key")) {
					continue
				}
				if target.Has("docker_compose") && strings.Contains(target.Str("docker_compose"), v.Str("key")) {
					c.Fail(422, "Cannot remove "+v.Str("key")+" from "+target.Str("name")+". The variable is used in the Docker Compose file.")
				}
				d.Delete(v)
			}
			return nil
		})
		return 200, msg("Link removed.")
	}
	c.DB.Create("environment_variables", card{"key": key, "value": ref, "is_literal": source.Bool("is_literal"), "is_multiline": source.Bool("is_multiline"), "resourceable_type": class, "resourceable_id": target.ID()})
	link["keys"] = []string{key}
	return 201, link
}

func canvasPayload(c *Ctx, section, scope string, edit bool, project, environment, server, owner *store.Row, resources []*store.Row) card {
	nodes, zones, links := []card{}, []card{}, []card{}
	positions := card{}
	out := card{"can_edit": edit, "positions": []any{}}
	allProjects := section == "projects" && project == nil
	zoneIDs := map[string]bool{}
	addZone := func(r *store.Row) {
		if r == nil || zoneIDs[r.UUID()] {
			return
		}
		zoneIDs[r.UUID()] = true
		z := card{"id": r.UUID(), "name": r.Str("name")}
		if r.T.Name == "projects" {
			z["icon"] = "projects"
			z["position"] = r.Get("canvas_position")
			z["link"] = "/project/" + r.UUID()
		} else {
			details := card{"proxy": nil, "usage_endpoint": nil}
			meta := r.Map("server_metadata")
			for _, key := range strings.Fields("os arch cpus memory_bytes uptime_since") {
				details[key] = meta[key]
			}
			if proxy := r.Map("proxy"); store.String(proxy["type"]) != "" && proxy["type"] != "NONE" {
				details["proxy"] = card{"type": proxy["type"], "status": proxy["status"]}
			}
			z["details"] = details
			z["ip"] = nil
			if c.Sensitive {
				z["ip"] = r.Get("ip")
			}
			z["link"] = "/server/" + r.UUID()
			if settings := c.DB.One("server_settings", "server_id = ?", r.ID()); settings != nil {
				if settings.Bool("is_reachable") && settings.Bool("is_metrics_enabled") {
					details["usage_endpoint"] = "/servers/" + r.UUID() + "/canvas/usage"
				}
				for _, k := range []string{"is_reachable", "is_usable"} {
					z[k] = settings.Bool(k)
				}
			}
			if project == nil && server == nil {
				z["position"] = r.Get("canvas_position")
			}
		}
		zones = append(zones, z)
	}
	if environment != nil {
		out["project"] = card{"name": project.Str("name"), "uuid": project.UUID(), "link": "/project/" + project.UUID()}
		out["environment"] = card{"name": environment.Str("name"), "uuid": environment.UUID(), "link": "/project/" + project.UUID() + "/" + environment.UUID()}
		out["positions"] = positions
	} else if owner == nil {
		out["layout"] = "server"
		out["can_move"] = false
		out["can_move_groups"] = edit
		switch {
		case allProjects:
			out["title"] = "Projects"
			out["title_link"] = "/projects"
			out["can_move_zones"] = edit
			where, args := c.Actor.Visible("projects", c.Team)
			for _, p := range c.DB.All("projects", "team_id = ? AND "+where+" ORDER BY name", append([]any{c.Team}, args...)...) {
				addZone(p)
			}
		case project != nil:
			out["title"] = project.Str("name")
			out["title_link"] = "/project/" + project.UUID()
		case server != nil:
			addZone(server)
			out["title"] = server.Str("name")
			out["title_link"] = "/server/" + server.UUID()
			out["containers_endpoint"] = "/servers/" + server.UUID() + "/canvas/containers"
			out["can_move_zones"] = false
		default:
			out["title"] = "Servers"
			out["can_move_zones"] = edit
			for _, s := range c.DB.All("servers", "team_id = ? ORDER BY name", c.Team) {
				addZone(s)
			}
		}
	}
	ids := map[string]string{}
	if owner != nil {
		title, kind, connected, icon := owner.Str("name")+" variables", "variable", "Connected resources", "key"
		if scope == "team" {
			title = "Team variables"
		}
		if scope == "environment" {
			title = c.DB.Find("projects", owner.Int("project_id")).Str("name") + " / " + title
		}
		if scope == "tag" {
			title, kind, connected, icon = "Tags", "tag", "Tagged resources", "tag"
		}
		out["layout"] = "connect"
		out["title"] = title
		out["can_move"] = false
		zones = []card{{"id": "sources", "name": title, "icon": icon}, {"id": "connected", "name": connected, "icon": "link"}, {"id": "resources", "name": "Other resources", "icon": "service"}}
		for _, s := range sources(c, scope, owner) {
			id, k := sourceKey(s)
			ids[k] = id
			nodes = append(nodes, card{"id": id, "name": k, "type": kind, "zone": "sources", "missing": false, "extra_zones": []string{}, "status": nil})
		}
	}
	populated := map[int64]bool{}
	firstZone := map[int64]string{}
	used := map[string]bool{}
	visible := map[string]bool{}
	for _, r := range resources {
		visible[r.UUID()] = true
		e := c.DB.Find("environments", r.Int("environment_id"))
		p := c.DB.Find("projects", e.Int("project_id"))
		n := card{"id": r.UUID(), "name": r.Str("name"), "zone": nil, "extra_zones": []string{}, "urls": []string{}, "children": []card{}, "status": "exited:unhealthy", "kind": nil, "logo": nil, "security": nil}
		if marker := imagescan.Marker(c.DB, c.Team, r); marker != nil {
			n["security"] = marker
		}
		if r.Has("status") {
			n["status"] = r.Str("status")
		}
		switch r.T.Name {
		case "applications":
			n["type"] = "application"
			n["kind"] = r.Str("build_pack")
			n["subtitle"] = r.Str("build_pack")
			if !r.Blank("fqdn") {
				n["urls"] = strings.Split(r.Str("fqdn"), ",")
			}
		case "services":
			n["type"] = "service"
			children := []card{}
			for _, table := range []string{"service_applications", "service_databases"} {
				for _, ch := range c.DB.All(table, "service_id = ?", r.ID()) {
					children = append(children, card{"name": ch.Str("name"), "type": strings.TrimSuffix(strings.TrimPrefix(table, "service_"), "s"), "status": ch.Str("status")})
					if strings.HasPrefix(ch.Str("status"), "running") {
						n["status"] = ch.Str("status")
					}
				}
			}
			n["children"] = children
			n["subtitle"] = fmt.Sprintf("Service · %d containers", len(children))
		default:
			n["type"] = "database"
			n["kind"] = strings.TrimSuffix(strings.TrimPrefix(r.T.Name, "standalone_"), "s")
			n["subtitle"] = r.Str("image")
		}
		base := "/project/" + p.UUID() + "/" + e.UUID()
		n["link"] = base + "/" + store.String(n["type"]) + "/" + r.UUID()
		if environment == nil {
			n["context"] = e.Str("name")
			n["context_link"] = "/project/" + p.UUID() + "/environment/" + e.UUID()
		}
		if owner != nil {
			before := len(links)
			if scope == "tag" {
				for _, tag := range c.DB.All("tags", "team_id = ? AND id IN (SELECT tag_id FROM taggables WHERE taggable_type = ? AND taggable_id = ?)", c.Team, app.Class(r.T.Name), r.ID()) {
					id, k := sourceKey(tag)
					links = append(links, referenceLink(id, r.UUID(), k))
				}
			} else {
				byKey := map[string]card{}
				for _, v := range c.DB.All("environment_variables", "resourceable_type = ? AND resourceable_id = ? AND is_preview = 0", app.Class(r.T.Name), r.ID()) {
					for _, ref := range env.Refs(v.Str("value")) {
						if ref.Type != scope || ServerBuiltin(scope, ref.Key) {
							continue
						}
						id := ids[ref.Key]
						if id == "" {
							id = "missing:" + ref.Key
							ids[ref.Key] = id
							nodes = append(nodes, card{"id": id, "type": "variable", "name": ref.Key, "zone": "sources", "missing": true})
						}
						l := byKey[ref.Key]
						if l == nil {
							l = referenceLink(id, r.UUID(), ref.Key)
							l["missing"] = strings.HasPrefix(id, "missing:")
							byKey[ref.Key] = l
							links = append(links, l)
						}
						keys := l["keys"].([]string)
						if !slices.Contains(keys, v.Str("key")) {
							l["keys"] = append(keys, v.Str("key"))
						}
						if strings.TrimSpace(v.Str("value")) != ref.Text {
							l["removable"] = false
						}
					}
				}
			}
			n["zone"] = "resources"
			if len(links) > before {
				n["zone"] = "connected"
			}
		} else if populated[e.ID()] = true; allProjects {
			n["zone"] = p.UUID()
		} else if s := app.ServerOf(c.DB, r); s != nil && s.Int("team_id") == c.Team {
			addZone(s)
			n["zone"] = s.UUID()
			if firstZone[p.ID()] == "" {
				firstZone[p.ID()] = s.UUID()
			}
			if section == "servers" || section == "dashboard" {
				n["saved"] = e.Map("canvas_positions")[r.UUID()]
				n["context"] = p.Str("name") + " / " + e.Str("name")
				n["project"] = card{"uuid": p.UUID(), "name": p.Str("name")}
				n["environment"] = card{"uuid": e.UUID(), "name": e.Str("name")}
				used[s.UUID()] = true
			}
		}
		if environment != nil {
			if v := environment.Map("canvas_positions")[r.UUID()]; v != nil {
				positions[r.UUID()] = v
			}
		}
		nodes = append(nodes, n)
	}
	if owner == nil {
		for _, l := range c.DB.All("resource_links", "environment_id IN (SELECT e.id FROM environments e JOIN projects p ON p.id=e.project_id WHERE p.team_id=?)", c.Team) {
			a, b := app.Morph(c.DB, l, "source"), app.Morph(c.DB, l, "target")
			if a != nil && b != nil && visible[a.UUID()] && visible[b.UUID()] {
				links = append(links, canvasLink(l, a.UUID(), b.UUID()))
			}
		}
	}
	// Cards for environments and projects without resources.
	empty := func(p, e *store.Row, zone, context string) {
		link := "/project/" + p.UUID()
		n := card{"type": "empty", "id": "empty:" + p.UUID(), "name": "No environments yet", "subtitle": "Open to see this project", "zone": zone, "context": context, "project": card{"uuid": p.UUID(), "name": p.Str("name")}, "environment": nil}
		add := link
		if e != nil {
			link += "/environment/" + e.UUID()
			n["id"], n["name"], n["subtitle"] = "empty:"+e.UUID(), "No resources yet", "Open to see this environment"
			n["environment"] = card{"uuid": e.UUID(), "name": e.Str("name")}
			if add = link; edit {
				add, n["subtitle"] = "/canvas"+link, "Click to add a resource"
			}
		}
		n["link"], n["context_link"] = add, link
		nodes = append(nodes, n)
		used[zone] = true
	}
	fallback := func() string {
		if len(zones) == 0 {
			zones = append(zones, card{"id": "empty", "name": "Empty environments", "icon": "service"})
		}
		return zones[0]["id"].(string)
	}
	var projects []*store.Row
	switch {
	case owner != nil || environment != nil || server != nil:
	case project != nil:
		projects = []*store.Row{project}
	default:
		where, args := c.Actor.Visible("projects", c.Team)
		projects = c.DB.All("projects", "team_id = ? AND "+where+" ORDER BY name", append([]any{c.Team}, args...)...)
	}
	for _, p := range projects {
		where, args := c.Actor.Visible("environments", c.Team)
		environments := c.DB.All("environments", "project_id = ? AND "+where+" ORDER BY name", append([]any{p.ID()}, args...)...)
		zone, prefix := firstZone[p.ID()], ""
		if allProjects {
			zone = p.UUID()
		} else if project == nil {
			prefix = p.Str("name") + " / "
		}
		for _, e := range environments {
			if populated[e.ID()] {
				continue
			}
			if zone == "" {
				zone = fallback()
			}
			empty(p, e, zone, prefix+e.Str("name"))
		}
		if len(environments) == 0 {
			if zone == "" {
				zone = fallback()
			}
			empty(p, nil, zone, p.Str("name"))
		}
	}
	if server == nil && (section == "servers" || section == "dashboard") {
		for _, z := range zones {
			if id := z["id"].(string); !used[id] {
				nodes = append(nodes, card{"type": "empty", "id": "empty-server:" + id, "name": "No resources yet", "zone": id, "link": z["link"]})
			}
		}
	}
	if section == "dashboard" {
		out["title"], out["title_link"] = "Dashboard", "/"
		apps := map[int64]card{}
		var ids []int64
		for i, r := range resources {
			if r.T.Name == "applications" {
				ids = append(ids, r.ID())
				apps[r.ID()] = nodes[i]
			}
		}
		deployments := []card{}
		const query = `SELECT application_id, deployment_uuid, application_name, server_name, created_at, finished_at, status, deployment_url, NULLIF(pull_request_id,0)
			FROM application_deployment_queues WHERE application_id IN (?) AND server_id IN (SELECT id FROM servers WHERE team_id=? AND deleted_at IS NULL) AND status `
		for i, filter := range []string{"IN ('in_progress','queued') ORDER BY status,id", "NOT IN ('in_progress','queued') ORDER BY id DESC LIMIT 8"} {
			for _, q := range c.DB.Rows(query+filter, ids, c.Team) {
				node := apps[store.ToInt(q[0])]
				if i == 0 && node["deployment"] == nil {
					node["deployment"] = card{"status": q[6], "link": q[7], "pull_request_id": q[8]}
				}
				deployments = append(deployments, card{"application": node["id"], "id": q[1], "name": q[2], "server": q[3], "created_at": q[4], "finished_at": q[5], "status": q[6], "link": q[7], "pull_request_id": q[8]})
			}
		}
		out["deployments"] = deployments
	}
	out["nodes"] = nodes
	out["links"] = links
	out["zones"] = zones
	return out
}
