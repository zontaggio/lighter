package web

import (
	"github.com/zontaggio/jangada/internal/api"
	"net/http"
	"strings"
)

// Canvas displays a graph returned by one of the session canvas endpoints.
type Canvas struct {
	Source string
	Team   int64
}

func (s *Server) canvasPages() {
	s.page("/canvas", s.deployCanvas)
	s.page("/canvas/project/{project}/environment/{environment}", func(c *api.Ctx) *Page {
		p, e := s.environment(c)
		c.Authorize("view", e)
		page := s.newResource(c)
		page.Title = "Deploy canvas"
		page.Crumbs = append([]Link{{Label: "Deploy canvas", URL: "/canvas"}}, page.Crumbs...)
		page.Body = append([]any{Canvas{"/canvas/api/projects/" + p.UUID() + "/environments/" + e.UUID() + "/canvas", c.Team}}, page.Body...)
		return page
	})
	for path, source := range map[string]string{"/projects/canvas": "projects", "/servers/canvas": "servers", "/dashboard/canvas": "dashboard", "/canvas/tags": "tags", "/shared-variables/team/canvas": "shared-variables/team"} {
		s.page(path, func(c *api.Ctx) *Page {
			if source != "projects" && !whole(c) {
				c.Fail(403, "Team-wide access required.")
			}
			if source == "shared-variables/team" {
				return variableScope(c, "team").canvas(source)
			}
			return canvasPage(c, settingLabel(source), source)
		})
	}
	s.page("/project/{project}/canvas", func(c *api.Ctx) *Page {
		p := c.Project(c.Param("project"))
		c.Authorize("view", p)
		return canvasPage(c, p.Str("name"), "projects/"+p.UUID())
	})
	s.page("/project/{project}/environment/{environment}/canvas", func(c *api.Ctx) *Page {
		p, e := s.environment(c)
		c.Authorize("view", e)
		page := canvasPage(c, p.Str("name")+" / "+e.Str("name"), "projects/"+p.UUID()+"/environments/"+e.UUID())
		if c.Actor.DenyCreate("applications", c.Team, e) == "" {
			page.Actions = []any{Button{Label: "New resource", URL: "/canvas" + environmentURL(p, e)}}
		}
		return page
	})
	s.tab("server", "", "Canvas", "canvas", nil, func(x *place) []any { return []any{Canvas{"/canvas/api" + x.API + "/canvas", x.Team}} })
}

func canvasPage(c *api.Ctx, title, source string) *Page {
	p := &Page{Title: title + " canvas", Body: []any{Canvas{"/canvas/api/" + source + "/canvas", c.Team}}}
	for _, v := range [][2]string{{"Deploy", "/canvas"}, {"Projects", "/projects/canvas"}, {"Servers", "/servers/canvas"}, {"Dashboard", "/dashboard/canvas"}, {"Tags", "/canvas/tags"}, {"Shared variables", "/shared-variables/team/canvas"}} {
		if whole(c) || v[0] == "Projects" || v[0] == "Deploy" {
			p.Tabs = append(p.Tabs, Link{v[0], v[1], c.R.URL.Path == v[1]})
		}
	}
	return p
}

func (s *Server) deployCanvas(c *api.Ctx) *Page {
	page := canvasPage(c, "Deploy", "projects")
	page.Actions = []any{s.newProject(c)}
	for _, p := range s.visible(c, "projects", "team_id=? ORDER BY name", c.Team) {
		section := Section{Title: p.Str("name")}
		for _, e := range s.visible(c, "environments", "project_id=? ORDER BY name", p.ID()) {
			if c.Actor.DenyCreate("applications", c.Team, e) == "" {
				section.Body = append(section.Body, Button{Label: e.Str("name"), URL: "/canvas" + environmentURL(p, e)})
			}
		}
		if c.Actor.Allow("update", p) {
			section.Body = append(section.Body, Fold{Label: "New environment", Fields: []any{Form{Action: "POST /projects/" + p.UUID() + "/environments", Submit: "Create environment", Then: "/canvas/project/" + p.UUID() + "/environment/{uuid}", Fields: []any{Field{Name: "name", Label: "Name", Required: true}}}}})
		}
		if len(section.Body) > 0 {
			page.Body = append(page.Body, section)
		}
	}
	return page
}

// Pair each list with its graph at route registration. Cookies hold a view
// name only, never a redirect target or a resource ID.
func rememberCanvas(pattern string, view View) View {
	base := strings.TrimSuffix(pattern, "/canvas")
	graph := base != pattern
	switch pattern {
	case "/server/{uuid}/canvas":
		base = "/server/{uuid}/resources"
	case "/dashboard/canvas":
		base = "/{$}"
	case "/canvas/tags":
		base = "/tags"
		graph = true
	}
	switch base {
	case "/{$}", "/tags", "/projects", "/servers", "/project/{project}", "/project/{project}/environment/{environment}", "/server/{uuid}/resources", "/shared-variables/team", "/shared-variables/server/{uuid}", "/shared-variables/project/{uuid}", "/shared-variables/environments/project/{project}/environment/{uuid}":
	default:
		return view
	}
	return func(c *api.Ctx) *Page {
		name := "view_" + c.Actor.User.Str("id") + "_" + slug(base)
		path := strings.TrimSuffix(c.R.URL.EscapedPath(), "/canvas")
		target := path + "/canvas"
		if base == "/server/{uuid}/resources" {
			server := strings.TrimSuffix(path, "/resources")
			path, target = server+"/resources", server+"/canvas"
		}
		if base == "/{$}" {
			path, target = "/", "/dashboard/canvas"
		}
		if base == "/tags" {
			path, target = "/tags", "/canvas/tags"
		}
		choice := c.R.URL.Query().Get("view")
		if graph {
			choice = "canvas"
		} else if choice != "table" && choice != "grid" && choice != "list" {
			if old, err := c.R.Cookie(name); err == nil && old.Value == "canvas" && c.R.URL.RawQuery == "" && (whole(c) || strings.HasPrefix(base, "/project")) {
				goTo(target)
			}
			choice = ""
		}
		p := view(c)
		if !graph && (base == "/servers" || base == "/tags") && whole(c) {
			p.Actions = append(p.Actions, Button{Label: "Canvas", URL: target})
		}
		if choice == "" {
			return p
		}
		if graph {
			p.Actions = append(p.Actions, Button{Label: "List view", URL: path + "?view=list"})
		}
		http.SetCookie(c.W, &http.Cookie{Name: name, Value: choice, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 31536000})
		return p
	}
}
