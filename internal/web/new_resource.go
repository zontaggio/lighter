package web

import (
	"cmp"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/jangada/internal/api"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/git"
	"github.com/zontaggio/jangada/internal/service"
	"github.com/zontaggio/jangada/internal/store"
)

var databaseNames = []string{"PostgreSQL", "MySQL", "MariaDB", "MongoDB", "Redis", "KeyDB", "Dragonfly", "ClickHouse", "SQLite"}
var buildPacks = []Option{{Value: "railpack", Label: "Railpack"}, {Value: "nixpacks", Label: "Nixpacks"}, {Value: "static", Label: "Static"}, {Value: "dockerfile", Label: "Dockerfile"}, {Value: "dockercompose", Label: "Docker Compose"}}

func targets(c *api.Ctx) []*store.Row {
	return slices.DeleteFunc(c.DB.All("servers", "team_id=? ORDER BY name", c.Team), func(r *store.Row) bool {
		return !c.Actor.Allow("placeResource", r) || !app.Functional(c.DB, r) || app.BuildOnly(app.SettingsOf(c.DB, r))
	})
}

func resourceKinds(c *api.Ctx, e *store.Row) []Option {
	credentials := c.Actor.DenyCreate("credentials", c.Team, e) == ""
	kinds := []Option{{Value: "public", Label: "Public Repository"}, {Value: "dockerfile", Label: "Dockerfile"}, {Value: "dockerimage", Label: "Docker Image"}, {Value: "compose", Label: "Docker Compose Empty"}}
	if credentials {
		for _, name := range []string{"GitHub", "GitLab", "Gitea"} {
			kinds = append(kinds, Option{Value: "private-" + strings.ToLower(name) + "-app", Label: "Private Repository (with " + name + " App)"})
		}
		kinds = append(kinds, Option{Value: "private-deploy-key", Label: "Private Repository (with deploy key)"})
	}
	for _, name := range databaseNames {
		kinds = append(kinds, Option{Value: strings.ToLower(name), Label: name})
	}
	return kinds
}

// When placement is unambiguous the choice itself can be a create action.
func databaseChoice(c *api.Ctx, p, e *store.Row, servers []*store.Row) body {
	if len(servers) != 1 || c.Actor.DenyCreate("databases", c.Team, e) != "" {
		return nil
	}
	h := servers[0]
	table := "standalone_dockers"
	if app.SettingsOf(c.DB, h).Bool("is_swarm_manager") {
		table = "swarm_dockers"
	}
	dests := c.DB.All(table, "server_id=?", h.ID())
	if len(dests) != 1 {
		return nil
	}
	return body{"project_uuid": p.UUID(), "environment_uuid": e.UUID(), "server_uuid": h.UUID(), "destination_uuid": dests[0].UUID(), "submission": store.NewID()}
}

func (s *Server) newResource(c *api.Ctx) *Page {
	p, e := s.environment(c)
	c.AuthorizeCreate("applications", e)
	page := &Page{Title: "New Resource", Crumbs: projectCrumbs(p, e)}
	q := c.R.URL.Query()
	kind := q.Get("type")
	if !strings.HasPrefix(c.R.URL.Path, "/canvas/") {
		page.Actions = []any{Button{Label: "Deploy canvas", URL: "/canvas" + environmentURL(p, e)}}
	}
	kinds := resourceKinds(c, e)
	if kind == "" {
		apps, databases := []any{}, []any{}
		servers := targets(c)
		choice := databaseChoice(c, p, e, servers)
		for _, o := range kinds {
			b := Button{Label: o.Label, Name: "Configure " + o.Label, Then: "?type=" + o.Value}
			if slices.Contains(databaseNames, o.Label) {
				b.Logo = tile("svgs/resources/"+mapDatabaseIcon(o.Value)+".svg", "")
				databases = append(databases, b)
				if choice != nil {
					databases = append(databases, Button{Label: "Create " + o.Label + " on " + servers[0].Str("name"), Action: "POST /databases/" + o.Value, Body: choice, Then: environmentURL(p, e) + "/database/{uuid}"})
				}
			} else {
				apps = append(apps, b)
			}
		}
		page.Body = append(page.Body, Section{Title: "Applications", Body: apps}, Section{Title: "Databases", Body: databases})
		categories := map[string]bool{}
		t := Table{Search: "Search services", Empty: "No services found."}
		var latest time.Time
		for _, key := range service.Templates() {
			_, item, _ := service.Lookup(key)
			stamp, _ := time.Parse(time.RFC3339, item.LastUpdated)
			if stamp.After(latest) {
				latest = stamp
			}
			if item.Category != "" {
				categories[item.Category] = true
			}
			if v := q.Get("category"); v != "" && item.Category != v {
				continue
			}
			var updated any
			if !stamp.IsZero() {
				updated = HTML(`<span class="day">Updated ` + stamp.Local().Format("2006-01-02 15:04") + "</span>")
			}
			logo := tile(item.Logo, "")
			if logo == "" {
				logo = tile("svgs/default.webp", "")
			}
			var links []any
			if website := templateSite(item.Documentation); website != "" {
				links = append(links, Link{Label: "Website", URL: website}, Link{Label: "Documentation", URL: item.Documentation})
			}
			icon := ""
			if key == "zammad" || key == "livekit" {
				icon = asset(key + ".svg")
				logo = ""
			}
			t.Rows = append(t.Rows, Row{Find: strings.Join(item.Tags, " "), Cells: []any{Button{Logo: logo, Image: icon, Label: headline(key), Then: "?type=service&template=" + url.QueryEscape(key)}, item.Category, item.Slogan, updated, links}})
		}
		options := []Option{{Label: "All categories"}}
		for _, name := range slices.Sorted(maps.Keys(categories)) {
			options = append(options, Option{Value: name, Label: name})
		}
		if c.TemplatesURL != "" {
			if info, err := os.Stat(filepath.Join(c.DataDir, "service-templates.json")); err == nil {
				latest = info.ModTime()
			}
		}
		var note Text
		if !latest.IsZero() {
			note = Text("Templates updated " + latest.Local().Format("Jan 2, 2006 15:04"))
		}
		page.Body = append(page.Body, Section{Title: "One-click Services", Note: note, Body: []any{Query{Fields: []any{Field{Name: "category", Label: "Category", Type: "select", Options: options, Value: q.Get("category")}}}, t}})
		return page
	}
	key, item, ok := service.Lookup(q.Get("template"))
	if kind == "service" && !ok || kind != "service" && !slices.ContainsFunc(kinds, func(o Option) bool { return o.Value == kind }) {
		c.Fail(404, "Unknown resource type.")
	}
	choose := func(title, field string, rows []*store.Row) *store.Row {
		if len(rows) == 1 && q.Get(field) == "" {
			return rows[0]
		}
		page.Heading = title
		if len(rows) == 0 {
			page.Body = []any{Alert{"warn", "No usable " + field + " found."}}
		}
		for _, r := range rows {
			if q.Get(field) == r.UUID() {
				page.Body = nil
				page.Heading = ""
				return r
			}
			next := c.R.URL.Query()
			next.Set(field, r.UUID())
			page.Body = append(page.Body, Button{Label: r.Str("name"), Then: "?" + next.Encode()})
		}
		if q.Get(field) != "" {
			c.Fail(404, app.Headline(field)+" not found.")
		}
		return nil
	}
	server := choose("Select a server", "server", targets(c))
	if server == nil {
		return page
	}
	table := "standalone_dockers"
	if app.SettingsOf(c.DB, server).Bool("is_swarm_manager") {
		table = "swarm_dockers"
	}
	dest := choose("Select a destination", "destination", c.DB.All(table, "server_id=? ORDER BY name", server.ID()))
	if dest == nil {
		return page
	}
	base := environmentURL(p, e)
	f := Form{Action: "POST /applications/" + kind, Submit: "Create", Then: base + "/application/{uuid}", Extra: body{"project_uuid": p.UUID(), "environment_uuid": e.UUID(), "server_uuid": server.UUID(), "destination_uuid": dest.UUID()}, Note: server.Str("name") + " / " + dest.Str("name")}
	switch {
	case kind == "service" || kind == "compose":
		f.Action = "POST /services"
		f.Extra["submission"] = store.NewID()
		f.Then = base + "/service/{uuid}"
		if kind == "service" {
			f.Title = headline(key)
			f.Note += " · " + item.Slogan
			f.Extra["type"] = key
		} else {
			f.Fields = []any{composeField("", false)}
		}
	case slices.ContainsFunc(databaseNames, func(n string) bool { return strings.ToLower(n) == kind }):
		f.Action = "POST /databases/" + kind
		f.Extra["submission"] = store.NewID()
		f.Then = base + "/database/{uuid}"
		f.Title = headline(kind)
		if image := q.Get("database_image"); image != "" {
			f.Fields = append(f.Fields, Field{Name: "image", Label: "Database image", Value: image, Required: true})
		}
	case kind == "dockerimage":
		f.Fields = []any{Field{Name: "docker_registry_image_name", Label: "Image name", Required: true, Placeholder: "nginx:alpine"}, Field{Name: "docker_registry_image_tag", Label: "Tag / Digest"}, Field{Name: "ports_exposes", Label: "Ports Exposes", Value: "80"}}
	case kind == "dockerfile":
		f.Fields = []any{Field{Name: "dockerfile", Label: "Dockerfile", Type: "code", Required: true, Base64: true}}
	default:
		repo, branch := Field{Name: "git_repository", Label: "Repository", Required: true}, Field{Name: "git_branch", Label: "Branch", Value: "main", Required: true}
		if kind != "public" {
			provider := strings.ReplaceAll(strings.TrimPrefix(kind, "private-"), "-", "_")
			if provider == "deploy_key" {
				provider = "private_key"
			}
			keys := sourceOptions(c, provider)
			if len(keys) == 0 {
				page.Body = []any{Text("No credentials available."), Button{Label: "Sources", URL: "/sources"}}
				return page
			}
			source := keys[0].Value
			if provider != "private_key" {
				for _, key := range keys {
					next := c.R.URL.Query()
					next.Set("source", key.Value)
					next.Del("repository")
					next.Del("page")
					page.Body = append(page.Body, Button{Label: "Browse " + key.Label, URL: "?" + next.Encode()})
					if q.Get("source") == key.Value {
						source = key.Value
						page.Body = append(page.Body, repositoryList(c, provider, source, &repo, &branch)...)
					}
				}
			}
			f.Fields = append(f.Fields, Field{Name: provider + "_uuid", Label: headline(provider), Type: "select", Options: keys, Value: source})
			if provider == "gitlab_app" {
				f.Action = "POST /ui/applications/" + kind
			}
		}
		f.Fields = append(f.Fields, repo, branch, Field{Type: "scan", Value: kind}, Field{Name: "build_pack", Label: "Build Pack", Type: "select", Options: buildPacks, Value: "railpack"}, Field{Name: "is_static", Label: "Is it a static site?", Type: "check"}, Field{Name: "base_directory", Label: "Base Directory", Value: "/"}, Field{Name: "dockerfile_location", Label: "Dockerfile location", When: "build_pack=dockerfile", Value: "/Dockerfile"}, Field{Name: "docker_compose_location", Label: "Compose file", When: "build_pack=dockercompose", Value: "/docker-compose.yaml", Placeholder: "/docker-compose.yaml"}, Field{Name: "publish_directory", Label: "Publish Directory", Placeholder: "/dist"}, Field{Name: "ports_exposes", Label: "Port", Value: "3000"})
		if kind == "public" {
			f.Fields = append(f.Fields, Fold{Label: "HTTPS credentials", Fields: []any{Field{Name: "git_https_username", Label: "Username"}, Field{Name: "git_https_password", Label: "Password", Type: "password"}}})
		}
	}
	if strings.HasPrefix(f.Action, "POST /applications/") || strings.HasPrefix(f.Action, "POST /ui/applications/") {
		f.Fields = append(f.Fields, Field{Name: "name", Label: "Name"}, Field{Name: "description", Label: "Description"})
	}
	page.Body = append(page.Body, f)
	return page
}

func sourceOptions(c *api.Ctx, provider string) []Option {
	where := "team_id=?"
	if provider != "private_key" {
		where = "(team_id=? OR is_system_wide=1) AND is_public=0"
	}
	var out []Option
	for _, r := range c.DB.All(provider+"s", where+" ORDER BY name", c.Team) {
		if provider == "private_key" && !c.Actor.Allow("useAsDeployKey", r) {
			continue
		}
		out = append(out, Option{Value: r.UUID(), Label: r.Str("name")})
	}
	return out
}

// Only offer branches of a repository returned by this credential.
func repositoryList(c *api.Ctx, provider, uuid string, repo, branch *Field) []any {
	c.AuthorizeCreate("credentials", nil)
	src := c.DB.One(provider+"s", "uuid=? AND (team_id=? OR is_system_wide=1)", uuid, c.Team)
	if src == nil {
		c.Fail(404, "Source not found.")
	}
	q := c.R.URL.Query()
	page := within(q.Get("page"), 1, git.PickerPages(src), 1)
	rows, _, more, err := git.Repositories(c.R.Context(), c.App, src, page)
	if err != nil {
		return []any{Alert{"warn", "Unable to load repositories. Enter the repository path below."}}
	}
	t := Table{Search: "Search repositories", Empty: "No repositories found."}
	for _, row := range rows {
		m, _ := row.(body)
		name := cmp.Or(text(m["full_name"]), text(m["path_with_namespace"]))
		if name == "" {
			continue
		}
		if name == q.Get("repository") {
			repo.Value = name
			branch.Value = cmp.Or(text(m["default_branch"]), "main")
			branches, err := git.Branches(c.R.Context(), c.App, src, name)
			if err == nil && len(branches) > 0 {
				branch.Type = "select"
				for _, raw := range branches {
					entry, _ := raw.(body)
					v := text(entry["name"])
					branch.Options = append(branch.Options, Option{Value: v, Label: v})
				}
			}
			return []any{Text(name)}
		}
		next := c.R.URL.Query()
		next.Set("repository", name)
		t.Rows = append(t.Rows, Row{Cells: []any{Link{Label: name, URL: "?" + next.Encode()}}})
	}
	return []any{t, pager(c, page, more)}
}

func mapDatabaseIcon(kind string) string {
	if kind == "postgresql" {
		return "postgres"
	}
	return kind
}

func templateSite(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Scheme != "http" && u.Scheme != "https" {
		return ""
	}
	segments := strings.Split(strings.Trim(u.Path, "/"), "/")
	n := 0
	switch strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.") {
	case "github.com":
		n = 2
	case "hub.docker.com":
		n = 3
	}
	u.RawPath, u.RawQuery, u.Fragment, u.Path = "", "", "", ""
	u.ForceQuery = false
	if n > 0 && len(segments) >= n {
		u.Path = "/" + strings.Join(segments[:n], "/")
	}
	return u.String()
}
