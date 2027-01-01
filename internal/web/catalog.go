package web

import (
	"cmp"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/service"
	"github.com/zontaggio/lighter/internal/store"
)

// kindNotes says what each way to start is good for.
var kindNotes = map[string]string{
	"public": "Build any public Git repository", "dockerfile": "Paste a Dockerfile and build it", "dockerimage": "Run an image that already exists", "compose": "Several containers from one file",
	"private-github-app": "Your private code, deployed on each push", "private-gitlab-app": "Your private code, deployed on each push", "private-gitea-app": "Your private code, deployed on each push",
	"private-deploy-key": "Any Git host that you reach with an SSH key",
	"postgresql":         "Relational, the usual choice", "mysql": "Relational", "mariadb": "Relational, compatible with MySQL", "mongodb": "Documents", "redis": "Cache and queues in memory",
	"keydb": "Redis with several threads", "dragonfly": "Fast cache, compatible with Redis", "clickhouse": "Analytics over many rows", "sqlite": "One file, no server",
}

func kindLogo(kind string) HTML {
	switch kind {
	case "public":
		return icon("git-branch")
	case "private-deploy-key":
		return icon("key-round")
	case "private-gitea-app":
		return cmp.Or(tile("svgs/gitea.svg", ""), icon("git-branch"))
	}
	if key := map[string]string{"dockerfile": "dockerfile", "dockerimage": "docker-image", "compose": "docker-compose", "private-github-app": "github-app", "private-gitlab-app": "gitlab-app"}[kind]; key != "" {
		return tile("svgs/resources/"+key+".svg", "")
	}
	return tile("svgs/resources/"+mapDatabaseIcon(kind)+".svg", "")
}

// catalog shows everything that an environment can get, with one field to find it.
func (s *Server) catalog(c *api.Ctx, page *Page, p, e *store.Row, kinds []Option) *Page {
	var apps, databases, services Tiles
	chosen := c.R.URL.Query().Get("category")
	servers := targets(c)
	choice := databaseChoice(c, p, e, servers)
	for _, o := range kinds {
		t := Tile{Button: Button{Label: o.Label, Name: "Configure " + o.Label, Then: "?type=" + o.Value, Logo: kindLogo(o.Value)}, Note: kindNotes[o.Value]}
		if !slices.Contains(databaseNames, o.Label) {
			t.Find = "application git deploy"
			apps = append(apps, t)
			continue
		}
		t.Find = "database"
		if choice != nil {
			now := "Create " + o.Label + " on " + servers[0].Str("name")
			t.More = Button{Label: now, Title: now + " with the default settings", Kind: "icon", Logo: icon("zap"), Action: "POST /databases/" + o.Value, Body: choice, Then: environmentURL(p, e) + "/database/{uuid}"}
		}
		databases = append(databases, t)
	}
	categories := map[string]bool{}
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
		if chosen != "" && item.Category != chosen {
			continue
		}
		logo, image := cmp.Or(tile(item.Logo, ""), tile("svgs/default.webp", "")), ""
		if key == "zammad" || key == "livekit" {
			logo, image = "", asset(key+".svg")
		}
		name := headline(key)
		t := Tile{Button: Button{Logo: logo, Image: image, Label: name, Then: "?type=service&template=" + url.QueryEscape(key)}, Note: item.Slogan, Find: strings.Join(item.Tags, " ") + " " + item.Category}
		if !stamp.IsZero() {
			t.Button.Title = "Updated " + stamp.Local().Format("2006-01-02 15:04")
		}
		if website := templateSite(item.Documentation); website != "" {
			t.More = []any{Button{Label: "Website", Name: "Website of " + name, Title: "Website", Kind: "icon", Logo: icon("globe"), URL: website},
				Button{Label: "Documentation", Name: "Documentation of " + name, Title: "Documentation", Kind: "icon", Logo: icon("book-open"), URL: item.Documentation}}
		}
		services = append(services, t)
	}
	options := []Option{{Label: "All categories"}}
	for _, name := range slices.Sorted(maps.Keys(categories)) {
		options = append(options, Option{Value: name, Label: headline(name)})
	}
	if c.TemplatesURL != "" {
		if info, err := os.Stat(filepath.Join(c.DataDir, "service-templates.json")); err == nil {
			latest = info.ModTime()
		}
	}
	var note any
	if !latest.IsZero() {
		note = HTML(`<p class="muted">Templates updated ` + latest.Local().Format("Jan 2, 2006 15:04") + `</p>`)
	}
	page.Note = Text("What do you want to run in " + p.Str("name") + " / " + e.Str("name") + "?")
	page.Body = append(page.Body, Finder{"Search services", "Search " + strconv.Itoa(len(kinds)+len(services)) + " ways to start: a repository, PostgreSQL, WordPress…"})
	if chosen == "" {
		page.Body = append(page.Body, Section{Title: "Applications", Body: []any{apps}}, Section{Title: "Databases", Body: []any{databases}})
	}
	category := Query{Fields: []any{Field{Name: "category", Label: "Category", Type: "select", Options: options, Value: chosen}}}
	page.Body = append(page.Body, Section{Title: "One-click Services", Tools: category, Body: []any{services, note}})
	return page
}
