package web

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Every icon that Go, a template, or the script asks for must be in the sprite: a missing one draws nothing.
func TestIcons(t *testing.T) {
	data, err := files.ReadFile("assets/icons.svg")
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, m := range regexp.MustCompile(`<symbol id="([^"]+)"`).FindAllStringSubmatch(string(data), -1) {
		have[m[1]] = true
	}
	want := map[string]string{}
	for label, name := range iconNames {
		want[name] = "icons.txt: " + label
	}
	for _, name := range stateIcons {
		want[name] = "stateIcons"
	}
	for _, v := range storageKinds {
		want[v[0]] = "storageKinds"
	}
	call := regexp.MustCompile("(?:icon\\(|icon |Icon: *)[\"'`]([a-z0-9-]+)[\"'`]")
	for _, dir := range []string{".", "templates", "assets"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if name := e.Name(); !strings.HasSuffix(name, "_test.go") && (strings.HasSuffix(name, ".go") || strings.HasSuffix(name, ".html") || name == "app.js") {
				source, err := os.ReadFile(dir + "/" + name)
				if err != nil {
					t.Fatal(err)
				}
				for _, m := range call.FindAllStringSubmatch(string(source), -1) {
					want[m[1]] = name
				}
			}
		}
	}
	if len(have) < 100 || len(want) < 60 {
		t.Fatal("icons not found", len(have), len(want))
	}
	for name, where := range want {
		if !have[name] {
			t.Errorf("no icon %q for %s", name, where)
		}
	}
	for label, name := range map[string]string{"Delete storage": "#trash-2", "Servers": "#server", "Unknown words": ""} {
		if got := string(iconOf(label)); (name == "") != (got == "") || !strings.Contains(got, name) {
			t.Error(label, got)
		}
	}
}

func TestBadges(t *testing.T) {
	for _, v := range []struct {
		badge              Badge
		shown, icon, title string
	}{
		{Badge{"Running (healthy)", "ok"}, "Running", "#circle-check", "Running (healthy)"},
		{Badge{"Running (unknown)", "warn"}, "Running", "#triangle-alert", "it has no health check"},
		{Badge{"Running (unhealthy)", "bad"}, "Unhealthy", "#circle-x", "Running (unhealthy)"},
		{Badge{"Stopped", ""}, "Stopped", "#circle-stop", ""},
	} {
		html, err := render(v.badge)
		if err != nil || !strings.HasSuffix(string(html), "</svg>"+v.shown+"</span>") || !strings.Contains(string(html), v.icon) || !strings.Contains(string(html), v.title) || (v.title == "") == strings.Contains(string(html), "title=") {
			t.Error(err, html)
		}
	}
}

// The dashboard says what is wrong, and where to look.
func TestOverview(t *testing.T) {
	x := start(t)
	db, b := x.app.DB, x.root()
	b.sees("/", "Connect a server", "Create a project", "Deploy something")
	pages := x.resources()
	db.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1")
	db.Exec("UPDATE services SET deleted_at='2025-01-01 00:00:00'")
	b.sees("/", "Everything is running", "2 running · 1 of 1 server reachable")

	web := db.One("applications", "name='web'")
	db.Create("application_deployment_queues", body{"application_id": web.ID(), "deployment_uuid": "broken-deployment", "status": "failed", "server_id": 0})
	db.Exec("UPDATE standalone_postgresqls SET status='running:unhealthy'")
	b.sees("/", "2 things need your attention", "Last deployment failed", pages["application"]+"/deployment/broken-deployment", "See why", "Unhealthy", pages["database"]+"/logs")

	db.Create("application_deployment_queues", body{"application_id": web.ID(), "deployment_uuid": "good-deployment", "status": "finished", "server_id": 0})
	db.Exec("UPDATE standalone_postgresqls SET status='exited'")
	if _, html := b.open("/"); !strings.Contains(html, "Everything you started is running") || strings.Contains(html, "Last deployment failed") {
		t.Error("a solved problem stays")
	}
	db.Exec("UPDATE server_settings SET is_reachable=0")
	b.sees("/", "need", "0 of 1 server reachable")

	db.Update(web, body{"fqdn": "https://app.example.org"})
	if _, html := b.open("/"); strings.Contains(html, "favicon.ico\"") || !strings.Contains(html, `class="mark`) {
		t.Error("the dashboard must not ask every site for its icon")
	}

	stranger := x.login(x.user("stranger@example.test").Str("email"), rootPassword)
	if _, html := stranger.open("/"); strings.Contains(html, pages["application"]) || strings.Contains(html, "broken-deployment") {
		t.Error("another team sees the overview")
	}
}

func TestMarks(t *testing.T) {
	x := start(t)
	list := make([]running, 7)
	for i := range list {
		list[i] = running{x.app.DB.New("standalone_redis", body{"name": "cache"}), Badge{"Running", "ok"}}
	}
	if got := marks(list); len(got) != 7 || got[6].Kind != "ok" {
		t.Error("one more fits", got)
	}
	if got := marks(append(list, list[0], list[0])); len(got) != 7 || got[6].Logo != "+3" || got[5].Title != "cache: Running" {
		t.Error(got)
	}
}

func TestCatalog(t *testing.T) {
	x := start(t)
	db, b := x.app.DB, x.root()
	p := db.Create("projects", body{"name": "sea", "team_id": 0})
	path := environmentURL(p, db.One("environments", "project_id=?", p.ID())) + "/new"
	b.sees(path, "data-find-tiles", "Public Repository", "Configure PostgreSQL", "One-click Services", "Documentation of ", "Website of ", "?type=service&amp;template=")
	_, all := b.open(path)
	_, few := b.open(path + "?category=monitoring")
	if n, m := strings.Count(all, "<li data-find="), strings.Count(few, "<li data-find="); m == 0 || m*2 > n || strings.Contains(few, "Configure PostgreSQL") {
		t.Error("category", n, m)
	}
	if strings.Contains(all, `<span class="tile"></span>`) {
		t.Error("a choice without a picture")
	}
	if logo := resourceLogo(db.New("services", body{"name": "custom"})); !strings.Contains(string(logo), "#layers") {
		t.Error("a service without a logo needs an icon")
	}
}

func TestGroupedMenu(t *testing.T) {
	var side []Link
	for _, label := range []string{"Danger zone", "New kind", "Webhooks", "Healthcheck", "General", "Tags", "Domains"} {
		side = append(side, Link{Label: label, URL: "/" + label})
	}
	if got := grouped(side); len(got) != len(side) {
		t.Error("a short menu needs no headings")
	}
	side = append(side, Link{Label: "Advanced", URL: "/Advanced"})
	var got []string
	for _, l := range grouped(side) {
		if l.URL == "" {
			l.Label = "[" + l.Label + "]"
		}
		got = append(got, l.Label)
	}
	if want := "General Domains [Reliability] Healthcheck [Automation] Webhooks [More] New kind Advanced Tags Danger zone"; strings.Join(got, " ") != want {
		t.Error(got)
	}
}
