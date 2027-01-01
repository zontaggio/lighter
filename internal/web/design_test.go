package web

import (
	"math"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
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
	b.sees("/", "Everything is running", "2 running · 1 of 1 server reachable", `class="sun"`)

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

// People can read every theme, by day and by night: WCAG asks for 4.5 between words and what is behind them.
func TestThemes(t *testing.T) {
	data, err := files.ReadFile("assets/app.css")
	if err != nil {
		t.Fatal(err)
	}
	css := string(data)
	pair := regexp.MustCompile(`--([a-z-]+): (?:light-dark\((#\w+), (#\w+)\)|(#\w+))`)
	colors := func(text string) [2]map[string]string {
		out := [2]map[string]string{{}, {}}
		for _, m := range pair.FindAllStringSubmatch(text, -1) {
			out[0][m[1]], out[1][m[1]] = m[2]+m[4], m[3]+m[4]
		}
		return out
	}
	states := colors(css[strings.Index(css, ":root {"):strings.Index(css, "[data-theme=light]")])
	muted := regexp.MustCompile(`--muted: color-mix\(in srgb, var\(--text\) (\d+)%, var\(--bg\)\)`).FindStringSubmatch(css)
	if muted == nil || len(states[0]) != 3 {
		t.Fatal("the shared colors changed their form", muted, states)
	}
	share, _ := strconv.ParseFloat(muted[1], 64)
	channels := func(color string) (out [3]float64) {
		hex := strings.TrimPrefix(color, "#")
		if len(hex) == 3 {
			hex = string([]byte{hex[0], hex[0], hex[1], hex[1], hex[2], hex[2]})
		}
		for i := range out {
			v, err := strconv.ParseUint(hex[2*i:2*i+2], 16, 8)
			if err != nil {
				t.Fatal(color, err)
			}
			out[i] = float64(v) / 255
		}
		return out
	}
	light := func(c [3]float64) float64 {
		for i, v := range c {
			if c[i] = v / 12.92; v > 0.04045 {
				c[i] = math.Pow((v+0.055)/1.055, 2.4)
			}
		}
		return 0.2126*c[0] + 0.7152*c[1] + 0.0722*c[2]
	}
	contrast := func(a, b [3]float64) float64 {
		x, y := light(a)+0.05, light(b)+0.05
		return max(x, y) / min(x, y)
	}
	looks := preferences[0].Options
	if len(looks) != strings.Count(css, "\n[data-look=") {
		t.Error("the list and the style sheet have different themes")
	}
	for _, look := range looks {
		start := strings.Index(css, "[data-look="+look.Value+"] {")
		if start < 0 {
			t.Error("no colors for", look.Value)
			continue
		}
		rule := css[start : start+strings.Index(css[start:], "}")]
		for i, c := range colors(rule) {
			mode := []string{"light", "dark"}[i]
			for _, name := range strings.Fields("bg side text main main-text link accent console-bg console-fg") {
				if c[name] == "" {
					t.Fatalf("%s %s has no --%s", look.Value, mode, name)
				}
			}
			bg, text := channels(c["bg"]), channels(c["text"])
			quiet := [3]float64{}
			for j := range quiet {
				quiet[j] = text[j]*share/100 + bg[j]*(1-share/100)
			}
			check := func(what string, a, b [3]float64, least float64) {
				if got := contrast(a, b); got < least {
					t.Errorf("%s %s: %s has a contrast of %.2f, not %.1f", look.Value, mode, what, got, least)
				}
			}
			check("text", text, bg, 7)
			check("text of the menu", text, channels(c["side"]), 7)
			check("quiet text", quiet, bg, 4.5)
			check("a link", channels(c["link"]), bg, 4.5)
			check("the main button", channels(c["main-text"]), channels(c["main"]), 4.5)
			check("the console", channels(c["console-fg"]), channels(c["console-bg"]), 7)
			check("the accent", channels(c["accent"]), bg, 2.4) // only beside words that say the same
			for name, color := range states[i] {
				check(name, channels(color), bg, 4.5)
			}
		}
	}
}

func TestLooks(t *testing.T) {
	x := start(t)
	b := x.root()
	const path = "/profile/appearance"
	b.sees("/", `data-look="harbor"`)
	b.sees(path, `value="lighthouse"`, "Bougainvillea", `value="harbor" checked`)
	b.refused(422, "invalid", "PATCH", "/ui"+path, body{"look": "neon"})
	b.must("PATCH", "/ui"+path, body{"look": "mangrove"})
	b.must("PATCH", "/ui"+path, body{"theme": "dark"})
	b.sees("/", `data-look="mangrove"`, `data-theme="dark"`)
	b.must("PATCH", "/ui"+path, body{"preset": presets[1].Value})
	if _, html := b.open(path); strings.Contains(html, `value="mangrove" checked`) {
		t.Error("a theme seems chosen beside a person's own colors")
	}
	b.must("PATCH", "/ui"+path, body{"look": "sand"})
	if _, html := b.open("/"); !strings.Contains(html, `data-look="sand"`) || strings.Contains(html, "--bg:#") {
		t.Error("choosing a theme must end the own colors")
	}
	address, _ := url.Parse(b.url)
	b.http.Jar.SetCookies(address, []*http.Cookie{{Name: "look", Value: `x" onload="alert(1)`}})
	b.sees("/", `data-look="harbor"`)
}

// The menu is short: a group shows its pages when one of them is open, or when the person left it open.
func TestMainMenu(t *testing.T) {
	x := start(t)
	b := x.root()
	group := func(path, name string) bool {
		_, html := b.open(path)
		if !strings.Contains(html, `data-menu="`+name+`"`) {
			t.Fatalf("%s has no group %s", path, name)
		}
		return strings.Contains(html, `data-menu="`+name+`" open`)
	}
	if group("/", "connections") || group("/", "operations") || !group("/sources", "connections") || group("/sources", "operations") {
		t.Error("only the group of the open page is open")
	}
	address, _ := url.Parse(b.url)
	b.http.Jar.SetCookies(address, []*http.Cookie{{Name: "menu", Value: "operations.administration"}})
	if group("/", "connections") || !group("/", "operations") || !group("/", "administration") {
		t.Error("a group that was left open is closed")
	}
	member := x.member("sailor@example.test", x.app.DB.Create("projects", body{"name": "sea", "team_id": 0}))
	if _, html := member.open("/"); strings.Contains(html, `href="/sources"`) || strings.Contains(html, `href="/settings"`) {
		t.Error("a member sees pages without access")
	}
}

func TestQuietTables(t *testing.T) {
	rows := []Row{{Cells: []any{"KEY", []any{Link{Label: "Edit", URL: "?edit=1"}, Button{Label: "Delete", Kind: "danger", Action: "DELETE /thing"}, Button{Label: "Restart", Action: "POST /thing"}}}}}
	html, err := render(Table{Head: []string{"Key", ""}, Rows: rows, Search: "Search keys"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`<a class="button icon" href="?edit=1" title="Edit">`, `class="icon danger" title="Delete"`, "<span>Delete</span>", "Restart</button>", "Search keys"} {
		if !strings.Contains(string(html), want) {
			t.Error("no", want, "in", html)
		}
	}
	if rows[0].Cells[1].([]any)[1].(Button).Kind != "danger" {
		t.Error("showing a table changed it")
	}
	if html, _ := render(Table{Search: "Search keys", Empty: "No keys."}); strings.Contains(string(html), "Search keys") {
		t.Error("nothing to search")
	}
	// Scripts look for users here also when the owner is the only one: the upstream suite does.
	b := start(t).root()
	b.sees("/team/admin", "No users found", `aria-label="Search users"`)
}
