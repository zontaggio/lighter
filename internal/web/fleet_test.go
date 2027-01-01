package web

import (
	"encoding/json"
	"maps"
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/imagescan"
	"github.com/zontaggio/lighter/internal/store"
)

// ships is a team with one server that scans and one project, to which a test adds resources with scan results.
type ships struct {
	*site
	server, project, environment *store.Row
}

func startShips(t *testing.T) *ships {
	x := &ships{site: start(t)}
	db := x.app.DB
	x.server = db.Find("servers", 0)
	db.Update(x.server, body{"name": "scanning-server"})
	db.Update(app.SettingsOf(db, x.server), body{"is_image_scan_enabled": true})
	x.project, x.environment = x.addProject(0, "Shop")
	return x
}

func (x *ships) addProject(team int64, name string) (project, environment *store.Row) {
	project = x.app.DB.Create("projects", body{"name": name, "team_id": team})
	return project, x.app.DB.One("environments", "project_id = ?", project.ID())
}

func (x *ships) addServer(team int64, name string, scans bool) *store.Row {
	db := x.app.DB
	r := db.Create("servers", body{"name": name, "team_id": team, "ip": name + ".example.com", "user": "root", "private_key_id": x.server.Get("private_key_id")})
	db.Update(app.SettingsOf(db, r), body{"is_image_scan_enabled": scans})
	return r
}

// add makes an application with the image nginx:1.27 on the server.
func (x *ships) add(name string, environment, on *store.Row, more body) *store.Row {
	db := x.app.DB
	docker := db.One("standalone_dockers", "server_id = ?", on.ID())
	values := body{"name": name, "environment_id": environment.ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": docker.ID(), "ports_exposes": "80",
		"build_pack": "dockerimage", "docker_registry_image_name": "nginx", "docker_registry_image_tag": "1.27", "git_repository": "org/web", "git_branch": "main"}
	maps.Copy(values, more)
	r := db.Create("applications", values)
	x.scans(r, true)
	return r
}

// scans turns the scans of an application on or off.
func (x *ships) scans(r *store.Row, on bool) {
	x.app.DB.Exec("UPDATE application_settings SET is_image_scan_enabled = ? WHERE application_id = ?", on, r.ID())
}

func finding(more body) body {
	out := body{"id": "CVE-2024-0001", "aliases": []any{}, "severity": "high", "package": "openssl", "version": "3.0.1", "type": "apk", "artifactId": "a1",
		"fixedIn": "3.0.2", "fixState": "fixed", "kev": false, "epss": 0.2, "risk": 1.0, "summary": "A bug.", "layer": "app"}
	maps.Copy(out, more)
	return out
}

// scan stores a result that gives the resource this status. An update fixes the findings of the "update_" ones.
func (x *ships) scan(r *store.Row, status string, more body) *store.Row {
	findings := map[string][]any{
		"update_now":       {finding(body{"kev": true})},
		"update_available": {finding(body{"epss": nil})},
		"no_fix":           {finding(body{"kev": true, "fixedIn": nil, "fixState": "not-fixed"})},
	}[status]
	candidates := body{"status": "no_better", "checked_at": store.Now(), "entries": []any{}}
	ref, _ := more["image_ref"].(string)
	if ref == "" {
		ref = "nginx:1.27"
	}
	if strings.HasPrefix(status, "update_") {
		image, _, _ := strings.Cut(ref, ":")
		candidates["status"] = "ok"
		candidates["entries"] = []any{body{"kind": "line", "ref": image + ":1.28", "digest": "sha256:" + strings.Repeat("2", 64), "better": true, "fixed_ids": []any{"CVE-2024-0001"}}}
	}
	built := store.Now().AddDate(0, 0, -1)
	if status == "check_needed" {
		built = store.Now().AddDate(0, 0, -6)
	}
	values := body{"server_id": x.server.ID(), "image_id": "sha256:" + strings.Repeat("1", 64), "resource_type": app.Class(r.T.Name), "resource_id": r.ID(), "status": "completed", "image_ref": ref,
		"scanned_at": store.Now(), "grype_db_built_at": built, "candidates": candidates, "findings": findings, "summary": body{"truncated": false}}
	maps.Copy(values, more)
	return x.app.DB.Create("image_scans", values)
}

func (x *ships) run(name, status string, more body) *store.Row {
	r := x.add(name, x.environment, x.server, nil)
	if status != "" {
		x.scan(r, status, more)
	}
	return r
}

// member signs in somebody who may only see this project, or everything of the team when it is nil.
func (x *site) member(email string, only *store.Row) *browser {
	var access any
	if only != nil {
		access = `[{"scope":"project","uuid":"` + only.UUID() + `","levels":["read"]}]`
	}
	x.app.DB.Exec("INSERT INTO team_user(team_id,user_id,role,access) VALUES(0,?,'member',?)", x.user(email).ID(), access)
	b := x.login(email, rootPassword)
	b.must("POST", "/ui/team/switch", body{"team": 0})
	return b
}

// inOrder fails when the page does not have the texts one after the other.
func (b *browser) inOrder(path string, texts ...string) {
	b.Helper()
	status, page := b.open(path)
	for _, text := range texts {
		_, rest, ok := strings.Cut(page, text)
		if status != 200 || !ok {
			b.Errorf("GET %s = %d without %q after the texts before it in %q", path, status, text, texts)
			return
		}
		page = rest
	}
}

func (b *browser) lacks(path string, texts ...string) {
	b.Helper()
	status, page := b.open(path)
	for _, text := range texts {
		if status != 200 || strings.Contains(page, text) {
			b.Errorf("GET %s = %d with %q", path, status, text)
		}
	}
}

const fleetPage = "/vulnerabilities"

func TestFleetList(t *testing.T) {
	x := startShips(t)
	b := x.root()
	b.sees(fleetPage, "<title>Security", "No resources yet.")
	x.run("ok-10", "ok", nil)
	x.run("ok-9", "ok", nil)
	x.run("never-app", "", nil)
	b.lacks(fleetPage, "never-app</a>")
	check := x.run("check-app", "check_needed", nil)
	x.run("nofix-app", "no_fix", nil)
	x.run("available-app", "update_available", nil)
	now := x.run("now-app", "update_now", nil)
	m := x.member("reader@example.com", nil)
	m.inOrder(fleetPage+"?all=true", "now-app</a>", "Update now", "Update to 1.28.", "available-app</a>", "Security update", "nofix-app</a>", "No fix yet", "No fix released yet. Lighter checks daily.",
		"check-app</a>", "Check needed", "Check again: the vulnerability database is out of date.", "ok-9</a>", "No action needed", "ok-10</a>", "No action needed", "never-app</a>", "Not checked")

	// The action leads to the resource.
	for r, action := range map[*store.Row]string{now: "Update to 1.28.", check: "Check again: the vulnerability database is out of date."} {
		b.sees(fleetPage, `href="/project/`+x.project.UUID()+`/environment/`+x.environment.UUID()+`/application/`+r.UUID()+`/vulnerabilities">`+action+`</a>`)
	}

	// Resources that were not scanned are hidden until the user shows them or filters by that status.
	b.inOrder(fleetPage, "now-app</a>", "1 resource on 1 server was not scanned, so Lighter cannot tell.", "Show them")
	b.lacks(fleetPage, "never-app</a>")
	b.inOrder(fleetPage+"?all=true", "never-app</a>", "Hide them")
	b.sees(fleetPage+"?status=not_checked", "never-app</a>")
	b.lacks(fleetPage+"?status=not_checked", "now-app</a>", "Show them", "Hide them")

	// A server or an app that does not scan has no status, also when it has old results.
	off := x.addServer(0, "off-server", false)
	x.scan(x.add("off-app", x.environment, off, nil), "update_now", body{"server_id": off.ID()})
	b.inOrder(fleetPage+"?all=true&search=", "now-app</a>", "never-app</a>", "off-app</a>", "Not checked", "Image scanning is off for this server.", "2 resources on 2 servers were not scanned, so Lighter cannot tell.")
	x.scans(now, false)
	b.inOrder(fleetPage+"?all=true", "now-app</a>", "Not checked", "Image scanning is off for this app.", "3 resources on 2 servers")

	for want, n := range map[string][2]int{"1 resource on 1 server was": {1, 1}, "1 resource was": {1, 0}, "3 resources on 2 servers were": {3, 2}} {
		if got := notScanned(n[0], n[1]); got != want+" not scanned, so Lighter cannot tell." {
			t.Error(got)
		}
	}
}

func TestFleetFilters(t *testing.T) {
	x := startShips(t)
	x.run("first-app", "update_now", nil)
	x.run("second-app", "update_now", nil)
	x.run("nofix-app", "no_fix", nil)
	blog, environment := x.addProject(0, "Blog")
	far := x.addServer(0, "blog-server", true)
	x.scan(x.add("blog-app", environment, far, nil), "update_available", body{"server_id": far.ID()})
	b := x.root()
	b.lacks(fleetPage, "not scanned, so Lighter cannot tell.", "Reset filters")
	b.sees(fleetPage+"?status=update_now", "first-app</a>", "second-app</a>", "Update now (2)", "Security update (1)", "No fix yet (1)", "Not checked (0)", "Reset filters")
	all := []string{"first-app", "second-app", "blog-app", "nofix-app"}
	for query, want := range map[string]string{
		"status=update_now":                                              "first-app second-app",
		"status=no_fix,update_now":                                       "first-app second-app nofix-app",
		"status=update_now,not-a-status,%5B%5D":                          "first-app second-app",
		"status=foo":                                                     "first-app second-app blog-app nofix-app",
		"status=5&server=not-a-list&project=7,,x":                        "first-app second-app blog-app nofix-app",
		"status[]=x&status[][]=y":                                        "first-app second-app blog-app nofix-app",
		"project=" + blog.UUID():                                         "blog-app",
		"project=" + x.project.UUID():                                    "first-app second-app nofix-app",
		"server=" + far.UUID() + ",not-a-server":                         "blog-app",
		"server=" + x.server.UUID() + "&status=no_fix":                   "nofix-app",
		"server=" + far.UUID() + "&project=" + x.project.UUID():          "",
		"project=" + blog.UUID() + "&search=openssl":                     "blog-app",
		"status=no_fix&search=openssl&project=" + x.project.UUID() + ",": "nofix-app",
	} {
		_, page := b.open(fleetPage + "?" + query)
		got := []string{}
		for _, name := range all {
			if strings.Contains(page, name+"</a>") {
				got = append(got, name)
			}
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%s: %s", query, got)
		}
	}
	b.sees(fleetPage+"?server="+far.UUID()+"&project="+x.project.UUID(), "No matching resources. Try other filters, or reset them.")
	b.sees(fleetPage+"?server="+far.UUID(), "Update now (0)", "Security update (1)")

	// The page of one server has its resources only.
	b.sees("/server/"+far.UUID()+"/security/vulnerabilities", "blog-app</a>")
	b.lacks("/server/"+far.UUID()+"/security/vulnerabilities", "first-app", "scanning-server")
}

func TestFleetSearch(t *testing.T) {
	x := startShips(t)
	b := x.root()
	found := func(term string, want ...string) {
		t.Helper()
		_, page := b.open(fleetPage + "?search=" + term)
		for _, name := range []string{"log4j-app", "go-app", "node-app", "now-app", "ignored-app", "waiting-app", "fixed-app"} {
			if strings.Contains(page, name+"</a>") != strings.Contains(" "+strings.Join(want, " ")+" ", " "+name+" ") {
				t.Errorf("search %q: %s, want %s", term, name, want)
			}
		}
		if empty := strings.Contains(page, "No scanned image has this vulnerability or package. Check the ID, or search for the package name."); empty != (len(want) == 0) {
			t.Errorf("search %q: empty is %v", term, empty)
		}
	}
	of := func(findings ...any) body { return body{"findings": findings} }
	x.run("log4j-app", "update_now", of(finding(body{"id": "GHSA-jfh8-c2jp-5v3q", "aliases": []any{"CVE-2021-44228"}, "severity": "critical", "package": "log4j-core", "version": "2.14.1", "fixedIn": "2.15.0"})))
	x.run("go-app", "ok", of(finding(body{"package": "golang.org/x/net", "id": "CVE-2024-0002"})))
	x.run("node-app", "ok", of(finding(body{"package": "@babel/traverse", "id": "CVE-2024-0003"})))
	x.run("now-app", "update_now", nil)

	found("CVE-2021-44228", "log4j-app")
	found("ghsa-JFH8-c2jp-5v3q", "log4j-app")
	found("44228", "log4j-app")
	found("Golang.org/x/net", "go-app")
	found("%40babel/traverse", "node-app")
	found("%25")
	found("_")
	found("%22openssl%5C", "now-app")
	found("CVE-1999-0001")
	b.inOrder(fleetPage+"?search=CVE-2021-44228", "log4j-app</a>", "Critical", "2.14.1", "Fix available upstream → 2.15.0")
	b.inOrder(fleetPage+"?search=openssl", ">Match", ">State", "now-app</a>", "Update now", "High", "CVE-2024-0001", "openssl 3.0.1", "Fix available upstream")

	// The state of each match, what can be fixed first.
	is := body{"id": "CVE-2024-9999"}
	ignored := x.run("ignored-app", "ok", of(finding(is)))
	x.app.DB.Create("image_scan_ignores", body{"team_id": 0, "resource_type": app.Class("applications"), "resource_id": ignored.ID(), "vulnerability_id": "CVE-2024-9999", "reason": "Not reachable", "created_by": 0})
	x.run("waiting-app", "ok", of(finding(body{"id": "CVE-2024-9999", "fixedIn": nil, "fixState": "not-fixed"})))
	x.run("fixed-app", "ok", of(finding(is), finding(body{"id": "CVE-2024-9999", "package": "libssl", "severity": "critical"}), finding(body{"id": "CVE-2024-9999", "package": "libcrypto", "severity": "low"})))
	b.inOrder(fleetPage+"?search=cve-2024-9999", "fixed-app</a>", "Critical", "libssl 3.0.1 &#43;2 more", "Fix available upstream", "waiting-app</a>", "No fix yet", "ignored-app</a>", "Ignored")

	// A resource that was not scanned cannot have a match, and the page says so.
	off := x.addServer(0, "off-server", false)
	x.scan(x.add("off-app", x.environment, off, nil), "update_now", body{"server_id": off.ID()})
	x.run("never-app", "", nil)
	b.sees(fleetPage+"?search=openssl", "now-app</a>", "2 resources on 2 servers were not scanned, so Lighter cannot tell.")
	b.lacks(fleetPage+"?search=openssl", "off-app", "never-app", "Show them")
}

func TestFleetAccess(t *testing.T) {
	x := startShips(t)
	db := x.app.DB
	shared := body{"findings": []any{finding(body{"package": "shared-lib", "kev": true})}}
	x.run("visible-app", "update_now", shared)
	hidden, environment := x.addProject(0, "Secret project")
	far := x.addServer(0, "hidden-server", true)
	x.scan(x.add("hidden-app", environment, far, nil), "update_now", body{"server_id": far.ID(), "findings": shared["findings"]})
	x.add("unscanned-app", environment, far, nil)

	root, m := x.root(), x.member("limited@example.com", x.project)
	root.sees(fleetPage, "visible-app</a>", "hidden-app</a>", "hidden-server", "Secret project", "1 resource on 1 server was not scanned")
	root.sees("/", "2 resources need a security update now.")
	m.sees("/", "1 resource needs a security update now.")
	for _, query := range []string{"", "?all=true", "?search=shared-lib", "?project=" + hidden.UUID(), "?server=" + far.UUID()} {
		m.sees(fleetPage+query, "visible-app</a>", "scanning-server")
		m.lacks(fleetPage+query, "hidden-app", "hidden-server", "unscanned-app", "Secret project", "not scanned, so Lighter cannot tell.")
	}
	if _, text := m.open(fleetPage + "/export/csv?all=true"); !strings.Contains(text, "visible-app") || strings.Contains(text, "hidden-app") {
		t.Error(text)
	}

	// Somebody in two teams sees the resources of the team that is open.
	other := x.user("both@example.com")
	team := db.Value("SELECT team_id FROM team_user WHERE user_id = ?", other.ID()).(int64)
	_, foreign := x.addProject(team, "Foreign")
	theirs := x.addServer(team, "other-server", true)
	x.scan(x.add("foreign-app", foreign, theirs, nil), "update_now", body{"server_id": theirs.ID(), "findings": []any{finding(body{"id": "CVE-2021-44228", "kev": true})}})
	db.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", other.ID())
	b := x.login("both@example.com", rootPassword)
	b.must("POST", "/ui/team/switch", body{"team": 0})
	for _, path := range []string{fleetPage, fleetPage + "?search=CVE-2021-44228", fleetPage + "/export/markdown", fleetPage + "/export/json?search=CVE-2021-44228"} {
		b.lacks(path, "foreign-app", "other-server")
	}
	b.sees(fleetPage, "visible-app</a>")
	b.sees(fleetPage+"/export/markdown", "visible-app")
	b.must("POST", "/ui/team/switch", body{"team": team})
	b.sees(fleetPage+"?search=CVE-2021-44228", "foreign-app</a>")
	b.lacks(fleetPage, "visible-app")
}

func TestFleetNotices(t *testing.T) {
	x := startShips(t)
	b, m := x.root(), x.member("reader@example.com", nil)

	// Servers that do not scan, for admins only, until their number changes.
	b.lacks(fleetPage, "scan images.")
	x.addServer(0, "off-1", false)
	b.sees(fleetPage, "1 server does not scan images.", "Go to servers")
	m.lacks(fleetPage, "does not scan images.")
	b.must("POST", "/ui/reminders/scanning", nil)
	b.lacks(fleetPage, "does not scan images.")
	x.addServer(0, "off-2", false)
	b.sees(fleetPage, "2 servers do not scan images.")

	// The dashboard tells only about updates that are needed now.
	x.run("available-app", "update_available", nil)
	x.run("nofix-app", "no_fix", nil)
	stale := x.run("stale-app", "", nil)
	x.scan(stale, "update_now", body{"scanned_at": store.Now().AddDate(0, 0, -3)})
	b.lacks("/", "a security update now.")
	x.run("now-app", "update_now", nil)
	b.sees("/", "1 resource needs a security update now.", "Review", `href="/vulnerabilities?status=update_now"`)
	b.must("POST", "/ui/reminders/security", nil)
	b.lacks("/", "a security update now.")
	m.sees("/", "1 resource needs a security update now.")
	built := x.run("built-app", "", nil)
	builder := x.addServer(0, "builder", false)
	x.scan(built, "update_now", body{"server_id": builder.ID()})
	b.sees("/", "2 resources need a security update now.")
	x.app.DB.Update(app.SettingsOf(x.app.DB, x.server), body{"is_image_scan_enabled": false})
	b.lacks("/", "a security update now.")
	x.app.DB.Update(app.SettingsOf(x.app.DB, x.server), body{"is_image_scan_enabled": true})
	b.sees("/", "2 resources need a security update now.")

	for q, want := range map[string]string{"security": "Security /vulnerabilities", "vulnerab": "Security /vulnerabilities", "cve-2024-0001": "Find CVE-2024-0001 in your images /vulnerabilities?search=CVE-2024-0001"} {
		items, _ := b.must("GET", "/ui/search?q="+q, nil)["items"].([]any)
		found := false
		for _, item := range items {
			found = found || item.(body)["name"].(string)+" "+item.(body)["url"].(string) == want
		}
		if !found {
			t.Error(q, items)
		}
	}
}

// Lists mark only what needs an update now or waits for a fix.
func TestSecurityMarkers(t *testing.T) {
	x := startShips(t)
	db, b := x.app.DB, x.root()
	rows := map[string]*store.Row{}
	for _, status := range []string{"update_now", "update_available", "no_fix", "check_needed", "ok", ""} {
		rows[status] = x.run("app-"+status, status, nil)
	}
	marker := func(r *store.Row) string {
		raw, _ := json.Marshal(imagescan.Marker(db, 0, r))
		return string(raw)
	}
	for status, r := range rows {
		want := map[string]string{
			"update_now": `{"label":"Security: update now. Update to 1.28.","status":"update_now","text":"Update now","tooltip":"Update to 1.28."}`,
			"no_fix":     `{"label":"Security: no fix yet","status":"no_fix","text":"No fix yet","tooltip":null}`}[status]
		if want == "" {
			want = "null"
		}
		if got := marker(r); got != want {
			t.Error(status, got)
		}
	}
	list := "/project/" + x.project.UUID() + "/environment/" + x.environment.UUID()
	tab := "/server/" + x.server.UUID() + "/resources"
	for _, path := range []string{list, tab} {
		b.sees(path, "Update now", `title="Update to 1.28."`, "No fix yet", "app-update_available")
		b.lacks(path, "Security update", "Check needed", "No action needed", "Not checked")
	}
	node := func(name string) string {
		t.Helper()
		_, text := b.open("/canvas/api/projects/" + x.project.UUID() + "/environments/" + x.environment.UUID() + "/canvas")
		var out struct{ Nodes []body }
		if err := json.Unmarshal([]byte(text), &out); err != nil {
			t.Fatal(err, text)
		}
		for _, n := range out.Nodes {
			if n["name"] == name {
				raw, _ := json.Marshal(n["security"])
				return string(raw)
			}
		}
		t.Fatal("no card of " + name)
		return ""
	}
	if got := node("app-no_fix"); got != marker(rows["no_fix"]) || node("app-ok") != "null" {
		t.Error(got)
	}

	x.scans(rows["update_now"], false)
	b.lacks(list, "Update now")
	db.Update(app.SettingsOf(db, x.server), body{"is_image_scan_enabled": false})
	b.lacks(tab, "Update now", "No fix yet")
	if got := node("app-no_fix"); got != "null" {
		t.Error(got)
	}
}

func TestFleetImages(t *testing.T) {
	x := startShips(t)
	db, b := x.app.DB, x.root()
	docker := db.One("standalone_dockers", "server_id = 0")
	n8n := db.Create("services", body{"name": "n8n-service", "server_id": 0, "environment_id": x.environment.ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": docker.ID(), "docker_compose_raw": "services: {}\n"})
	for name, status := range map[string]string{"n8n": "update_now", "runners": "update_now", "postgres": "ok"} {
		ref := "example/" + name + ":1.27"
		x.scan(db.Create("service_applications", body{"name": name, "service_id": n8n.ID(), "image": ref}), status, body{"image_ref": ref})
	}
	x.run("single-app", "update_now", nil)
	b.inOrder(fleetPage, "n8n-service</a>", "Update now", "2 of 3 images", "single-app</a>")
	b.lacks(fleetPage, "1 of 1 images")

	compose := x.add("compose-app", x.environment, x.server, body{"build_pack": "dockercompose", "docker_registry_image_name": nil, "docker_compose_raw": "services:\n  web:\n    image: nginx:1.27\n  cache:\n    image: redis:7\n"})
	x.scan(compose, "update_now", nil)
	if got := imagescan.Load(db, 0, compose); got.Updates != 1 || got.Total != 2 || got.Security["check_reason"] != "images_unchecked" {
		t.Error(got.Updates, got.Total, got.Security)
	}
}

func TestFleetExport(t *testing.T) {
	x := startShips(t)
	x.run("now-app", "update_now", nil)
	x.run("ok-app", "ok", nil)
	b := x.root()
	export := func(query string) string {
		t.Helper()
		status, text := b.open(fleetPage + "/export/" + query)
		if status != 200 {
			t.Fatal(status, query)
		}
		return text
	}
	for query, want := range map[string][]string{
		"markdown":                   {"Security of Root Team (2 resources)", "| Resource | Project / Environment | Server | Status | Action |", "now-app", "Update now", "ok-app"},
		"markdown?status=update_now": {"(1 resource)", "now-app"},
		"markdown?search=openssl":    {"Resources with openssl (1 resource)", "| Match | State |", "CVE-2024-0001 (High) openssl 3.0.1 | Fix available upstream → 3.0.2 |"},
		"csv?search=openssl":         {"match_id", "other_matches", "CVE-2024-0001", "now-app"},
		"json?search=openssl":        {`"search": "openssl"`, `"match_id": "CVE-2024-0001"`, `"fixed_in": "3.0.2"`},
	} {
		text := export(query)
		for _, part := range want {
			if !strings.Contains(text, part) {
				t.Errorf("%s lacks %q: %s", query, part, text)
			}
		}
		if query != "markdown" && strings.Contains(text, "ok-app") {
			t.Error(query, text)
		}
	}
	if status, _ := b.open(fleetPage + "/export/ids"); status != 404 {
		t.Error("a list of resources has no IDs", status)
	}
}

// The page of the team loads again for the results of scans, not for their steps.
func TestLiveReload(t *testing.T) { runScript(t, "live") }
