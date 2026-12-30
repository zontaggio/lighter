package web

import (
	"fmt"
	"strings"
	"testing"

	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/remote"
)

func TestCanvasPages(t *testing.T) {
	x := start(t)
	b := x.root()
	pages := x.resources()
	env, _, _ := strings.Cut(pages["application"], "/application/")
	project, _, _ := strings.Cut(env, "/environment/")
	b.sees("/canvas", "New project", "New environment", "/canvas"+env)
	b.sees("/canvas"+env, "One-click Services", "Configure Docker Image", "data-canvas")
	b.sees("/canvas"+env+"?type=dockerimage", "/api/v1/applications/dockerimage", "data-canvas")
	for _, prefix := range []string{project, pages["server"], "/environments" + env} {
		b.sees("/shared-variables"+prefix+"/canvas", "data-canvas", "shared variables")
	}
	for _, path := range []string{env, project, pages["server"], "/projects", "/dashboard", "/servers", "/canvas/tags", "/shared-variables/team"} {
		if path != "/canvas/tags" {
			path += "/canvas"
		}
		b.sees(path, "data-canvas=\"/canvas/api/", "data-team=\"0\"")
	}
}

func TestDeploymentIndicator(t *testing.T) {
	x := start(t)
	b := x.root()
	path := x.resources()["application"]
	d := x.app.DB
	r := d.One("applications", "name='web'")
	q := d.Create("application_deployment_queues", body{"application_id": r.ID(), "application_name": "web", "deployment_uuid": "build-example"})
	b.sees("/", "Deployments (1)", "Running or queued right now", path+"/deployment/build-example")
	b.sees("/projects", "Deployments (1)", path+"/deployment/build-example")
	_, page := b.open(path)
	if strings.Contains(page, "Deployments (1)") {
		t.Fatal("duplicate deployment indicator")
	}
	second := d.Create("applications", body{"name": "worker", "git_repository": "org/worker", "git_branch": "main", "environment_id": r.Int("environment_id"), "destination_type": r.Str("destination_type"), "destination_id": r.Int("destination_id"), "build_pack": "dockerimage", "ports_exposes": "80"})
	q2 := d.Create("application_deployment_queues", body{"application_id": second.ID(), "application_name": "worker", "deployment_uuid": "worker-example"})
	b.sees(path, "Deployments (2)", "worker-example")
	d.Update(q2, body{"status": "finished"})
	other := x.login(x.user("other@example.com").Str("email"), rootPassword)
	_, page = other.open("/projects")
	if strings.Contains(page, "build-example") {
		t.Fatal("wrong team")
	}
	b.sees("/", "build-example", " / production")
	if _, page = other.open("/"); strings.Contains(page, "build-example") {
		t.Fatal("the dashboard shows a deployment of another team")
	}
	force := "/ui/applications/" + r.UUID() + "/deployment/build-example/start"
	b.sees(path+"/deployment/build-example", "Force start", "Cancel")
	other.refused(404, "", "POST", force, nil)
	x.app.Remote = &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Code: 1} }}
	b.must("POST", force, nil)
	b.refused(409, "no longer queued", "POST", force, nil)
	x.app.Jobs.Drain()
	d.Update(q, body{"status": "finished"})
	b.sees("/", "Recent deployments", "Success", "build-example")
	if _, page = b.open(path + "/deployment/build-example"); strings.Contains(page, "Force start") {
		t.Fatal("a finished deployment can start")
	}
	for i := 1; i <= 6; i++ {
		for _, status := range []string{"in_progress", "failed"} {
			name := fmt.Sprintf("%s-app-%d", status, i)
			d.Create("application_deployment_queues", body{"application_id": r.ID(), "application_name": name, "deployment_uuid": name, "status": status})
		}
	}
	b.sees("/", "Running or queued right now", "Recent deployments", "Failed", "In progress")
	_, page = b.open("/")
	_, recent, _ := strings.Cut(page, "Recent deployments")
	if strings.Contains(recent, "failed-app-1") || !strings.Contains(recent, "failed-app-6") || strings.Contains(recent, "in_progress-app-2") {
		t.Error("recent deployment scope")
	}
	d.Exec("UPDATE applications SET deleted_at=CURRENT_TIMESTAMP WHERE id=?", r.ID())
	b.sees("/", "failed-app-6")
	d.Exec("UPDATE application_deployment_queues SET application_id=99999 WHERE deployment_uuid='failed-app-6'")
	if _, page = b.open("/"); strings.Contains(page, "failed-app-6") {
		t.Error("orphaned deployment")
	}
	_, page = other.open("/")
	if strings.Contains(page, "failed-app-6") || strings.Contains(page, "in_progress-app-1") {
		t.Error("foreign deployment")
	}
	_, page = b.open("/projects")
	if strings.Contains(page, "build-example") {
		t.Fatal("finished deployment")
	}
}

func TestDashboardAccess(t *testing.T) {
	x := start(t)
	db := x.app.DB
	owner := x.user("owner@example.test")
	user := x.user("member@example.test")
	admin, member := x.login(owner.Str("email"), rootPassword), x.login(user.Str("email"), rootPassword)
	team := db.One("team_user", "user_id=?", owner.ID()).Int("team_id")
	db.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(?,?,'member')", team, user.ID())
	member.must("POST", "/ui/team/switch", body{"team": team})
	db.Create("projects", body{"name": "Test Project", "team_id": team})
	admin.sees("/", "Add resource to Test Project", "Add private key")
	member.sees("/", "Test Project", "A private key is required")
	check := func(b *browser, hidden ...string) {
		t.Helper()
		code, page := b.open("/")
		if code != 200 {
			t.Fatal(code)
		}
		for _, label := range hidden {
			if strings.Contains(page, label) {
				t.Error("unexpected", label)
			}
		}
	}
	check(member, "Add resource to Test Project", "New Project", "Add private key")
	key := db.Create("private_keys", body{"name": "key", "team_id": team, "private_key": db.Find("private_keys", 0).Str("private_key")})
	admin.sees("/", "No servers yet", "Add server")
	member.sees("/", "No servers yet")
	check(member, "Add server")
	db.Create("servers", body{"team_id": team, "name": "Production Host", "private_key_id": key.ID(), "ip": "192.0.2.23", "port": 22, "user": "root"})
	member.sees("/", "Production Host")
	check(member, "Add server", "No servers yet", "A private key is required")
}

func TestCanvasPreference(t *testing.T) {
	x := start(t)
	root := x.root()
	pages := x.resources()
	server := pages["server"]
	env, _, _ := strings.Cut(pages["application"], "/application/")
	root.sees("/servers?view=table", "<th scope=\"col\">Description")
	root.sees("/servers", "<th scope=\"col\">Description")
	root.sees("/servers?view=grid", "Grid")
	if _, page := root.open("/servers"); strings.Contains(page, "<th scope=\"col\">Description") {
		t.Fatal("table after grid")
	}
	for _, pair := range [][2]string{{env, env + "/canvas"}, {server + "/resources", server + "/canvas"}, {"/projects", "/projects/canvas"}, {"/servers", "/servers/canvas"}, {"/", "/dashboard/canvas"}, {"/tags", "/canvas/tags"}, {"/shared-variables/team", "/shared-variables/team/canvas"}} {
		root.sees(pair[1], "List view", pair[0]+"?view=list")
		root.redirects(pair[0], pair[1])
		root.sees(pair[0]+"?view=list", "Canvas")
		root.sees(pair[0], "Canvas")
	}
}

func TestDeploymentHistory(t *testing.T) {
	x := start(t)
	b := x.root()
	pages := x.resources()
	base := pages["application"]
	list := base + "/deployment"
	db := x.app.DB
	app := db.One("applications", "name='web'")
	db.Create("application_previews", body{"application_id": app.ID(), "pull_request_id": 42, "pull_request_html_url": "https://example.test/pull/42"})
	db.Update(app, body{"build_pack": "dockerfile", "git_repository": "https://github.com/example/repo.git"})
	for i, name := range []string{"alpha", "beta", "gamma"} {
		row := body{"commit": "abc12345", "deployment_uuid": "record-" + name, "application_id": app.ID(), "server_id": 0, "server_name": name, "status": "failed", "created_at": "2026-01-01 00:00:00", "logs": `[{"output":"history-canary"}]`}
		if i == 2 {
			row["scan_gate_result"] = body{"blocked": true}
		}
		db.Create(deploymentTable, row)
	}
	for _, tc := range []struct{ query, want, absent string }{
		{"take=1", "record-gamma", "record-beta"}, {"take=1&page=2", "record-beta", "record-gamma"}, {"take=1&sort=oldest", "record-alpha", "record-gamma"},
		{"take=1&sort=oldest&page=2", "record-beta", "record-alpha"}, {"take=1&sort=oldest&page=3", "record-gamma", "record-beta"},
		{"take=1&page=3", "record-alpha", "record-beta"}, {"server_name=beta", "record-beta", "record-alpha"}, {"pull_request_id=43", "No deployments found", "record-gamma"},
	} {
		code, html := b.open(list + "?" + tc.query)
		if code != 200 || !strings.Contains(html, tc.want) || strings.Contains(html, tc.absent) || strings.Contains(html, "history-canary") {
			t.Error(tc, code)
		}
	}
	b.sees(list+"?pull_request_id=43", `value="42"`, `value="43"`)
	b.sees(list, "Blocked", "Failed", "https://github.com/example/repo/commit/abc12345")
	b.sees("/", "Blocked")
	b.sees(list+"/record-gamma", `data-logstop aria-pressed="false"`)
	db.Exec("UPDATE application_deployment_queues SET status='in_progress' WHERE deployment_uuid='record-beta'")
	b.sees(list+"/record-beta", `data-logstop aria-pressed="true"`)
	db.Exec("UPDATE application_deployment_queues SET application_id=99999 WHERE deployment_uuid='record-alpha'")
	if code, _ := b.open(list + "/record-alpha"); code != 302 {
		t.Error("other application", code)
	}
	for _, path := range []string{list, list + "/record-gamma", pages["database"] + "/backups", pages["database"] + "/backup/unknown"} {
		missing := strings.Replace(path, "/environment/"+db.Find("environments", app.Get("environment_id")).UUID(), "/environment/missing", 1)
		if code, _ := b.open(missing); code != 404 {
			t.Error(path, code)
		}
	}
}

func TestDashboardLists(t *testing.T) {
	x := start(t)
	b := x.root()
	db := x.app.DB
	for i := 1; i <= 8; i++ {
		db.Create("projects", body{"team_id": 0, "name": fmt.Sprintf("sort-project-%02d", i)})
	}
	if _, html := b.open("/"); strings.Contains(html, "All projects") {
		t.Fatal("unnecessary link")
	}
	db.Create("projects", body{"team_id": 0, "name": "sort-project-09"})
	for i, name := range []string{"alpha-host", "bravo-host", "charlie-host"} {
		h := db.Create("servers", body{"team_id": 0, "name": name, "ip": fmt.Sprintf("192.0.2.%d", i+1), "user": "root", "port": 22, "private_key_id": 0})
		db.Exec("UPDATE server_settings SET is_usable=?,is_reachable=?,force_disabled=? WHERE server_id=?", i == 1, i == 1, i == 2, h.ID())
	}
	check := func(path, hidden string, order ...string) {
		t.Helper()
		code, html := b.open(path)
		if code != 200 || strings.Contains(html, hidden) || !strings.Contains(html, "All projects") {
			t.Fatal(path, code, hidden)
		}
		for _, key := range order {
			_, rest, ok := strings.Cut(html, key)
			if !ok {
				t.Fatal(path, key)
			}
			html = rest
		}
	}
	check("/", "sort-project-09", "sort-project-01", "sort-project-08", "alpha-host", "bravo-host", "charlie-host")
	check("/?projects_view=grid&projects_sort=name-desc&servers_sort=name-desc", "sort-project-01", "sort-project-09", "sort-project-08", "sort-project-02", "charlie-host", "bravo-host", "alpha-host")
	b.sees("/", `name="projects_view" value="grid"`, `name="servers_view" value="table"`)
	db.Exec("UPDATE projects SET description=CASE name WHEN 'sort-project-08' THEN 'b' WHEN 'sort-project-09' THEN 'a' WHEN 'sort-project-01' THEN 'z' ELSE 'c' END")
	for _, path := range []string{"/?servers_sort=status-asc&projects_sort=description-asc", "/?servers_sort=status&projects_sort=environments-desc", "/"} {
		check(path, "sort-project-01", "sort-project-09", "sort-project-08", "charlie-host", "bravo-host", "alpha-host")
	}
}

func TestCanvasMovement(t *testing.T) { runScript(t, "canvas") }
