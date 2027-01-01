package web

import (
	"bufio"
	"context"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

// resources makes an application, a database, and a service in the first project, and returns their pages.
func (x *site) resources() map[string]string {
	db := x.app.DB
	p := db.Create("projects", map[string]any{"name": "sea", "team_id": 0})
	e := db.One("environments", "project_id = ?", p.ID())
	at := map[string]any{"environment_id": e.ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": db.One("standalone_dockers", "server_id = 0").ID()}
	out := map[string]string{"server": "/server/" + db.Find("servers", 0).UUID()}
	add := func(table string, values map[string]any) {
		r := db.New(table, at, values)
		db.Save(r)
		out[kinds[table][0]] = resourceURL(p, e, r)
	}
	add("applications", map[string]any{"name": "web", "status": "running:healthy", "build_pack": "dockerimage", "docker_registry_image_name": "nginx", "docker_registry_image_tag": "alpine", "ports_exposes": "80", "fqdn": "http://web.example.com",
		"git_repository": "coollabsio/coolify", "git_branch": "main"})
	add("standalone_postgresqls", map[string]any{"name": "pg", "status": "running:healthy", "postgres_password": "secret-word", "image": "postgres:17"})
	add("services", map[string]any{"name": "blog", "server_id": 0, "docker_compose_raw": "services:\n  web:\n    image: nginx\n"})
	return out
}

// Every tab of every kind of record opens, and a member without access gets none.
func TestTabs(t *testing.T) {
	x := start(t)
	x.shells("running false")
	pages := x.resources()
	b := x.root()
	b.sees(strings.Split(pages["application"], "/application/")[0], "Applications", "Databases", "Services", "web", "pg", "blog")
	other := x.login(x.user("other@example.com").Str("email"), rootPassword)
	for _, tab := range x.web.tabs {
		for _, kind := range tab.Kinds {
			if tab.Label == "" || strings.Contains(tab.Path, "{") {
				continue
			}
			url := strings.TrimSuffix(pages[kind]+"/"+tab.Path, "/")
			if status, page := b.open(url); status != 200 && status != 404 || status == 200 && !strings.Contains(page, tab.Label) {
				t.Errorf("GET %s = %d %.300s", url, status, page)
			}
			if status, _ := other.open(url); status != 404 {
				t.Errorf("another team gets %d for %s", status, url)
			}
		}
	}
}

func TestLogs(t *testing.T) {
	x := start(t)
	pages := x.resources()
	x.app.DB.Exec("UPDATE server_settings SET is_reachable = 1, is_usable = 1")
	x.app.DB.Exec("UPDATE servers SET ip = '10.0.0.9', user = 'deploy'")
	id := x.app.DB.One("applications", "1").UUID()
	fake := &apptest.Remote{Reply: func(text string) remote.Result {
		switch {
		case strings.Contains(text, "docker ps") && strings.Contains(text, "coolify.applicationUuid="+id):
			return remote.Result{Stdout: "web-1 0\nweb-2 7\n"}
		case strings.Contains(text, "json .Config.Labels"):
			return remote.Result{Stdout: `{"coolify.applicationUuid":"` + id + `"}`}
		case strings.HasPrefix(text, "sudo docker logs"):
			return remote.Result{Stdout: "one\n\x1b[31mtwo\x1b[0m\nthree"}
		}
		return remote.Result{}
	}}
	x.app.Remote = fake
	x.root().sees(pages["application"]+"/logs?container=web-2&lines=50", "web-2 (pull request 7)", "container=web-2&amp;lines=50")
	server := x.app.DB.Find("servers", 0).UUID()
	member := func(email, access string) *browser {
		u := x.user(email)
		x.app.DB.Exec("INSERT INTO team_user (team_id, user_id, role, access) VALUES (0, ?, 'member', ?)", u.ID(), access)
		x.app.DB.Exec("UPDATE users SET current_team_id = 0 WHERE id = ?", u.ID())
		b := x.login(email, rootPassword)
		b.must("POST", "/ui/team/switch", body{"team": 0})
		return b
	}
	fake.Calls()
	url := "/logs?server=" + server + "&container=web-1&lines=9"
	_, log := member("reader@example.com", `[{"scope":"team","levels":["read:sensitive"]}]`).open(url)
	if !strings.Contains(log, `"text":"one\ntwo"`) || !strings.Contains(log, `"text":"three"`) || !strings.Contains(log, "event: end") {
		t.Errorf("the log is %q", log)
	}
	if calls := fake.Calls(); calls[len(calls)-1] != "sudo docker logs --follow --tail 9 'web-1'" {
		t.Error("the server ran", calls)
	}
	x.root().open(url + "&stream=false")
	if calls := fake.Calls(); !strings.HasSuffix(calls[len(calls)-1], " 2>&1 | head -c 5242881") {
		t.Fatal("unbounded log snapshot")
	}
	for b, want := range map[*browser]int{member("plain@example.com", `[{"scope":"team","levels":["read"]}]`): http.StatusForbidden, x.browser(): 404} {
		if status, _ := b.open(url); status != want {
			t.Errorf("a user without access gets %d, want %d", status, want)
		}
	}
	if status, _ := x.root().open("/logs?server=" + server + "&container=" + "a%3Bb"); status != 404 {
		t.Error("a wrong container name gives", status)
	}
	fake.Reply = func(string) remote.Result {
		return remote.Result{Stdout: "\x1b[31m" + strings.Repeat("a", maxDisplay-4)}
	}
	viewer := Server{App: x.app}
	var output string
	viewer.followCommand(t.Context(), x.app.DB.Find("servers", 0), "docker logs web-1", nil, func(event string, value any) {
		if event == "" {
			output += store.String(value.(body)["text"])
		}
	})
	if output != "[... Output truncated at 5MB limit ...]" {
		t.Error("raw ANSI size ignored")
	}

}

// lateOutput prints after its command was cut off, as the SSH library does.
type lateOutput struct {
	apptest.Remote
	printed sync.WaitGroup
}

func (r *lateOutput) Do(ctx context.Context, c remote.Call) (remote.Result, error) {
	c.Output(false, "one\n")
	<-ctx.Done()
	for range 50 {
		r.printed.Go(func() { time.Sleep(time.Millisecond); c.Output(false, "late\n") })
	}
	return remote.Result{}, ctx.Err()
}

func TestLogOutputAfterClose(t *testing.T) {
	x := start(t)
	late := &lateOutput{}
	x.app.Remote = late
	ctx, leave := context.WithCancel(t.Context())
	viewer := Server{App: x.app}
	viewer.followCommand(ctx, x.app.DB.Find("servers", 0), "docker logs web-1", nil, func(string, any) { leave() })
	time.Sleep(10 * time.Millisecond) // the command ends after the page is gone
	late.printed.Wait()
}

// An open log ends when its reader loses the access.
func TestLogRevoked(t *testing.T) {
	beat := logBeat
	logBeat = 20 * time.Millisecond
	t.Cleanup(func() { logBeat = beat })
	x := start(t)
	u := x.user("admin@example.org")
	x.app.DB.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'admin')", u.ID())
	b := x.login("admin@example.org", rootPassword)
	b.must("POST", "/ui/team/switch", body{"team": 0})
	x.app.Remote = &endless{}
	r, _ := http.NewRequestWithContext(t.Context(), "GET", x.url+"/logs?container=web-1&server="+x.app.DB.Find("servers", 0).UUID(), nil)
	res, err := b.http.Do(r)
	if err != nil || res.StatusCode != 200 {
		t.Fatal(res, err)
	}
	defer res.Body.Close()
	lines := bufio.NewScanner(res.Body)
	for seen := 0; seen < 3 && lines.Scan(); {
		if strings.Contains(lines.Text(), "no longer have access") {
			t.Fatal("ended early")
		} else if strings.Contains(lines.Text(), "beat") {
			seen++
		}
	}
	x.app.DB.Exec("DELETE FROM team_user WHERE team_id=0 AND user_id=?", u.ID())
	rest := ""
	for lines.Scan() { // ends, or the test hits its time limit
		rest += lines.Text()
	}
	if !strings.Contains(rest, "no longer have access") {
		t.Error(rest)
	}
}

// endless follows a log until the reader leaves.
type endless struct{ apptest.Remote }

func (e *endless) Do(ctx context.Context, c remote.Call) (remote.Result, error) {
	if !strings.Contains(c.Script+c.Command, "docker logs") {
		return remote.Result{}, nil
	}
	<-ctx.Done()
	return remote.Result{}, ctx.Err()
}

// Deleting asks for the password first, as the danger zone says.
func TestDeleteResource(t *testing.T) {
	x := start(t)
	pages := x.resources()
	b := x.root()
	r := x.app.DB.One("applications", "1")
	b.sees(pages["application"]+"/danger", "Delete application")
	b.refused(423, "Confirm your password", "DELETE", "/v1/applications/"+r.UUID(), nil)
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	b.must("DELETE", "/v1/applications/"+r.UUID(), body{"delete_volumes": false})
	if x.app.DB.One("applications", "1") != nil {
		t.Error("the application is still there")
	}
	args := store.String(x.app.DB.Value("SELECT args FROM jobs WHERE kind = 'delete_resource'"))
	if !strings.Contains(args, `"delete_volumes":false`) || !strings.Contains(args, `"delete_configurations":true`) {
		t.Error("the job got", args)
	}
}

func TestLogSecrets(t *testing.T) {
	x := start(t)
	x.resources()
	d := x.app.DB
	b := x.root()
	for _, tc := range []struct{ table, label string }{{"applications", "applicationUuid"}, {"services", "serviceUuid"}, {"standalone_postgresqls", "databaseUuid"}} {
		r := d.One(tc.table, "")
		d.Create("environment_variables", body{"key": "EXPORT_CANARY", "value": "private-log-value", "resourceable_type": app.Class(tc.table), "resourceable_id": r.ID(), "is_preview": false, "is_runtime": true})
		x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
			if strings.Contains(cmd, "docker logs") {
				return remote.Result{Stdout: "started private-log-value secret-word\njob \xc3( processed\ndone"}
			}
			if strings.Contains(cmd, "json .Config.Labels") {
				return remote.Result{Stdout: `{"coolify.` + tc.label + `":"` + r.UUID() + `"}`}
			}
			return remote.Result{}
		}}
		status, log := b.open("/logs?server=" + d.Find("servers", 0).UUID() + "&container=test")
		if status != 200 || strings.Contains(log, "private-log-value") || tc.label == "databaseUuid" && strings.Contains(log, "secret-word") || !strings.Contains(log, "started") || !strings.Contains(log, "processed") || !strings.Contains(log, "done") {
			t.Error(tc, status, log)
		}
	}
}

func TestLogTargets(t *testing.T) {
	x := start(t)
	pages := x.resources()
	d := x.app.DB
	d.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1")
	b := x.root()
	r := d.One("applications", "1")
	server := d.Find("servers", 0).UUID()
	d.Create("environment_variables", body{"resourceable_type": app.Class("applications"), "resourceable_id": r.ID(), "key": "TOKEN", "value": "hidden-value", "is_shown_once": true})
	list := ""
	x.app.Remote = &apptest.Remote{Reply: func(text string) remote.Result {
		switch {
		case strings.Contains(text, "docker ps"):
			if list == "error" {
				return remote.Result{Code: 1, Stderr: "lookup failed"}
			}
			return remote.Result{Stdout: list}
		case strings.Contains(text, "json .Config.Labels"):
			return remote.Result{Stdout: `{"coolify.applicationId":"9","com.docker.compose.project":"` + r.UUID() + `"}`}
		case strings.Contains(text, " logs "):
			return remote.Result{Stdout: "normal line\nhidden-value\n"}
		}
		return remote.Result{}
	}}
	page := pages["application"] + "/logs"
	b.sees(page, "No container is running")
	list = "error"
	if _, html := b.open(page); !strings.Contains(html, "Could not load containers") || !strings.Contains(html, "lookup failed") || strings.Contains(html, "No container is running") {
		t.Fatal("container lookup failure hidden")
	}
	list = "plain-container-1 |||running\nsecond 0||worker|running"
	b.sees(page, "Plain Container", "worker")
	list = "preview-12 12|api||running\npreview-7 7|api||running"
	b.sees(page, "Preview #12", "container=preview-12")
	list += "\napi-1 0|api||exited\nweb-2 0|web||exited\nweb-1 ||web|running\nworker-1 0|worker||starting\ninvalid/name 0|injected||running"
	b.sees(page, "Production", "web · Degraded · 2 containers", "api · Stopped", "worker · Starting", "also=", "container=web-1")
	b.sees(page+"?pull_request_id=7", "container=preview-7")
	b.sees(page+"?pull_request_id=55&service=api", "container=api-1")
	b.sees(page+"?stream=false&all=true", "Stream logs", "stream=false", "all=1")
	other := d.Create("servers", body{"team_id": 0, "name": "second", "ip": "10.0.0.2", "private_key_id": 0})
	d.Update(app.SettingsOf(d, other), body{"is_reachable": true, "is_usable": true})
	d.Create("additional_destinations", body{"server_id": other.ID(), "application_id": r.ID(), "standalone_docker_id": d.One("standalone_dockers", "server_id=?", other.ID()).ID()})
	b.sees(page, "web · Degraded · 4 containers", other.UUID())
	fake := x.app.Remote.(*apptest.Remote)
	fake.Calls()
	const stamp = "2026-09-28T10:00:02.123456789Z"
	for _, tc := range []struct{ query, expected string }{
		{"lines=-1", "--tail all"},
		{"since=" + stamp, "--since '" + stamp + "' --tail 50000"},
		{"since=10m", "--tail 100"},
		{"since=" + url.QueryEscape(stamp+"; id"), "--tail 100"},
		{"since=" + url.QueryEscape(stamp+"$(id)"), "--tail 100"},
	} {
		status, _ := b.open("/logs?server=" + server + "&container=web-1&" + tc.query)
		calls := fake.Calls()
		if cmd := calls[len(calls)-1]; status != 200 || !strings.Contains(cmd, tc.expected) || strings.Contains(cmd, "--since") != strings.HasPrefix(tc.expected, "--since") {
			t.Error(tc.query, cmd)
		}
	}
	for _, bad := range []string{"web\nid", "web;id", "web`id`", "web$(id)", "web|id"} {
		if status, _ := b.open("/logs?server=" + server + "&container=" + url.QueryEscape(bad)); status != 404 || len(fake.Calls()) != 0 {
			t.Error(bad, status)
		}
	}
	for _, query := range []string{"download=1", "stream=false"} {
		status, log := b.open("/logs?server=" + server + "&container=web-1&" + query)
		if status != 200 || !strings.Contains(log, "normal line") || strings.Contains(log, "hidden-value") {
			t.Error(status, query)
		}
		calls := fake.Calls()
		if cmd := calls[len(calls)-1]; strings.Contains(cmd, "--follow") || strings.Contains(cmd, "--tail") != (query == "stream=false") {
			t.Error(cmd)
		}
	}
	status, log := b.open("/logs?server=" + server + "&container=web-1&also=" + server + ":web-2")
	if status != 200 || strings.Count(log, "normal line") != 2 || !strings.Contains(log, "web-1") || !strings.Contains(log, "web-2") || strings.Contains(log, "hidden-value") {
		t.Error("merged log or redaction", status)
	}
	if status, _ := b.open("/logs?server=" + server + "&container=web-1&also=missing:web-2"); status != 404 {
		t.Error(status)
	}
	original := fake.Reply
	fake.Reply = func(cmd string) remote.Result {
		if strings.Contains(cmd, " logs ") {
			if strings.Contains(cmd, "web-1") {
				return remote.Result{Stdout: stamp + " middle\n"}
			}
			return remote.Result{Stdout: stamp + " last\xff\n2026-09-28T10:00:01Z first\n"}
		}
		return original(cmd)
	}
	merged := "/logs?server=" + server + "&container=web-1&also=" + server + ":web-2"
	for _, times := range []string{"", "&times=1"} {
		code, out := b.open(merged + "&download=1" + times)
		if code != 200 || !utf8.ValidString(out) || !strings.Contains(out, "first") || !strings.Contains(out, "middle") || !strings.Contains(out, "last?") || strings.Index(out, "first") > strings.Index(out, "middle") || strings.Index(out, "middle") > strings.Index(out, "last") || strings.Contains(out, stamp) != (times != "") {
			t.Fatal(code, out)
		}
	}
	fake.Calls()
	b.open(merged + "&since=" + stamp + "&since=invalid")
	calls := strings.Join(fake.Calls(), "\n")
	if strings.Count(calls, "--since") != 1 || !strings.Contains(calls, "--tail 50000 --timestamps 'web-1'") {
		t.Fatal(calls)
	}
	fake.Reply = func(cmd string) remote.Result {
		if strings.Contains(cmd, " logs ") {
			return remote.Result{Stdout: strings.Repeat("€", 900000) + "\n"}
		}
		return original(cmd)
	}
	if code, out := b.open(merged + "&stream=false"); code != 200 || !utf8.ValidString(out) || strings.Count(out, "Output truncated at 5MB limit") != 1 {
		t.Error(code, len(out))
	}
	fake.Reply = original
	d.Exec("UPDATE server_settings SET is_swarm_manager=1 WHERE server_id=0")
	d.Exec("DELETE FROM additional_destinations")
	task := r.UUID() + "_" + r.UUID()
	b.sees(page, "container="+task)
	fake.Calls()
	if status, log := b.open("/logs?server=" + server + "&container=" + task); status != 200 || !strings.Contains(log, "normal line") || !strings.Contains(strings.Join(fake.Calls(), "\n"), "docker service logs --follow") {
		t.Error("swarm log", status)
	}
}

func TestResourceDetails(t *testing.T) {
	x := start(t)
	pages := x.resources()
	d := x.app.DB
	b := x.root()
	host := d.Find("servers", 0)
	d.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1")
	x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "docker ps") {
			return remote.Result{Stdout: "old exited\ncurrent running"}
		}
		return remote.Result{}
	}}
	r := d.One("applications", "1")
	d.Update(r, body{"custom_network_aliases": "web.local"})
	b.sees(pages["application"]+"/details", r.UUID(), host.UUID(), "Running", "Internal hostname", "current", "web.local", "Exposed ports", "sea", "production")
	d.Exec("UPDATE server_settings SET is_reachable=0")
	b.sees(pages["application"]+"/details", "Server not reachable", "No deployed container found")
	service := d.One("services", "1")
	b.sees(pages["database"]+"/details", "Configuration changed since the last deployment.")
	part := d.Create("service_applications", body{"name": "frontend", "service_id": service.ID(), "status": "running:healthy"})
	d.Create("environment_variables", body{"resourceable_type": app.Class("services"), "resourceable_id": service.ID(), "key": "MISSING", "is_required": true})
	b.sees(pages["service"]+"/details", "Missing required variables", "MISSING", part.UUID())
	for kind, row := range map[string]*store.Row{"database": d.One("standalone_postgresqls", "1"), "service": part, "application": r} {
		path := pages[kind] + "/details"
		b.sees(path, "Running")
		d.Update(row, body{"status": "exited"})
		b.sees(path, "Stopped")
	}
}

func TestLogRendering(t *testing.T) {
	runScript(t, "logs")
	js, err := files.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	_, viewer, ok := strings.Cut(string(js), "function logViewer(")
	viewer, _, _ = strings.Cut(viewer, "function start(")
	if !ok || strings.Contains(viewer, "innerHTML") || strings.Contains(viewer, "insertAdjacentHTML") {
		t.Fatal("log text must never become markup")
	}
	for _, part := range []string{"el('mark', { textContent:", "detail.textContent = row.text", "line.append(row.text.slice("} {
		if !strings.Contains(viewer, part) {
			t.Error(part)
		}
	}
}

func TestResourceMetrics(t *testing.T) {
	x := start(t)
	path := x.resources()["application"] + "/metrics"
	b := x.root()
	b.sees(path, "Enable Sentinel metrics")
	db := x.app.DB
	db.Update(app.SettingsOf(db, db.Find("servers", 0)), body{"is_metrics_enabled": true})
	x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		return remote.Result{Stdout: "[{\"time\":5,\"percent\":45}]\x1e[{\"time\":1,\"used\":1048576}]"}
	}}
	b.sees(path, "45.00 %", "1.00 MB", `data-poll="5"`)
	b.sees(path+"?span=12h", "Enable live refresh")
	b.sees(path+"?span=12h&live=on", `data-poll="60"`)
}

func TestOrphanedResourcePages(t *testing.T) {
	x := start(t)
	paths := x.resources()
	b := x.root()
	db := x.app.DB
	host := db.Create("servers", body{"team_id": 0, "name": "temporary", "ip": "192.0.2.42", "private_key_id": 0})
	dest := db.One("standalone_dockers", "server_id=?", host.ID())
	tables := []string{"services", "standalone_postgresqls", "applications"}
	for _, table := range tables {
		r := db.One(table, "1")
		fields := body{"name": "orphan-" + table, "destination_id": dest.ID()}
		if table == "services" {
			fields["server_id"] = host.ID()
		}
		db.Update(r, fields)
	}
	db.Purge(host)
	b.sees(strings.Split(paths["application"], "/application/")[0], "orphan-applications", "orphan-services", "orphan-standalone_postgresqls")
	for _, table := range tables {
		r := db.One(table, "1")
		kind := kinds[table][0]
		if server := app.ServerOf(db, r); server != nil || app.Functional(db, server) {
			t.Fatal(kind, "orphan treated as live")
		}
		b.sees(paths[kind]+"/danger", "Danger zone", "Delete "+kind)
	}
}

func TestLinkedDelete(t *testing.T) {
	x := start(t)
	pages := x.resources()
	b := x.root()
	d := x.app.DB
	d.Create("oauth_identities", body{"user_id": 0, "provider": "github", "provider_user_id": "123", "issuer": "github", "email": "root@example.com"})
	r := d.One("applications", "1")
	b.sees(pages["application"]+"/danger", "Resource Name", "delete_backups")
	b.must("DELETE", "/v1/applications/"+r.UUID(), body{"delete_backups": false})
	if d.Find("applications", r.ID()) != nil || d.Value("SELECT json_extract(args,'$.delete_backups') FROM jobs WHERE kind='delete_resource'") != int64(0) {
		t.Error("expected deferred deletion with retained backups")
	}
}
