package web

import (
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"

	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/remote"
	"jangada/internal/store"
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
	id := x.app.DB.One("applications", "1").Str("id")
	fake := &apptest.Remote{Reply: func(text string) remote.Result {
		switch {
		case strings.Contains(text, "docker ps") && strings.Contains(text, "coolify.applicationId="+id):
			return remote.Result{Stdout: "web-1 0\nweb-2 7\n"}
		case strings.Contains(text, "coolify.applicationId"):
			return remote.Result{Stdout: id}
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
	for b, want := range map[*browser]int{member("plain@example.com", `[{"scope":"team","levels":["read"]}]`): http.StatusForbidden, x.browser(): 404} {
		if status, _ := b.open(url); status != want {
			t.Errorf("a user without access gets %d, want %d", status, want)
		}
	}
	if status, _ := x.root().open("/logs?server=" + server + "&container=" + "a%3Bb"); status != 404 {
		t.Error("a wrong container name gives", status)
	}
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

func TestMergedLogs(t *testing.T) {
	x := start(t)
	b := x.root()
	host := x.app.DB.Find("servers", 0)
	other := x.app.DB.New("servers", body{"name": "Remote", "user": "deploy"})
	sources := []logSource{{host: host, name: "worker-1"}, {host: other, name: "worker-2"}}
	first := "2026-09-28T10:00:03Z later\n2026-09-28T10:00:01Z job \xc3( processed"
	second := "2026-09-28T10:00:02.123456789Z next"
	f := &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "worker-1") {
			return remote.Result{Stdout: first}
		}
		return remote.Result{Stdout: second}
	}}
	x.app.Remote = f
	path := "/logs?server=" + host.UUID() + "&container=worker-1&server="
	for _, suffix := range []string{"unknown&container=worker-2", host.UUID() + "&container=a%0Ab", host.UUID() + "&container=%60cmd%60", host.UUID() + "&container=a%3Bb", host.UUID() + "&container=a%7Cb", host.UUID() + "&container=%24%28x%29"} {
		if status, _ := b.open(path + suffix); status != 404 || len(f.Calls()) != 0 {
			t.Fatal(suffix, status)
		}
	}
	got, err := x.web.mergedLogs(t.Context(), sources, logCount("-1"), false)
	lines := strings.Split(got, "\n")
	if err != nil || !utf8.ValidString(got) || len(lines) != 3 || !strings.Contains(lines[0], "job �( processed") || lines[1] != "Remote / worker-2 | next" || !strings.HasSuffix(lines[2], " | later") {
		t.Fatal(got, err)
	}
	if calls := f.Calls(); len(calls) != 2 || !strings.Contains(calls[1], "sudo docker logs --tail all --timestamps") {
		t.Fatal(calls)
	}
	second += "\n2026-09-28T10:00:04Z last"
	got, err = x.web.mergedLogs(t.Context(), sources, 100, true)
	if calls := f.Calls(); len(calls) != 2 || err != nil || got != "Remote / worker-2 | 2026-09-28T10:00:04Z last" || !strings.Contains(calls[0], "--since '2026-09-28T10:00:03Z'") || !strings.Contains(calls[1], "--since '2026-09-28T10:00:02.123456789Z'") {
		t.Fatal(got, err, calls)
	}
	for padding := range 3 {
		first = "2026-09-28T10:00:05Z " + strings.Repeat("x", padding) + strings.Repeat("€", 1800000)
		sources[0].since = ""
		got, err = x.web.mergedLogs(t.Context(), sources, 100, false)
		if err != nil || !utf8.ValidString(got) || !strings.HasSuffix(got, "[... Output truncated at 5MB limit ...]") {
			t.Fatal(padding, len(got), err)
		}
	}
}

func TestLogSecrets(t *testing.T) {
	x := start(t)
	x.resources()
	d := x.app.DB
	b := x.root()
	for _, tc := range []struct{ table, label string }{{"applications", "applicationId"}, {"services", "serviceId"}, {"standalone_postgresqls", "databaseUuid"}} {
		r := d.One(tc.table, "")
		d.Create("environment_variables", body{"key": "EXPORT_CANARY", "value": "private-log-value", "resourceable_type": app.Class(tc.table), "resourceable_id": r.ID(), "is_preview": false, "is_runtime": true})
		x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
			if strings.Contains(cmd, "docker logs") {
				return remote.Result{Stdout: "started private-log-value secret-word\njob \xc3( processed\ndone"}
			}
			if strings.Contains(cmd, tc.label) {
				if tc.label == "databaseUuid" {
					return remote.Result{Stdout: r.UUID()}
				}
				return remote.Result{Stdout: r.Str("id")}
			}
			return remote.Result{}
		}}
		status, log := b.open("/logs?server=" + d.Find("servers", 0).UUID() + "&container=test")
		if status != 200 || strings.Contains(log, "private-log-value") || tc.label == "databaseUuid" && strings.Contains(log, "secret-word") || !strings.Contains(log, "started") || !strings.Contains(log, "processed") || !strings.Contains(log, "done") {
			t.Error(tc, status, log)
		}
	}
}
