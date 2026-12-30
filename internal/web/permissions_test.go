package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zontaggio/jangada/internal/api"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/session"
)

type pagePatterns struct {
	http.ServeMux
	paths []string
}

func (m *pagePatterns) HandleFunc(pattern string, h func(http.ResponseWriter, *http.Request)) {
	m.paths = append(m.paths, pattern)
	m.ServeMux.HandleFunc(pattern, h)
}

func TestPagePermissions(t *testing.T) {
	a := apptest.New(t)
	a.Remote = &apptest.Remote{}
	s := api.New(a)
	mux := &pagePatterns{}
	w := newServer(a, s, mux)
	x := &site{T: t, app: a, web: w}
	pages := x.resources()
	db := a.DB
	db.Exec("UPDATE teams SET show_boarding=0")
	other := x.user("other@example.org")
	sessionFor := func(user, team int64) *http.Cookie {
		rec := httptest.NewRecorder()
		s.Sessions.Start(rec, httptest.NewRequest("GET", "/", nil), session.Session{User: user, Team: team})
		return rec.Result().Cookies()[0]
	}
	owner := sessionFor(0, 0)
	stranger := sessionFor(other.ID(), api.StoredTeam(db, other))
	fill := func(pattern string) string {
		parts := strings.Split(pattern, "/")
		for i, p := range parts {
			if !strings.HasPrefix(p, "{") {
				continue
			}
			switch p {
			case "{$}":
				parts[i] = ""
			case "{project}":
				parts[i] = db.One("projects", "name='sea'").UUID()
			case "{environment}":
				parts[i] = db.One("environments", "1").UUID()
			case "{uuid}":
				kind := strings.TrimSuffix(parts[i-1], "s")
				if path := pages[kind]; path != "" {
					parts[i] = path[strings.LastIndex(path, "/")+1:]
				} else {
					parts[i] = apptest.PathSample(p)
				}
			default:
				parts[i] = apptest.PathSample(p)
			}
		}
		return strings.Join(parts, "/")
	}
	for _, pattern := range mux.paths {
		method, path, ok := strings.Cut(pattern, " ")
		if !ok {
			if pattern != "/" && pattern != "/canvas/api/" {
				t.Errorf("unclassified route %s", pattern)
			}
			continue // fallback and separately tested canvas router
		}
		req := httptest.NewRequest(method, fill(path), nil)
		if _, got := mux.Handler(req); got != pattern {
			t.Errorf("page %s resolved to %s", pattern, got)
		}
		want := 302
		switch path {
		case "/site.webmanifest", "/favicon.ico", "/apple-touch-icon.png", "/icon-192.png", "/icon-512.png", "/icon-maskable-512.png":
			want = 200
		case "/assets/{name}":
			continue // static assets
		case "/login", "/register", "/two-factor-challenge", "/forgot-password", "/reset-password/{token}", "/auth/link", "/auth/{provider}/redirect", "/auth/{provider}/callback", "/passkeys/login", "/passkeys/login/options":
			continue // login and account recovery
		case "/events", "/user/passkeys/options", "/passkeys/confirm/options":
			want = 401
		case "/terminal/{id}":
			want = 204 // halt EventSource retries
		case "/logs", "/user/passkeys", "/passkeys/confirm":
			want = 404
		}
		rec := httptest.NewRecorder()
		w.ServeHTTP(rec, req)
		if rec.Code != want || want == 302 && rec.Header().Get("Location") != "/login" {
			t.Errorf("guest %s = %d", pattern, rec.Code)
		}
		for _, h := range []string{"Content-Security-Policy", "Referrer-Policy", "X-Content-Type-Options", "X-Frame-Options"} {
			if rec.Header().Get(h) == "" {
				t.Errorf("%s missing %s", pattern, h)
			}
		}
		if strings.HasPrefix(path, "/project/{project}") || strings.HasPrefix(path, "/server/{uuid}") || strings.HasPrefix(path, "/deployment-log/") {
			rec = httptest.NewRecorder()
			req.AddCookie(stranger)
			w.ServeHTTP(rec, req)
			if rec.Code != 404 {
				t.Errorf("other team %s = %d", pattern, rec.Code)
			}
		}
	}
	for method, path := range s.Actions {
		if !strings.HasPrefix(path, "/api/ui/") {
			continue
		}
		req := httptest.NewRequest(method, fill(path), nil)
		req.AddCookie(owner)
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != 404 {
			t.Errorf("without page header %s %s = %d", method, path, rec.Code)
		}
		switch path {
		case "/api/ui/login", "/api/ui/logout", "/api/ui/register", "/api/ui/two-factor", "/api/ui/forgot-password", "/api/ui/reset-password", "/api/ui/auth/link", "/api/ui/passkeys/login", "/api/ui/passkeys/login/options":
			continue // before login
		}
		req = httptest.NewRequest(method, fill(path), nil)
		req.Header.Set("X-Requested-With", "Jangada")
		rec = httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != 401 {
			t.Errorf("guest %s %s = %d", method, path, rec.Code)
		}
	}
}

// Normal membership grants team read access. A resource viewer may see
// only that resource, and neither reader gets sensitive values.
func TestMemberResourceReads(t *testing.T) {
	x := start(t)
	x.app.Remote = &apptest.Remote{}
	pages := x.resources()
	d := x.app.DB
	root := x.root()
	app := d.One("applications", "1")
	db := d.One("standalone_postgresqls", "1")
	const marker = "private-column-fixture"
	d.Update(app, body{"git_https_password": marker, "manual_webhook_secret_github": marker})
	d.Update(db, body{"postgres_password": marker})
	root.must("POST", "/v1/applications/"+app.UUID()+"/envs", body{"key": "TEST_SECRET", "value": marker})
	service := d.One("services", "1")
	part := d.Create("service_applications", body{"service_id": service.ID(), "name": "web"})
	q := d.Create("application_deployment_queues", body{"application_id": app.ID(), "deployment_uuid": "fixture-deployment", "status": "finished"})
	p := d.Create("projects", body{"team_id": 0, "name": "Other project"})
	sibling := d.Create("applications", body{"name": "Sibling", "environment_id": d.One("environments", "project_id=?", p.ID()).ID(), "destination_type": app.Get("destination_type"), "destination_id": 0, "build_pack": "dockerimage", "git_repository": "", "git_branch": ""})
	for _, role := range []string{"other", "member", "viewer", "isolated", "removed"} {
		u := x.user(role + "@example.org")
		if role != "other" {
			d.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", u.ID())
			if role == "isolated" {
				root.must("PATCH", "/ui/team/members/"+u.Str("id")+"/access", body{"grant_read": []any{"resource:" + sibling.UUID()}})
			} else if role == "viewer" {
				root.must("PATCH", "/ui/team/members/"+u.Str("id")+"/access", body{"grant_read": []any{"resource:" + app.UUID()}})
			}
		}
		b := x.login(u.Str("email"), rootPassword)
		if role != "other" {
			b.must("POST", "/ui/team/switch", body{"team": 0})
		}
		if role == "removed" {
			d.Exec("UPDATE team_user SET role='admin' WHERE user_id=? AND team_id=0", u.ID())
			b.sees(pages["application"]+"/deployment", "<h1>")
			b.sees(pages["server"], "<h1>")
			d.Exec("DELETE FROM team_user WHERE user_id=? AND team_id=0", u.ID())
		}
		if role != "viewer" {
			want := 404
			if role == "member" {
				want = 403
			}
			for _, path := range []string{"/ui/applications/" + app.UUID() + "/maintenance", "/ui/databases/" + db.UUID() + "/settings", "/ui/services/" + service.UUID() + "/fields"} {
				b.refused(want, "", "PATCH", path, body{})
			}
			fill := strings.NewReplacer("{scheduled_backup_uuid}", "missing-backup", "{schedule}", "unavailable-schedule", "{part}", part.UUID(), "{deployment}", q.Str("deployment_uuid"))
			for _, tab := range x.web.tabs {
				for _, kind := range tab.Kinds {
					path := strings.TrimSuffix(pages[kind]+"/"+fill.Replace(tab.Path), "/")
					if strings.Contains(path, "{") || pages[kind] == "" {
						t.Fatal("need a tab fixture for", kind, tab.Path)
					}
					code, page := b.open(path)
					if code != 404 && (role != "member" || code != 200) || strings.Contains(page, marker) {
						t.Errorf("%s GET %s = %d, expected a permitted page without secrets or 404", role, path, code)
					}
				}
			}
		}
		for _, tc := range []struct {
			path string
			app  bool
		}{
			{pages["application"], true}, {pages["application"] + "/domains", true}, {pages["database"] + "/danger", false},
			{pages["application"] + "/logs", true}, {pages["application"] + "/terminal", true},
			{"/api/v1/applications/" + app.UUID(), true}, {"/api/v1/applications/" + app.UUID() + "/envs", true}, {"/api/v1/databases/" + db.UUID(), false},
		} {
			want := 200
			if role == "other" || role == "removed" || role == "isolated" || role == "viewer" && !tc.app || strings.HasSuffix(tc.path, "/logs") || strings.HasSuffix(tc.path, "/terminal") {
				want = 404
			}
			req, _ := http.NewRequest("GET", x.url+tc.path, nil)
			req.Header.Set("X-Requested-With", "Jangada")
			res, err := b.http.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := io.ReadAll(res.Body)
			res.Body.Close()
			if err != nil || res.StatusCode != want || strings.Contains(string(raw), marker) {
				t.Errorf("%s GET %s = %d, want %d without secrets", role, tc.path, res.StatusCode, want)
			}
		}
	}
}

func TestRevokedPageAccess(t *testing.T) {
	x := start(t)
	paths := x.resources()
	d := x.app.DB
	u := x.user("reader@example.org")
	own := d.Ints("SELECT team_id FROM team_user WHERE user_id=?", u.ID())[0]
	d.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", u.ID())
	b := x.login(u.Str("email"), rootPassword)
	r := d.One("applications", "")
	d.Create(deploymentTable, body{"application_id": r.ID(), "server_id": 0, "commit_message": "initial deploy", "status": "finished", "deployment_uuid": "before-removal"})
	history := paths["application"] + "/deployment"
	pages := []string{history, history + "/before-removal", paths["server"], paths["server"] + "/metrics", paths["server"] + "/resources"}
	for _, path := range pages {
		b.must("POST", "/ui/team/switch", body{"team": own})
		if code, _ := b.open(path); code != 200 {
			t.Error(path, code)
		}
	}
	b.sees(history+"/before-removal", "initial deploy")
	d.Exec("UPDATE team_user SET role='admin' WHERE user_id=? AND team_id=0", u.ID())
	b.must("POST", "/ui/team/switch", body{"team": 0})
	b.sees("/terminal", "Terminal")
	d.Exec("UPDATE team_user SET role='member',access='[]' WHERE user_id=? AND team_id=0", u.ID())
	if code, _ := b.open("/terminal"); code != 403 {
		t.Error("terminal after demotion", code)
	}
	b.must("POST", "/ui/team/switch", body{"team": own})
	if code, _ := b.open(paths["server"]); code != 403 && code != 404 {
		t.Error("server after grant change", code)
	}

	d.Exec("DELETE FROM team_user WHERE user_id=? AND team_id=0", u.ID())
	d.Update(r, body{"name": "confidential-after-removal"})
	d.Create(deploymentTable, body{"application_id": r.ID(), "server_id": 0, "commit_message": "confidential-after-removal", "status": "finished", "deployment_uuid": "after-removal"})
	d.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1,is_metrics_enabled=1")
	x.app.Remote = &apptest.Remote{Reply: func(string) remote.Result { t.Error("removed user invoked server"); return remote.Result{} }}
	for _, path := range append(pages, history+"/after-removal", "/") {
		code, page := b.open(path)
		if path != "/" && code == 200 || strings.Contains(page, "confidential-after-removal") || strings.Contains(page, "initial deploy") {
			t.Error("removed member", path, code)
		}
	}
}

func TestProjectCredentials(t *testing.T) {
	x := start(t)
	pages := x.resources()
	owner := x.root()
	d := x.app.DB
	d.Create("servers", body{"name": "target", "team_id": 0, "ip": "192.0.2.77", "private_key_id": 0})
	d.Exec("UPDATE server_settings SET is_usable=1,is_reachable=1")
	project := d.One("projects", "name='sea'")
	path := strings.Split(pages["application"], "/application/")[0] + "/new"
	u := x.user("project@example.com")
	membership := d.Create("team_user", body{"team_id": 0, "user_id": u.ID(), "role": "member"})
	member := x.login(u.Str("email"), rootPassword)
	member.must("POST", "/ui/team/switch", body{"team": 0})
	const raw = "services:\n  web:\n    image: nginx\n    environment:\n      LABEL: confidential-compose-value"
	for _, kind := range []string{"application", "service"} {
		r := d.One(kind+"s", "")
		fields := body{"docker_compose_raw": raw, "docker_compose": raw}
		if kind == "application" {
			fields["build_pack"] = "dockercompose"
		}
		d.Update(r, fields)
		tab := pages[kind] + "/environment-variables"
		owner.sees(tab, "confidential-compose-value")
		config := pages[kind]
		if kind == "service" {
			config += "/compose"
		}
		owner.sees(config, "confidential-compose-value")
		for _, url := range []string{tab, config} {
			if _, html := member.open(url); strings.Contains(html, "confidential-compose-value") {
				t.Error("compose exposed", url)
			}
		}
	}
	for _, provider := range []string{"github", "gitlab", "gitea"} {
		d.Create(provider+"_apps", body{"team_id": 0, "name": "team-" + provider, "api_url": "https://git.example.org", "html_url": "https://git.example.org", "is_public": false})
		url := path + "?type=private-" + provider + "-app"
		for _, scope := range []string{"team", "project"} {
			d.Update(membership, body{"access": []body{{"scope": scope, "uuid": project.UUID(), "levels": []string{"write"}}}})
			code, html := member.open(url)
			if (code == 200) != (scope == "team") || strings.Contains(html, "team-"+provider) != (scope == "team") {
				t.Error(provider, scope, code)
			}
		}
	}
}

func TestProjectBuildGrant(t *testing.T) {
	x := start(t)
	x.resources()
	d := x.app.DB
	r := d.One("applications", "name='web'")
	e := d.Find("environments", r.Get("environment_id"))
	p := d.Find("projects", e.Get("project_id"))
	u := x.user("developer@example.org")
	d.Create("team_user", body{"team_id": 0, "user_id": u.ID(), "role": "member", "access": []body{{"scope": "project", "uuid": p.UUID(), "levels": []string{"write"}}}})
	b := x.login(u.Str("email"), rootPassword)
	b.must("POST", "/ui/team/switch", body{"team": 0})
	outside := d.Create("projects", body{"team_id": 0, "name": "outside"})
	for image, env := range map[string]int64{"org/inside": e.ID(), "org/outside": d.One("environments", "project_id=?", outside.ID()).ID()} {
		d.Create("applications", body{"name": "consumer", "build_pack": "dockerimage", "docker_registry_image_name": image, "git_repository": "", "git_branch": "", "destination_id": 0, "destination_type": r.Get("destination_type"), "environment_id": env})
	}
	path := "/v1/applications/" + r.UUID()
	d.Update(r, body{"build_pack": "dockerimage", "docker_registry_image_name": "org/outside"})
	b.refused(403, "", "PATCH", path, body{"build_pack": "dockerfile"})
	b.must("PATCH", path, body{"description": "saved"})
	if d.Find("applications", r.ID()).Str("build_pack") != "dockerimage" {
		t.Fatal("rejected build pack persisted")
	}
	d.Update(r, body{"build_pack": "dockerfile", "docker_registry_image_name": "org/original"})
	b.refused(403, "", "PATCH", path, body{"docker_registry_image_name": "docker.io/org/outside"})
	b.refused(403, "", "PATCH", path, body{"use_build_server": true})
	b.must("PATCH", path, body{"description": "saved again"})
	if d.Find("applications", r.ID()).Str("docker_registry_image_name") != "org/original" || d.One("application_settings", "application_id=?", r.ID()).Bool("is_build_server_enabled") {
		t.Fatal("rejected settings persisted")
	}
	b.must("PATCH", path, body{"docker_registry_image_name": "org/inside"})
	for _, field := range []body{{"use_build_server": true}, {"docker_registry_image_name": "org/outside"}} {
		field["project_uuid"], field["environment_uuid"], field["server_uuid"], field["dockerfile"] = p.UUID(), e.UUID(), d.Find("servers", 0).UUID(), "RlJPTSBuZ2lueAo="
		b.refused(403, "", "POST", "/v1/applications/dockerfile", field)
	}
	if d.Count("applications", "environment_id=?", e.ID()) != 2 {
		t.Fatal("unauthorized create")
	}
}
