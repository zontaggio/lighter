package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zontaggio/jangada/internal/api"
)

func TestMemberAccess(t *testing.T) {
	x := start(t)
	root := x.root()
	u := x.user("member@test.com")
	db := x.app.DB
	db.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", u.ID())
	path := "/team/members/" + u.Str("id") + "/access"
	project := root.must("POST", "/v1/projects", body{"name": "visible"})["uuid"].(string)
	other := root.must("POST", "/v1/projects", body{"name": "hidden-project"})["uuid"].(string)
	root.sees(path, "Member access", "Full access", "visible")
	x.browser().redirects(path, "/login")
	member := x.login(u.Str("email"), rootPassword)
	member.must("POST", "/ui/team/switch", body{"team": 0})
	member.refused(403, "", "PATCH", "/ui"+path, body{"grant_root": []any{"team"}})
	root.refused(404, "", "PATCH", "/ui/team/members/0/access", body{})
	root.refused(422, "scope", "PATCH", "/ui"+path, body{"grant_read": []any{"project:bad"}})
	root.refused(422, "level", "PATCH", "/ui"+path, body{"access": []any{body{"scope": "team", "levels": []any{}}}})
	root.refused(422, "valid member access", "POST", "/ui/team/invitations", body{"role": "member", "email": "next@site.com", "grant_read": []any{"resource:wrong"}})
	secret, token := api.CreateToken(db, u.ID(), 0, "full team", []string{"read"}, nil)
	root.must("PATCH", "/ui"+path, body{"grant_deploy": []any{"project:" + project}})
	member.sees("/projects", "visible")
	for _, b := range []*browser{member, root} {
		items := b.must("GET", "/ui/search?q=hidden-project", nil)["items"].([]any)
		if (len(items) > 0) != (b == root) {
			t.Error("search scope", items)
		}
	}
	if status, _ := member.open("/project/" + other); status == 200 {
		t.Error("hidden project opened")
	}
	for _, page := range []string{path, "/servers", "/sources"} {
		if status, _ := member.open(page); status == 200 {
			t.Error("scoped member opened", page)
		}
	}
	req, _ := http.NewRequest("GET", x.url+"/api/v1/projects", nil)
	req.Header.Set("Authorization", "Bearer "+secret)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 403 || !db.Exists("audit_events", "event='api.auth.token_exceeds_access'") {
		t.Fatal("overprivileged token was not refused")
	}
	if !db.Exists("audit_events", "event='ui.team_member.access_updated'") || !db.Exists("personal_access_tokens", "id=?", token.ID()) {
		t.Fatal("access event or token missing")
	}
	root.must("PATCH", "/ui"+path, body{"access": []any{}})
	if db.Value("SELECT access FROM team_user WHERE user_id=? AND team_id=0", u.ID()) != "[]" {
		t.Fatal("empty access became default")
	}
}

func TestAccessPresets(t *testing.T) {
	x := start(t)
	b := x.root()
	project := b.must("POST", "/v1/projects", body{"name": "new"})["uuid"].(string)
	for name, want := range map[string]string{"viewer": "read", "developer": "deploy", "operator": "delete", "full": "root"} {
		email := name + "@example.com"
		b.must("POST", "/ui/team/invitations", body{"email": email, "role": "member", "preset": name, "project": "project:" + project})
		row := x.app.DB.One("team_invitations", "email=?", email).List("access")[0].(body)
		if !contains(row["levels"], want) || name == "developer" && row["uuid"] != project {
			t.Fatal(row)
		}
	}
}

func TestTeamTokenAccess(t *testing.T) {
	x := start(t)
	d := x.app.DB
	x.app.UpdateSettings(body{"is_api_enabled": true})
	u := x.user("reader@example.org")
	d.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", u.ID())
	call := func(token, method, path, data string, want int) string {
		t.Helper()
		req := httptest.NewRequest(method, "/api/v1/"+path, strings.NewReader(data))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		out := httptest.NewRecorder()
		x.web.api.ServeHTTP(out, req)
		if out.Code != want {
			t.Errorf("%s %s: %d want %d %.150s", method, path, out.Code, want, out.Body.String())
		}
		return out.Body.String()
	}
	for _, role := range []string{"member", "admin"} {
		d.Exec("UPDATE team_user SET role=? WHERE user_id=? AND team_id=0", role, u.ID())
		token := func(level string) string {
			secret, _ := api.CreateToken(d, u.ID(), 0, level, strings.Fields(level), nil)
			return secret
		}
		read := token("read")
		for _, path := range []string{"teams", "team", "teams/current", "teams/0"} {
			if result := call(read, "GET", path, "", 200); strings.Contains(result, "reader Team") || !strings.Contains(result, "Root Team") {
				t.Error(path)
			}
		}
		call(read, "GET", "teams/999", "", 404)
		for _, path := range []string{"team/members", "teams/current/members", "teams/0/members"} {
			result := call(read, "GET", path, "", 200)
			if !strings.Contains(result, "reader@example.org") || strings.Contains(result, "two_factor_confirmed_at") != (role == "admin") || strings.Contains(result, "force_password_reset") != (role == "admin") {
				t.Error(role, path)
			}
		}
		const change = `{"is_build_server_fallback_enabled":false}`
		call(read, "PATCH", "team", change, 403)
		for _, level := range []string{"root", "read write", "read deploy"} {
			secret := token(level)
			if role == "member" {
				call(secret, "GET", "team", "", 403)
				call(secret, "PATCH", "team", change, 403)
			} else {
				call(secret, "GET", "team", "", 200)
			}
		}
		if role == "admin" {
			write := token("write")
			call(write, "PATCH", "team", `{"extra":1}`, 422)
			call(write, "PATCH", "team", `{"is_build_server_fallback_enabled":"bad"}`, 422)
			d.Exec("UPDATE teams SET is_build_server_fallback_enabled=1 WHERE id=0")
			call(write, "PATCH", "team", change, 200)
			if d.Find("teams", 0).Bool("is_build_server_fallback_enabled") || !d.Exists("audit_events", "event='api.team.updated'") {
				t.Error("missing update or audit")
			}
		}
	}
}

func TestInvitePrivileges(t *testing.T) {
	x := start(t)
	d := x.app.DB
	root := x.root()
	root.refused(400, "root user cannot", "DELETE", "/ui/team/members/0", nil)
	u := x.user("colleague@example.com")
	b := x.login(u.Str("email"), rootPassword)
	d.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", u.ID())
	b.must("POST", "/ui/team/switch", body{"team": 0})
	for _, role := range []string{"member", "admin", "owner"} {
		d.Exec("UPDATE team_user SET role=? WHERE user_id=? AND team_id=0", role, u.ID())
		for _, invite := range []string{"member", "admin", "owner"} {
			data := body{"role": invite, "email": role + "-" + invite + "@example.org"}
			const path = "/ui/team/invitations"
			if role == "member" {
				b.refused(403, "", "POST", path, data)
				data["via"] = "email"
				b.refused(403, "", "POST", path, data)
			} else if role == "admin" && invite == "owner" {
				b.refused(400, "Admins cannot invite owners", "POST", path, data)
			} else {
				x.app.UpdateSettings(body{"fqdn": "https://control.example.org"})
				result := b.must("POST", path, data)
				if !strings.HasPrefix(result["show"].(body)["value"].(string), "https://control.example.org/auth/link?") {
					t.Error("wrong origin")
				}
			}
		}
	}
}

func TestMemberTokenLifecycle(t *testing.T) {
	x := start(t)
	b := x.root()
	d := x.app.DB
	u := x.user("token@example.org")
	d.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", u.ID())
	path := "/ui/team/members/" + u.Str("id")
	issue := func() int64 { _, r := api.CreateToken(d, u.ID(), 0, "lifecycle", []string{"read"}, nil); return r.ID() }
	id := issue()
	b.must("PATCH", path, body{"role": "owner"})
	if d.Find("personal_access_tokens", id) == nil {
		t.Fatal("promotion revoked token")
	}
	for _, role := range []string{"admin", "member", ""} {
		method := "PATCH"
		if role == "" {
			method = "DELETE"
		}
		before := d.Value("SELECT role FROM team_user WHERE team_id=0 AND user_id=?", u.ID())
		d.Exec("CREATE TRIGGER prevent_revoke BEFORE DELETE ON personal_access_tokens BEGIN SELECT RAISE(ABORT, 'revocation failed'); END")
		b.refused(500, "", method, path, body{"role": role})
		d.Exec("DROP TRIGGER prevent_revoke")
		if d.Value("SELECT role FROM team_user WHERE team_id=0 AND user_id=?", u.ID()) != before || d.Find("personal_access_tokens", id) == nil {
			t.Fatal("partial role change")
		}
		b.must(method, path, body{"role": role})
		if d.Find("personal_access_tokens", id) != nil {
			t.Fatal("stale token", role)
		}
		if role != "" {
			id = issue()
		}
	}
}
