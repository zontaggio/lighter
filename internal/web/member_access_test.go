package web

import (
	"net/http"
	"testing"

	"jangada/internal/api"
)

func TestMemberAccess(t *testing.T) {
	x := start(t)
	root := x.root()
	u := x.user("member@test.com")
	db := x.app.DB
	db.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", u.ID())
	path := "/team/members/" + u.Str("id") + "/access"
	project := root.must("POST", "/v1/projects", body{"name": "visible"})["uuid"].(string)
	root.must("POST", "/v1/projects", body{"name": "other"})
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
