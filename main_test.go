package main

import (
	"net/http/httptest"
	"testing"

	"jangada/internal/account"
	"jangada/internal/apptest"
	"jangada/internal/session"
)

func TestAllowSSOLink(t *testing.T) {
	a := apptest.New(t)
	t.Setenv("DATA_DIR", a.DataDir)
	t.Setenv("APP_KEY", a.AppKey)
	sessions := session.New(a)
	db := a.DB
	u := db.Create("users", map[string]any{"email": "invite@example.com", "created_by_invitation": true, "password": "temporary"})
	team := db.Ints("SELECT team_id FROM team_user WHERE user_id=?", u.ID())[0]
	db.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(?,0,'member')", team)
	account.Invite(a, db, db.Find("teams", team), "planted@example.com", "member", "link", nil)
	req := httptest.NewRequest("GET", "http://localhost/", nil)
	w := httptest.NewRecorder()
	sessions.Start(w, req, session.Session{User: u.ID(), Team: team})
	req.AddCookie(w.Result().Cookies()[0])
	x := sessions.Get(req)
	if sessions.User(x) == nil {
		t.Fatal("login failed")
	}
	if err := allowSSOLink([]string{"INVITE@example.com", "--force"}); err != nil {
		t.Fatal(err)
	}
	if sessions.User(x) != nil || !db.Find("users", u.ID()).Null("password") || db.Exists("team_invitations", "team_id=?", team) || account.Role(db, team, 0) != "" || !db.Exists("audit_events", "event='cli.user.sso_link_allowed'") {
		t.Fatal("handover incomplete")
	}
	if err := allowSSOLink([]string{"invite@example.com", "--force"}); err == nil {
		t.Fatal("account no longer belongs to an invitation")
	}
}
