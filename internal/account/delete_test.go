package account

import (
	"net/url"
	"testing"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/store"
)

func TestAccountRemoval(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	if len(AccountBlockers(d, d.Find("users", 0))) == 0 || DeleteTeamData(d, d.Find("teams", 0)) == nil {
		t.Fatal("root removed")
	}
	user := func(name string) *store.Row {
		return d.Create("users", map[string]any{"name": name, "email": name + "@example.test", "password": "x"})
	}
	owner, admin := user("owner"), user("admin")
	id := d.One("team_user", "user_id = ?", owner.ID()).Int("team_id")
	project := d.Create("projects", map[string]any{"name": "project", "team_id": id})
	if len(AccountBlockers(d, owner)) == 0 {
		t.Fatal("nonempty team")
	}
	m := d.Create("team_user", map[string]any{"user_id": admin.ID(), "team_id": id, "role": "member"})
	if len(AccountBlockers(d, owner)) == 0 {
		t.Fatal("missing replacement")
	}
	d.Update(m, map[string]any{"role": "admin"})
	DeleteUser(a, d, owner)
	if d.Find("team_user", m.ID()).Str("role") != "owner" || d.Find("users", owner.ID()) != nil {
		t.Fatal("transfer")
	}
	if len(TeamBlockers(d, id)) == 0 {
		t.Fatal("project exists")
	}
	d.Delete(project)
	wide := d.Create("github_apps", map[string]any{"api_url": "https://api.github.com", "html_url": "https://github.com", "name": "shared", "is_system_wide": true, "team_id": id})
	DeleteTeam(a, d, d.Find("teams", id), admin.ID())
	if src := d.Find("github_apps", wide.ID()); src == nil || src.Int("team_id") != 0 {
		t.Fatal("lost shared source")
	}
	next := d.One("team_user", "user_id = ?", admin.ID()).Int("team_id")
	DeleteUser(a, d, admin)
	if d.Find("teams", next) != nil || d.Find("teams", id) != nil {
		t.Fatal("personal team remains")
	}
}

func TestDeleteTeamData(t *testing.T) {
	d := apptest.New(t).DB
	team := d.Create("teams", map[string]any{"name": "test"})
	p := d.Create("projects", map[string]any{"team_id": team.ID(), "name": "project"})
	e := d.One("environments", "project_id = ?", p.ID())
	s := d.Create("servers", map[string]any{"name": "server", "team_id": team.ID(), "ip": "example.test", "private_key_id": 0})
	r := d.Create("services", map[string]any{"name": "sample", "environment_id": e.ID(), "server_id": s.ID(), "docker_compose_raw": "services: {}"})
	d.Delete(r)
	if err := DeleteTeamData(d, team); err != nil {
		t.Fatal(err)
	}
	if d.Find("teams", team.ID()) != nil || d.Find("projects", p.ID()) != nil || d.Value("SELECT 1 FROM services WHERE id = ?", r.ID()) != nil || d.Find("servers", 0) == nil {
		t.Fatal("unexpected records")
	}
}

func TestInvitationCleanup(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	for _, scenario := range []string{"alone", "pending", "joined", "sole", "expired", "expired-joined"} {
		team := d.Create("teams", map[string]any{"name": scenario, "personal_team": false})
		email := scenario + "@example.test"
		i := Invite(a, d, d.Find("teams", 0), email, "member", "link", nil)
		u := d.One("users", "email=?", email)
		switch scenario {
		case "pending":
			Invite(a, d, team, email, "member", "link", nil)
		case "joined", "sole", "expired-joined":
			if scenario != "sole" {
				d.Create("team_user", map[string]any{"team_id": team.ID(), "user_id": 0, "role": "owner"})
			}
			d.Create("team_user", map[string]any{"team_id": team.ID(), "user_id": u.ID(), "role": "member"})
		}
		if scenario == "expired" || scenario == "expired-joined" {
			d.Exec("UPDATE team_invitations SET created_at=? WHERE id=?", store.Now().AddDate(0, 0, -4), i.ID())
			i = d.Find("team_invitations", i.ID())
			if !Expired(i) {
				t.Fatal(scenario)
			}
		}
		Withdraw(a, d, i)
		if (d.Find("users", u.ID()) == nil) != (scenario == "alone" || scenario == "expired") {
			t.Fatal(scenario)
		}
	}
}

func TestSystemGitSources(t *testing.T) {
	for _, action := range []string{"user", "team", "records"} {
		a := apptest.New(t)
		d := a.DB
		user := d.Create("users", map[string]any{"name": "owner", "email": "owner@example.test", "password": "x"})
		team := d.Find("teams", d.One("team_user", "user_id=?", user.ID()).Int("team_id"))
		var globals, locals []*store.Row
		for _, table := range []string{"github_apps", "gitea_apps", "gitlab_apps"} {
			git := func(id int64, global bool) *store.Row {
				return d.Create(table, map[string]any{"name": "source", "team_id": id, "is_system_wide": global, "html_url": "https://example.test", "api_url": "https://example.test"})
			}
			globals = append(globals, git(team.ID(), true), git(0, true))
			if action == "records" {
				locals = append(locals, git(team.ID(), false))
			}
		}
		if action == "records" && len(TeamBlockers(d, team.ID())) == 0 {
			t.Fatal("private sources do not block deletion")
		}
		switch action {
		case "records":
			app.DeleteTeamRecords(d, team)
		case "user":
			DeleteUser(a, d, user)
		case "team":
			DeleteTeam(a, d, team, user.ID())
		}
		for _, r := range locals {
			if d.Find(r.T.Name, r.ID()) != nil {
				t.Error("local source survived", r.T.Name)
			}
		}
		for _, g := range globals {
			if got := d.Find(g.T.Name, g.ID()); got == nil || got.Int("team_id") != 0 {
				t.Error("lost global git source")
			}
		}
	}
}

func TestInstanceCleanup(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	old := store.Now().AddDate(0, 0, -5)
	for _, email := range []string{"old@example.test", "new@example.test"} {
		d.Create("team_invitations", map[string]any{"team_id": 0, "email": email, "link": "example"})
	}
	d.Exec("UPDATE team_invitations SET created_at=? WHERE email='old@example.test'", old)
	d.Exec("UPDATE users SET pending_email='change@example.test',email_change_code_expires_at=?", old)
	for _, id := range []int{0, 99} {
		d.Create("notification_throttles", map[string]any{"notifiable_type": `App\Models\Server`, "notifiable_id": id, "notification": "test", "sent_at": old})
	}
	if err := Cleanup(a); err != nil {
		t.Fatal(err)
	}
	if d.Count("team_invitations", "1") != 1 || d.Exists("team_invitations", "email='old@example.test'") || d.Exists("users", "pending_email IS NOT NULL") || d.Count("notification_throttles", "1") != 1 || d.Exists("notification_throttles", "notifiable_id=99") {
		t.Fatal("incorrect cleanup")
	}
}

func TestAccountBaseURL(t *testing.T) {
	a := apptest.New(t)
	a.URL = "http://control.example/"
	for _, tc := range []struct{ domain, v4, v6, want string }{
		{"https://example.test/", "192.0.2.4", "::1", "https://example.test"}, {"", "192.0.2.4", "::1", "http://192.0.2.4:8000"}, {"", "", "[2a01:4f8::1]", "http://[2a01:4f8::1]:8000"}, {"", "", "", "http://control.example"},
	} {
		a.UpdateSettings(map[string]any{"fqdn": tc.domain, "public_ipv4": tc.v4, "public_ipv6": tc.v6})
		if got := BaseURL(a); got != tc.want {
			t.Error(got)
		}
	}
}

func TestTeamRemovalRollback(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	u := d.Create("users", map[string]any{"name": "owner", "email": "owner@example.test", "password": "x"})
	team := d.Find("teams", d.One("team_user", "user_id=?", u.ID()).Int("team_id"))
	d.Exec("CREATE TRIGGER refuse_team BEFORE DELETE ON teams BEGIN SELECT RAISE(ABORT,'failed'); END")
	for _, role := range []string{"owner", "admin", "member"} {
		d.Exec("UPDATE team_user SET role=? WHERE team_id=?", role, team.ID())
		func() {
			defer func() {
				if recover() == nil {
					t.Fatal(role)
				}
			}()
			DeleteTeam(a, d, team, u.ID())
		}()
		if d.Find("teams", team.ID()) == nil || Role(d, team.ID(), u.ID()) != role {
			t.Fatal("partial removal", role)
		}
		d.Exec("DROP TRIGGER IF EXISTS refuse_team")
	}
}

func TestTeamSources(t *testing.T) {
	d := apptest.New(t).DB
	team := d.Create("teams", map[string]any{"name": "old"})
	key := d.Create("private_keys", map[string]any{"team_id": team.ID(), "private_key": d.Find("private_keys", 0).Str("private_key"), "name": "unused"})
	if len(TeamBlockers(d, team.ID())) != 0 {
		t.Fatal("unused key blocks deletion")
	}
	for _, table := range []string{"github_apps", "gitlab_apps"} {
		d.Create(table, map[string]any{"id": 459, "team_id": team.ID(), "name": "source", "api_url": "https://example.test", "html_url": "https://example.test"})
	}
	if err := DeleteTeamData(d, team); err != nil {
		t.Fatal(err)
	}
	if d.Find("private_keys", key.ID()) != nil || d.Find("github_apps", 459) != nil || d.Find("gitlab_apps", 459) != nil {
		t.Fatal("team records remain")
	}
}

func TestInviteAgain(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	first := d.Find("teams", 0)
	second := d.Create("teams", map[string]any{"name": "second"})
	expire := func(i *store.Row) {
		d.Exec("UPDATE team_invitations SET created_at=? WHERE id=?", store.Now().AddDate(0, 0, -10), i.ID())
	}
	works := func(i *store.Row) bool {
		link, _ := url.Parse(i.Str("link"))
		if link.Path != "/auth/link" {
			return false
		}
		user, invitation := FromLink(d, link.Query().Get("token"))
		return user != nil && invitation != nil && invitation.ID() == i.ID()
	}
	invite := func(team *store.Row, email string) *store.Row {
		return Invite(a, d, team, email, "member", "link", nil)
	}

	old := invite(first, "new@example.org")
	other := invite(second, "new@example.org")
	if !works(old) || works(other) {
		t.Error("the second team replaced the login of the first")
	}
	expire(old)
	d.Delete(other)
	again := invite(first, "new@example.org")
	if !works(again) || works(old) || d.Count("team_invitations", "email='new@example.org'") != 1 {
		t.Error("invited again after the expiry")
	}
	expire(again)
	if third := invite(second, "new@example.org"); !works(third) {
		t.Error("an expired invitation of another team blocks the login")
	}

	for email, tc := range map[string]struct {
		fields map[string]any
		member bool
		magic  bool
	}{
		"left@example.org":   {map[string]any{"force_password_reset": true, "created_by_invitation": true}, false, true},
		"own@example.org":    {map[string]any{"force_password_reset": false}, false, false},
		"member@example.org": {map[string]any{"force_password_reset": true, "created_by_invitation": true}, true, false},
	} {
		u := Create(a, d, "x", email, "password")
		d.Update(u, tc.fields)
		if tc.member {
			d.Create("team_user", map[string]any{"team_id": second.ID(), "user_id": u.ID(), "role": "member"})
		} else {
			d.Exec("DELETE FROM team_user WHERE user_id=?", u.ID())
		}
		i := invite(first, email)
		if works(i) != tc.magic || (d.Find("users", u.ID()).Str("password") == u.Str("password")) == tc.magic {
			t.Error(email, i.Str("link"))
		}
	}
}
