package account

import (
	"testing"

	"jangada/internal/apptest"
	"jangada/internal/store"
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
	DeleteTeam(a, d, d.Find("teams", id), admin.ID())
	next := d.One("team_user", "user_id = ?", admin.ID()).Int("team_id")
	DeleteUser(a, d, admin)
	if d.Find("teams", next) != nil || d.Find("teams", id) != nil {
		t.Fatal("personal team remains")
	}
}

func TestPurgeTeam(t *testing.T) {
	d := apptest.New(t).DB
	if PurgeTeamData(d, d.Find("teams", 0)) == nil {
		t.Fatal("root team purge")
	}
	team := d.Create("teams", map[string]any{"name": "test"})
	p := d.Create("projects", map[string]any{"team_id": team.ID(), "name": "project"})
	e := d.One("environments", "project_id = ?", p.ID())
	s := d.Create("servers", map[string]any{"name": "server", "team_id": team.ID(), "ip": "example.test", "private_key_id": 0})
	r := d.Create("services", map[string]any{"name": "sample", "environment_id": e.ID(), "server_id": s.ID(), "docker_compose_raw": "services: {}"})
	d.Delete(r)
	if err := PurgeTeamData(d, team); err != nil || d.Find("teams", team.ID()) == nil || d.Count("email_notification_settings", "team_id = ?", team.ID()) != 1 {
		t.Fatal("purge", err)
	}
	if err := DeleteTeamData(d, team); err != nil {
		t.Fatal(err)
	}
	if d.Find("teams", team.ID()) != nil || d.Find("projects", p.ID()) != nil || d.Value("SELECT 1 FROM services WHERE id = ?", r.ID()) != nil || d.Find("servers", 0) == nil {
		t.Fatal("unexpected records")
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
