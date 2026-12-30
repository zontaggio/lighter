package main

import (
	"io"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"jangada/internal/account"
	"jangada/internal/api"
	"jangada/internal/app"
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

func TestRootCommands(t *testing.T) {
	a := apptest.New(t)
	t.Setenv("DATA_DIR", a.DataDir)
	t.Setenv("APP_KEY", a.AppKey)
	old := os.Stdin
	defer func() { os.Stdin = old }()
	run := func(name, input string) error {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		w.WriteString(input)
		w.Close()
		os.Stdin = r
		return commands[name](nil)
	}
	if run("root:reset-password", "a\nb\n") == nil || run("root:change-email", "broken\n") == nil {
		t.Fatal("invalid input")
	}
	if err := run("root:reset-password", "one\none\n"); err != nil {
		t.Fatal(err)
	}
	if err := run("root:change-email", "New@example.com\n"); err != nil {
		t.Fatal(err)
	}
	u := a.DB.Find("users", 0)
	if u.Str("email") != "new@example.com" || !app.CheckPassword(u.Str("password"), "one") {
		t.Fatal("root unchanged")
	}
	a.DB.Create("users", map[string]any{"name": "Taken", "email": "taken@example.com", "password": "x"})
	if run("root:change-email", "taken@example.com\n") == nil {
		t.Fatal("duplicate email")
	}
	a.DB.Exec("DELETE FROM users WHERE id=0")
	if err := run("root:change-email", "free@example.com\n"); err == nil || !strings.Contains(err.Error(), "Root user not found") {
		t.Error(err)
	}
}

func TestRekey(t *testing.T) {
	a := apptest.New(t)
	t.Setenv("DATA_DIR", a.DataDir)
	t.Setenv("APP_KEY", a.AppKey)
	d := a.DB
	for _, issuer := range []string{"https://old.example", "https://new.example"} {
		d.Create("oauth_identities", map[string]any{"user_id": 0, "provider": "gitlab", "issuer": issuer, "provider_user_id": "123"})
	}
	args := []string{"gitlab", "--from=OLD.example/", "--to=new.example", "--force"}
	if rekey(args) == nil {
		t.Fatal("accepted conflict")
	}
	d.Exec("DELETE FROM oauth_identities WHERE issuer='https://new.example'")
	if err := rekey(args); err != nil || !d.Exists("oauth_identities", "issuer='https://new.example'") {
		t.Fatal("move failed", err)
	}
}

func TestAdminDeleteUser(t *testing.T) {
	a := apptest.New(t)
	t.Setenv("DATA_DIR", a.DataDir)
	t.Setenv("APP_KEY", a.AppKey)
	d := a.DB
	user := account.Create(a, d, "Jane", "jane@example.com", "password")
	if adminDeleteUser([]string{d.Find("users", 0).Str("email"), "--auto-confirm"}) == nil {
		t.Fatal("root deletion")
	}
	if err := adminDeleteUser([]string{user.Str("email"), "--dry-run"}); err != nil || d.Find("users", user.ID()) == nil {
		t.Fatal("preview", err)
	}
	if err := adminDeleteUser([]string{user.Str("email"), "--auto-confirm"}); err != nil || d.Find("users", user.ID()) != nil {
		t.Fatal("delete", err)
	}
}

func TestDeleteServices(t *testing.T) {
	a := apptest.New(t)
	api.New(a)
	db := a.DB
	p := db.Create("projects", map[string]any{"name": "cli", "team_id": 0})
	e := db.One("environments", "project_id=?", p.ID())
	db.Create("services", map[string]any{"name": "demo", "server_id": 0, "environment_id": e.ID(), "docker_compose_raw": "services: {}"})
	for _, answer := range []string{"no", "yes"} {
		if err := selectDeletion(a, strings.NewReader("Service\n1\n"+answer+"\n"), io.Discard); err != nil {
			t.Fatal(err)
		}
		if queued := db.Value("SELECT 1 FROM jobs WHERE kind='delete_resource'") != nil; queued != (answer == "yes") {
			t.Fatal(answer, queued)
		}
	}
}

func TestMaintenanceCommands(t *testing.T) {
	a := apptest.New(t)
	t.Setenv("DATA_DIR", a.DataDir)
	t.Setenv("APP_KEY", a.AppKey)
	run := func(name string, args ...string) {
		t.Helper()
		if err := commands[name](args); err != nil {
			t.Fatal(name, err)
		}
	}
	for _, v := range []string{"nightly", "preview", "stable"} {
		run("app:update-channel", v)
	}
	d := a.DB
	if d.Find("instance_settings", 0).Str("previous_update_channel") != "nightly" || commands["app:update-channel"]([]string{"invalid"}) == nil {
		t.Error("channel")
	}
	r := d.Create("projects", map[string]any{"name": "São!  Test", "team_id": 0})
	run("cleanup:names", "--dry-run")
	if d.Find("projects", r.ID()).Str("name") != "São!  Test" {
		t.Fatal("dry run changed name")
	}
	run("cleanup:names", "--force", "--backup", "--model=Project")
	if d.Find("projects", r.ID()).Str("name") != "São Test" {
		t.Error("name")
	}
	d.Exec("INSERT INTO sessions(id,payload,last_activity) VALUES('old','{}',0)")
	run("cleanup:database")
	if !d.Exists("sessions", "id='old'") {
		t.Fatal("preview deleted")
	}
	run("cleanup:database", "--yes")
	if d.Exists("sessions", "id='old'") {
		t.Error("expired session remains")
	}
	run("servers:close-data-directory", "--dry-run")
	if d.Value("SELECT 1 FROM jobs WHERE kind='close_server_data_directory'") != nil {
		t.Error("dry run queued work")
	}
	run("servers:close-data-directory")
	run("traefik:check-version")
	run("cleanup:unreachable-servers")
	d.Create("scheduled_database_backups", map[string]any{"database_type": "instance", "database_id": 0, "team_id": 0, "frequency": "every_minute", "enabled": true})
	run("scheduled:diagnostics", "--type=server-jobs")
	if d.Count("scheduled_job_states", "1") != 0 {
		t.Error("diagnostics consumed a schedule")
	}
	run("logs:scheduled", "--date=2025-01-01")
	if commands["logs:scheduled"]([]string{"--date=invalid;"}) == nil {
		t.Error("invalid date")
	}
	run("schedule:run-manual", "--dry-run")
	run("schedule:run-manual", "--frequency=daily")
	run("scheduled:dispatch", "--type=tasks")
	if d.Value("SELECT 1 FROM jobs WHERE kind='database_backup'") != nil {
		t.Error("filter ignored")
	}
	run("scheduled:dispatch")
	run("scheduled:dispatch")
	for _, kind := range []string{"close_server_data_directory", "check_traefik_version", "cleanup_unreachable_servers", "database_backup"} {
		if d.Value("SELECT count(*) FROM jobs WHERE kind=?", kind) != int64(1) {
			t.Error(kind)
		}
	}
	run("schedule:run-manual", "--type=backups", "--frequency=every_minute", "--max=1")
	if d.Value("SELECT count(*) FROM jobs WHERE kind='database_backup'") != int64(2) {
		t.Error("manual backup")
	}

}
func TestImportPreservesExistingTarget(t *testing.T) {
	for _, data := range []string{"not a database", ""} {
		dir := t.TempDir()
		t.Setenv("DATA_DIR", dir)
		path := dir + "/jangada.db"
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if err := importCoolify(nil); err == nil || !strings.Contains(err.Error(), "already exists") {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(path); err != nil || string(b) != data {
			t.Fatal("existing target changed")
		}
	}
}
