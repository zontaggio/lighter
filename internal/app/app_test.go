package app

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"jangada/internal/access"
	"jangada/internal/sshkey"
	"jangada/internal/store"
)

func start(t *testing.T) *App {
	t.Helper()
	dir := t.TempDir()
	key, _, _ := sshkey.Generate(0)
	os.MkdirAll(filepath.Join(dir, "ssh/keys"), 0o700)
	os.WriteFile(filepath.Join(dir, "ssh/keys/id.deploy@host.docker.internal"), []byte(key), 0o600)
	t.Setenv("ROOT_USER_EMAIL", "Root@Example.com")
	t.Setenv("ROOT_USER_PASSWORD", "Str0ng!pass")
	a, err := New(Config{DataDir: dir, AppKey: "base64:MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE="})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	return a
}

func TestSeed(t *testing.T) {
	a := start(t)
	d := a.DB
	u := d.Find("users", 0)
	if u.Str("email") != "root@example.com" || !CheckPassword(u.Str("password"), "Str0ng!pass") || CheckPassword(u.Str("password"), "x") {
		t.Error("root user", u.Str("email"))
	}
	if d.One("team_user", "team_id = 0 AND user_id = 0").Str("role") != "owner" || a.Settings().Bool("is_registration_enabled") {
		t.Error("root team or registration")
	}
	s := d.Find("servers", 0)
	if s.Str("user") != "deploy" || !store.ToBool(s.Map("proxy")["redirect_enabled"]) || d.Find("standalone_dockers", 0) == nil {
		t.Error("localhost", s.Str("user"), s.Map("proxy"))
	}
	a.seed()
	for table, want := range map[string]int64{"servers": 1, "email_notification_settings": 1, "oauth_settings": 11, "shared_environment_variables": 2} {
		if n := d.Count(table, "1"); n != want {
			t.Errorf("%s has %d rows, want %d", table, n, want)
		}
	}
}

func TestHooks(t *testing.T) {
	a := start(t)
	d := a.DB.As(&By{Actor: &access.Actor{DB: a.DB, User: a.DB.Find("users", 0)}, IP: "10.0.0.1"})
	p := d.Create("projects", map[string]any{"name": "<b>One</b>", "team_id": 0})
	env := d.One("environments", "project_id = ?", p.ID())
	if p.Str("name") != "One" || env.Str("name") != "production" {
		t.Error("project", p.Str("name"))
	}
	app := d.Create("applications", map[string]any{"name": "web", "environment_id": env.ID(), "destination_id": 0, "destination_type": Class("standalone_dockers"), "build_pack": "nixpacks",
		"git_repository": " a/b ", "git_branch": "main", "ports_exposes": "3000", "fqdn": "https://Example.com:8443,https://www.example.com"})
	if app.Str("git_repository") != "a/b" || len(app.Str("manual_webhook_secret_gitea")) != 40 {
		t.Error("application", app.Str("git_repository"))
	}
	if n := d.Count("environment_variables", "resourceable_id = ?", app.ID()); n != 2 {
		t.Error("variable and its preview copy:", n)
	}
	e := d.One("audit_events", "event = 'ui.application.created'")
	if e == nil || e.Str("description") != "web Created" || e.Str("actor_email") != "root@example.com" || e.Str("ip_address") != "10.0.0.1" {
		t.Error("audit", e)
	}
	d.Purge(app)
	d.Delete(p)
	if d.Count("environment_variables", "1")+d.Count("application_settings", "1")+d.Count("environments", "1") != 0 {
		t.Error("rows are left after the project is deleted")
	}
}

func TestDuplicateKeyIsRefused(t *testing.T) {
	a := start(t)
	defer func() {
		if p, ok := recover().(*Problem); !ok || p.Status != 422 {
			t.Error("the key was accepted twice")
		}
	}()
	a.DB.Create("private_keys", map[string]any{"name": "again", "team_id": 0, "private_key": a.DB.Find("private_keys", 0).Str("private_key")})
}

func TestJobsRetryAndRunOnce(t *testing.T) {
	a := start(t)
	runs := make(chan int, 9)
	a.Jobs.Register("flaky", Kind{Tries: 2, Run: func(j Job) error {
		runs <- j.Attempt
		if j.Attempt == 1 {
			return errors.New("again")
		}
		return nil
	}})
	at := time.Now().Add(20 * time.Millisecond)
	a.Jobs.PushAt(at, "k", "flaky", nil)
	a.Jobs.PushAt(at, "k", "flaky", nil)
	a.Jobs.Start()
	if first, second := <-runs, <-runs; first != 1 || second != 2 {
		t.Error(first, second)
	}
	a.Jobs.Drain()
	if len(runs) != 0 || a.DB.Value("SELECT count(*) FROM jobs") != int64(0) {
		t.Error("the job ran too often, or it is still stored")
	}
}
