package main

import (
	"fmt"
	"github.com/zontaggio/lighter/internal/store"
	"io"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/zontaggio/lighter/internal/account"
	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/session"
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
	a.DB.Exec("INSERT INTO sessions(id,user_id,payload,last_activity) VALUES('open',0,'{}',?)", time.Now().Unix())
	if err := run("root:reset-password", "one\none\n"); err != nil {
		t.Fatal(err)
	}
	if a.DB.Exists("sessions", "id='open'") {
		t.Error("the old password still has a session")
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

func TestRootCheck(t *testing.T) {
	a := apptest.New(t)
	t.Setenv("DATA_DIR", a.DataDir)
	t.Setenv("APP_KEY", a.AppKey)
	t.Setenv("ROOT_USER_EMAIL", "ana@example.com")
	t.Setenv("ROOT_USER_PASSWORD", "weakpassword1")
	if err := rootCheck(nil); err != nil {
		t.Error("an existing account is refused:", err)
	}
	a.DB.Exec("DELETE FROM users WHERE id=0")
	if err := rootCheck(nil); err == nil || !strings.Contains(err.Error(), "uppercase") || !strings.Contains(err.Error(), "symbol") || strings.Contains(err.Error(), "weakpassword1") {
		t.Error(err)
	}
	t.Setenv("ROOT_USER_PASSWORD", "")
	if err := rootCheck(nil); err != nil {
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

func TestDeleteOwnedResources(t *testing.T) {
	a := apptest.New(t)
	t.Setenv("DATA_DIR", a.DataDir)
	t.Setenv("APP_KEY", a.AppKey)
	d := a.DB
	user := account.Create(a, d, "Jane", "jane@example.com", "password")
	other := account.Create(a, d, "Kim", "kim@example.com", "password")
	own := d.One("team_user", "user_id=?", user.ID()).Int("team_id")
	shared := d.Create("teams", map[string]any{"name": "shared"}).ID()
	member := d.Create("teams", map[string]any{"name": "member"}).ID()
	d.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(?,?,'owner'),(?,?,'admin'),(?,?,'member'),(?,?,'owner')", shared, user.ID(), shared, other.ID(), member, user.ID(), member, other.ID())
	var created []*store.Row
	for _, team := range []int64{own, shared, member} {
		host := d.Create("servers", map[string]any{"name": "host", "ip": fmt.Sprint("192.0.2.", team), "team_id": team, "private_key_id": 0})
		place := d.One("standalone_dockers", "server_id=?", host.ID())
		p := d.Create("projects", map[string]any{"name": "p", "team_id": team})
		where := map[string]any{"name": "db", "environment_id": d.One("environments", "project_id=?", p.ID()).ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": place.ID()}
		redis := d.Create("standalone_redis", where)
		where["mariadb_password"], where["mariadb_root_password"] = "x", "x"
		created = append(created, host, redis, d.Create("standalone_mariadbs", where))
	}
	d.Create("github_apps", map[string]any{"name": "source", "team_id": own, "api_url": "https://api.github.com", "html_url": "https://github.com"})
	_, servers, resources := account.OwnedAlone(d, user.ID())
	if len(servers) != 1 || len(resources) != 2 || resources[0].ID() != resources[1].ID() && resources[0].T == resources[1].T {
		t.Fatal(servers, resources)
	}
	email := user.Str("email")
	if err := adminDeleteUser([]string{email, "--dry-run", "--delete-resources"}); err != nil || d.Value("SELECT 1 FROM jobs WHERE kind='delete_resource'") != nil {
		t.Fatal("preview", err)
	}
	if adminDeleteUser([]string{email, "--auto-confirm"}) == nil {
		t.Fatal("deleted an account with resources")
	}
	if err := adminDeleteUser([]string{email, "--auto-confirm", "--delete-resources"}); err != nil || d.Find("users", user.ID()) == nil {
		t.Fatal(err)
	}
	if n := len(d.Rows("SELECT 1 FROM jobs WHERE kind IN ('delete_resource','delete_server')")); n != 3 {
		t.Fatal(n, "jobs")
	}
	for i, r := range created {
		if gone := d.One(r.T.Name, "id=?", r.ID()) == nil; gone != (i < 3) {
			t.Error(r.T.Name, i, gone)
		}
	}
	for _, r := range created[:3] { // what the jobs do
		d.Purge(r)
	}
	if err := adminDeleteUser([]string{email, "--auto-confirm", "--delete-resources"}); err != nil || d.Find("users", user.ID()) != nil || d.Find("teams", own) != nil {
		t.Fatal(err)
	}
	if d.Find("teams", shared) == nil || d.One("team_user", "team_id=? AND user_id=?", shared, other.ID()).Str("role") != "owner" {
		t.Error("the other member did not get the shared team")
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
		path := dir + "/lighter.db"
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

func TestRunningDeployments(t *testing.T) {
	a := apptest.New(t)
	db := a.DB
	p := db.Create("projects", map[string]any{"name": "test", "team_id": 0})
	e := db.One("environments", "project_id=?", p.ID())
	r := db.Create("applications", map[string]any{"name": "example", "environment_id": e.ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": 0, "git_repository": "demo", "git_branch": "main", "build_pack": "dockerfile"})
	db.Create("application_deployment_queues", map[string]any{"application_id": r.ID(), "application_name": "example", "server_name": "server", "status": "in_progress", "deployment_url": "https://example.org/deployment", "deployment_uuid": "abc", "horizon_job_id": "job"})
	host, _ := os.Hostname()
	for _, tc := range []struct {
		name    string
		timeout int
	}{{"scheduled_task", 300}, {"scheduled_database_backup", 3600}, {"scheduled_volume_backup", 7200}} {
		data := map[string]any{"timeout": tc.timeout, "frequency": "daily", "team_id": 0}
		switch tc.name {
		case "scheduled_task":
			data["name"], data["command"] = "demo", "true"
		case "scheduled_database_backup":
			data["database_id"], data["database_type"] = 1, app.Class("standalone_postgresqls")
		default:
			data["backupable_id"], data["backupable_type"] = 1, app.Class("local_persistent_volumes")
		}
		job := db.Create(tc.name+"s", data)
		for _, state := range []string{"running", "success", "other"} {
			fields := map[string]any{tc.name + "_id": job.ID(), "status": state}
			if state == "other" {
				fields["worker_host"], fields["status"] = "other-host", "running"
			}
			run := db.Create(tc.name+"_executions", fields)
			if state == "running" {
				if run.Str("worker_host") != host {
					t.Fatal(tc.name)
				}
				if tc.name == "scheduled_volume_backup" {
					db.Update(run, map[string]any{"worker_host": nil})
				}
			}
		}
	}
	var out strings.Builder
	for i, mins := range []int{0, 30, 70, 130} {
		out.Reset()
		showRunning(a, &out, false, time.Now().Add(time.Duration(mins)*time.Minute))
		if out.String() != fmt.Sprintf("\n=== Running Deployments ===\nTotal active deployments: 1\nTotal running scheduled jobs: %d\n", 3-i) {
			t.Fatal(out.String())
		}
	}
	out.Reset()
	showRunning(a, &out, true, time.Now())
	for _, want := range []string{"Deployment #1:", "Application: example", "Server: server", "Started: ", "URL: https://example.org/deployment", "Team members: " + db.Find("users", 0).Str("email"), "Horizon Job ID: job"} {
		if !strings.Contains(out.String(), want) {
			t.Error(want, out.String())
		}
	}
}
