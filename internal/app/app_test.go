package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/sshkey"
	"github.com/zontaggio/lighter/internal/store"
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
	t.Setenv("APP_ENV", "local")
	t.Setenv("DEV_SENTINEL_URL", "https://dev.example.test")
	t.Setenv("ROOT_USERNAME", "")
	a := start(t)
	d := a.DB
	if !d.Exists("server_settings", "server_id=0 AND sentinel_custom_url=?", "https://dev.example.test") {
		t.Fatal("development Sentinel URL")
	}
	u := d.Find("users", 0)
	if u.Str("name") != "Root User" || u.Str("email") != "root@example.com" || !CheckPassword(u.Str("password"), "Str0ng!pass") || CheckPassword(u.Str("password"), "x") {
		t.Error("root user", u.Str("email"))
	}
	if d.One("team_user", "team_id = 0 AND user_id = 0").Str("role") != "owner" || a.Settings().Bool("is_registration_enabled") {
		t.Error("root team or registration")
	}
	for _, stmt := range []string{"UPDATE team_user SET role='member' WHERE user_id=0", "DELETE FROM team_user WHERE user_id=0"} {
		d.Exec(stmt)
		if PersonalTeam(d, u) != 0 || d.Count("teams", "1") != 1 || !d.Exists("team_user", "team_id=0 AND user_id=0 AND role='owner'") {
			t.Error("failed to restore root membership")
		}
	}
	s := d.Find("servers", 0)
	if s.Str("user") != "deploy" || !store.ToBool(s.Map("proxy")["redirect_enabled"]) || d.Find("standalone_dockers", 0) == nil {
		t.Error("localhost", s.Str("user"), s.Map("proxy"))
	}
	for range 100 {
		value := randomMinute()
		m, err := strconv.Atoi(strings.TrimSuffix(value, " 0 * * *"))
		if err != nil || m < 0 || m >= 60 {
			t.Fatal(value)
		}
	}
	const custom = "45 1 * * *"
	d.Update(a.Settings(), map[string]any{"auto_update_frequency": custom})
	a.seed()
	if a.Settings().Str("auto_update_frequency") != custom {
		t.Fatal("replaced custom update schedule")
	}
	for table, want := range map[string]int64{"servers": 1, "email_notification_settings": 1, "oauth_settings": 11, "shared_environment_variables": 2} {
		if n := d.Count(table, "1"); n != want {
			t.Errorf("%s has %d rows, want %d", table, n, want)
		}
	}
	peer := d.Create("servers", map[string]any{"name": "peer", "ip": "192.0.2.1", "team_id": 0, "private_key_id": 0})
	jobs := d.Value("SELECT COUNT(*) FROM jobs")
	a.Remote = nil
	a.seed()
	if CA(d, peer.ID()) != nil || jobs != d.Value("SELECT COUNT(*) FROM jobs") {
		t.Error("seed contacted existing servers")
	}

}

func TestAdopt(t *testing.T) {
	a := start(t)
	c := a.Config
	b := a.DB.Create("scheduled_database_backups", map[string]any{"database_type": "instance", "database_id": 0, "team_id": 0, "frequency": "daily"})
	x := a.DB.Create("scheduled_database_backup_executions", map[string]any{"scheduled_database_backup_id": b.ID(), "status": "success", "filename": "/data/jangada/backups/jangada-20261230T000000Z-abcdefgh.tar.gz"})
	other := a.DB.Create("scheduled_database_backup_executions", map[string]any{"scheduled_database_backup_id": b.ID(), "status": "success", "filename": "/data/coolify/backups/shop.dmp"})
	a.DB.Close()
	old := filepath.Join(c.DataDir, "jangada.db")
	if err := os.Rename(c.Database(), old); err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second start finds nothing to do
		if err := c.Adopt(); err != nil {
			t.Fatal(err)
		}
	}
	if left, _ := filepath.Glob(old + "*"); left != nil {
		t.Error(left)
	}
	db, err := store.Open(c.Database(), c.AppKey)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if db.Find("users", 0).Str("email") != "root@example.com" {
		t.Error("the account is lost")
	}
	if got := db.Find(x.T.Name, x.ID()).Str("filename"); got != c.DataDir+"/backups/jangada-20261230T000000Z-abcdefgh.tar.gz" {
		t.Error(got)
	}
	if got := db.Find(x.T.Name, other.ID()).Str("filename"); got != "/data/coolify/backups/shop.dmp" {
		t.Error(got)
	}
	// A database with the new name always wins.
	if err := os.WriteFile(old, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := c.Adopt(); err != nil {
		t.Error(err)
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
	a.UpdateSettings(map[string]any{"is_dns_validation_enabled": false})
	if a.Settings().Bool("is_dns_validation_enabled") {
		t.Fatal("unexpected DNS validation")
	}
	a.DB.Exec("UPDATE instance_settings SET is_dns_validation_enabled=1")
	runs := make(chan int, 9)
	a.Jobs.Register("flaky", Kind{Tries: 2, Run: func(j Job) error {
		if !a.Settings().Bool("is_dns_validation_enabled") {
			t.Error("worker used stale settings")
		}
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

// A full disk or a lock must not end the program or stop the jobs until the next start.
func TestJobsSurviveDatabaseErrors(t *testing.T) {
	a := start(t)
	runs := make(chan bool, 9)
	a.Jobs.Register("x", Kind{Run: func(Job) error { runs <- true; return nil }})
	a.DB.Exec("CREATE TRIGGER broken BEFORE DELETE ON jobs BEGIN SELECT RAISE(ABORT, 'disk full'); END")
	a.Jobs.Start()
	a.Jobs.Push("x", nil)
	<-runs
	time.Sleep(50 * time.Millisecond)
	a.DB.Exec("DROP TRIGGER broken")
	a.Jobs.Drain()
	if len(runs) != 0 {
		t.Error("a job ran again because its end was not stored")
	}
	a.DB.Exec("ALTER TABLE jobs RENAME TO away")
	a.Jobs.poke()
	time.Sleep(50 * time.Millisecond)
	a.DB.Exec("ALTER TABLE away RENAME TO jobs")
	a.Jobs.Push("x", nil)
	select {
	case <-runs:
	case <-time.After(5 * time.Second):
		t.Error("no job runs after a database error")
	}
}

// Work that may have had effects does not run again after a restart, whether the process was killed or stopped.
func TestJobsOnce(t *testing.T) {
	a := start(t)
	runs := 0
	a.Jobs.Register("x", Kind{Once: true, Run: func(Job) error { runs++; return nil }})
	a.Jobs.Push("x", map[string]any{"id": 1, "started": 1}) // as an interrupted run leaves it
	a.Jobs.Push("x", nil)
	a.Jobs.Push("x", map[string]any{"id": 2})
	a.Jobs.Drain()
	if left := a.DB.Value("SELECT count(*) FROM jobs"); runs != 2 || left != int64(0) {
		t.Error(runs, left)
	}
}

// A job that waits for something runs again with new args. Its key stays, and Tries does not count.
func TestJobRunsLater(t *testing.T) {
	a := start(t)
	runs := make(chan string, 9)
	a.Jobs.Register("waits", Kind{Tries: 1, Run: func(j Job) error {
		runs <- fmt.Sprint(j.Attempt, j.Args["done"], a.DB.Value("SELECT count(*) FROM jobs WHERE key = 'k'"))
		if j.Attempt < 3 {
			return Later{After: time.Millisecond, Args: map[string]any{"done": j.Attempt}}
		}
		return nil
	}})
	a.Jobs.PushOnce("k", "waits", nil)
	a.Jobs.Start()
	if one, two, three := <-runs, <-runs, <-runs; one != "1 <nil> 1" || two != "2 1 1" || three != "3 2 1" {
		t.Error(one, two, three)
	}
	a.Jobs.Drain()
	if a.DB.Value("SELECT count(*) FROM jobs") != int64(0) {
		t.Error("the job is still stored")
	}
}

func TestClientAddress(t *testing.T) {
	for _, tc := range []struct{ peer, forward, edge, want string }{
		{"192.0.2.1", "198.51.100.1", "203.0.113.1", "192.0.2.1"},
		{"127.0.0.1", "198.51.100.1", "203.0.113.1", "198.51.100.1"},
		{"127.0.0.1", "192.0.2.1, 104.16.0.1", "203.0.113.1", "203.0.113.1"},
		{"104.16.0.1", "", "invalid", "104.16.0.1"},
		{"2606:4700::1", "", "2001:db8::1", "2001:db8::1"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = tc.peer
		r.Header.Set("X-Forwarded-For", tc.forward)
		r.Header.Set("CF-Connecting-IP", tc.edge)
		if got := ClientIP(r); got != tc.want {
			t.Errorf("%v: %s", tc, got)
		}
	}
}

func TestAuditGitURLs(t *testing.T) {
	for url, want := range map[string]string{
		"https://user:example@git.example.org/org/repo.git": "https://git.example.org/org/repo.git",
		"git@example.org:org/repo.git":                      "git@example.org:org/repo.git",
	} {
		if got := Redact(url, "git_repository"); got != want {
			t.Errorf("%s: %v", url, got)
		}
	}
}

func TestAuditWindows(t *testing.T) {
	a := start(t)
	by := &By{IP: "192.0.2.1"}
	db := a.DB.As(by)
	for _, tc := range []struct {
		event, key string
		window     time.Duration
	}{
		{"webhook.sentinel.signature_failed", "reason", 5 * time.Minute}, {"api.auth.unauthenticated", "reason", 5 * time.Minute}, {"auth.user.login_failed", "attempted_email", time.Minute}, {"auth.oauth.callback_failed", "reason", time.Minute}, {"webhook.github.signature_failed", "github_app_id", 5 * time.Minute}, {"webhook.gitlab.signature_failed", "application_uuid", 5 * time.Minute}, {"ui.application.updated", "application_uuid", 0},
	} {
		data := map[string]any{tc.key: "one"}
		if repeatWindow(tc.event, data) != tc.window {
			t.Error(tc.event)
		}
		for _, v := range []string{"one", "one", "two"} {
			data[tc.key] = v
			a.Audit(db, tc.event, data)
		}
		want := int64(2)
		if tc.window == 0 {
			want = 3
		}
		if got := db.Count("audit_events", "event=?", tc.event); got != want {
			t.Error(tc.event, got)
		}
		for _, w := range a.Limits.hits {
			w.until = time.Now().Add(-time.Second)
		}
		a.Audit(db, tc.event, data)
		if db.Count("audit_events", "event=?", tc.event) != want+1 {
			t.Error("expired", tc.event)
		}
	}
}

func TestCertificateNames(t *testing.T) {
	for _, v := range []string{"a$b", "abc\ndef", "abc\n", "[abc]", "a = b", "", strings.Repeat("a", 65)} {
		if _, _, e := certificate(v, nil, time.Hour, nil, nil); e == nil || e.Error() != "Invalid certificate common name." {
			t.Error(v, e)
		}
	}
	for _, v := range []string{"DNS:a$b", "DNS:abc\ndef", "DNS:abc\n", "IP:1.2.3.4; x", "URI:https://example.com", "DNS 1:abc", "abc"} {
		if _, _, e := certificate("database", []string{v}, time.Hour, nil, nil); e == nil || e.Error() != "Invalid subject alternative name." {
			t.Error(v, e)
		}
	}
	pair := func(name string, names []string, cert, key []byte) tls.Certificate {
		c, k, err := certificate(name, names, time.Hour, cert, key)
		if err != nil {
			t.Fatal(err)
		}
		p, err := tls.X509KeyPair([]byte(c), []byte(k))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	ca := pair(caName, nil, nil, nil)
	key, err := x509.MarshalPKCS8PrivateKey(ca.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf := pair("imported", []string{"DNS:*.db.example.com", "DNS:host.docker.internal", "DNS:k8s0wsc8kg4w8ckks4ss0wcc", "IP:10.0.0.5", "IP:2001:db8::1"}, ca.Certificate[0], key)
	if ca.PrivateKey.(*ecdsa.PrivateKey).Curve != elliptic.P521() || leaf.PrivateKey.(*ecdsa.PrivateKey).Curve != elliptic.P256() || leaf.Leaf.CheckSignatureFrom(ca.Leaf) != nil {
		t.Error("invalid certificate chain")
	}
}

func TestDatabaseRegistry(t *testing.T) {
	a := start(t)
	rows := a.DB.Rows("SELECT name FROM sqlite_master WHERE type='table' AND name GLOB 'standalone_*' AND name!='standalone_dockers'")
	if len(rows) != len(access.DatabaseTables) {
		t.Fatal(rows)
	}
	for _, row := range rows {
		name := store.String(row[0])
		if !slices.Contains(access.DatabaseTables, name) || TableOf(Class(name)) != name || !a.DB.Table(name).Has("uuid") || !a.DB.Table(name).Has("environment_id") {
			t.Error(name)
		}
	}
}

func TestAuditHeartbeat(t *testing.T) {
	a := start(t)
	d := a.DB.As(&By{Actor: &access.Actor{DB: a.DB, User: a.DB.Find("users", 0)}})
	team := d.Create("teams", map[string]any{"name": "team"})
	p := d.Create("projects", map[string]any{"name": "project", "team_id": team.ID()})
	r := d.Create("applications", map[string]any{"name": "app", "environment_id": d.One("environments", "project_id=?", p.ID()).ID(), "build_pack": "dockerimage", "git_repository": "", "git_branch": ""})
	before := d.Count("audit_events", "1")
	d.Update(r, map[string]any{"status": "running", "restart_count": 2, "domain_dns_statuses": map[string]any{"example.org": "ok"}, "container_present": true})
	d.Update(d.Find("servers", 0), map[string]any{"is_validating": true, "unreachable_count": 1, "sentinel_updated_at": store.Now()})
	if d.Count("audit_events", "1") != before {
		t.Error("heartbeat audited")
	}
	d.Update(r, map[string]any{"name": "new", "git_https_password": "sample"})
	if !d.Exists("audit_events", "team_id=? AND event='ui.application.updated' AND changes NOT LIKE '%sample%'", team.ID()) {
		t.Error("missing change or password exposed")
	}
	d.Update(r, map[string]any{"custom_network_aliases": "web,worker"})
	before = d.Count("audit_events", "1")
	r = d.Find("applications", r.ID())
	d.Update(r, map[string]any{"name": "new", "git_https_password": "sample", "restart_count": "2", "custom_network_aliases": []any{"web", "worker"}})
	if d.Count("audit_events", "1") != before {
		t.Error("unchanged values audited")
	}
}

func TestSettingsBetweenJobs(t *testing.T) {
	a := start(t)
	var seen []string
	a.Jobs.Register("observe_settings", Kind{Run: func(j Job) error { seen = append(seen, a.Settings().Str("instance_name")); return nil }})
	for _, name := range []string{"before", "after"} {
		a.UpdateSettings(map[string]any{"instance_name": name})
		a.Jobs.Push("observe_settings", nil)
		a.Jobs.Drain()
	}
	if len(seen) != 2 || seen[0] != "before" || seen[1] != "after" {
		t.Fatal(seen)
	}
}

func TestSSLip(t *testing.T) {
	for host, label := range map[string]string{"188.245.12.182": "188.245.12.182", "2a01:4f8:c016:bd23::1": "2a01-4f8-c016-bd23--1", "localhost": "127.0.0.1", "coolify-test.invalid": "coolify-test.invalid", "host.docker.internal": "203.0.113.1"} {
		if got := SSLip(host, "203.0.113.1"); got != "http://"+label+".sslip.io" {
			t.Error(host, got)
		}
	}
}

func TestWeakRootPassword(t *testing.T) {
	t.Setenv("ROOT_USER_EMAIL", "admin@example.com")
	t.Setenv("ROOT_USER_PASSWORD", "Password")
	a, err := New(Config{DataDir: t.TempDir(), AppKey: "base64:MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE="})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if a.DB.Find("users", 0) != nil || !slices.Contains(StrongPassword("Password"), "The password field must contain at least one symbol.") {
		t.Fatal("weak root password")
	}
}

type testTransport func(*http.Request) (*http.Response, error)

func (t testTransport) RoundTrip(r *http.Request) (*http.Response, error) { return t(r) }

func TestConnectionRetry(t *testing.T) {
	for _, tc := range []struct {
		method, op     string
		failures, want int
	}{
		{"GET", "dial", 1, 2}, {"DELETE", "dial", 2, 2}, {"POST", "dial", 1, 1}, {"GET", "read", 1, 1},
	} {
		calls := 0
		client := &http.Client{Transport: testTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			if calls <= tc.failures {
				return nil, &net.OpError{Op: tc.op, Err: os.ErrDeadlineExceeded}
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok"))}, nil
		})}
		req, _ := http.NewRequest(tc.method, "https://example.org", nil)
		res, err := Do(client, req)
		if res != nil {
			res.Body.Close()
		}
		if calls != tc.want || (err == nil) != (tc.want > tc.failures) {
			t.Error(tc, calls, err)
		}
	}
}

func TestKeyStorage(t *testing.T) {
	a := start(t)
	db := a.DB
	a.DataDir = t.TempDir()
	key, _, _ := sshkey.Generate(0)
	create := func(d *store.DB) *store.Row {
		return d.Create("private_keys", map[string]any{"team_id": 0, "name": "test", "private_key": key})
	}
	blocked := filepath.Join(a.DataDir, "ssh")
	if err := os.WriteFile(blocked, nil, 0600); err != nil {
		t.Fatal(err)
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("accepted unwritable storage")
			}
		}()
		create(db)
	}()
	if db.Exists("private_keys", "name='test'") {
		t.Fatal("kept key without file")
	}
	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	var path string
	stop := errors.New("rollback")
	db.Tx(func(d *store.DB) error { path = a.KeyPath(create(d).UUID()); return stop })
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("file survived rollback", err)
	}
	k := create(db)
	path = a.KeyPath(k.UUID())
	check := func() {
		t.Helper()
		data, err := os.ReadFile(path)
		st, e := os.Stat(path)
		if err != nil || e != nil || st.Mode().Perm() != 0600 || string(data) != db.Find("private_keys", k.ID()).Str("private_key") {
			t.Fatal("key copy inconsistent", err, e)
		}
	}
	check()
	next, _, _ := sshkey.Generate(0)
	db.Tx(func(d *store.DB) error {
		d.Update(d.Find("private_keys", k.ID()), map[string]any{"private_key": next})
		return stop
	})
	check()
	db.Update(k, map[string]any{"private_key": next})
	check()
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if err := writeKey(path, sshkey.Format(next)); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	check()
	for _, state := range []string{"missing", "stale", "mode", "unchanged"} {
		var err error
		switch state {
		case "missing":
			err = os.Remove(path)
		case "stale":
			err = os.WriteFile(path, []byte("stale"), 0600)
		case "mode":
			err = os.Chmod(path, 0644)
		}
		if err != nil {
			t.Fatal(err)
		}
		before, _ := os.Stat(path)
		a.seed()
		check()
		after, _ := os.Stat(path)
		if (state == "mode" || state == "unchanged") && !os.SameFile(before, after) {
			t.Fatal("matching key replaced", state)
		}
	}
	db.Delete(k)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

func TestHostFormatting(t *testing.T) {
	for _, tc := range []struct{ raw, stored, url, label string }{
		{" 192.0.2.5 ", "192.0.2.5", "192.0.2.5", "192.0.2.5"}, {"server.example", "server.example", "server.example", ""}, {"[not-an-ip]", "[not-an-ip]", "[not-an-ip]", ""},
		{"[2A01:04F8:0:0:0:0:0:1]", "2a01:4f8::1", "[2a01:4f8::1]", "2a01-4f8--1"}, {"::1", "::1", "[::1]", "0--1"}, {"2a01:4f8::", "2a01:4f8::", "[2a01:4f8::]", "2a01-4f8--0"},
	} {
		if NormalizeHost(tc.raw) != tc.stored || URLHost(tc.raw) != tc.url || tc.label != "" && SSLip(tc.raw, "") != "http://"+tc.label+".sslip.io" {
			t.Error(tc)
		}
	}
}

func TestApplicationSettings(t *testing.T) {
	r := start(t).DB.New("application_settings")
	for i, v := range []any{true, false, "1", "0", 1, 0} {
		r.Set("is_static", v)
		if r.Get("is_static") != (i%2 == 0) {
			t.Errorf("is_static %v", v)
		}
	}
	for _, k := range strings.Fields("is_spa is_build_server_enabled is_preserve_repository_enabled is_container_label_escape_enabled is_container_label_readonly_enabled use_build_secrets is_auto_deploy_enabled is_force_https_enabled is_debug_enabled is_preview_deployments_enabled is_pr_deployments_public_enabled is_git_submodules_enabled is_git_lfs_enabled is_git_shallow_clone_enabled") {
		if r.Set(k, "1").Get(k) != true {
			t.Error(k)
		}
	}
	for _, tc := range []struct {
		raw  any
		want int64
	}{{nil, 30}, {0, 30}, {-10, 30}, {3601, 30}, {1, 1}, {"60", 60}, {300, 300}, {3600, 3600}} {
		r.Set("stop_grace_period", tc.raw)
		if got := StopGracePeriod(r); got != tc.want || r.Null("stop_grace_period") != (tc.raw == nil) {
			t.Errorf("%v: %d", tc.raw, got)
		}
	}
}

func TestHostKeyMode(t *testing.T) {
	for input, want := range map[string]string{"": "warn", "Enforce": "enforce", " enforce ": "enforce", " OFF ": "off", "warn": "warn", "enforec": "warn"} {
		t.Setenv("SSH_HOST_KEY_CHECKING", input)
		if got := ConfigFromEnv().HostKeys; got != want {
			t.Error(input, got)
		}
	}
}

func TestHostKeyReset(t *testing.T) {
	a := start(t)
	s := a.DB.Find("servers", 0)
	dropped := false
	a.DropConnection = func(id int64) {
		if id != s.ID() {
			t.Error(id)
		}
		dropped = true
	}
	for _, field := range []string{"name", "user", "ip", "port", "is_cloudflare_tunnel"} {
		dropped = false
		st := SettingsOf(a.DB, s)
		a.DB.Update(st, map[string]any{"ssh_host_key": "known", "ssh_host_key_pending": "pending", "ssh_host_key_source": "tofu", "ssh_host_key_trusted_at": store.Now()})
		switch field {
		case "name":
			a.DB.Update(s, map[string]any{field: "renamed"})
		case "user":
			a.DB.Update(s, map[string]any{field: "remote"})
		case "ip":
			a.DB.Update(s, map[string]any{field: "192.0.2.48"})
		case "port":
			a.DB.Update(s, map[string]any{field: 2222})
		default:
			a.DB.Update(st, map[string]any{field: true})
		}
		saved := SettingsOf(a.DB, s)
		for _, column := range []string{"ssh_host_key", "ssh_host_key_pending", "ssh_host_key_source", "ssh_host_key_trusted_at"} {
			if saved.Null(column) != (field != "name" && field != "user") {
				t.Error(field, column)
			}
		}
		if dropped != (field != "name") {
			t.Error(field)
		}
	}
}

func TestTeamEvents(t *testing.T) {
	h := NewHub()
	a, stop := h.Subscribe(0)
	defer stop()
	b, other := h.Subscribe(2)
	defer other()
	for _, kind := range []string{"database_proxy_stopped", "service_status_changed", "sentinel_updated"} {
		h.Send(Message{Team: 2, Type: kind})
		if len(a) != 0 || len(b) != 1 || (<-b).Type != kind {
			t.Error(kind)
		}
	}
}

func TestServerCA(t *testing.T) {
	d := start(t).DB
	d.Exec("DELETE FROM ssl_certificates")
	if CA(d, 0) != nil {
		t.Fatal("missing authority")
	}
	cert, err := CreateCA(d, 0)
	if err != nil || CA(d, 0) == nil || CA(d, 1) != nil {
		t.Fatal("server authority", err)
	}
	d.Update(cert, map[string]any{"is_ca_certificate": false})
	if CA(d, 0) != nil {
		t.Fatal("non-authority certificate")
	}
}

func TestAuditSecrets(t *testing.T) {
	data := map[string]any{"nested": []any{map[string]any{"password": "ab", "name": "visible"}}}
	item := Redact(data, "").(map[string]any)["nested"].([]any)[0].(map[string]any)
	if item["password"] != "[REDACTED]" || item["name"] != "visible" {
		t.Fatal("nested redaction")
	}
}

func TestAllowlist(t *testing.T) {
	for _, tc := range []struct {
		ip, list string
		want     bool
	}{
		{"192.0.2.3", "192.0.2.3", true}, {"192.0.2.3", "  ,invalid,192.0.2.0/30,::1", true}, {"192.0.2.4", "192.0.2.0/30", false}, {"192.0.2.1", "192.0.2.1/32", true}, {"::1", "0.0.0.0", true}, {"2001:db8::1", "::/0", true}, {"2001:db8::a", "192.0.2.1,2001:db8::/124", true}, {"2001:db8::10", "2001:db8::/124", false}, {"::1", "::1/128", true}, {"::1", "::1/129,::/-1", false}, {"::1", "::1", true},
		// Only the bare wildcard or a genuine /0 opens the list to everyone.
		{"192.0.2.1", "0.0.0.0/24", false}, {"192.0.2.1", "0.0.0.0/invalid", false}, {"192.0.2.1", "0.0.0.0/0", true},
	} {
		if InList(tc.ip, tc.list) != tc.want {
			t.Error(tc)
		}
	}
}

func TestPublicIPs(t *testing.T) {
	a := start(t)
	for _, tc := range []struct{ old4, old6, got4, got6, want4, want6 string }{
		{"", "", "203.0.113.1", "2001:db8::1", "203.0.113.1", "2001:db8::1"},
		{"203.0.113.21", "2001:db8::21", "", "", "", ""},
		{"203.0.113.21", "", "", "2001:db8::1", "", "2001:db8::1"},
		{"", "", "invalid", "2001:db8::1", "", "2001:db8::1"},
		{"", "", "203.0.113.1", "", "203.0.113.1", ""},
		{"", "", "2001:db8::1", "203.0.113.1", "", ""},
	} {
		a.UpdateSettings(map[string]any{"public_ipv4": tc.old4, "public_ipv6": tc.old6})
		got := a.publicIPs(true, func(network string) string {
			if network == "tcp4" {
				if tc.old4 != "" {
					t.Error("looked up configured IPv4")
				}
				return tc.got4
			}
			if tc.old6 != "" {
				t.Error("looked up configured IPv6")
			}
			return tc.got6
		})
		if store.String(got["public_ipv4"]) != tc.want4 || store.String(got["public_ipv6"]) != tc.want6 {
			t.Error(tc, got)
		}
	}
	a.UpdateSettings(map[string]any{"public_ipv4": "", "public_ipv6": "2001:db8::21"})
	a.HTTP.Transport = testTransport(func(*http.Request) (*http.Response, error) {
		a.UpdateSettings(map[string]any{"public_ipv4": "203.0.113.21"})
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("203.0.113.1\n"))}, nil
	})
	a.InitPublicIPs(t.Context())
	if a.Settings().Str("public_ipv4") != "203.0.113.21" {
		t.Fatal("overwrote concurrent update")
	}
}

func TestNetworkAliases(t *testing.T) {
	r := start(t).DB.New("applications")
	for _, tc := range []struct {
		value any
		want  string
	}{{nil, ""}, {[]any{}, ""}, {[]any{"api.internal"}, "api.internal"}, {[]any{"api.internal", "api.local"}, "api.internal,api.local"}} {
		r.Set("custom_network_aliases", tc.value)
		if got := strings.Join(NetworkAliases(r), ","); got != tc.want {
			t.Error(tc, got)
		}
	}
}
