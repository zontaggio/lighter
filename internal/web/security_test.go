package web

import (
	"encoding/base64"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/sshkey"
)

func TestCredentialPages(t *testing.T) {
	x := start(t)
	b := x.root()
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	b.sees("/security/private-key", "Add Private Key Manually", "Private key", "Continue", "Private key created successfully.")
	key, _, _ := sshkey.Generate(0)
	id := b.must("POST", "/v1/security/keys", body{"name": "Deploy", "private_key": key})["uuid"].(string)
	path := "/v1/security/keys/" + id
	b.refused(422, "already exists", "POST", "/v1/security/keys", body{"name": "duplicate", "private_key": key})
	other := x.login(x.user("other@site.test").Str("email"), rootPassword)
	other.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	dup := other.must("POST", "/v1/security/keys", body{"private_key": base64.StdEncoding.EncodeToString([]byte(key)), "description": "0"})["uuid"]
	if x.app.DB.ByUUID("private_keys", dup).Str("description") != "0" {
		t.Fatal("description lost")
	}
	b.must("PATCH", path, body{"private_key": key})
	b.must("PATCH", path, body{"name": "Deploy SSH"})
	b.must("PATCH", path, body{"name": "Deploy SSH"})
	if x.app.DB.Count("audit_events", "event='ui.private_key.updated'") != 1 || x.app.DB.Count("audit_events", "event='ui.private_key.created'") != 2 {
		t.Error("duplicate update audit")
	}
	stored, err := os.ReadFile(x.app.KeyPath(id))
	if err != nil || string(stored) != sshkey.Format(key) {
		t.Error("key storage")
	}
	b.sees("/security/private-key", "Deploy SSH", "Edit Private Key")
	if _, html := b.open("/security/private-key"); strings.Contains(html, "BEGIN OPENSSH") {
		t.Fatal("private key in markup")
	}
	if code, location := b.open("/security/private-key/" + id); code != 302 || location != "/security/private-key" {
		t.Fatal(code, location)
	}
	b.sees("/security/private-key/"+id+"/details", "Deploy SSH", "Reveal private key")
	reveal := "/ui/security/keys/" + id + "/reveal"
	b.refused(422, "incorrect", "POST", reveal, body{"password": "incorrect"})
	if show := b.must("POST", reveal, body{"password": rootPassword})["show"].(map[string]any); strings.TrimSpace(show["value"].(string)) != strings.TrimSpace(key) {
		t.Fatal("wrong key")
	}
	b.must("DELETE", path, nil)
	if _, err := os.Stat(x.app.KeyPath(id)); !os.IsNotExist(err) {
		t.Error("deleted key still exists")
	}

	rsa := b.must("POST", "/ui/security/generate-key", body{"name": "Runner", "type": "rsa"})
	raw := x.app.DB.ByUUID("private_keys", rsa["uuid"]).Str("private_key")
	if kind, bits := sshkey.Info(raw); kind != "rsa" || bits < 3072 || strings.TrimSpace(sshkey.Public(raw)) != strings.TrimSpace(rsa["show"].(map[string]any)["value"].(string)) {
		t.Error("unexpected RSA key pair")
	}
	b.must("POST", "/ui/security/generate-key", body{"name": "Generated", "type": "ed25519"})
	b.sees("/security/private-key", "Generated", "Rotate key")
	old := x.app.DB.Find("private_keys", 0)
	rotate := "/ui/security/keys/" + old.UUID() + "/rotate"
	b.must("POST", rotate, body{"type": "ed25519"})
	b.refused(409, "already running", "POST", rotate, body{"type": "ed25519"})
	if x.app.DB.Value("SELECT count(*) FROM jobs WHERE kind='rotate_private_key'") != int64(1) {
		t.Fatal("rotation not queued")
	}
	b.sees("/security/private-key", "(rotated")
	b.sees("/security/private-key/"+old.UUID()+"/details", "Key rotation", "Queued")
	x.app.HTTP = apptest.HTTP(func(*http.Request) (int, string) { return 200, "{}" })
	id = b.must("POST", "/v1/cloud-tokens", body{"name": "VPS", "provider": "hetzner", "token": "fixture-hidden"})["uuid"].(string)
	path = "/v1/cloud-tokens/" + id
	b.must("PATCH", path, body{"name": "Servers"})
	b.must("POST", path+"/validate", nil)
	b.sees("/security/cloud-tokens", "Servers")
	b.sees("/security/cloud-tokens/"+id, "Validate", "Servers")
	if _, html := b.open("/security/cloud-tokens/" + id); strings.Contains(html, "fixture-hidden") {
		t.Fatal("token in markup")
	}
	b.must("DELETE", path, nil)
	b.sees(integrationPath, "Cloudflare", "Vault", "Infisical", "Doppler")
	legacy := x.app.DB.Create("cloud_init_scripts", body{"team_id": 0, "name": "Legacy script", "script": "echo legacy"})
	x.app.DB.Exec("UPDATE cloud_init_scripts SET uuid=NULL WHERE id=?", legacy.ID())
	b.sees("/security/cloud-init-scripts", "New cloud-init script", "Legacy script")
	restored := x.app.DB.Find("cloud_init_scripts", legacy.ID()).UUID()
	if restored == "" {
		t.Fatal("missing script UUID")
	}
	b.sees("/security/cloud-init-scripts/"+restored, "echo legacy")
	for _, test := range []struct {
		page, api string
		data      body
	}{
		{integrationPath, "/v1" + integrationPath, body{"name": "Test", "provider": "vault", "token": "fixture-hidden", "metadata": body{"base_url": "https://example.com"}}},
		{"/security/cloud-init-scripts", "/v1/cloud-init-scripts", body{"name": "Test", "script": "#!/bin/sh\necho example"}},
	} {
		id := b.must("POST", test.api, test.data)["uuid"].(string)
		path := test.api + "/" + id
		b.must("PATCH", path, body{"name": "Renamed"})
		b.sees(test.page, "Renamed")
		b.sees(test.page+"/"+id, "Renamed", "Delete")
		if _, html := b.open(test.page + "/" + id); strings.Contains(html, "fixture-hidden") {
			t.Fatal("integration secret in markup")
		}
		b.must("DELETE", path, nil)
		if status, _ := b.open(test.page + "/" + id); status != 404 {
			t.Fatal(status)
		}
	}
	u := x.user("member@example.com")
	x.app.DB.Exec("DELETE FROM team_user WHERE user_id=?", u.ID())
	x.app.DB.Exec("INSERT INTO team_user (team_id,user_id,role) VALUES (0,?,'member')", u.ID())
	member := x.login(u.Str("email"), rootPassword)
	for _, page := range []string{"private-key", "cloud-tokens", "cloud-init-scripts", "integration-tokens"} {
		if status, html := member.open("/security/" + page); status != 403 || strings.Contains(html, "Generated") {
			t.Errorf("member %s: %d", page, status)
		}
	}
	if status, _ := member.send("POST", "/ui/security/generate-key", body{"name": "Blocked", "type": "ed25519"}); status != 403 {
		t.Fatal(status)
	}
}

func TestRunnerSettings(t *testing.T) {
	x := start(t)
	b := x.root()
	local := x.resources()["server"]
	d := x.app.DB
	if code, _ := b.open(local + "/github-runners"); code != 404 {
		t.Error("runner page on local host", code)
	}
	host := d.Create("servers", body{"name": "runner", "ip": "192.0.2.11", "user": "root", "private_key_id": 0, "team_id": 0})
	page := "/server/" + host.UUID() + "/github-runners"
	path := "/ui/servers/" + host.UUID() + "/github-runners"
	b.sees(page, "Install a GitHub App")
	src := d.Create("github_apps", body{"team_id": 0, "api_url": "https://api.github.com", "html_url": "https://github.com", "name": "Organization", "organization": "sample", "app_id": 10, "installation_id": 20})
	b.sees(page, "Organization", "Save and enable", "Allow runners to share")
	data := body{"github_app_id": src.ID(), "labels": "self-hosted,linux,x64", "max_runners": 3, "docker_mode": "none", "capacity_wait_timeout": 60, "idle_timeout": 10, "job_timeout": 360, "is_dedicated": false, "allow_pull_requests": false}
	b.refused(422, "custom label", "POST", path, data)
	data["labels"] = "Linux,Build,build, team.one"
	b.refused(422, "confirm_shared", "POST", path, data)
	data["confirm_shared"] = true
	b.must("POST", path, data)
	b.sees(page, "build, team.one", "Disable runners", "Runners share")
	b.refused(422, "Disable GitHub Actions runners", "PATCH", "/v1/servers/"+host.UUID(), body{"server_role": "deployment"})
	b.must("PATCH", "/v1/servers/"+host.UUID(), body{"server_role": "build"})
	cfg := d.One("github_runner_configs", "")
	for i, status := range []string{"idle", "running"} {
		d.Create("github_runner_executions", body{"server_id": host.ID(), "github_app_id": src.ID(), "github_runner_config_id": cfg.ID(), "trigger_workflow_job_id": i + 1, "status": status})
	}
	b.must("POST", path+"/disable", nil)
	if d.Count("github_runner_executions", "status='cancelled'") != 1 || d.Count("github_runner_executions", "status='running'") != 1 {
		t.Fatal("disable must cancel idle only")
	}

	running := d.One("github_runner_executions", "status='running'")
	queued := d.Create("github_runner_executions", body{"github_app_id": src.ID(), "trigger_workflow_job_id": 3, "status": "queued", "job_name": "Pending job"})
	b.sees(page, "Pending job", "Cancel")
	data["allow_pull_requests"] = true
	b.must("POST", path, data)
	if cfg = d.Find("github_runner_configs", cfg.ID()); cfg.Bool("is_enabled") || !cfg.Bool("allow_pull_requests") {
		t.Fatal("saving settings re-enabled runners")
	}
	data["enable"] = true
	b.must("POST", path, data)
	if d.Value("SELECT 1 FROM jobs WHERE key=?", "runner:"+queued.UUID()) == nil {
		t.Fatal("queued job not scheduled")
	}
	for field, value := range (body{"cpu_limit": "2 cores", "memory_limit": "1g;bad", "labels": "bad label", "github_app_id": 99999}) {
		data[field] = value
		b.refused(422, "", "POST", path, data)
		delete(data, field)
		if field == "labels" {
			data[field] = "team.one"
		}
		if field == "github_app_id" {
			data[field] = src.ID()
		}
	}
	for _, id := range []string{queued.UUID(), running.UUID()} {
		b.must("POST", path+"/"+id+"/cancel", nil)
		if d.ByUUID("github_runner_executions", id).Str("status") != "cancelled" {
			t.Fatal("runner not cancelled")
		}
	}
	if d.Value("SELECT count(*) FROM jobs WHERE kind='cleanup_github_runner'") != int64(2) {
		t.Fatal("only assigned jobs need cleanup")
	}
}

type failingConnection struct {
	http.RoundTripper
	failures int
}

func (f *failingConnection) RoundTrip(r *http.Request) (*http.Response, error) {
	if f.failures > 0 {
		f.failures--
		return nil, errors.New("connection lost")
	}
	return f.RoundTripper.RoundTrip(r)
}

func TestZoneSyncPage(t *testing.T) {
	x := start(t)
	b := x.root()
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	d := x.app.DB
	fail := true
	x.app.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		if r.Header.Get("Authorization") != "Bearer test-zone-token" {
			t.Error("missing token")
		}
		switch r.URL.Path {
		case "/client/v4/user/tokens/verify":
			return 200, `{"result":{"status":"active"}}`
		case "/client/v4/zones":
			if r.URL.Query().Get("page") != "" && fail {
				return 500, "{}"
			}
			return 200, `{"result":[{"name":"example.com","id":"example"}]}`
		case "/client/v4/zones/example/dns_records":
			return 200, `{"result":[]}`
		}
		t.Error(r.URL.Path)
		return 404, "{}"
	})
	data := body{"name": "DNS", "provider": "cloudflare", "token": "test-zone-token", "capabilities": []string{"dns"}}
	path := "/v1" + integrationPath
	if status, _ := b.send("POST", path, data); status != 400 || d.Exists("integration_tokens", "name='DNS'") {
		t.Fatal("failed sync must roll back creation", status)
	}
	fail = false
	flaky := &failingConnection{x.app.HTTP.Transport, 1}
	x.app.HTTP.Transport = flaky
	b.refused(422, "", "POST", path, body{"name": "empty", "provider": "cloudflare", "token": "test-zone-token", "capabilities": []string{}})
	id := b.must("POST", path, data)["uuid"].(string)
	b.sees(integrationPath+"/"+id, "Sync zones", "Automatic DNS", "example.com")
	b.sees(integrationPath, "Cloudflare", "DNS")
	if d.ByUUID("integration_tokens", id).Map("metadata")["proxied_dns"] == true {
		t.Fatal("proxied by default")
	}
	b.must("PATCH", path+"/"+id, body{"proxied_dns": true, "token": ""})
	if d.ByUUID("integration_tokens", id).Map("metadata")["proxied_dns"] != true {
		t.Fatal("missing proxy option")
	}
	flaky.failures = 2
	b.refused(502, "Could not connect", "PATCH", path+"/"+id, body{"token": "replacement"})
	if d.ByUUID("integration_tokens", id).Str("token") != "test-zone-token" {
		t.Fatal("replaced unverified token")
	}
	out := b.must("POST", path+"/"+id+"/sync-zones", nil)
	if out["zones_count"] != float64(1) || d.Count("dns_provider_zones", "name='example.com'") != 1 {
		t.Fatal(out)
	}
}

func TestCurrentPasswordThrottle(t *testing.T) {
	x := start(t)
	b := x.root()
	path := "/ui/confirm-password"
	for _, n := range []int{4, 5} {
		for range n {
			b.refused(422, "incorrect", "POST", path, body{"password": "wrong"})
		}
		if n == 4 {
			b.must("POST", path, body{"password": rootPassword})
		}
	}
	b.refused(429, "Too many attempts", "POST", path, body{"password": rootPassword})
}

func TestRevokedSettings(t *testing.T) {
	x := start(t)
	paths := x.resources()
	d := x.app.DB
	u := x.user("restricted@example.test")
	role := d.Create("team_user", body{"team_id": 0, "user_id": u.ID(), "role": "admin"})
	b := x.login(u.Str("email"), rootPassword)
	b.must("POST", "/ui/team/switch", body{"team": 0})
	b.sees(integrationPath, "Vault")
	b.sees(paths["server"]+"/terminal-access", "Allow the terminal")
	b.sees("/team/audit", "Audit log")
	settings := "/ui" + paths["server"] + "/settings"
	b.refused(423, "Confirm your password", "PATCH", settings, body{"is_terminal_enabled": false})
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	b.must("PATCH", settings, body{"is_terminal_enabled": false})
	d.Update(role, body{"role": "member"})
	b.refused(403, "", "PATCH", settings, body{"is_terminal_enabled": true})
	b.refused(403, "", "POST", "/v1"+integrationPath, body{"name": "Token", "provider": "vault", "token": "test", "metadata": body{"base_url": "https://example.test"}})
	d.Update(d.One("server_settings", "server_id=0"), body{"sentinel_token": "hidden-marker", "logdrain_axiom_api_key": "hidden-marker"})
	d.Update(d.One("applications", "1"), body{"http_basic_auth_password": "hidden-marker"})
	if _, page := b.open(paths["application"]); strings.Contains(page, "hidden-marker") {
		t.Fatal("basic auth password")
	}
	for _, path := range []string{paths["server"], paths["server"] + "/sentinel", paths["server"] + "/log-drains", "/team/audit", integrationPath} {
		status, page := b.open(path)
		if strings.Contains(page, "hidden-marker") || status == 200 && path != paths["server"] {
			t.Error(path, status)
		}
	}
	d.Exec("DELETE FROM team_user WHERE user_id=? AND team_id!=0", u.ID())
	d.Delete(role)
	if _, page := b.open("/team/audit"); strings.Contains(page, "Audit log") {
		t.Fatal("removed member")
	}
}

func TestKeyAudit(t *testing.T) {
	x := start(t)
	b := x.root()
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	db := x.app.DB
	result := b.must("POST", "/ui/security/generate-key", body{"name": "Deploy", "type": "ed25519"})
	id := result["uuid"].(string)
	r := db.ByUUID("private_keys", id)
	path := "/v1/security/keys/" + id
	check := func(event string, count int64) {
		t.Helper()
		if n := db.Count("audit_events", "event=?", "ui.private_key."+event); n != count {
			t.Errorf("%s: got %d, want %d", event, n, count)
		}
	}
	check("created", 1)
	b.must("PATCH", path, body{"description": "", "name": "Deploy"})
	check("updated", 0)
	key, _, _ := sshkey.Generate(0)
	b.must("PATCH", path, body{"private_key": key})
	check("updated", 1)
	row := db.One("audit_events", "event='ui.private_key.updated'")
	if row == nil {
		t.Fatal("missing audit event")
	}
	fields := db.Value("SELECT json_extract(metadata,'$.changed_fields') FROM audit_events WHERE id=?", row.ID())
	if values, _ := fields.(string); !strings.Contains(values, "private_key") || !strings.Contains(values, "fingerprint") || strings.Contains(row.Str("metadata"), "PRIVATE KEY") {
		t.Error("incorrect key metadata")
	}
	for range 5 {
		b.refused(422, "incorrect", "POST", "/ui/security/keys/"+id+"/reveal", body{"password": "wrong"})
	}
	b.refused(429, "", "POST", "/ui/security/keys/"+id+"/reveal", body{"password": rootPassword})
	check("revealed", 0)
	check("reveal_failed", 5)
	source := db.Create("github_apps", body{"team_id": 0, "name": "Deploy source", "api_url": "https://api.github.com", "html_url": "https://github.com", "private_key_id": r.ID()})
	b.sees("/security/private-key", "Deploy source", "/source/github/"+source.UUID())
	b.refused(422, "in use", "DELETE", path, nil)
	db.Update(source, body{"private_key_id": nil})
	peer := db.Create("servers", body{"team_id": 0, "private_key_id": r.ID(), "ip": "192.0.2.1", "name": "peer"})
	b.refused(422, "in use", "DELETE", path, nil)
	db.Delete(peer)
	b.must("DELETE", path, nil)
	check("deleted", 1)
}

func TestCredentialRoles(t *testing.T) {
	x := start(t)
	x.root()
	d := x.app.DB
	u := x.user("operator@example.org")
	d.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'admin')", u.ID())
	b := x.login(u.Str("email"), rootPassword)
	b.must("POST", "/ui/team/switch", body{"team": 0})
	b.sees("/team/audit", "Audit log")
	b.sees(integrationPath, "Vault")
	x.app.HTTP = apptest.HTTP(func(*http.Request) (int, string) { return 200, "{}" })
	path := "/v1" + integrationPath
	data := body{"name": "Test", "provider": "vault", "token": "fixture-hidden", "metadata": body{"base_url": "https://example.com"}}
	id := b.must("POST", path, data)["uuid"].(string)
	b.must("PATCH", path+"/"+id, body{"name": "Updated"})
	if !d.Exists("audit_events", "team_id=0 AND event='ui.integration_token.updated'") {
		t.Fatal("missing team audit")
	}
	d.Update(d.ByUUID("integration_tokens", id), body{"metadata": body{"base_url": "https://operator:invisible@example.com"}})
	b.must("PATCH", path+"/"+id, body{"token": "replacement", "metadata": body{"base_url": "https://example.net:8200"}})
	event := d.One("audit_events", "event='ui.integration_token.base_url_changed' AND team_id=0 AND level='warning'")
	if event == nil || event.Map("metadata")["previous_base_url"] != "https://example.com" || event.Map("metadata")["base_url"] != "https://example.net:8200" || d.Exists("audit_events", "metadata LIKE '%invisible%'") {
		t.Fatal("missing or unsafe URL change audit")
	}
	token := d.Create("cloud_provider_tokens", body{"team_id": 0, "provider": "hetzner", "name": "Mock cloud", "token": "demo"})
	source := d.Create("github_apps", body{"team_id": 0, "name": "Git", "api_url": "https://api.github.com", "html_url": "https://github.com"})
	d.Exec("UPDATE team_user SET role='member' WHERE team_id=0 AND user_id=?", u.ID())
	b.refused(403, "", "GET", "/v1/github-apps/"+source.UUID()+"/repositories", nil)
	b.refused(403, "", "PATCH", "/servers/"+d.Find("servers", 0).UUID()+"/log-drains", body{"is_logdrain_cloudwatch_enabled": true})
	b.refused(403, "", "POST", "/v1/cloud-tokens", body{"provider": "hetzner", "name": "denied", "token": "fixture"})
	if status, html := b.open("/servers/new/hetzner?token=" + token.UUID()); status == 200 || strings.Contains(html, "Mock cloud") {
		t.Fatal("demoted member accessed token", status)
	}
	if code, _ := b.open("/team/audit"); code != 403 {
		t.Fatal(code)
	}
	b.refused(403, "", "POST", path, data)
	b.refused(403, "", "PATCH", path+"/"+id, body{"name": "Denied"})
	b.refused(403, "", "POST", "/v1/cloud-init-scripts", body{"name": "Demo", "script": "echo test"})
	d.Exec("DELETE FROM team_user WHERE team_id=0 AND user_id=?", u.ID())
	if _, html := b.open("/team/audit"); strings.Contains(html, "ui.integration_token.updated") {
		t.Fatal("former member saw team audit")
	}
}

func TestUnusedKeyCleanup(t *testing.T) {
	x := start(t)
	owner := x.root()
	d := x.app.DB
	member := x.user("guest@example.org")
	b := x.login(member.Str("email"), rootPassword)
	generate := func(b *browser, name string) string {
		return b.must("POST", "/ui/security/generate-key", body{"name": name, "type": "ed25519"})["uuid"].(string)
	}
	other := generate(b, "Foreign")
	unused := generate(owner, "Unused")
	pending := generate(owner, "Pending")
	x.app.Jobs.Push("rotate_private_key", body{"new_private_key_id": d.ByUUID("private_keys", pending).ID()})
	d.Create("team_user", body{"user_id": member.ID(), "team_id": 0, "role": "member"})
	b.must("POST", "/ui/team/switch", body{"team": 0})
	const cleanup = "/ui/security/keys/cleanup"
	if status, _ := b.open("/security/private-key"); status != 403 {
		t.Fatal(status)
	}
	b.refused(403, "", "POST", cleanup, nil)
	b.refused(403, "", "POST", "/ui/notifications/discord/test", nil)
	owner.sees("/security/private-key", "Clean up unused keys", "Unused")
	owner.refused(423, "", "POST", cleanup, nil)
	if d.ByUUID("private_keys", unused) == nil {
		t.Fatal("unconfirmed deletion")
	}
	owner.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	owner.must("POST", cleanup, nil)
	if d.ByUUID("private_keys", unused) != nil || d.ByUUID("private_keys", other) == nil || d.ByUUID("private_keys", pending) == nil || d.Find("private_keys", 0) == nil {
		t.Fatal("wrong keys removed")
	}
}

func TestCredentialTabTeam(t *testing.T) {
	x := start(t)
	x.root()
	db := x.app.DB
	u := x.user("tabs@example.org")
	other := db.One("team_user", "user_id=?", u.ID()).Int("team_id")
	db.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'admin')", u.ID())
	b := x.login(u.Str("email"), rootPassword)
	b.must("POST", "/ui/team/switch", body{"team": 0})
	x.app.HTTP = apptest.HTTP(func(*http.Request) (int, string) { return 200, "{}" })
	token := b.must("POST", "/v1"+integrationPath, body{"provider": "vault", "name": "example", "token": "sensitive-marker", "metadata": body{"base_url": "https://example.org"}})["uuid"].(string)
	cloud := db.Create("cloud_provider_tokens", body{"team_id": 0, "provider": "hetzner", "name": "challenge", "token": "sensitive-marker"})
	script := b.must("POST", "/v1/cloud-init-scripts", body{"name": "test", "script": "#!/bin/sh\necho sensitive-marker"})["uuid"].(string)
	b.must("POST", "/ui/team/switch", body{"team": other})
	for _, tc := range []struct{ path, kind, patch string }{
		{integrationPath + "/" + token, "integration_token", `{"name":"edited","token":"sensitive-marker","metadata":{"base_url":"https://example.net:8200"}}`},
		{"/cloud-tokens/" + cloud.UUID(), "cloud_token", `{"name":"edited"}`},
		{"/cloud-init-scripts/" + script, "cloud_init_script", `{"script":"#!/bin/sh\necho sensitive-marker-new"}`},
	} {
		for _, method := range []string{"PATCH", "DELETE"} {
			raw, action := tc.patch, "updated"
			if method == "DELETE" {
				raw, action = "{}", "deleted"
			}
			req, _ := http.NewRequest(method, b.url+"/api/v1"+tc.path, strings.NewReader(raw))
			req.Header.Set("X-Requested-With", "Lighter")
			req.Header.Set("X-Page-Team", "0")
			req.Header.Set("Content-Type", "application/json")
			res, err := b.http.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			event := "ui." + tc.kind + "." + action
			if res.StatusCode != 200 || db.Count("audit_events", "event=? AND team_id=0", event) != 1 || db.Exists("audit_events", "event=? AND team_id=?", event, other) {
				t.Error(event, res.StatusCode)
			}
		}
	}
	if !db.Exists("audit_events", "team_id=0 AND event='ui.integration_token.base_url_changed'") || db.Exists("audit_events", "metadata LIKE '%sensitive-marker%'") || db.Find("users", u.ID()).Int("current_team_id") != other {
		t.Error("wrong team or leaked credentials")
	}
}

func TestCredentialEditors(t *testing.T) {
	x := start(t)
	b := x.root()
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	const scripts = "/security/cloud-init-scripts"
	id := b.must("POST", "/v1/cloud-init-scripts", body{"name": "prepare", "script": "#!/bin/sh\necho private-marker"})["uuid"].(string)
	if _, html := b.open(scripts); !strings.Contains(html, `data-opens="cloud-script-`+id+`"`) || strings.Contains(html, "private-marker") {
		t.Fatal("script editor selection")
	}
	at := "/v1/cloud-init-scripts/" + id
	if out := b.must("GET", at, nil); !strings.Contains(text(out["script"]), "private-marker") {
		t.Fatal("empty selected script")
	}
	if out := b.must("DELETE", at, nil); out["redirect"] != nil {
		t.Fatal("redirected from modal")
	}
	if _, html := b.open(scripts); strings.Contains(html, id) {
		t.Fatal("removed script remains")
	}
	var keys []string
	for _, name := range []string{"remove-one", "remove-two", "survivor"} {
		keys = append(keys, b.must("POST", "/ui/security/generate-key", body{"name": name, "type": "ed25519"})["uuid"].(string))
	}
	for _, key := range keys[:2] {
		if out := b.must("DELETE", "/v1/security/keys/"+key, nil); out["redirect"] != nil {
			t.Fatal("redirected after delete")
		}
	}
	_, html := b.open("/security/private-key")
	if strings.Contains(html, keys[0]) || strings.Contains(html, keys[1]) || !strings.Contains(html, `data-opens="key-`+keys[2]+`"`) || !strings.Contains(html, `value="survivor"`) {
		t.Fatal("remaining editor")
	}
}
