package web

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/server"
	"github.com/zontaggio/lighter/internal/sshkey"
	"github.com/zontaggio/lighter/internal/store"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestConnectServer(t *testing.T) {
	x := start(t)
	b := x.root()
	for _, p := range strings.Fields("manual hetzner vultr digitalocean hostinger") {
		b.sees("/servers/new/"+p, "Private key", "Generate ED25519", "Add Private Key Manually")
	}
	k := b.must("POST", "/ui/server-key", body{"generate": true})
	b.sees("/servers/new/manual", `data-pick="private_key_uuid"`)
	private, _, err := sshkey.Generate(0)
	if err != nil {
		t.Fatal(err)
	}
	manual := b.must("POST", "/ui/server-key", body{"name": "Manual", "private_key": private})
	if manual["uuid"] == nil || manual["name"] != "Manual" || manual["private_key"] != nil {
		t.Fatal("unexpected manual key response")
	}
	other := x.app.DB.Create("teams", body{"name": "Foreign"})
	foreign := x.app.DB.Create("private_keys", body{"team_id": other.ID(), "name": "Foreign key", "private_key": private})
	b.refused(404, "Private key not found", "POST", "/servers", body{"name": "Foreign host", "ip": "other.invalid", "private_key_uuid": foreign.UUID()})
	host := b.must("POST", "/servers", body{"name": "My server", "scan_images": true, "ip": "sample.invalid", "private_key_uuid": k["uuid"]})
	path := "/server/" + host["uuid"].(string)
	b.sees(path, "Validate connection", "IP address or domain")
	if !app.SettingsOf(x.app.DB, x.app.DB.ByUUID("servers", host["uuid"])).Bool("is_image_scan_enabled") {
		t.Error("scan preference lost")
	}
	b.sees("/servers", "My server")
	if _, html := b.open("/servers"); strings.Contains(html, "sample.invalid") {
		t.Error("server address in index")
	}
	b.sees(path+"/destinations", "New destination")
	b.must("PATCH", "/servers/"+host["uuid"].(string), body{"ip": "1.2.3.4"})
	b.sees(path, "Restore previous IP")
	b.must("POST", "/ui"+path+"/validate", body{"restore": true})
	b.sees(path, "sample.invalid")
	state := b.must("GET", "/ui"+path+"/validation", nil)
	if state["finished"] != false || state["states"].([]any)[0] != "In progress" {
		t.Fatal(state)
	}
	h := x.app.DB.ByUUID("servers", host["uuid"].(string))
	x.app.DB.Update(h, body{"is_validating": false, "validation_logs": "Server is not reachable.<br>lookup sample.invalid: no such host"})
	state = b.must("GET", "/ui"+path+"/validation", nil)
	if state["finished"] != true || state["states"].([]any)[0] != "Failed" || strings.Contains(state["message"].(string), "<br>") {
		t.Fatal(state)
	}
}

func TestServerTabs(t *testing.T) {
	x := start(t)
	id, _ := x.shells("running false")
	b := x.root()
	path := "/server/" + id
	apiPath := "/servers/" + id
	ui := "/ui" + path
	b.refused(422, "", "PATCH", apiPath+"/proxy", body{"traefik_certificate_resolver": "abc.acme=evil"})
	for _, resolver := range []string{"", "custom", "letsencrypt"} {
		b.must("PATCH", apiPath+"/proxy", body{"traefik_certificate_resolver": resolver})
		if got := app.SettingsOf(x.app.DB, x.app.DB.ByUUID("servers", id)); got.Str("traefik_certificate_resolver") != resolver || resolver == "" && !got.Null("traefik_certificate_resolver") {
			t.Error(resolver)
		}
	}
	for _, test := range []struct {
		tab  string
		data body
	}{
		{"sentinel", body{"is_metrics_enabled": true}},
		{"docker-cleanup", body{"docker_cleanup_threshold": 83}},
		{"image-scanning", body{"is_image_scan_enabled": true}},
		{"log-drains", body{"is_logdrain_custom_enabled": false}},
		{"proxy", body{"generate_exact_labels": true}},
	} {
		b.sees(path+"/"+test.tab, "Save")
		b.must("PATCH", apiPath+"/"+test.tab, test.data)
	}
	b.refused(422, "logdrain_axiom_domain", "PATCH", apiPath+"/log-drains", body{"logdrain_axiom_domain": "https://example.org/path"})
	b.refused(422, "", "PATCH", apiPath+"/log-drains", body{"is_logdrain_axiom_enabled": true, "logdrain_axiom_dataset_name": "test"})
	b.must("PATCH", apiPath+"/log-drains", body{"is_logdrain_axiom_enabled": true, "logdrain_axiom_dataset_name": "test", "logdrain_axiom_api_key": "synthetic", "logdrain_axiom_domain": "eu-central-1.aws.edge.axiom.co"})
	b.sees(path+"/log-drains", "eu-central-1.aws.edge.axiom.co")
	b.sees(path+"/swarm", "deprecated")
	b.refused(422, "deprecated", "PATCH", ui+"/settings", body{"is_swarm_worker": true})
	b.sees(path+"/terminal-access", "Allow the terminal")
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	b.must("PATCH", ui+"/settings", body{"is_terminal_enabled": false})
	b.sees(path+"/terminal", "Terminal access is disabled")
	b.sees(path+"/advanced", "Concurrent builds")
	b.must("PATCH", ui+"/settings", body{"concurrent_builds": 4})
	b.refused(422, "concurrent_builds", "PATCH", ui+"/settings", body{"concurrent_builds": 0})
	b.sees(path+"/proxy/dynamic", "New configuration")
	b.refused(422, "Invalid configuration", "POST", ui+"/dynamic", body{"name": "../other.yaml", "content": "abc"})
	b.must("POST", ui+"/dynamic", body{"name": "routes.yaml", "content": "http: {}"})
	b.must("DELETE", ui+"/dynamic", body{"name": "routes.yaml"})
	b.sees(path+"/ca-certificate", "Regenerate certificate")
	b.must("POST", ui+"/ca", body{"regenerate": true})
	b.sees(path+"/ca-certificate", "BEGIN CERTIFICATE")
	ca := app.CA(x.app.DB, x.app.DB.ByUUID("servers", id).ID())
	original := ca.Str("ssl_certificate")
	b.must("POST", ui+"/ca", body{"certificate": original + "; trailing shell text"})
	other, err := app.CreateCA(apptest.New(t).DB, 0)
	if err != nil {
		t.Fatal(err)
	}
	file := t.TempDir() + "/authority"
	if err := os.WriteFile(file, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"bad", "", file, "file://" + file, other.Str("ssl_certificate"), strings.Replace(original, "BEGIN", "INVALID", 1)} {
		b.refused(422, "must match", "POST", ui+"/ca", body{"certificate": bad})
	}
	if got := x.app.DB.Find("ssl_certificates", ca.ID()).Str("ssl_certificate"); got != original {
		t.Fatal("non-certificate data saved")
	}
	for _, pair := range []string{"proxy start_proxy", "proxy stop_proxy", "sentinel start_sentinel", "sentinel stop_sentinel", "resources get_containers_status", "sysbox install_sysbox", "patches server_patch_check"} {
		parts := strings.Fields(pair)
		if parts[0] == "proxy" {
			state := "exited"
			if parts[1] == "stop_proxy" {
				state = "starting"
			}
			server.SetProxy(x.app.DB, x.app.DB.ByUUID("servers", id), body{"status": state})
			if _, html := b.open(path + "/proxy"); strings.Contains(html, "start_proxy") != (state == "exited") {
				t.Error(state)
			}
		}
		b.sees(path+"/"+parts[0], parts[1])
		b.must("POST", ui+"/jobs/"+parts[1], body{})
	}
	if !x.app.DB.Exists("audit_events", "event='ui.proxy.started' AND team_id=0") {
		t.Error("missing proxy start audit")
	}
	if x.app.DB.Value("SELECT 1 FROM jobs WHERE kind='stop_proxy' AND json_extract(args,'$.team')=0 AND json_extract(args,'$.server')=?", x.app.DB.ByUUID("servers", id).ID()) == nil {
		t.Fatal("proxy stop missing team")
	}
	b.refused(404, "Unknown", "POST", ui+"/jobs/delete_server", body{})
	b.sees(path+"/private-key", "Rotate private key")
	k := b.must("POST", "/ui/server-key", body{"generate": true})
	b.must("POST", ui+"/jobs/rotate_private_key", body{"private_key_uuid": k["uuid"]})
	b.must("POST", apiPath+"/docker-cleanup/run", body{})
	b.sees(path+"/registries", "Log in")
	b.sees("/registries", "Multi-server login", "/api/ui/registries", apiPath+"/registries")
	login := body{"servers": []any{id, "missing"}, "registry": "example.org", "username": "demo", "password": "fake"}
	b.refused(404, "Server not found", "POST", "/ui/registries", login)
	login["servers"] = []any{id}
	b.must("POST", "/ui/registries", login)
	b.must("POST", apiPath+"/registries", body{"registry": "example.org", "username": "demo", "password": "fake"})
	b.must("POST", apiPath+"/registries/example.org/check", body{})
	b.must("DELETE", apiPath+"/registries/example.org", body{})
}

func TestFleetCharts(t *testing.T) {
	x := start(t)
	id, _ := x.shells("running false")
	x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "/containers/current") {
			return remote.Result{Stdout: `[{"id":"low-load","cpu":{"percent":2},"status":{"state":"running"}},{"id":"high-load","cpu":{"percent":90},"status":{"state":"running"}}]`}
		}
		if strings.Contains(cmd, "/container/") {
			return remote.Result{Stdout: `[{"time":1000,"percent":12}]` + "\x1e" + `[{"time":1000,"used":84996096}]`}
		}
		if strings.Contains(cmd, "/summary") {
			summary := `{"cpu":{"percent":42},"disk":[{"mount":"/","usedPercent":50}]}`
			if strings.Contains(cmd, "/cpu/history") {
				summary += "\x1e" + `[{"time":300001,"percent":45},{"time":600001,"percent":72}]` + strings.Repeat("\x1e[]", 4)
			}
			return remote.Result{Stdout: summary}
		}
		return remote.Result{Stdout: `[{"time":300001,"percent":45},{"time":600001,"percent":72}]` + "\x1e[]\x1e[]\x1e[]\x1e[]"}
	}}
	b := x.root()
	b.must("PATCH", "/servers/"+id+"/sentinel", body{"is_metrics_enabled": true})
	for kind, path := range x.resources() {
		if kind != "server" {
			b.sees(path+"/metrics?span=1h", "12.00 %", "81.06 MB")
		}
	}
	b.sees("/fleet", "42%", "50%")
	r := x.app.DB.One("applications", "1")
	x.app.DB.Update(r, body{"uuid": "low-load", "name": "visible application"})
	b.sees("/fleet?tab=containers", "visible application", "/application/low-load/metrics")
	for _, sort := range []string{"cpu_desc", "cpu_asc"} {
		_, html := b.open("/fleet?tab=containers&sort=" + sort)
		high, low := strings.Index(html, "high-load"), strings.Index(html, "low-load")
		if high < 0 || low < 0 || (high < low) != (sort == "cpu_desc") {
			t.Error(sort, high, low)
		}
	}
	b.sees("/", "72.00 %", "Memory")
	b.sees("/servers", "72.00 %", "Memory")
	b.sees("/metrics", "42%", "50%")
	b.sees("/server/"+id+"/metrics?span=24h", "72.00 %", "0.0,46.0 600.0,4.0")
}

func TestServerActions(t *testing.T) {
	x := start(t)
	x.app.URL = "https://instance.test"
	id, _ := x.shells("running false")
	b := x.root()
	k, _, e := sshkey.Generate(0)
	if e != nil {
		t.Fatal(e)
	}
	uuid := b.must("POST", "/security/keys", body{"name": "Temporary", "private_key": k})["uuid"].(string)
	b.must("DELETE", "/security/keys/"+uuid, body{})
	path := "/servers/" + id
	b.must("PUT", path+"/proxy/configuration", body{"configuration": "services:\n  traefik:\n    container_name: coolify-proxy\n    image: traefik\n"})
	b.must("POST", path+"/proxy/restart", body{})
	h := x.app.DB.Create("servers", body{"team_id": 0, "name": "Test", "ip": "192.0.2.111", "port": 22, "private_key_id": 0, "user": "root"})
	x.app.DB.Update(h, body{"ip": "1.2.3.4"})
	path = "/servers/" + h.UUID()
	b.must("POST", path+"/previous-ip/restore", body{})
	x.app.HTTP = apptest.HTTP(func(r *http.Request) (int, string) { return 200, `{"checks":[{"ok":true}]}` })
	b.sees("/server/"+h.UUID()+"/transfer", "Start transfer")
	b.must("POST", path+"/migrate", body{"target_url": "https://target.example.test", "target_token": "fake"})
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	b.must("GET", fmt.Sprintf("/servers/import/check?server_uuid=archived&ip=127.0.0.1&port=%d", port), nil)
	bundle := body{"server": body{"ip": "192.0.2.123", "port": 22, "name": "Imported", "uuid": "archived", "user": "root"}, "schema_version": 1, "coolify_version": app.Version, "export_id": "transfer", "projects": []any{}, "destinations": []any{}, "private_key": body{"uuid": "migrationkey", "private_key": k}}
	b.must("POST", "/servers/import", body{"bundle": bundle})
	b.sees("/server/archived", "Imported")
	b.sees("/server/archived/transfer", "Remove the SSH key", "Check all")
	b.must("POST", "/ui/server/archived/finish", body{"action": "done", "key": "previous_ssh_key:server"})
	b.must("POST", "/ui/server/archived/finish", body{"action": "check", "key": "sentinel:server"})
	b.sees("/server/archived/transfer", "Marked as done", "Waiting for data")
	b.must("POST", "/ui/server/archived/finish", body{"action": "finish"})
	b.sees("/server/archived/transfer", "Skipped", "server_connection:server")
}

func TestDestinationActions(t *testing.T) {
	x := start(t)
	id, _ := x.shells("running false")
	b := x.root()
	b.sees("/destinations", "New destination")
	paths := x.resources()
	dest := x.app.DB.One("standalone_dockers", "server_id=0")
	path := "/destination/" + dest.UUID() + "/resources"
	b.sees(path, dest.Str("name"), paths["application"], paths["database"], paths["service"])
	user := x.user("destination@example.test")
	member := x.login(user.Str("email"), rootPassword)
	if code, html := member.open(path); code != 404 || strings.Contains(html, paths["database"]) {
		t.Fatal("foreign destination")
	}
	x.app.DB.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", user.ID())
	member.must("POST", "/ui/team/switch", body{"team": 0})
	member.sees(path, dest.Str("name"), `<li><a href="/destinations">Destinations</a>`)
	d := b.must("POST", "/servers/"+id+"/destinations", body{"network": "testing", "name": "Example"})
	url := "/destinations/" + d["uuid"].(string)
	b.sees("/server/"+id+"/destinations", "testing", "Example")
	b.refused(422, "", "PATCH", url, body{"name": "Updated", "network": "changed", "server_id": 123})
	b.must("PATCH", url, body{"name": "Updated"})
	if !x.app.DB.Exists("standalone_dockers", "network='testing' AND name='Updated' AND server_id=0") {
		t.Fatal("network changed")
	}
	b.sees("/destinations", "Updated")
	b.must("DELETE", url, body{})
	if x.app.DB.Exists("standalone_dockers", "network='testing'") {
		t.Fatal("destination not deleted")
	}
}

func TestCloudServerPages(t *testing.T) {
	x := start(t)
	b := x.root()
	for _, provider := range []string{"digitalocean", "vultr", "hetzner", "hostinger"} {
		calls := 0
		x.app.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
			calls++
			if r.Header.Get("Authorization") != "Bearer dummy" {
				t.Fatal("wrong provider token")
			}
			switch provider {
			case "hetzner":
				return 200, `{"locations":[{"name":"test-location"}],"server_types":[{"name":"tiny","locations":[{"name":"test-location"}]}],"images":[{"id":1,"name":"Linux"}]}`
			case "digitalocean":
				return 200, `{"regions":[{"slug":"test-location"}],"sizes":[{"slug":"small"}],"images":[{"slug":"linux"}]}`
			case "hostinger":
				return 200, `[{"id":1,"name":"test-location"}]`
			default:
				return 200, `{"regions":[{"id":"test-location"}],"plans":[{"id":"small"}],"os":[{"id":1,"name":"Linux"}]}`
			}
		})
		token := x.app.DB.Create("cloud_provider_tokens", body{"team_id": 0, "provider": provider, "name": "Mock cloud", "token": "dummy"})
		path := "/servers/new/" + provider + "?token=" + token.UUID()
		b.sees(path, "Mock cloud", "Load provider options")
		if calls != 0 {
			t.Fatal("loaded catalog on mount")
		}
		b.sees(path+"&load=1", "Mock cloud", "test-location", "Create server")
		before := calls
		x.app.DB.Update(token, body{"team_id": x.app.DB.Create("teams", body{"name": "elsewhere"}).ID()})
		for _, id := range []string{token.UUID(), token.Str("id"), "12x"} {
			if code, _ := b.open("/servers/new/" + provider + "?token=" + id + "&load=1"); code != 404 || calls != before {
				t.Fatal(provider, id, code, calls)
			}
		}
		if status, _ := b.open("/servers/new/" + provider + "?token=missing"); status != 404 {
			t.Error(status)
		}
	}
}

func TestProxyCertificates(t *testing.T) {
	x := start(t)
	id, _ := x.shells("running false")
	b := x.root()
	const backup = "acme.json.backup-20260101T100000Z-1234abcd"
	d := x.app.DB
	h := d.ByUUID("servers", id)
	ca, err := app.CreateCA(d, h.ID())
	if err != nil {
		t.Fatal(err)
	}
	file := t.TempDir() + "/authority"
	for _, field := range []string{"ssl_private_key", "ssl_certificate"} {
		v := ca.Str(field)
		if err := os.WriteFile(file, []byte(v), 0600); err != nil {
			t.Fatal(err)
		}
		d.Update(ca, body{field: file})
		if _, err := app.CreateCertificate(d, d.New("standalone_postgresqls"), h, "test", nil, "", "", false); err == nil {
			t.Error("accepted path", field)
		}
		d.Update(ca, body{field: v})
	}
	entry := `{"certificate":"` + base64.StdEncoding.EncodeToString([]byte(file)) + `","domain":{"main":"demo.test","sans":["www.demo.test"]},"key":"never-render"}`
	raw := `{"resolver":{"Account":{"PrivateKey":"never-render"},"Certificates":[` + entry + `]}}`
	missing := false
	fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "ls -1r") {
			return remote.Result{Stdout: backup + " 42"}
		}
		if missing && strings.Contains(cmd, "head -c") && !strings.Contains(cmd, backup) {
			return remote.Result{Stdout: "missing"}
		}
		return remote.Result{Stdout: base64.StdEncoding.EncodeToString([]byte(raw))}
	}}
	x.app.Remote = fake
	certs, _, err := server.ProxyCertificates(t.Context(), x.app, h)
	if err != nil || len(certs) != 1 || certs[0].Expires != "" {
		t.Fatal("file treated as certificate", err)
	}
	path := "/server/" + id
	_, page := b.open(path + "/proxy/certificates")
	if strings.Contains(page, "never-render") || !strings.Contains(page, "www.demo.test") || !strings.Contains(page, backup) {
		t.Fatal("wrong ACME certificate listing")
	}
	action := "/ui" + path + "/certificates"
	b.refused(423, "Confirm your password", "POST", action, body{"operation": "forget", "id": backup})
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	b.refused(422, "Invalid backup", "POST", action, body{"operation": "restore", "id": "../other.json"})
	b.sees(path+"/proxy/certificates", "2026-01-01 10:00:00 UTC", "42")
	b.refused(422, "Invalid backup", "POST", action, body{"operation": "forget", "id": "acme.json.backup-20260101T100000Z-00000000"})
	for _, restart := range []bool{false, true} {
		b.must("POST", action, body{"operation": "restore", "id": backup, "restart": restart})
		if (d.Value("SELECT 1 FROM jobs WHERE kind='restart_proxy'") != nil) != restart || !d.Exists("audit_events", "event='ui.proxy.acme_backup_restored'") {
			t.Fatal("ACME restore", restart)
		}
	}
	ident := fmt.Sprintf("%x", sha256.Sum256([]byte("resolver\x00"+entry)))
	b.must("POST", action, body{"operation": "delete", "id": ident})
	if !strings.Contains(strings.Join(fake.Calls(), "\n"), "sha256sum acme.json") {
		t.Error("missing ACME concurrent modification check")
	}
	missing = true
	b.must("POST", action, body{"operation": "restore", "id": backup})
	if !strings.Contains(strings.Join(fake.Calls(), "\n"), "if test true = true; then") {
		t.Fatal("restore without an existing store")
	}
	b.must("POST", action, body{"operation": "forget", "id": backup})
	b.sees(path+"/proxy/certificates", "Restart the proxy")
}

func TestUnusedCertificates(t *testing.T) {
	x := start(t)
	id, _ := x.shells("running false")
	x.resources()
	b, d := x.root(), x.app.DB
	h := d.ByUUID("servers", id)
	r := d.One("applications", "1")
	d.Update(r, body{"fqdn": "https://stopped.example.com", "custom_labels": base64.StdEncoding.EncodeToString([]byte("traefik.http.routers.a.rule=Host(`custom.example.com`)")), "destination_id": d.One("standalone_dockers", "server_id=?", h.ID()).ID()})
	ca, err := app.CreateCA(d, h.ID())
	if err != nil {
		t.Fatal(err)
	}
	entry := func(name string, sans ...string) string {
		raw, _ := json.Marshal(body{"certificate": base64.StdEncoding.EncodeToString([]byte(ca.Str("ssl_certificate"))), "domain": body{"main": name, "sans": sans}, "key": "never-render"})
		return string(raw)
	}
	file := body{
		"letsencrypt": json.RawMessage(`{"Account":{"Email":"admin@example.org"},"Certificates":[` + strings.Join([]string{entry("Routed.example.com"), entry("old.example.com"), entry("other.example.com", "stopped.example.com"), entry("custom.example.com"), entry("*.wild.example.org")}, ",") + `]}`),
		"zerossl":     json.RawMessage(`{"Account":{"Email":"admin@example.org"},"Certificates":[` + entry("second.example.com") + `,` + entry("*.apps.example.net") + `]}`),
	}
	raw, _ := json.Marshal(file)
	readable, written := true, ""
	fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
		if _, content, ok := strings.Cut(cmd, "\n<<< "); ok {
			written = content
			return remote.Result{}
		}
		switch {
		case strings.Contains(cmd, "docker ps -aq"):
			if !readable {
				return remote.Result{Code: 255, Stderr: "Connection refused"}
			}
			return remote.Result{Stdout: "{\"traefik.http.routers.a.rule\":\"Host(`routed.example.com`) || Host(`a.shop.apps.example.net`)\"}\nrule: Host(`shop.wild.example.org`)"}
		case strings.Contains(cmd, "ls -1r acme"):
			return remote.Result{}
		}
		return remote.Result{Stdout: base64.StdEncoding.EncodeToString(raw)}
	}}
	x.app.Remote = fake
	path := "/server/" + id
	action := "/ui" + path + "/certificates"
	b.sees(path+"/proxy/certificates", "Delete unused (3)", "Not used", "old.example.com, second.example.com", "*.apps.example.net", ca.Time("valid_until").Format("2006-01-02"))
	member := x.member("reader@example.com", nil)
	if _, page := member.open(path + "/proxy/certificates"); !strings.Contains(page, "old.example.com") || !strings.Contains(page, "Not used") || strings.Contains(page, "Delete ") || strings.Contains(page, "ACME backup") {
		t.Error("certificates of a member", page)
	}
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	member.refused(403, "", "POST", action, body{"operation": "delete-unused"})
	readable = false
	if _, page := b.open(path + "/proxy/certificates"); !strings.Contains(page, "old.example.com") || strings.Contains(page, "Not used") {
		t.Error("certificates are unused without a view of the routes")
	}
	b.refused(422, "Could not read the routes", "POST", action, body{"operation": "delete-unused"})
	if written != "" {
		t.Fatal(written)
	}
	readable = true
	b.must("POST", action, body{"operation": "delete-unused"})
	for name, stays := range map[string]bool{"Routed.example.com": true, "other.example.com": true, "custom.example.com": true, "*.wild.example.org": true, "admin@example.org": true, "old.example.com": false, "second.example.com": false, "*.apps.example.net": false} {
		if strings.Contains(written, `"`+name+`"`) != stays {
			t.Error(name, stays, written)
		}
	}
	if d.Count("audit_events", "event='ui.proxy.certificate_deleted'") != 3 || d.Find("servers", h.ID()).Map("proxy")["certificates_restart_required"] != true {
		t.Error("no record of the deleted certificates")
	}
	raw, written = []byte(written), ""
	if status, reply := b.send("POST", action, body{"operation": "delete-unused"}); status != 200 || !strings.Contains(text(reply["toast"]), "No unused TLS certificates found.") || written != "" {
		t.Error(status, reply)
	}
}

func TestHostControls(t *testing.T) {
	x := start(t)
	b := x.root()
	x.shells("running false")
	db := x.app.DB
	h := db.Create("servers", body{"team_id": 0, "user": "root", "port": 22, "ip": "192.0.2.22", "name": "Remote", "private_key_id": 0})
	db.Update(app.SettingsOf(db, h), body{"is_reachable": true, "is_usable": true})
	path := "/server/" + h.UUID()
	endpoint := "/servers/" + h.UUID()
	for _, name := range []string{"proxy", "sentinel"} {
		b.sees(path+"/"+name+"/logs", "coolify-"+name)
	}
	b.sees(path+"/security/host-key", "Trusted host key")
	b.sees(path+"/security", "Check connection", "Reachable")
	b.must("POST", "/ui"+path+"/jobs/server_connection_check", body{})
	b.refused(423, "Confirm your password", "POST", endpoint+"/host-key/reset", body{})
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	b.must("POST", endpoint+"/host-key/reset", body{})
	b.sees(path+"/cloudflare-tunnel", "Cloudflare tunnel")
	b.must("PATCH", endpoint+"/cloudflare-tunnel", body{"is_cloudflare_tunnel": true})
	b.sees(path+"/delete", "Delete server")
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	b.must("DELETE", endpoint, body{})
	if db.ByUUID("servers", h.UUID()) != nil {
		t.Error("server was not deleted")
	}
}

func TestCaddyConfiguration(t *testing.T) {
	x := start(t)
	id, _ := x.shells("running false")
	b := x.root()
	db := x.app.DB
	h := db.ByUUID("servers", id)
	db.Update(h, body{"proxy": body{"type": "CADDY", "status": "running"}})
	action := "/ui/server/" + id + "/dynamic"
	x.app.Remote = &apptest.Remote{Reply: func(script string) remote.Result {
		if strings.Contains(script, "create reload") {
			return remote.Result{Code: 1}
		}
		return remote.Result{}
	}}
	b.refused(422, "global options", "POST", action, body{"name": "site.caddy", "content": "{ debug }"})
	for _, method := range []string{"POST", "DELETE"} {
		b.refused(422, "Invalid configuration", method, action, body{"name": "../outside.caddy", "content": "{}"})
	}
	db.Update(h, body{"proxy": body{"type": "CADDY", "status": "stopped"}})
	b.must("POST", action, body{"name": "site.caddy", "content": "{$SITE} { respond ok }"})
}

func TestTrafficSettings(t *testing.T) {
	x := start(t)
	id, _ := x.shells("running false")
	x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "/traffic/dashboard") {
			return remote.Result{Stdout: `{"overview":{"requests":321},"paths":[{"path":"/status","requests":42}],"breakdowns":{"country":[{"value":"Brazil"}]}}`}
		}
		return remote.Result{}
	}}
	b := x.root()
	db := x.app.DB
	h := db.ByUUID("servers", id)
	action := "/ui/server/" + id + "/traffic"
	for _, path := range []string{action, "/servers/" + id + "/sentinel"} {
		for column, limit := range map[string]int{"traffic_topn": 1000, "traffic_retention_1h_days": 365, "traffic_retention_1d_days": 3650} {
			b.refused(422, column, "PATCH", path, body{column: limit + 1})
			b.must("PATCH", path, body{column: limit})
		}
	}
	for _, kind := range []string{"TRAEFIK", "CADDY"} {
		config := "services:\n  traefik:\n    container_name: coolify-proxy\n    command: [--accesslog.format=common, --api.insecure=false]\n"
		if kind == "CADDY" {
			config = "services:\n  caddy:\n    container_name: coolify-proxy\n    volumes: [old:/traffic, data:/data]\n"
		}
		db.Update(h, body{"proxy": body{"type": kind, "status": "stopped", "last_saved_proxy_configuration": config}})
		b.must("PATCH", action, body{"traffic_ip_mode": "anonymized", "is_traffic_analytics_enabled": true})
		b.sees("/server/"+id+"/analytics", "Requests", "321", "/status", "Brazil")
		get := func() string { return db.ByUUID("servers", id).Map("proxy")["last_saved_proxy_configuration"].(string) }
		if kind == "TRAEFIK" && !strings.Contains(get(), "traefik-logrotate") || kind == "CADDY" && (!strings.Contains(get(), ":/traffic") || strings.Contains(get(), "old:/traffic")) {
			t.Error(get())
		}
		b.must("PATCH", action, body{"is_traffic_analytics_enabled": false})
		if kind == "TRAEFIK" && (!strings.Contains(get(), "--accesslog.format=common") || strings.Contains(get(), "traefik-logrotate")) || kind == "CADDY" && (!strings.Contains(get(), "data:/data") || strings.Contains(get(), ":/traffic")) {
			t.Error(get())
		}
	}
	if len(db.Rows("SELECT 1 FROM jobs WHERE kind='restart_proxy'")) != 0 {
		t.Error("stopped proxy was restarted")
	}
}

func TestServerCloudToken(t *testing.T) {
	x := start(t)
	b := x.root()
	db := x.app.DB
	token := db.Create("cloud_provider_tokens", body{"team_id": 0, "name": "New provider token", "provider": "hetzner", "token": "example"})
	h := db.Create("servers", body{"team_id": 0, "name": "Cloud", "port": 22, "user": "root", "private_key_id": 0, "ip": "192.0.2.45", "hetzner_server_id": 45})
	path := "/server/" + h.UUID()
	b.sees(path+"/cloud", "New provider token", "Validate and save")
	code := 403
	x.app.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		if r.Method != "GET" || r.URL.Path != "/v1/servers/45" {
			t.Error(r.URL)
		}
		return code, `{"server":{"id":45,"status":"running"}}`
	})
	action := "/ui" + path + "/cloud-token"
	values := body{"cloud_provider_token_uuid": token.UUID()}
	b.refused(422, "cannot access", "PATCH", action, values)
	if !db.Find("servers", h.ID()).Null("cloud_provider_token_id") {
		t.Fatal("assigned invalid token")
	}
	code = 200
	b.must("PATCH", action, values)
	b.must("POST", "/ui"+path+"/jobs/server_cloud_provider_status_check", body{})
	x.app.Jobs.Drain()
	b.sees(path+"/cloud", "running")
}

func TestHostFindings(t *testing.T) {
	x := start(t)
	id, _ := x.shells("running false")
	b := x.root()
	path := "/server/" + id + "/security/host-vulnerabilities"
	b.sees(path, "No host scan")
	x.app.DB.Create("server_host_scans", body{"server_id": 0, "summary": body{"running_kernel": "6.8.0-123-generic"}, "findings": []any{
		body{"id": "test-a", "package": "linux-image-6.8.0-121-generic", "severity": "low"},
		body{"id": "test-b", "package": "linux-modules-6.8.0-123-generic", "severity": "high", "aliases": []string{"alias-b"}},
		body{"id": "test-c", "package": "libsample", "severity": "critical", "fixedIn": "2.0"},
	}})
	_, page := b.open(path)
	if strings.Contains(page, "test-a") || strings.Index(page, "test-c") >= strings.Index(page, "test-b") {
		t.Error("wrong kernel or severity order")
	}
	b.sees(path+"?other=1", "test-a", "test-b", "test-c", "Copy IDs", "Download CSV")
	if status, ids := b.open(path + "/export/ids?search=ALIAS-b"); status != 200 || ids != "test-b\n" {
		t.Error(status, ids)
	}
	_, page = b.open(path + "?search=ALIAS-b")
	if !strings.Contains(page, "test-b") || strings.Contains(page, "test-c") {
		t.Error("search did not match alias")
	}
}

func TestPackageUpdates(t *testing.T) {
	x := start(t)
	b, db := x.root(), x.app.DB
	fake := &apptest.Remote{}
	id, _ := x.shells("running false")
	x.app.Remote = fake
	h := db.Find("servers", 0)
	st := app.SettingsOf(db, h)
	openssl := body{"package": "openssl", "current_version": "3.0.13-1", "new_version": "3.0.13-4", "security": true, "risk": nil}
	curl := body{"package": "curl", "current_version": "8.5.0-1", "new_version": "8.5.0-6", "security": false, "risk": nil}
	docker := body{"package": "docker-ce", "current_version": "27", "new_version": "28", "security": false, "risk": "docker"}
	held := []any{body{"package": "cloud-init", "current_version": "25.1", "new_version": "26.2", "held_reason": "phased"}, body{"package": "tzdata", "current_version": "2025a", "new_version": "2025b", "held_reason": "held"}}
	result := func(manager string, more body) body {
		out := body{"package_manager": manager, "updates": []any{curl, docker, openssl}, "security_updates": 1, "reboot_required": true, "held_updates": held}
		maps.Copy(out, more)
		return out
	}
	db.Update(st, body{"is_reachable": true, "is_usable": true, "patch_check_result": result("apt", nil), "patch_checked_at": store.Now()})
	page, jobs := "/server/"+id+"/patches", "/ui/server/"+id+"/jobs/"
	b.sees(page, "Update selected packages", "Update All Packages", "1 update can restart Docker", "Restarts Docker and the running containers", "Phased rollout", "Held", "26.2", "Remove unused packages", "Turn on automatic security updates")
	_, html := b.open(page)
	if !(strings.Index(html, "openssl") < strings.Index(html, "docker-ce") && strings.Index(html, "docker-ce") < strings.Index(html, ">curl")) {
		t.Error("security updates come first, then risky ones")
	}

	path := jobs + "update_packages"
	for _, name := range []string{"tzdata", "curl; reboot"} {
		b.refused(422, "This package has no update in the last check.", "POST", path, body{"packages": []string{name}})
	}
	b.refused(422, "Select the packages to update.", "POST", path, body{})
	b.must("POST", path, body{"packages": []string{"curl", "openssl", "tzdata"}})
	b.sees(page, "Last package update", `data-poll="2"`)
	b.refused(422, "already runs", "POST", path, body{"all": true})
	e := db.One("audit_events", "event='ui.server.packages_update_requested'")
	if m := e.Map("metadata"); len(m["packages"].([]any)) != 2 || e.Str("actor_email") == "" || e.Str("resource_uuid") != id || m["activity_id"] == nil {
		t.Error(m)
	}
	db.Exec("DELETE FROM jobs")
	b.must("POST", path, body{"all": true})
	db.Exec("DELETE FROM jobs")

	b.must("POST", jobs+"server_patch_check", nil)
	b.sees(page, "This can take several minutes.")
	db.Exec("DELETE FROM jobs")

	settings := "/ui/server/" + id + "/settings"
	for frequency, ok := range map[string]bool{"daily": true, "hourly": true, "0 3 * * *": true, "30 3 * * 1": true, "every_minute": false, "*/30 * * * *": false, "0,1 0 * * *": false, "not a cron": false} {
		if ok {
			b.must("PATCH", settings, body{"patch_check_frequency": frequency})
			if got := app.SettingsOf(db, h).Str("patch_check_frequency"); got != frequency {
				t.Error(got)
			}
		} else {
			b.refused(422, "at most once per hour", "PATCH", settings, body{"patch_check_frequency": frequency})
		}
	}
	b.must("PATCH", settings, body{"patch_check_frequency": ""})

	configured := func() int { return strings.Count(strings.Join(fake.Calls(), "\n"), "unattended-upgrades") }
	b.must("PATCH", settings, body{"auto_security_updates_time": "04:00"})
	b.refused(422, "", "PATCH", settings, body{"auto_security_updates_time": "25:00"})
	if configured() != 0 {
		t.Error("a new time while the updates are off must not touch the server")
	}
	b.must("PATCH", settings, body{"is_auto_security_updates_enabled": true})
	first := configured()
	b.must("PATCH", settings, body{"auto_security_updates_time": "05:00"})
	second := configured()
	b.must("PATCH", settings, body{"auto_security_updates_time": "05:00", "is_auto_security_updates_enabled": true})
	if first == 0 || second == 0 || configured() != 0 {
		t.Error("configured", first, second, configured())
	}
	b.sees(page, "Turn off automatic security updates")
	if m := db.One("audit_events", "event='ui.server.auto_security_updates_updated'").Map("metadata"); m["enabled"] != true || m["time"] != "04:00" || m["package_manager"] != "apt" || m["result"] != "success" {
		t.Error(m)
	}
	fake.Reply = func(string) remote.Result { return remote.Result{Code: 1, Stderr: "apt-get failed"} }
	b.refused(422, "", "PATCH", settings, body{"is_auto_security_updates_enabled": false})
	if st = app.SettingsOf(db, h); !st.Bool("is_auto_security_updates_enabled") || db.One("audit_events", "event='ui.server.auto_security_updates_updated' ORDER BY id DESC").Map("metadata")["result"] != "failed" {
		t.Error("a failed change must not be saved")
	}
	db.Update(st, body{"is_auto_security_updates_enabled": false, "patch_check_result": result("pacman", body{"newer_release": "2023.6"})})
	b.refused(422, "supported only on Debian", "PATCH", settings, body{"is_auto_security_updates_enabled": true})
	b.sees(page, "does not support partial upgrades", "Amazon Linux 2023.6 is available.")
	_, html = b.open(page)
	for _, text := range []string{"Update selected packages", "Turn on automatic security updates", "Remove unused packages"} {
		if strings.Contains(html, text) {
			t.Error(text)
		}
	}
	b.refused(422, "only a full system upgrade", "POST", path, body{"packages": []string{"curl"}})

	member := x.member("patches@example.org", nil)
	member.refused(403, "", "POST", path, body{"all": true})
	member.refused(403, "", "POST", jobs+"server_patch_check", nil)
	member.refused(403, "", "PATCH", settings, body{"patch_check_frequency": "daily"})
	if status, _ := member.open(page); status != 404 {
		t.Error("a member sees the report", status)
	}
}

func TestReboot(t *testing.T) {
	x := start(t)
	b, db := x.root(), x.app.DB
	h := db.Create("servers", body{"name": "edge", "ip": "192.0.2.106", "team_id": 0, "private_key_id": 0})
	path := "/ui/server/" + h.UUID() + "/jobs/reboot_server"
	b.refused(422, "Server is not reachable or not ready.", "POST", path, nil)
	db.Update(app.SettingsOf(db, h), body{"is_reachable": true, "is_usable": true, "patch_check_result": body{"package_manager": "apt", "reboot_required": true}})
	b.sees("/server/"+h.UUID()+"/patches", "Reboot required", "Reboot server")
	b.must("POST", path, nil)
	if e := db.One("audit_events", "event='ui.server.reboot_requested'"); e == nil || e.Map("metadata")["result"] != "started" {
		t.Error(e)
	}
	b.refused(422, "Cannot reboot the local server.", "POST", "/ui/server/"+db.Find("servers", 0).UUID()+"/jobs/reboot_server", nil)
	x.member("reboot@example.org", nil).refused(403, "", "POST", path, nil)
	db.Update(h, body{"server_metadata": body{"transfer": body{"status": "transferred"}}})
	b.refused(422, "transferred", "POST", path, nil)
}

func TestDynamicNames(t *testing.T) {
	for _, name := range []string{"my-config", "Caddyfile.backup", "coolify-custom.yaml", "my.coolify.yml", "service_name.yaml", "router-1.yml", "my.service.caddy", strings.Repeat("a", 255)} {
		if !validDynamicName(name) {
			t.Error(name)
		}
	}
	for _, name := range []string{"config..yaml", "a&b.yml", "a>b.yml", "x\x00.yml", "x\x60id\x60.yml", "", "../x.yaml", "a\\x", ".hidden", "coolify.yaml", "coolify.yml", "Caddyfile", "a;id", "a|x", "a\n", "file name", "$(id)", strings.Repeat("a", 256)} {
		if validDynamicName(name) {
			t.Error(name)
		}
	}
}

func TestServerEdits(t *testing.T) {
	x := start(t)
	b := x.root()
	db := x.app.DB
	k := b.must("POST", "/ui/server-key", body{"generate": true})
	created := b.must("POST", "/servers", body{"name": "Builder", "ip": "192.0.2.56", "user": "dev.ops", "private_key_uuid": k["uuid"], "is_build_server": true})
	path := "/servers/" + created["uuid"].(string)
	h := db.ByUUID("servers", created["uuid"])
	if h.Str("user") != "dev.ops" || app.SettingsOf(db, h).Str("server_role") != "build" {
		t.Error("legacy build selection")
	}
	for field, value := range (body{"name": "bad\nname", "user": "a b", "connection_timeout": -1}) {
		b.refused(422, field, "PATCH", path, body{field: value})
	}
	b.refused(422, "is_build_server", "PATCH", path, body{"server_role": "deployment", "is_build_server": true})
	db.Exec("UPDATE server_settings SET is_build_server=0 WHERE server_id=?", h.ID())
	if b.must("GET", path, nil)["settings"].(map[string]any)["is_build_server"] != true {
		t.Error("stale build flag")
	}
	b.must("PATCH", path, body{"is_build_server": false, "connection_timeout": 24, "private_key_uuid": db.Find("private_keys", 0).UUID()})
	h = db.ByUUID("servers", created["uuid"])
	st := app.SettingsOf(db, h)
	if h.Int("private_key_id") != 0 || st.Str("server_role") != "both" || st.Int("connection_timeout") != 24 {
		t.Error("updated settings", h.Int("private_key_id"), st.Str("server_role"), st.Int("connection_timeout"))
	}
}

func TestDockerImages(t *testing.T) {
	x := start(t)
	b := x.root()
	id, _ := x.shells("running false")
	fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
		switch {
		case strings.Contains(cmd, "docker image ls"):
			return remote.Result{Stdout: `{"Repository":"nginx","Tag":"stable","ID":"sha256:aaaaaaaaaaaa1234","Size":"52.5MB"}
{"Repository":"<none>","Tag":"<none>","ID":"sha256:bbbbbbbbbbbb4567","Size":"11MB"}`}
		case strings.Contains(cmd, "docker container inspect"):
			return remote.Result{Stdout: "sha256:aaaaaaaaaaaa1234#/web-in-use"}
		case strings.Contains(cmd, "docker system df"):
			return remote.Result{Stdout: `{"Type":"Images","Size":"63.5MB","Reclaimable":"11MB (17%)"}`}
		}
		return remote.Result{}
	}}
	x.app.Remote = fake
	path := "/server/" + id + "/images"
	b.sees(path, "nginx", "web-in-use", "52.5MB", "63.5MB", "11MB (17%)", "aaaaaaaaaaaa")
	if _, html := b.open(path + "?search=nginx"); strings.Contains(html, "bbbbbbbbbbbb") {
		t.Error("image search")
	}
	b.refused(422, "images", "DELETE", "/ui"+path, body{"reference": "nginx:stable", "images": []any{}})
	b.refused(422, "used by", "DELETE", "/ui"+path, body{"reference": "nginx:stable"})
	b.refused(422, "Unknown image", "DELETE", "/ui"+path, body{"reference": "unlisted"})
	if strings.Contains(strings.Join(fake.Calls(), " "), "docker image rm") {
		t.Error("deleted an unknown or used image")
	}
	b.must("DELETE", "/ui"+path, body{"reference": "sha256:bbbbbbbbbbbb4567"})
	if !strings.Contains(strings.Join(fake.Calls(), " "), "docker image rm --") {
		t.Error("missing removal")
	}
}

func TestInventory(t *testing.T) {
	table := Table{Head: []string{"Name", "Image", "Status"}}
	entries := [][]string{{"a", "x", "running"}, {"c", "x", "stopped"}, {"b", "z", "running"}}
	for _, v := range entries {
		table.Rows = append(table.Rows, Row{Cells: []any{v[0]}})
	}
	for q, want := range map[string]string{"sort=name_desc": "cba", "sort=status_asc": "abc", "sort=image_desc": "bac", "sort=bad": "acb", "sort=name_asc&per_page=2&page=2": "c", "search=B&per_page=1&page=10": "b", "search=missing": "", "per_page=0": "a", "per_page=1000": "acb", "per_page=1&page=10": "b"} {
		values, _ := url.ParseQuery(q)
		got := ""
		for _, row := range inventory(values, table, []string{"name", "image", "status"}, entries)[1].(Table).Rows {
			got += row.Cells[0].(string)
		}
		if got != want {
			t.Error(q, got, want)
		}
	}
	if imageSize("52.5MB") >= imageSize("1GB") || imageSize("50kB") != imageSize("50000B") {
		t.Error("size ordering")
	}
}

func TestHostSettings(t *testing.T) {
	x := start(t)
	b := x.root()
	id, _ := x.shells("running false")
	db := x.app.DB
	h := db.ByUUID("servers", id)
	st := app.SettingsOf(db, h)
	path := "/ui/server/" + id + "/settings"
	if st.Int("backup_compression_cpu_percentage") != 25 {
		t.Error("backup compression default", st.Int("backup_compression_cpu_percentage"))
	}
	for field, val := range (body{"backup_compression_cpu_percentage": 30, "server_disk_usage_check_frequency": "*/-1 * * * *", "server_timezone": "Invalid/Zone", "server_role": "build"}) {
		b.refused(422, field, "PATCH", path, body{field: val})
	}
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	db.Update(h, body{"description": "preserve: value"})
	for range 2 {
		b.must("PATCH", path, body{"server_timezone": "America/Sao_Paulo", "backup_compression_cpu_percentage": 75, "server_disk_usage_check_frequency": "0 23 * * *", "is_terminal_enabled": false})
	}
	st = app.SettingsOf(db, h)
	if st.Int("backup_compression_cpu_percentage") != 75 || st.Str("server_disk_usage_check_frequency") != "0 23 * * *" || st.Str("server_timezone") != "America/Sao_Paulo" || db.ByUUID("servers", id).Str("description") != "preserve: value" {
		t.Error("advanced settings")
	}
	if db.Count("audit_events", "event='ui.server.terminal_access.disabled'") != 1 {
		t.Error("terminal audit count")
	}
	db.Update(st, body{"is_sentinel_enabled": true, "is_traffic_analytics_enabled": true})
	b.must("PATCH", "/servers/"+id+"/sentinel", body{"is_sentinel_debug_enabled": !st.Bool("is_sentinel_debug_enabled")})
	if db.Value("SELECT 1 FROM jobs WHERE kind='start_sentinel'") == nil {
		t.Error("missing settings restart")
	}
	db.Exec("DELETE FROM jobs WHERE kind='start_sentinel'")
	b.must("PATCH", "/servers/"+id+"/proxy", body{"proxy_type": "CADDY"})
	if db.Value("SELECT 1 FROM jobs WHERE kind='start_sentinel'") == nil {
		t.Error("missing proxy restart")
	}
	server.SetProxy(db, db.Find("servers", h.ID()), body{"type": "CADDY", "status": "running", "last_saved_settings": "new", "last_applied_settings": "old", "last_saved_proxy_configuration": "services: {caddy: {image: 'lucaslorentz/caddy-docker-proxy:2.8'}}"})
	b.sees("/server/"+id+"/proxy", "Update caddy-docker-proxy to version 2.9 or later.", "Restart the proxy to apply configuration changes.", "Restart proxy", "Stop proxy")
	server.SetProxy(db, db.Find("servers", h.ID()), body{"last_applied_settings": "new"})
	if _, html := b.open("/server/" + id + "/proxy"); strings.Contains(html, "Restart the proxy to apply configuration changes.") {
		t.Error("applied configuration still pending")
	}
}

func TestAdditionalServerDeletion(t *testing.T) {
	x := start(t)
	x.resources()
	b := x.root()
	db := x.app.DB
	r := db.One("applications", "1")
	h := db.Create("servers", body{"name": "replica", "team_id": 0, "private_key_id": 0, "ip": "192.0.2.141"})
	dest := db.One("standalone_dockers", "server_id=?", h.ID())
	db.Create("additional_destinations", body{"application_id": r.ID(), "server_id": h.ID(), "standalone_docker_id": dest.ID()})
	q := db.Create("application_deployment_queues", body{"application_id": r.ID(), "deployment_uuid": "example-queued", "server_id": h.ID(), "status": "queued"})
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	b.must("DELETE", "/servers/"+h.UUID(), body{})
	if db.Find("application_deployment_queues", q.ID()).Str("status") != "failed" {
		t.Error("queued deployment")
	}
	x.app.Jobs.Drain()
	if db.Find("applications", r.ID()) == nil || db.Exists("additional_destinations", "server_id=?", h.ID()) {
		t.Error("additional destination")
	}
}

func TestRestoreSentinel(t *testing.T) {
	x := start(t)
	b := x.root()
	id, _ := x.shells("running false")
	db := x.app.DB
	h := db.ByUUID("servers", id)
	st := app.SettingsOf(db, h)
	token := st.Str("sentinel_token")
	db.Update(st, body{"is_metrics_enabled": true, "sentinel_push_interval_seconds": 30, "sentinel_metrics_history_days": 12, "is_sentinel_debug_enabled": true})
	b.must("POST", "/ui/server/"+id+"/jobs/restore_sentinel", body{})
	st = app.SettingsOf(db, h)
	if st.Str("sentinel_token") != token || !st.Bool("is_metrics_enabled") || st.Bool("is_sentinel_debug_enabled") || st.Int("sentinel_push_interval_seconds") != 60 || st.Int("sentinel_metrics_history_days") != 7 || st.Int("sentinel_metrics_refresh_rate_seconds") != 10 || db.Value("SELECT count(*) FROM jobs WHERE kind='start_sentinel'") != int64(1) {
		t.Error("incorrect restore")
	}
}

func TestLogDrainSettings(t *testing.T) {
	x := start(t)
	x.resources()
	b := x.root()
	db := x.app.DB
	h := db.Find("servers", 0)
	svc := db.One("services", "1")
	db.Update(svc, body{"connect_to_docker_network": true})
	fail := true
	fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
		if fail && strings.Contains(cmd, "pull --quiet") {
			return remote.Result{Code: 1, Stderr: "failed"}
		}
		return remote.Result{}
	}}
	x.app.Remote = fake
	path := "/servers/" + h.UUID() + "/log-drains"
	data := body{"is_logdrain_custom_enabled": true, "logdrain_custom_config": "[INPUT]\n Name forward"}
	b.refused(422, "Could not apply", "PATCH", path, data)
	if app.SettingsOf(db, h).Bool("is_logdrain_custom_enabled") {
		t.Error("failed toggle persisted")
	}
	fail = false
	b.must("PATCH", path, data)
	if !app.SettingsOf(db, h).Bool("is_logdrain_custom_enabled") || !strings.Contains(strings.Join(fake.Calls(), " "), "docker network connect") {
		t.Error("successful toggle did not connect")
	}
}

func TestArchiveEdits(t *testing.T) {
	x := start(t)
	x.app.URL = "https://instance.example.test"
	b := x.root()
	db := x.app.DB
	h := db.Create("servers", body{"name": "Archive", "team_id": 0, "private_key_id": 0, "ip": "192.0.2.155", "user": "root", "port": 22, "server_metadata": body{"transfer": body{"status": "transferred", "target_instance_url": "https://target.example.test"}}})
	path := "/servers/" + h.UUID()
	for field, v := range (body{"ip": "192.0.2.23", "port": 2200, "user": "deploy", "private_key_uuid": "unknown"}) {
		b.refused(422, field, "PATCH", path, body{field: v})
	}
	b.must("PATCH", path, body{"name": "Historical server"})
	if db.Find("servers", h.ID()).Str("name") != "Historical server" {
		t.Error("archive rename")
	}
	b.sees("/server/"+h.UUID(), "Take management", "https://target.example.test")
	b.must("POST", "/ui/server/"+h.UUID()+"/claim", body{})
	b.refused(422, "already managed", "POST", "/ui/server/"+h.UUID()+"/claim", body{})
}

func TestHostIndicators(t *testing.T) {
	x := start(t)
	b := x.root()
	db := x.app.DB
	h := db.Find("servers", 0)
	st := app.SettingsOf(db, h)
	path := "/server/" + h.UUID()
	db.Update(st, body{"patch_check_result": body{"total_updates": 3, "security_updates": 1, "reboot_required": true}})
	b.sees("/servers", "3 updates, 1 security", "Reboot required")
	db.Update(st, body{"patch_check_error": "unavailable"})
	b.sees("/servers", "Patch check failed")
	db.Update(h, body{"sentinel_updated_at": time.Now()})
	b.sees(path, "Sentinel in sync")
	db.Update(h, body{"sentinel_updated_at": time.Now().Add(-time.Hour), "sentinel_waiting_since": time.Now()})
	b.sees(path, "Waiting for first report")
	db.Update(h, body{"sentinel_waiting_since": nil})
	b.sees(path, "Sentinel out of sync")
	db.Update(st, body{"is_usable": false})
	if _, page := b.open(path); strings.Contains(page, "Sentinel out of sync") {
		t.Error("unvalidated server")
	}
}

func TestDestinationScope(t *testing.T) {
	x := start(t)
	x.resources()
	b := x.root()
	db := x.app.DB
	team := db.Create("teams", body{"name": "other"})
	h := db.Create("servers", body{"team_id": team.ID(), "name": "Other team", "ip": "192.0.2.80", "private_key_id": 0})
	swarm := db.Create("swarm_dockers", body{"server_id": h.ID(), "network": "overlay", "name": "example"})
	standalone := db.One("standalone_dockers", "server_id=?", h.ID())
	for _, uuid := range []string{swarm.UUID(), standalone.UUID()} {
		b.refused(404, "No query results", "GET", "/destinations/"+uuid, nil)
		b.refused(404, "Destination not found", "POST", "/applications/"+db.One("applications", "1").UUID()+"/destinations", body{"destination_uuid": uuid})
	}
	if db.Exists("additional_destinations", "server_id=?", h.ID()) {
		t.Error("cross-team attachment")
	}
}

func TestDefinedResources(t *testing.T) {
	x := start(t)
	x.resources()
	db := x.app.DB
	h := db.Create("servers", body{"name": "replica", "team_id": 0, "private_key_id": 0, "ip": "192.0.2.144"})
	r := db.One("applications", "1")
	dest := db.One("standalone_dockers", "server_id=?", h.ID())
	db.Create("additional_destinations", body{"application_id": r.ID(), "server_id": h.ID(), "standalone_docker_id": dest.ID()})
	b := x.root()
	b.sees("/servers", ">3 resources<", ">1 resource<")
	db.Delete(r)
	b.sees("/servers", ">2 resources<", ">0 resources<")
}

func TestDeleteHostResources(t *testing.T) {
	for _, remove := range []bool{false, true} {
		x := start(t)
		x.resources()
		db := x.app.DB
		h := db.Create("servers", body{"name": "host", "team_id": 0, "private_key_id": 0, "ip": "192.0.2.145"})
		svc := db.One("services", "1")
		db.Update(svc, body{"server_id": h.ID(), "destination_id": db.One("standalone_dockers", "server_id=?", h.ID()).ID()})
		b := x.root()
		b.sees("/server/"+h.UUID()+"/delete", "remove_resources_from_server", "force=true")
		jobs := make(chan app.Job, 1)
		x.app.Jobs.Register("delete_resource", app.Kind{Run: func(j app.Job) error { jobs <- j; return nil }})
		b.refused(423, "Confirm your password", "DELETE", "/servers/"+h.UUID()+"?force=true", body{"remove_resources_from_server": remove})
		b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
		b.must("DELETE", "/servers/"+h.UUID()+"?force=true", body{"remove_resources_from_server": remove})
		x.app.Jobs.Drain()
		select {
		case j := <-jobs:
			if j.Str("table") != "services" || j.Int("id") != svc.ID() || j.Bool("delete_from_coolify_only") == remove {
				t.Error(j.Args)
			}
		default:
			t.Error("no resource deletion")
		}
		if db.One("servers", "id=? AND deleted_at IS NOT NULL", h.ID()) == nil {
			t.Error("purged before resource deletion")
		}
	}
}

func TestPressure(t *testing.T) {
	for _, tc := range []struct {
		metric string
		value  float64
		want   string
	}{{"cpu", 0, "ok"}, {"cpu", 70, "warn"}, {"memory", 89.9, "warn"}, {"memory", 90, "bad"}, {"disk", 75, "ok"}, {"disk", 80, "warn"}, {"disk", 95, "bad"}} {
		if pressure(tc.metric, tc.value) != tc.want {
			t.Error(tc)
		}
	}
}

func TestDrainRollback(t *testing.T) {
	x := start(t)
	id, _ := x.shells("running false")
	b := x.root()
	d := x.app.DB
	h := d.One("servers", "uuid=?", id)
	st := app.SettingsOf(d, h)
	d.Update(st, body{"is_usable": true, "is_reachable": true})
	path := "/servers/" + id + "/log-drains"
	v := body{"is_logdrain_axiom_enabled": true, "logdrain_axiom_dataset_name": "logs", "logdrain_axiom_api_key": "sample"}
	x.app.Remote = &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Code: 1, Stderr: "failed"} }}
	b.refused(422, "log drain", "PATCH", path, v)
	b.sees("/server/"+id+"/log-drains", "Axiom")
	if app.SettingsOf(d, h).Bool("is_logdrain_axiom_enabled") {
		t.Fatal("persisted failed change")
	}
	x.app.Remote = &apptest.Remote{}
	b.must("PATCH", path, v)
	if !app.SettingsOf(d, h).Bool("is_logdrain_axiom_enabled") {
		t.Fatal("lost working change")
	}
	b.must("PATCH", path, body{"is_logdrain_axiom_enabled": false})
	events := d.All("audit_events", "event LIKE 'ui.server.log_drain.%' ORDER BY id")
	if len(events) != 2 || events[0].Str("event") != "ui.server.log_drain.enabled" || events[1].Str("event") != "ui.server.log_drain.disabled" || events[0].Map("metadata")["provider"] != "axiom" || events[1].Map("metadata")["provider"] != "axiom" {
		t.Fatal("unexpected drain audit")
	}
}

func TestCloudLink(t *testing.T) {
	x := start(t)
	b := x.root()
	d := x.app.DB
	h := d.Create("servers", body{"team_id": 0, "name": "Manual", "ip": "192.0.2.61", "private_key_id": 0})
	path := "/server/" + h.UUID() + "/cloud"
	x.app.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		if r.URL.Path != "/api/vps/v1/virtual-machines" {
			t.Error(r.URL.Path)
		}
		return 200, `[{"id":61,"status":"running","ipv4":[{"address":"192.0.2.61"}]}]`
	})
	id := b.must("POST", "/v1/cloud-tokens", body{"provider": "hostinger", "name": "VPS", "token": "fixture", "description": "Test fleet"})["uuid"].(string)
	b.sees("/security/cloud-tokens", "Test fleet")
	b.sees("/security/cloud-tokens/"+id, "Test fleet")
	b.must("PATCH", "/v1/cloud-tokens/"+id, body{"name": "Test", "description": "Managed hosts"})
	b.must("POST", "/v1/cloud-tokens/"+id+"/validate", nil)
	b.sees(path, "Managed hosts", "Link by IP address")
	for _, bad := range []string{"12x", "1", "0"} {
		b.refused(404, "Cloud provider token", "PATCH", "/ui/server/"+h.UUID()+"/cloud-token", body{"cloud_provider_token_uuid": bad})
	}
	b.must("PATCH", "/ui/server/"+h.UUID()+"/cloud-token", body{"cloud_provider_token_uuid": id})
	if d.Find("servers", h.ID()).Int("hostinger_virtual_machine_id") != 61 {
		t.Fatal("not linked")
	}
	b.sees(path, "Validate and save")
	b.refused(400, "Cannot delete", "DELETE", "/v1/cloud-tokens/"+id, nil)
	d.Update(d.Find("servers", h.ID()), body{"cloud_provider_token_id": nil})
	b.must("DELETE", "/v1/cloud-tokens/"+id, nil)
}

func TestLocalDetails(t *testing.T) {
	x := start(t)
	b := x.root()
	id, _ := x.shells("running false")
	path := "/server/" + id
	b.sees(path, "Fetch server details")
	x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "docker version") {
			return remote.Result{Stdout: `{"Server":{"Version":"28.1"}}`}
		}
		if strings.Contains(cmd, "docker compose version") {
			return remote.Result{Stdout: "v2.30.1"}
		}
		return remote.Result{Stdout: "---ARCH---\nx86_64\n---PRETTY_NAME---\nAlpine Linux"}
	}}
	b.must("POST", "/ui"+path+"/jobs/server_connection_check", body{})
	x.app.Jobs.Drain()
	b.sees(path, "Alpine Linux", "Refresh server details", "2.30.1")
}

func TestTrafficRestarts(t *testing.T) {
	x := start(t)
	b := x.root()
	d := x.app.DB
	h := d.Find("servers", 0)
	x.app.Remote = &apptest.Remote{}
	st := app.SettingsOf(d, h)
	server.SetProxy(d, h, body{"type": "TRAEFIK", "status": "running"})
	path := "/servers/" + h.UUID() + "/proxy"
	for _, tc := range []struct {
		kind    string
		enabled bool
		count   int64
	}{{"CADDY", false, 0}, {"CADDY", true, 0}, {"TRAEFIK", true, 1}, {"TRAEFIK", true, 1}} {
		d.Update(st, body{"is_sentinel_enabled": tc.enabled, "is_traffic_analytics_enabled": tc.enabled, "is_reachable": true, "is_usable": true})
		b.must("PATCH", path, body{"proxy_type": tc.kind})
		if got := d.Value("SELECT count(*) FROM jobs WHERE kind='start_sentinel'"); got != tc.count {
			t.Fatal(tc, got)
		}
	}
}

func TestDrainProviders(t *testing.T) {
	x := start(t)
	b := x.root()
	id, _ := x.shells("running false")
	d := x.app.DB
	h := d.ByUUID("servers", id)
	d.Update(app.SettingsOf(d, h), body{"is_reachable": true, "is_usable": true})
	path := "/servers/" + id + "/log-drains"
	b.sees("/server/"+id+"/log-drains", "logdrain_cloudwatch_group", "logdrain_custom_config_parser")
	watch := body{"is_logdrain_cloudwatch_enabled": true, "logdrain_cloudwatch_region": "us-east-1", "logdrain_cloudwatch_group": "logs"}
	x.app.Remote = &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Code: 1, Stderr: "unavailable"} }}
	b.refused(422, "log drain", "PATCH", path, watch)
	if app.SettingsOf(d, h).Bool("is_logdrain_cloudwatch_enabled") {
		t.Fatal("failed switch saved")
	}
	f := &apptest.Remote{}
	x.app.Remote = f
	b.must("PATCH", path, watch)
	if strings.Contains(strings.Join(f.Calls(), " "), "compose") {
		t.Fatal("CloudWatch uses Docker logging")
	}
	b.refused(422, "parser", "PATCH", path, body{"logdrain_custom_config_parser": "[INPUT]\nName forward"})
	parser := "[PARSER]\nName sample\nFormat json"
	b.must("PATCH", path, body{"is_logdrain_cloudwatch_enabled": false, "is_logdrain_custom_enabled": true, "logdrain_custom_config": "[INPUT]\nName forward", "logdrain_custom_config_parser": parser})
	if calls := strings.Join(f.Calls(), " "); !strings.Contains(calls, "parsers.conf") || !strings.Contains(calls, "Name sample") {
		t.Fatal("missing parser")
	}
}

func TestFleetRefresh(t *testing.T) {
	x := start(t)
	id, _ := x.shells("running false")
	b := x.root()
	b.must("PATCH", "/servers/"+id+"/sentinel", body{"is_metrics_enabled": true})
	x.app.DB.Exec("UPDATE server_settings SET is_reachable=0")
	x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result { t.Error("queried unreachable host"); return remote.Result{} }}
	b.sees("/fleet", "Offline", "0 / 1", "Enable live refresh")
	x.app.DB.Exec("UPDATE server_settings SET is_reachable=1")
	x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		return remote.Result{Stdout: "null\x1e" + `[{"time":300001,"percent":75}]` + "\x1e[]\x1e[]\x1e[]\x1e[]"}
	}}
	b.sees("/fleet", "No summary", "1 / 1", "75.00 %")
	for query, want := range map[string]string{"?span=1h": "5", "?span=1h&live=off": "", "?span=7d": "", "?span=7d&live=on": "60", "/fleet": "", "/fleet?live=on": "60"} {
		path := query
		if query[0] == '?' {
			path = "/server/" + id + "/metrics" + query
		}
		_, html := b.open(path)
		if strings.Contains(html, `data-poll="`) != (want != "") || want != "" && !strings.Contains(html, `data-poll="`+want+`"`) {
			t.Error(path, want)
		}
	}
	var dense [][2]float64
	for i := range 300 {
		dense = append(dense, [2]float64{float64(i), 1})
	}
	sparks := fleetSparks(dense, dense[:1], dense[299:])
	if strings.Count(string(sparks[0]), "<path") != 40 || strings.Count(string(sparks[1]), "<path") != 1 || !strings.Contains(string(sparks[1]), "M1.00 ") || !strings.Contains(string(sparks[2]), "M99.00 ") {
		t.Error("shared time buckets")
	}
}

func TestFleetEnable(t *testing.T) {
	x := start(t)
	x.shells("running false")
	d := x.app.DB
	for _, name := range []string{"broken", "builder", "healthy"} {
		host := d.Create("servers", body{"team_id": 0, "name": name, "ip": "192.0.2." + fmt.Sprint(len(name)), "private_key_id": 0, "user": "root"})
		role := "both"
		if name == "builder" {
			role = "build"
		}
		d.Update(app.SettingsOf(d, host), body{"is_reachable": true, "is_usable": true, "server_role": role, "is_build_server": name == "builder"})
		if name == "broken" {
			d.Exec("CREATE TRIGGER reject_settings BEFORE UPDATE ON server_settings WHEN NEW.server_id=" + host.Str("id") + " BEGIN SELECT RAISE(ABORT, 'write failed'); END")
		}
	}
	b := x.root()
	b.sees("/fleet", "Enable metrics on 3 servers")
	out := b.must("POST", "/ui/fleet/metrics", nil)
	if !strings.Contains(text(out["toast"]), "broken") || d.Count("server_settings", "is_metrics_enabled=1") != 2 || d.Value("SELECT count(*) FROM jobs WHERE kind='start_sentinel'") != int64(2) {
		t.Error(out)
	}
}

func TestDynamicLimits(t *testing.T) {
	x := start(t)
	id, _ := x.shells("running false")
	f := &apptest.Remote{Reply: func(cmd string) remote.Result {
		switch {
		case strings.Contains(cmd, "ls -1"):
			if !strings.Contains(cmd, "head -n 100") {
				t.Error("file count")
			}
			return remote.Result{Stdout: "big.yml\na.yml\nb.yml\nc.yml\nd.yml\ne.yml\nf.yml"}
		case strings.Contains(cmd, "head -c 1048577"):
			size := 1 << 20
			if strings.Contains(cmd, "big.yml") {
				size++
			}
			return remote.Result{Stdout: strings.Repeat("x", size)}
		}
		return remote.Result{}
	}}
	x.app.Remote = f
	x.root().sees("/server/"+id+"/proxy/dynamic", "Cannot preview big.yml", "Cannot preview f.yml")
}

func TestHostingerCatalog(t *testing.T) {
	x := start(t)
	b := x.root()
	d := x.app.DB
	token := d.Create("cloud_provider_tokens", body{"name": "fixture", "provider": "hostinger", "team_id": 0, "token": "fixture"})
	x.app.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		if r.Method != "GET" {
			t.Fatal("unexpected purchase")
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/catalog"):
			return 200, `[{"id":"plan-vps-kvm2","name":"KVM 2","prices":[{"id":"monthly","price":1250,"first_period_price":450}]},{"id":"plan-game","prices":[{"id":"game"}]}]`
		case strings.HasSuffix(r.URL.Path, "/templates"):
			return 200, `[{"id":2,"name":"AlmaLinux with Panel"},{"id":1,"name":"Ubuntu 24.04 LTS"}]`
		default:
			return 403, `{"message":"Denied"}`
		}
	})
	b.sees("/servers/new/hostinger?token="+token.UUID()+"&load=1", "USD 4.50 for 1 month, then USD 12.50", "Operating systems with applications", "AlmaLinux with Panel", "Ubuntu 24.04 LTS")
	for _, id := range []string{"game", "removed"} {
		b.refused(422, "available Hostinger KVM plan", "POST", "/v1/servers/hostinger", body{"name": "example", "cloud_provider_token_uuid": token.UUID(), "private_key_uuid": d.Find("private_keys", 0).UUID(), "data_center_id": 1, "template_id": 2, "item_id": id})
	}
}

func TestNetworkDiscovery(t *testing.T) {
	x := start(t)
	id, _ := x.shells("running false")
	b := x.root()
	d := x.app.DB
	st := app.SettingsOf(d, d.ByUUID("servers", id))
	fake := &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Stdout: "bridge\ncustomer-network\ninvalid'network"} }}
	x.app.Remote = fake
	path := "/server/" + id + "/destinations?scan=1"
	d.Update(st, body{"is_usable": false})
	b.sees(path, "New destination")
	if len(fake.Calls()) > 0 {
		t.Fatal("contacted unvalidated server")
	}
	d.Update(st, body{"is_usable": true, "is_reachable": true, "is_swarm_manager": true})
	b.sees(path, "Add customer-network")
	action := "/ui/server/" + id + "/network"
	b.refused(422, "no longer", "POST", action, body{"network": "missing"})
	b.must("POST", action, body{"network": "customer-network"})
	if !d.Exists("swarm_dockers", "server_id=0 AND network='customer-network'") {
		t.Fatal("lost discovered network")
	}
}

func TestErrorPageSettings(t *testing.T) {
	x := start(t)
	id, _ := x.shells("running false")
	b := x.root()
	path := "/servers/" + id + "/proxy"
	fake := &apptest.Remote{}
	x.app.Remote = fake
	page := "<h1>Temporary outage</h1>" + strings.Repeat("a", 300<<10)
	for _, value := range []string{page, ""} {
		b.must("PATCH", path, body{"redirect_enabled": true, "proxy_error_page": value})
		calls := strings.Join(fake.Calls(), "\n")
		if !strings.Contains(calls, "503.html") || strings.Contains(calls, page) != (value != "") {
			t.Fatal("custom page upload or reset")
		}
	}
	b.refused(422, "1 MB", "PATCH", path, body{"proxy_error_page": strings.Repeat("a", 1<<20+1)})
	u := x.user("reader-page@example.test")

	reader := x.login(u.Str("email"), rootPassword)
	reader.refused(404, "", "PATCH", path, body{"proxy_error_page": "other"})
	x.app.DB.Create("team_user", body{"user_id": u.ID(), "team_id": 0, "role": "member"})
	reader.must("POST", "/ui/team/switch", body{"team": 0})
	reader.refused(403, "", "PATCH", path, body{"proxy_error_page": "other"})
}

func TestSSHFields(t *testing.T) {
	x := start(t)
	b := x.root()
	key := b.must("POST", "/ui/server-key", body{"generate": true})
	for _, suffix := range []string{";id", "|id", "\x60id\x60", "$(id)", "&id", "\nid", "\x00id"} {
		for field, prefix := range map[string]string{"ip": "host.example", "user": "root", "port": "22"} {
			in := body{"name": "host", "ip": "host.example", "private_key_uuid": key["uuid"]}
			in[field] = prefix + suffix
			b.refused(422, field, "POST", "/servers", in)
		}
	}
}

func TestSentinelSettingsRestart(t *testing.T) {
	x := start(t)
	b := x.root()
	id, _ := x.shells("running false")
	db := x.app.DB
	st := app.SettingsOf(db, db.ByUUID("servers", id))
	db.Update(st, body{"is_sentinel_enabled": true})
	for _, field := range []string{"is_metrics_enabled", "is_sentinel_debug_enabled"} {
		db.Exec("DELETE FROM jobs WHERE kind='start_sentinel'")
		b.must("PATCH", "/servers/"+id+"/sentinel", body{field: !st.Bool(field)})
		if db.Value("SELECT count(*) FROM jobs WHERE kind='start_sentinel'") != int64(1) {
			t.Error(field)
		}
	}
}

func TestHostKeyChanges(t *testing.T) {
	x := start(t)
	id, _ := x.shells("running false")
	b := x.root()
	d := x.app.DB
	h := d.ByUUID("servers", id)
	st := app.SettingsOf(d, h)
	d.Update(st, body{"ssh_host_key": "original", "ssh_host_key_pending": "new"})
	path := "/ui/server/" + id + "/host-key"
	b.sees("/server/"+id+"/security/host-key", "Trust pending key", "Disable host key checking")
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	trust := body{"pending": fmt.Sprintf("%x", sha256.Sum256([]byte("new")))}
	d.Update(st, body{"ssh_host_key_pending": "changed"})
	b.refused(409, "pending key changed", "POST", path, trust)
	if app.SettingsOf(d, h).Str("ssh_host_key") != "original" {
		t.Fatal("trusted a changed key")
	}
	d.Update(st, body{"ssh_host_key_pending": "new"})
	b.must("POST", path, trust)
	st = app.SettingsOf(d, h)
	if st.Str("ssh_host_key") != "new" || !st.Blank("ssh_host_key_pending") || d.Value("SELECT 1 FROM jobs WHERE kind='server_connection_check'") == nil {
		t.Error("missing key or probe")
	}
	b.must("POST", path, body{"mode": "enforce"})
	if !app.SettingsOf(d, h).Bool("is_ssh_host_key_check_enforced") {
		t.Fatal("not enforced")
	}
	b.must("POST", path, body{"disabled": true})
	b.refused(409, "disabled", "POST", path, body{"mode": "warn"})
	b.refused(422, "mode", "POST", path, body{"mode": "off"})
	st = app.SettingsOf(d, h)
	if !st.Bool("is_ssh_host_key_check_disabled") || st.Bool("is_ssh_host_key_check_enforced") {
		t.Error("disabled mode")
	}
	b.must("POST", path, body{"disabled": false})
	for _, event := range []string{"trusted", "check_enabled", "check_disabled", "check_enforced"} {
		if !d.Exists("audit_events", "event=?", "ui.server.ssh_host_key."+event) {
			t.Error(event)
		}
	}
	d.Update(h, body{"server_metadata": body{"transfer": body{"status": "transferred"}}})
	b.refused(422, "managed", "POST", path, body{"disabled": true})
}

func TestResourceOrdering(t *testing.T) {
	table := Table{Head: []string{"Name", "Type", "Status", "Project", "Environment"}}
	rows := [][]string{{"web 10", "application", "running", "Beta", "production"}, {"Web 2", "service", "exited", "alpha", "staging"}, {"db", "standalone-postgresql", "running", "Beta", "dev"}}
	for _, r := range rows {
		table.Rows = append(table.Rows, Row{Cells: []any{r[0]}})
	}
	for query, want := range map[string]string{"sort=name_asc": "db,Web 2,web 10", "sort=name_desc": "web 10,Web 2,db", "sort=project_asc": "Web 2,db,web 10", "sort=environment_desc": "Web 2,web 10,db", "sort=status_desc": "db,web 10,Web 2", "sort=type_desc": "db,Web 2,web 10", "sort=name_asc&per_page=1&page=2": "Web 2", "sort=name_asc&search=+WEB+&per_page=1&page=2": "web 10"} {
		q, _ := url.ParseQuery(query)
		var names []string
		for _, r := range inventory(q, table, strings.Fields("name type status project environment"), rows)[1].(Table).Rows {
			names = append(names, r.Cells[0].(string))
		}
		if strings.Join(names, ",") != want {
			t.Error(query, names)
		}
	}
}

func TestSentinelLogStatus(t *testing.T) {
	x := start(t)
	b := x.root()
	d := x.app.DB
	h := d.Create("servers", body{"ip": "192.0.2.50", "user": "root", "team_id": 0, "private_key_id": 0, "name": "Remote"})
	st := app.SettingsOf(d, h)
	d.Update(st, body{"is_reachable": true, "is_usable": true, "is_sentinel_enabled": false, "sentinel_push_interval_seconds": 60, "sentinel_custom_url": "https://example.test/$(id)"})
	path := "/server/" + h.UUID() + "/sentinel"
	for _, metrics := range []bool{true, false} {
		d.Update(st, body{"is_metrics_enabled": metrics})
		d.Update(h, body{"sentinel_updated_at": time.Now()})
		b.sees(path+"/logs", "coolify-sentinel", "Sentinel in sync")
		d.Update(h, body{"sentinel_updated_at": time.Now().Add(-time.Hour), "sentinel_waiting_since": time.Now().Add(-time.Minute)})
		b.sees(path+"/logs", "Waiting for first report")
		d.Update(h, body{"sentinel_waiting_since": time.Now().Add(-100 * time.Second)})
		b.sees(path+"/logs", "coolify-sentinel", "Sentinel out of sync")
		b.sees(path, "Check DNS", "https://example.test/$(id)/api/health")
	}
	for _, settings := range []body{{"is_swarm_worker": true}, {"is_swarm_worker": false, "is_swarm_manager": true}, {"is_swarm_manager": false, "server_role": "build"}} {
		d.Update(st, settings)
		for _, p := range []string{path, path + "/logs"} {
			if _, html := b.open(p); strings.Contains(html, "coolify-sentinel") || strings.Contains(html, "start_sentinel") || !strings.Contains(html, "Sentinel is unavailable") {
				t.Error(p, settings)
			}
		}
	}
}

func TestHostAddresses(t *testing.T) {
	x := start(t)
	b := x.root()
	d := x.app.DB
	h := d.Create("servers", body{"ip": "10.0.0.4", "team_id": 0, "private_key_id": 0, "name": "Server", "user": "root", "port": 22})
	path := "/servers/" + h.UUID()
	b.refused(422, "public_ipv4", "PATCH", path, body{"public_ipv4": "2001:db8::1"})
	b.must("PATCH", path, body{"public_ipv4": "95.217.1.10", "public_ipv6": "2a01:4f8::10"})
	b.sees("/server/"+h.UUID(), "Public IPv4", "95.217.1.10", "Public IPv6", "2a01:4f8::10")
	b.must("PATCH", path, body{"public_ipv4": nil, "public_ipv6": nil})
	st := app.SettingsOf(d, h)
	if !st.Blank("public_ipv4") || !st.Blank("public_ipv6") {
		t.Fatal("public addresses not cleared")
	}
	d.Update(h, body{"server_metadata": body{"transfer": body{"status": "transferred"}}})
	b.must("PATCH", path, body{"ip": "10.0.0.4", "port": 22, "user": "root", "name": "Archive", "private_key_uuid": d.Find("private_keys", 0).UUID()})
	for _, action := range []string{"enable", "disable"} {
		b.refused(422, "managed", "POST", path+"/cloudflare-tunnel/"+action, body{})
	}
}

func TestHostPermissions(t *testing.T) {
	x := start(t)
	id, _ := x.shells("running false")
	d := x.app.DB
	u := x.user("access@example.org")
	d.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", u.ID())
	b := x.login(u.Str("email"), rootPassword)
	path := "/server/" + id
	f := &apptest.Remote{}
	x.app.Remote = f
	for _, suffix := range []string{"/proxy", "/proxy/dynamic"} {
		if code, _ := b.open(path + suffix); code != 404 {
			t.Fatal(code, suffix)
		}
	}
	d.Exec("UPDATE team_user SET role='admin' WHERE team_id=0 AND user_id=?", u.ID())
	h := d.ByUUID("servers", id)
	st := app.SettingsOf(d, h)
	d.Update(st, body{"is_usable": false})
	b.sees(path+"/proxy/dynamic", "Validate this server first.")
	if calls := f.Calls(); len(calls) > 0 {
		t.Fatal(calls)
	}
	d.Update(st, body{"is_usable": true, "is_reachable": true})
	b.sees(path+"/proxy/dynamic", "New configuration")
	b.sees(path+"/images", "Repository")
	b.sees(path+"/advanced", "Change server role to deployment?")
	b.must("PATCH", "/servers/"+id, body{"server_role": "deployment"})
	if app.SettingsOf(d, h).Str("server_role") != "deployment" {
		t.Error("role not saved")
	}
	d.Exec("DELETE FROM team_user WHERE user_id=? AND team_id=0", u.ID())
	f.Calls()
	if code, _ := b.open(path + "/images"); code == 200 || len(f.Calls()) > 0 {
		t.Error(code)
	}
}

func TestMetricsCollection(t *testing.T) {
	x := start(t)
	id, _ := x.shells("running false")
	b := x.root()
	h := x.app.DB.ByUUID("servers", id)
	path := "/servers/" + id
	settings := body{"sentinel_metrics_refresh_rate_seconds": 15, "sentinel_metrics_history_days": 14, "sentinel_push_interval_seconds": 90, "is_metrics_enabled": true}
	b.must("PATCH", path+"/sentinel", settings)
	b.sees("/server/"+id+"/metrics", "Metrics collection", "sentinel_metrics_refresh_rate_seconds", "sentinel_metrics_history_days", "sentinel_push_interval_seconds")
	for key, value := range (body{"sentinel_metrics_refresh_rate_seconds": 0, "sentinel_metrics_history_days": 0, "sentinel_push_interval_seconds": 9}) {
		b.refused(422, key, "PATCH", path+"/sentinel", body{key: value})
		if st := app.SettingsOf(x.app.DB, h); st.Int(key) != int64(settings[key].(int)) {
			t.Error(key, st.Get(key))
		}
	}
	b.refused(422, "docker_cleanup_frequency", "PATCH", path+"/docker-cleanup", body{"docker_cleanup_frequency": "*/-1 * * * *"})
}

func TestValidatedProxyWarning(t *testing.T) {
	x := start(t)
	id, _ := x.shells("running false")
	h := x.app.DB.ByUUID("servers", id)
	b := x.root()
	version := "23.0.6"
	x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		switch {
		case cmd == "cat /etc/os-release":
			return remote.Result{Stdout: "ID=ubuntu"}
		case strings.Contains(cmd, "docker version --format json"):
			return remote.Result{Stdout: `{"Server":{"Version":"` + version + `"}}`}
		case strings.Contains(cmd, "port_conflict|"):
			return remote.Result{Stdout: "port_conflict|80"}
		case strings.Contains(cmd, "---ARCH---"):
			return remote.Result{Stdout: "---ARCH---\nx86_64"}
		}
		return remote.Result{Stdout: "ok"}
	}}
	if err := server.Validate(t.Context(), x.app, h, true, 0); err == nil || !strings.Contains(err.Error(), "23.0.6") || !strings.Contains(err.Error(), "24 or newer") {
		t.Fatal(err)
	}
	version = "29.6.2"
	for _, kind := range []string{"NONE", "TRAEFIK"} {
		server.SetProxy(x.app.DB, h, body{"type": kind, "force_stop": false, "last_saved_proxy_configuration": "services: {traefik: {ports: ['80:80']}}"})
		if err := server.Validate(t.Context(), x.app, h, true, 0); err != nil || h.Bool("is_validating") || !h.Blank("validation_logs") {
			t.Fatal(err)
		}
		state := b.must("GET", "/ui/server/"+id+"/validation", nil)
		if state["finished"] != true || strings.Contains(text(state["message"]), "Port 80 is in use.") != (kind == "TRAEFIK") || x.app.DB.Value("SELECT 1 FROM jobs WHERE kind='start_proxy'") != nil {
			t.Error(kind, state)
		}
		if x.app.DB.Find("servers", h.ID()).Map("server_metadata")["docker_version"] != version {
			t.Error("missing metadata")
		}
	}
	b.sees("/server/"+id, "Docker Engine", "x86_64", "29.6.2")
}

func TestPatchBadgeVisibility(t *testing.T) {
	x := start(t)
	d, b := x.app.DB, x.root()
	h := d.Create("servers", body{"name": "patch-example", "ip": "192.0.2.105", "team_id": 0, "private_key_id": 0})
	st := app.SettingsOf(d, h)
	b.lacks("/servers", "Up to date", "Reboot required", "Patch check failed")
	d.Update(st, body{"patch_check_result": body{"total_updates": 2}})
	b.sees("/servers", "2 updates, 0 security")
	d.Update(st, body{"patch_check_result": body{"total_updates": 0}})
	b.sees("/servers", "Up to date")
	u := x.user("patch-reader@example.org")
	d.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", u.ID())
	m := x.login(u.Str("email"), rootPassword)
	m.must("POST", "/ui/team/switch", body{"team": 0})
	d.Update(st, body{"patch_check_result": body{"total_updates": 3, "security_updates": 1, "reboot_required": true}})
	m.sees("/servers", "patch-example")
	m.lacks("/servers", "3 updates", "Reboot required")
	d.Update(st, body{"patch_check_error": "error"})
	m.lacks("/servers", "Patch check failed")
}

func TestFleetMembership(t *testing.T) {
	x := start(t)
	id, _ := x.shells("running false")
	x.root().must("PATCH", "/servers/"+id+"/sentinel", body{"is_metrics_enabled": true})
	d := x.app.DB
	u := x.user("fleet-reader@example.test")
	d.Create("team_user", body{"user_id": u.ID(), "team_id": 0, "role": "member"})
	b := x.login(u.Str("email"), rootPassword)
	b.must("POST", "/ui/team/switch", body{"team": 0})
	d.Exec("UPDATE server_settings SET is_reachable=1")
	x.app.Remote = &apptest.Remote{Reply: func(string) remote.Result {
		return remote.Result{Stdout: "null\x1e" + `[{"time":300001,"percent":75}]` + "\x1e[]\x1e[]\x1e[]\x1e[]"}
	}}
	b.sees("/fleet", "75.00 %")
	x.app.Remote = &apptest.Remote{Reply: func(string) remote.Result { t.Error("queried transferred server"); return remote.Result{} }}
	d.Update(d.ByUUID("servers", id), body{"team_id": d.Create("teams", body{"name": "Away"}).ID()})
	if _, html := b.open("/fleet"); strings.Contains(html, "75.00 %") || strings.Contains(html, id) {
		t.Fatal("stale host")
	}
	d.Exec("DELETE FROM team_user WHERE team_id=0 AND user_id=?", u.ID())
	d.Update(d.ByUUID("servers", id), body{"team_id": 0})
	req, _ := http.NewRequest("GET", x.url+"/fleet", nil)
	req.Header.Set("X-Page-Team", "0")
	res, err := b.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatal("stale fleet refresh", res.StatusCode)
	}
}

func TestOnboardingKeyAccess(t *testing.T) {
	x := start(t)
	d := x.app.DB
	owner := x.root()
	u := x.user("onboarding@example.com")
	private, _, err := sshkey.Generate(0)
	if err != nil {
		t.Fatal(err)
	}
	key := d.Create("private_keys", body{"team_id": 0, "name": "Installation key", "private_key": private})
	url := "/onboarding?new=manual&key=" + key.UUID()
	owner.sees(url, "Installation key", key.UUID())
	b := x.login(u.Str("email"), rootPassword)
	if code, html := b.open(url); code != 200 || strings.Contains(html, "Installation key") {
		t.Error("foreign key", code)
	}
	data := body{"name": "remote", "ip": "remote.invalid", "private_key_uuid": key.UUID()}
	b.refused(404, "", "POST", "/servers", data)
	d.Create("team_user", body{"team_id": 0, "user_id": u.ID(), "role": "member"})
	b.must("POST", "/ui/team/switch", body{"team": 0})
	if code, html := b.open(url); code != 200 || strings.Contains(html, "Installation key") || strings.Contains(html, "Save and validate") {
		t.Error("member", code)
	}
	b.refused(403, "", "POST", "/servers", data)
	b.refused(403, "", "POST", "/projects", body{"name": "restricted"})
	host := owner.must("POST", "/servers", data)
	owner.sees("/onboarding?server="+host["uuid"].(string), "Validate server")
}

func TestCloudFormTeam(t *testing.T) {
	x := start(t)
	x.root()
	d := x.app.DB
	u := x.user("operator@example.test")
	own := d.One("team_user", "user_id=?", u.ID()).Int("team_id")
	d.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'admin')", u.ID())
	b := x.login(u.Str("email"), rootPassword)
	b.must("POST", "/ui/team/switch", body{"team": own})
	script := d.Create("cloud_init_scripts", body{"team_id": 0, "name": "private", "script": "#!/bin/sh\necho private-marker"})
	calls := 0
	x.app.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		calls++
		if r.Header.Get("Authorization") != "Bearer admin-secret" {
			t.Error("wrong provider credential")
		}
		return 200, "[]"
	})
	request := func(path string) int {
		req, _ := http.NewRequest("GET", b.url+path, nil)
		req.Header.Set("X-Page-Team", "0")
		req.Header.Set("X-Requested-With", "Lighter")
		res, err := b.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	for provider := range providerFields {
		d.Exec("UPDATE team_user SET role='admin' WHERE team_id=0 AND user_id=?", u.ID())
		token := d.Create("cloud_provider_tokens", body{"name": "sensitive", "provider": provider, "token": "admin-secret", "team_id": 0})
		path := "/servers/new/" + provider + "?token=" + token.UUID() + "&load=1"
		before := calls
		if request(path) != 200 || calls == before || d.Find("users", u.ID()).Int("current_team_id") != own {
			t.Error(provider, "team context")
		}
		d.Exec("UPDATE team_user SET role='member' WHERE team_id=0 AND user_id=?", u.ID())
		before = calls
		for _, p := range []string{path, "/api/v1/cloud-tokens", "/api/v1/cloud-init-scripts", "/api/v1/cloud-init-scripts/" + script.UUID()} {
			if status := request(p); status != 403 && status != 404 || calls != before {
				t.Error(provider, p, status)
			}
		}
	}
}

func TestImportPreflight(t *testing.T) {
	x := start(t)
	x.app.URL = "https://target.test"
	x.shells("")
	b, d := x.root(), x.app.DB
	k, _, err := sshkey.Generate(0)
	if err != nil {
		t.Fatal(err)
	}
	key := body{"uuid": "transfer-key", "private_key": k}
	proxy := body{}
	host := body{"ip": "192.0.2.138", "port": 22, "uuid": "adopted", "name": "Example", "user": "root", "proxy": proxy}
	const file = "FROM nginx:alpine\nEXPOSE 80\n"
	attrs := body{"name": "example", "build_pack": "dockerfile", "git_repository": "repo", "git_branch": "main", "dockerfile": file, "description": ""}
	resource := body{"uuid": "adopted-app", "attributes": attrs}
	env := body{"name": "production", "applications": []any{resource}}
	project := body{"name": "demo", "environments": []any{env}}
	bundle := body{"server": host, "schema_version": 1, "coolify_version": app.Version, "export_id": "exp", "destinations": []any{}, "projects": []any{project}, "private_key": key}
	const path = "/servers/import"
	counts := func() string {
		return fmt.Sprint(d.Rows("SELECT (SELECT count(*) FROM servers),(SELECT count(*) FROM projects),(SELECT count(*) FROM private_keys),(SELECT count(*) FROM jobs)"))
	}
	before := counts()
	if preview := b.must("POST", path, body{"bundle": bundle, "dry_run": true}); preview["dry_run"] != true || fmt.Sprint(preview["created"].(body)["applications"]) != "1" || counts() != before {
		t.Fatal(preview)
	}
	b.refused(422, "preserve_uuids", "POST", path, body{"bundle": bundle, "preserve_uuids": false})
	b.refused(422, "write_remote", "POST", path, body{"bundle": bundle, "write_remote": false})
	for _, tc := range []struct {
		m    body
		k    string
		v    any
		want string
	}{
		{host, "uuid", "bad id", "uuid"}, {key, "uuid", "bad id", "uuid"}, {project, "uuid", "../x", "uuid"}, {resource, "destination_uuid", "../dest", "destination_uuid"},
		{bundle, "github_apps", []any{body{"html_url": "javascript:invalid"}}, "html_url"}, {attrs, "fqdn", "javascript:invalid", "fqdn"},
		{resource, "scheduled_tasks", []any{body{"frequency": "every full moon"}}, "frequency"}, {resource, "persistent_storages", []any{body{"mount_path": "/data;bad"}}, "mount_path"},
		{bundle, "destinations", []any{body{"network": "bad;net"}}, "network"}, {proxy, "last_saved_settings", "bad;hash", "last_saved_settings"}, {proxy, "redirect_url", "https://example.test\nline", "redirect_url"},
		{env, "services", []any{body{"applications": []any{body{"name": "bad;name"}}}}, "name"}, {env, "services", []any{body{"databases": []any{body{"attributes": body{"name": "bad;name"}}}}}, "name"},
		{bundle, "ssl_certificates", []any{body{"ssl_certificate": "file:///invalid"}}, "ssl_certificate"}, {bundle, "ssl_certificates", []any{body{"ssl_private_key": "file:///invalid"}}, "ssl_private_key"},
		{bundle, "warnings", make([]string, 1001), "warnings"}, {bundle, "coolify_version", "99.0.0", "Upgrade this instance"}, {env, "databases", []any{body{"type": "Application"}}, "Unsupported database type"},
	} {
		old, exists := tc.m[tc.k]
		tc.m[tc.k] = tc.v
		b.refused(422, tc.want, "POST", path, body{"bundle": bundle})
		if counts() != before {
			t.Fatal(tc.k, "partial import")
		}
		if exists {
			tc.m[tc.k] = old
		} else {
			delete(tc.m, tc.k)
		}
	}
	d.Exec("CREATE TRIGGER abort_import BEFORE INSERT ON applications BEGIN SELECT RAISE(ABORT, 'private detail'); END")
	if status, out := b.send("POST", path, body{"bundle": bundle}); status != 422 || out["message"] != "A database error occurred." || counts() != before {
		t.Fatal(status, out)
	}
	d.Exec("DROP TRIGGER abort_import")
	if result := b.must("POST", path, body{"bundle": bundle}); result["claimed"] != true || result["server_uuid"] != "adopted" {
		t.Fatal(result)
	}
	if r := d.ByUUID("applications", "adopted-app"); r == nil || r.Str("dockerfile") != file || r.Null("description") {
		t.Fatal("bundle contents changed")
	}
	b.refused(422, "already exists", "POST", path, body{"bundle": bundle})
}

func TestTransferChecks(t *testing.T) {
	x := start(t)
	b, d := x.root(), x.app.DB
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	h := d.Create("servers", body{"name": "source", "team_id": 0, "private_key_id": 0, "ip": "127.0.0.1", "port": port, "server_metadata": body{"migration": body{"status": "failed", "log": "private log", "error": "private error"}}})
	check := fmt.Sprintf("/servers/import/check?ip=127.0.0.1&port=%d&server_uuid=", port)
	if status, out := b.send("GET", check+h.UUID(), nil); status != 422 || len(out["checks"].([]any)) != 5 || !strings.Contains(fmt.Sprint(out), "already exists") {
		t.Fatal(out)
	}
	d.Update(h, body{"port": 1})
	result := b.must("GET", check+"different&system_github_apps[]=absent-github&system_gitlab_apps[]=absent-gitlab", nil)
	if missing := fmt.Sprint(result["missing_system_sources"]); !strings.Contains(missing, "absent-github") || !strings.Contains(missing, "absent-gitlab") {
		t.Error(missing)
	}
	b.refused(422, "ip", "GET", "/servers/import/check?server_uuid=x&ip=invalid%20host", nil)
	ln.Close()
	b.refused(422, "cannot reach", "GET", check+"different", nil)
	path := "/servers/" + h.UUID()
	if out := b.must("GET", path+"/transfer", nil); !strings.Contains(fmt.Sprint(out), "private error") {
		t.Fatal(out)
	}
	u := x.user("transfer-reader@example.org")
	d.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", u.ID())
	m := x.login(u.Str("email"), rootPassword)
	m.must("POST", "/ui/team/switch", body{"team": 0})
	if out := m.must("GET", path+"/transfer", nil); strings.Contains(fmt.Sprint(out), "private") || !strings.Contains(fmt.Sprint(out), "failed") {
		t.Fatal(out)
	}
	d.Exec("UPDATE team_user SET role='admin' WHERE user_id=? AND team_id=0", u.ID())
	m.refused(403, "owner", "POST", path+"/migrate", body{"target_url": "https://target.test", "target_token": "fake"})
	b.refused(422, "target_instance_url", "POST", path+"/transfer/complete", body{"target_instance_url": "http://unsafe.test"})
}

func TestImportConflictingResources(t *testing.T) {
	x := start(t)
	b, d := x.root(), x.app.DB
	other := d.Create("teams", body{"name": "private tenant"})
	p := d.Create("projects", body{"team_id": other.ID(), "name": "private project"})
	env := d.One("environments", "project_id=?", p.ID())
	k, _, _ := sshkey.Generate(0)
	for _, kind := range []string{"applications", "standalone_postgresqls"} {
		values := body{"name": "private workload", "environment_id": env.ID(), "destination_id": 0, "destination_type": app.Class("standalone_dockers")}
		if kind == "applications" {
			values["git_repository"], values["git_branch"], values["build_pack"] = "demo", "main", "dockerfile"
		} else {
			values["postgres_password"] = "test"
		}
		r := d.Create(kind, values)
		bundle := body{"server": body{"ip": "192.0.2.158", "port": 22, "uuid": "blocked", "name": "Example", "user": "root"}, "schema_version": 1, "coolify_version": app.Version, "export_id": "exp", "destinations": []any{}, "private_key": body{"private_key": k}, "projects": []any{body{"name": "demo", "environments": []any{body{"name": "production", "applications": []any{body{"uuid": r.UUID(), "attributes": body{"name": "demo"}}}}}}}}
		if status, out := b.send("POST", "/servers/import", body{"bundle": bundle}); status != 422 || !strings.Contains(fmt.Sprint(out), "cannot be used") || strings.Contains(fmt.Sprint(out), "private") || d.ByUUID("servers", "blocked") != nil {
			t.Fatal(kind, status, out)
		}
	}
}

func TestCloudPower(t *testing.T) {
	for p, want := range map[string]struct{ field, state, reply, call string }{
		"hetzner":      {"hetzner_server", "off", `{"server":{"status":"off"}}`, "POST /v1/servers/9/actions/poweron "},
		"vultr":        {"vultr_instance", "stopped", `{"instance":{"status":"active","power_status":"stopped"}}`, "POST /v2/instances/9/start "},
		"digitalocean": {"digitalocean_droplet", "off", `{"droplet":{"status":"off"}}`, `POST /v2/droplets/9/actions {"type":"power_on"}`},
		"hostinger":    {"hostinger_virtual_machine", "stopped", `{"state":"stopped"}`, "POST /api/vps/v1/virtual-machines/9/start "},
	} {
		x := start(t)
		b, d := x.root(), x.app.DB
		var calls []string
		x.app.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
			sent := ""
			if r.Body != nil {
				raw, _ := io.ReadAll(r.Body)
				sent = string(raw)
			}
			calls = append(calls, r.Method+" "+r.URL.Path+" "+sent)
			if r.Method == "GET" {
				return 200, want.reply
			}
			return 200, "{}"
		})
		token := d.Create("cloud_provider_tokens", body{"team_id": 0, "name": p, "provider": p, "token": "x"})
		h := d.Create("servers", body{"name": "cloud", "team_id": 0, "private_key_id": 0, "ip": "192.0.2.8", "user": "root", "port": 22, "cloud_provider_token_id": token.ID(), want.field + "_id": "9"})
		d.Update(app.SettingsOf(d, h), body{"is_reachable": true, "is_usable": true})
		page := "/server/" + h.UUID()
		if _, html := b.open(page); strings.Contains(html, "Power on") {
			t.Error(p, "offers to start a machine that may run")
		}
		b.open(page) // the state is asked for once, not on every view
		x.app.Jobs.Drain()
		if len(calls) != 1 || d.Find("servers", h.ID()).Str(want.field+"_status") != want.state {
			t.Error(p, calls, d.Find("servers", h.ID()).Str(want.field+"_status"))
		}
		b.sees(page, "Power on", "powered off at its cloud provider")
		x.member("power@example.org", nil).refused(403, "", "POST", "/ui"+page+"/jobs/power_on", nil)
		calls = nil
		b.must("POST", "/ui"+page+"/jobs/power_on", nil)
		if len(calls) != 1 || calls[0] != want.call {
			t.Error(p, calls)
		}
		if _, html := b.open(page); strings.Contains(html, "Power on") {
			t.Error(p, "still offers to start the machine")
		}
		d.Update(d.Find("servers", h.ID()), body{want.field + "_status": want.state, "server_metadata": body{"transfer": body{"status": "transferred"}}})
		b.refused(422, "transferred", "POST", "/ui"+page+"/jobs/power_on", nil)
	}
}

func TestMemberDashboardLink(t *testing.T) {
	x := start(t)
	d := x.app.DB
	h := d.Create("servers", body{"name": "edge", "team_id": 0, "private_key_id": 0, "ip": "192.0.2.8", "user": "root", "port": 22, "proxy": body{"type": "TRAEFIK", "status": "running", "last_saved_proxy_configuration": "command:\n  - '--api.dashboard=true'\n  - '--api.insecure=true'\n"}})
	m := x.member("reader@example.org", nil)
	m.sees("/server/"+h.UUID(), "Traefik dashboard", "http://192.0.2.8:8080/dashboard/")
	d.Update(h, body{"proxy": body{"type": "TRAEFIK", "status": "running", "last_saved_proxy_configuration": "command: []"}})
	if _, html := m.open("/server/" + h.UUID()); strings.Contains(html, "Traefik dashboard") {
		t.Error("links to a closed dashboard")
	}
}

func TestServerKeyChange(t *testing.T) {
	x := start(t)
	b, d := x.root(), x.app.DB
	h := d.Create("servers", body{"name": "edge", "team_id": 0, "private_key_id": 0, "ip": "192.0.2.8", "user": "root", "port": 22})
	material, _, _ := sshkey.Generate(0)
	next := d.Create("private_keys", body{"team_id": 0, "name": "next", "private_key": material})
	other, _, _ := sshkey.Generate(0)
	foreign := d.Create("private_keys", body{"team_id": d.Create("teams", body{"name": "other"}).ID(), "name": "foreign", "private_key": other})
	code := 255
	fake := &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Code: code, Stderr: "Permission denied (publickey)."} }}
	x.app.Remote = fake
	path := "/ui/server/" + h.UUID() + "/private-key"
	b.refused(422, "Permission denied (publickey).", "POST", path, body{"private_key_uuid": next.UUID()})
	if d.Find("servers", h.ID()).Int("private_key_id") != 0 {
		t.Error("the refused key stays")
	}
	code = 0
	b.refused(422, "Private key not found.", "POST", path, body{"private_key_uuid": foreign.UUID()})
	x.member("keys@example.org", nil).refused(403, "", "POST", path, body{"private_key_uuid": next.UUID()})
	b.must("POST", path, body{"private_key_uuid": next.UUID()})
	if d.Find("servers", h.ID()).Int("private_key_id") != next.ID() || !d.Exists("audit_events", "event='ui.server.private_key_changed'") {
		t.Error("the key was not changed")
	}
	b.sees("/server/"+h.UUID()+"/private-key", "It is tested before it is saved.")
}

// The GPUs of a server show on its page and beside the GPU settings of its applications.
func TestDetectedGPUs(t *testing.T) {
	x := start(t)
	pages := x.resources()
	b := x.root()
	d := x.app.DB
	h := d.Find("servers", 0)
	toolkit := ""
	x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		switch {
		case strings.Contains(cmd, "docker version"):
			return remote.Result{Stdout: `{"Server":{"Version":"29.1.1"}}`}
		case strings.Contains(cmd, "nvidia-smi"):
			return remote.Result{Stdout: "---ARCH---\nx86_64\n---GPUS---\n0, GPU-1a2b, 81559, NVIDIA H100\n---NVIDIA_TOOLKIT---\n" + toolkit}
		}
		return remote.Result{}
	}}
	page := pages["application"] + "/advanced"
	refresh := "/ui/server/" + h.UUID() + "/jobs/server_connection_check"
	d.Exec("UPDATE server_settings SET is_reachable=0,is_usable=0")
	b.sees(page, "Detected GPUs on "+h.Str("name"), "Not checked yet")
	if _, html := b.open(page); strings.Contains(html, refresh) {
		t.Error("offers a refresh of a server that is not validated")
	}
	d.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1")
	b.sees(page, "Refresh GPUs", refresh)
	b.must("POST", refresh, body{})
	x.app.Jobs.Drain()
	for _, path := range []string{page, "/server/" + h.UUID()} {
		b.sees(path, "NVIDIA H100", "79.6 GB", "GPU-1a2b", "NVIDIA Container Toolkit not found")
	}
	toolkit = "/usr/bin/nvidia-ctk"
	b.must("POST", refresh, body{})
	x.app.Jobs.Drain()
	if _, html := b.open(page); !strings.Contains(html, "NVIDIA H100") || strings.Contains(html, "Toolkit not found") {
		t.Error("toolkit warning")
	}
	user := x.member("gpu@example.test", nil)
	if _, html := user.open(page); strings.Contains(html, "Refresh GPUs") {
		t.Error("a member can refresh the server")
	}
	d.Update(h, body{"server_metadata": body{"arch": "x86_64", "gpus": []any{}}})
	b.sees(page, "No NVIDIA GPU found")
}

// The daily cleanup finishes a deletion that stopped, and leaves a new one to its own job, which knows what to remove.
func TestStuckServerDeletion(t *testing.T) {
	x := start(t)
	x.resources()
	d := x.app.DB
	h := d.Create("servers", body{"name": "host", "team_id": 0, "private_key_id": 0, "ip": "192.0.2.145"})
	svc := d.One("services", "1")
	d.Update(svc, body{"server_id": h.ID(), "destination_id": d.One("standalone_dockers", "server_id=?", h.ID()).ID()})
	d.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1")
	d.Delete(h)
	for _, step := range []struct {
		hours time.Duration
		gone  bool
	}{{23, false}, {25, true}} {
		d.Exec("UPDATE servers SET deleted_at=? WHERE id=?", store.Now().Add(-step.hours*time.Hour), h.ID())
		fake := &apptest.Remote{}
		x.app.Remote = fake
		x.app.Jobs.Push("cleanup_stucked_resources", nil)
		for range 3 {
			x.app.Jobs.Drain()
			d.Exec("UPDATE jobs SET run_at=0")
		}
		server := d.Value("SELECT 1 FROM servers WHERE id=?", h.ID()) == nil
		service := d.Value("SELECT 1 FROM services WHERE id=?", svc.ID()) == nil
		if server != step.gone || service != step.gone || strings.Contains(strings.Join(fake.Calls(), "\n"), svc.UUID()) {
			t.Error(int(step.hours), server, service)
		}
	}
}
