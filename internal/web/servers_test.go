package web

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/remote"
	"jangada/internal/sshkey"
	"net"
	"net/http"
	"strings"
	"testing"
)

func TestConnectServer(t *testing.T) {
	x := start(t)
	b := x.root()
	for _, p := range strings.Fields("manual hetzner vultr digitalocean hostinger") {
		b.sees("/servers/new/"+p, "Private key", "Generate ED25519", "Add Private Key Manually")
	}
	k := b.must("POST", "/ui/server-key", body{"generate": true})
	host := b.must("POST", "/servers", body{"name": "My server", "scan_images": true, "ip": "sample.invalid", "private_key_uuid": k["uuid"]})
	path := "/server/" + host["uuid"].(string)
	b.sees(path, "Validate connection", "IP address or domain")
	if !app.SettingsOf(x.app.DB, x.app.DB.ByUUID("servers", host["uuid"])).Bool("is_image_scan_enabled") {
		t.Error("scan preference lost")
	}
	b.sees("/servers", "My server")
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
	b.refused(422, "", "PATCH", apiPath+"/log-drains", body{"is_logdrain_axiom_enabled": true, "logdrain_axiom_dataset_name": "test"})
	b.must("PATCH", apiPath+"/log-drains", body{"is_logdrain_axiom_enabled": true, "logdrain_axiom_dataset_name": "test", "logdrain_axiom_api_key": "synthetic", "logdrain_axiom_domain": "eu-central-1.aws.edge.axiom.co"})
	b.sees(path+"/log-drains", "eu-central-1.aws.edge.axiom.co")
	b.sees(path+"/swarm", "deprecated")
	b.refused(422, "deprecated", "PATCH", ui+"/settings", body{"is_swarm_worker": true})
	b.sees(path+"/terminal-access", "Allow the terminal")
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
	b.refused(422, "must match", "POST", ui+"/ca", body{"certificate": "bad"})
	for _, pair := range []string{"proxy start_proxy", "proxy stop_proxy", "sentinel start_sentinel", "sentinel stop_sentinel", "resources get_containers_status", "sysbox install_sysbox", "patches server_patch_check"} {
		parts := strings.Fields(pair)
		b.sees(path+"/"+parts[0], parts[1])
		b.must("POST", ui+"/jobs/"+parts[1], body{})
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
		if strings.Contains(cmd, "/container/") {
			return remote.Result{Stdout: `[{"time":1000,"percent":12}]` + "\x1e" + `[{"time":1000,"used":84996096}]`}
		}
		if strings.Contains(cmd, "/summary") {
			return remote.Result{Stdout: `{"cpu":{"percent":42},"disk":[{"mount":"/","usedPercent":50}]}`}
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
	b.sees("/destination/"+dest.UUID()+"/resources", paths["application"], paths["database"], paths["service"])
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
		x.app.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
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
		b.sees(path, "Mock cloud", "test-location", "Create server")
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
	const raw = `{"resolver":{"Account":{"PrivateKey":"never-render"},"Certificates":[{"domain":{"main":"demo.test","sans":["www.demo.test"]},"key":"never-render"}]}}`
	fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "ls -1r") {
			return remote.Result{Stdout: backup}
		}
		return remote.Result{Stdout: base64.StdEncoding.EncodeToString([]byte(raw))}
	}}
	x.app.Remote = fake
	path := "/server/" + id
	_, page := b.open(path + "/proxy/certificates")
	if strings.Contains(page, "never-render") || !strings.Contains(page, "www.demo.test") || !strings.Contains(page, backup) {
		t.Fatal("wrong ACME certificate listing")
	}
	action := "/ui" + path + "/certificates"
	b.refused(423, "Confirm your password", "POST", action, body{"operation": "forget", "id": backup})
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	b.refused(422, "Invalid backup", "POST", action, body{"operation": "restore", "id": "../other.json"})
	b.must("POST", action, body{"operation": "restore", "id": backup})
	ident := fmt.Sprintf("%x", sha256.Sum256([]byte("resolver\x00"+`{"domain":{"main":"demo.test","sans":["www.demo.test"]},"key":"never-render"}`)))
	b.must("POST", action, body{"operation": "delete", "id": ident})
	b.must("POST", action, body{"operation": "forget", "id": backup})
	b.sees(path+"/proxy/certificates", "Restart the proxy")
	if !strings.Contains(strings.Join(fake.Calls(), "\n"), "sha256sum acme.json") {
		t.Error("missing ACME concurrent modification check")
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
	b.sees(path+"?other=1", "test-a", "test-b", "test-c")
	_, page = b.open(path + "?search=ALIAS-b")
	if !strings.Contains(page, "test-b") || strings.Contains(page, "test-c") {
		t.Error("search did not match alias")
	}
}

func TestProxyFilesAndPressure(t *testing.T) {
	for _, name := range []string{"my-service.yaml", "app.yml", "router_config.yaml", "my-service.caddy", "app_config.caddy"} {
		if !validDynamicName(name) {
			t.Error(name)
		}
	}
	for _, name := range []string{"config..yaml", "../app.yml", "dir/app.yml", "dir\\app.yml", "x$(id).yaml", "x;id.yaml", "a|b.yml", "a&b.yml", "a>b.yml", "x\x00.yml", "x\x60id\x60.yml"} {
		if validDynamicName(name) {
			t.Error(name)
		}
	}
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
