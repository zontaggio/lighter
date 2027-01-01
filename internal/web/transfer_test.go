package web

import (
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/server"
	"github.com/zontaggio/lighter/internal/store"
)

type wire map[string]*site

func (w wire) RoundTrip(r *http.Request) (*http.Response, error) {
	to, _ := url.Parse(w[r.URL.Host].url)
	r = r.Clone(r.Context())
	r.URL.Scheme, r.URL.Host = to.Scheme, to.Host
	return http.DefaultTransport.RoundTrip(r)
}

// Two instances move a server from one to the other and back, through their real pages and API.
func TestTransferBetweenInstances(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	first, second := start(t), start(t)
	lines := wire{"first.example.test": first, "second.example.test": second}
	for host, x := range lines {
		x.app.URL = "https://" + host
		x.app.HTTP = &http.Client{Transport: lines}
		x.app.Remote = &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Stdout: "up"} }}
		x.app.DB.Update(x.app.Settings(), body{"is_api_enabled": true})
	}
	b, d := first.root(), first.app.DB
	h := d.Create("servers", body{"name": "travels", "team_id": 0, "private_key_id": 0, "ip": "127.0.0.1", "port": ln.Addr().(*net.TCPAddr).Port, "user": "root"})
	env := d.One("environments", "project_id=?", d.Create("projects", body{"name": "sea", "team_id": 0}).ID())
	dest := d.One("standalone_dockers", "server_id=?", h.ID())
	r := d.Create("applications", body{"name": "boat", "build_pack": "dockerimage", "docker_registry_image_name": "nginx", "ports_exposes": "80", "git_repository": "x/y", "git_branch": "main",
		"environment_id": env.ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": dest.ID()})
	d.Create("environment_variables", body{"resourceable_type": app.Class("applications"), "resourceable_id": r.ID(), "key": "WIND", "value": "north", "is_shown_once": true})
	token := func(x *site, user *store.Row, abilities ...string) string {
		plain, _ := api.CreateToken(x.app.DB, user.ID(), 0, "test", abilities, body{})
		return plain
	}
	page, path := "/server/"+h.UUID()+"/transfer", "/servers/"+h.UUID()
	b.sees(page, "Managed here", "Start transfer", "All secrets of this server and its resources are sent to the target instance")
	reader, writer := second.app.DB.Find("users", 0), second.app.DB.Find("users", 0)
	for _, tc := range [][2]string{{"wrong", "does not accept the API token"}, {token(second, reader, "read"), "root permission, or the write and deploy permissions"}} {
		b.refused(422, tc[1], "POST", path+"/migrate", body{"target_url": "https://second.example.test", "target_token": tc[0]})
		b.sees(page, "A check failed. The transfer did not start.", "NOT CHECKED: the checks on the target instance.", "Managed here")
	}
	b.refused(422, "https", "POST", path+"/migrate", body{"target_url": "http://second.example.test", "target_token": "x"})
	b.must("POST", path+"/migrate", body{"target_url": "https://second.example.test", "target_token": token(second, writer, "write", "deploy")})
	b.sees(page, "Transferring", "You can leave this page")
	first.app.Jobs.Drain()
	_, html := b.open(page)
	for _, want := range []string{"Transferred away", "https://second.example.test now manages this server.", "Open the server on the target", "https://second.example.test/server/" + h.UUID(), "Finish on the target", "Transfer log", "Transfer finished.", "Transfer back", `value="https://second.example.test"`} {
		if !strings.Contains(html, want) {
			t.Errorf("the page does not show %q", want)
		}
	}
	if strings.Contains(html, "Start transfer") {
		t.Error("an archive can be transferred")
	}

	// The other instance has everything and can change it.
	d2 := second.app.DB
	moved, there := d2.ByUUID("applications", r.UUID()), d2.ByUUID("servers", h.UUID())
	if moved == nil || there == nil || server.Transferred(there) || !server.Transferred(d.Find("servers", h.ID())) {
		t.Fatal("the server did not move")
	}
	v := d2.One("environment_variables", "resourceable_id=? AND key='WIND' AND is_preview=0", moved.ID())
	if v.Str("value") != "north" || !v.Bool("is_shown_once") {
		t.Error("variable", v)
	}
	d2.Update(v, body{"value": "south"})
	d2.Update(moved, body{"name": "ship"})
	b2 := second.root()
	b2.sees(page, "Managed here", "Remove the SSH key")

	// A member of the team cannot send tokens of the team anywhere.
	member := first.user("member@example.org")
	d.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", member.ID())
	m := first.login(member.Str("email"), rootPassword)
	m.must("POST", "/ui/team/switch", body{"team": 0})
	back := body{"manager_url": "https://second.example.test", "manager_token": "wrong", "instance_url": "https://first.example.test"}
	m.refused(403, "", "POST", "/ui"+page[:len(page)-len("/transfer")]+"/transfer-back", back)
	name := server.TransferBackToken(h.UUID())
	action := "/ui" + page + "-back"
	b.refused(422, "does not accept the API token", "POST", action, back)
	back["manager_token"] = token(second, writer, "write")
	b.refused(422, "needs root, or read:sensitive and write", "POST", action, back)
	back["manager_url"] = "http://second.example.test"
	b.refused(422, "https", "POST", action, back)
	back["manager_url"] = "https://second.example.test"
	if d.Exists("personal_access_tokens", "name=?", name) {
		t.Fatal("a refused transfer back left a token")
	}
	back["manager_token"] = "Bearer " + token(second, writer, "root")
	b.must("POST", action, back)
	row := d.One("personal_access_tokens", "name=?", name)
	if left := time.Until(row.Time("expires_at")); row.Int("team_id") != 0 || left > time.Hour || left < 50*time.Minute || fmt.Sprint(row.Get("abilities")) != "[write deploy]" {
		t.Error("token", row, left)
	}
	b.sees(page, "https://second.example.test started the transfer back at")
	old := h.ID()
	second.app.Jobs.Drain()
	b2.sees(page, "Transferred away", "https://first.example.test now manages this server.")
	h = d.ByUUID("servers", h.UUID())
	r = d.ByUUID("applications", r.UUID())
	if h == nil || r == nil || server.Transferred(h) || h.ID() == old || r.Str("name") != "ship" || d.Count("servers", "uuid=?", h.UUID()) != 1 {
		t.Fatal("the server did not come back", h, r)
	}
	if v := d.One("environment_variables", "resourceable_id=? AND key='WIND' AND is_preview=0", r.ID()); v.Str("value") != "south" {
		t.Error("changes of the other instance were lost")
	}
	if d.Exists("personal_access_tokens", "name=?", name) {
		t.Error("the token outlived the transfer back")
	}
	b.sees(page, "Managed here", "Start transfer")
	b.refused(422, "Only a server that was transferred", "POST", action, back)
	first.app.Jobs.Drain() // nothing left behind removes the containers or resources
	if d.ByUUID("applications", r.UUID()) == nil {
		t.Error("a job of the archive removed the resources")
	}
}

// What another instance or a file on the server says is only shown, never trusted.
func TestTransferPage(t *testing.T) {
	x := start(t)
	b, d := x.root(), x.app.DB
	h := d.Create("servers", body{"name": "Archive", "team_id": 0, "private_key_id": 0, "ip": "192.0.2.155", "user": "root", "port": 22})
	page := "/server/" + h.UUID() + "/transfer"
	show := func(transfer, migration body) string {
		d.Update(h, body{"server_metadata": body{"transfer": transfer, "migration": migration}})
		_, html := b.open(page)
		return html
	}
	for address, filled := range map[string]bool{"https://good.example.test": true, "http://plain.example.test": false, "https://10.0.0.8": false, "javascript:alert(1)": false, "https://a:b@c.example.test": false} {
		html := show(body{"status": "transferred", "target_instance_url": address}, nil)
		if !strings.Contains(html, "Transfer back") || strings.Contains(html, `value="`+address+`"`) != filled {
			t.Error(address, "is filled in:", !filled)
		}
	}
	if html := show(body{"status": "transferred", "claimed_by_marker": true, "target_instance_url": "https://marker.example.test"}, nil); strings.Contains(html, `value="https://marker.example.test"`) {
		t.Error("the address of an owner file is filled in")
	}
	html := show(body{"status": "claimed", "owner_marker_conflict": body{"claim_id": "x", "instance_url": "<b>https://other.example.test"}}, body{"status": "succeeded", "target_url": "https://t.example.test", "target_server_url": "http://plain.example.test/server/1"})
	if !strings.Contains(html, "Another instance may claim this server.") || !strings.Contains(html, "&lt;b&gt;https://other.example.test") || strings.Contains(html, `href="http://plain.example.test`) || strings.Contains(html, "Open the server on the target") {
		t.Error("owner conflict or link")
	}
	if html := show(nil, body{"status": "unknown", "target_url": "https://t.example.test"}); !strings.Contains(html, "Transfer result unknown.") || !strings.Contains(html, "/api/v1/servers/"+h.UUID()+"/transfer/complete") || !strings.Contains(html, "Start transfer") {
		t.Error("unknown result")
	}
	if html := show(nil, body{"status": "failed", "target_url": "https://t.example.test", "error": "No route."}); !strings.Contains(html, "Transfer failed. No route.") {
		t.Error("failure")
	}
}

// The other instance manages the machine, its DNS records and its backups now.
func TestArchiveIsLeftAlone(t *testing.T) {
	x := start(t)
	b, d := x.root(), x.app.DB
	var asked []string
	x.app.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		asked = append(asked, r.Method+" "+r.URL.String())
		return 200, `{"success":true,"result":[]}`
	})
	fake := &apptest.Remote{}
	x.app.Remote = fake
	token := d.Create("cloud_provider_tokens", body{"team_id": 0, "name": "cloud", "provider": "hetzner", "token": "x"})
	dns := d.Create("integration_tokens", body{"team_id": 0, "name": "dns", "provider": "cloudflare", "token": "x", "capabilities": []any{"dns", "tunnel"}})
	h := d.Create("servers", body{"name": "Archive", "team_id": 0, "private_key_id": 0, "ip": "192.0.2.155", "user": "root", "port": 22, "cloud_provider_token_id": token.ID(), "hetzner_server_id": 77, "hetzner_server_status": "off",
		"server_metadata": body{"transfer": body{"status": "transferred", "target_instance_url": "https://target.example.test"}}})
	d.Update(app.SettingsOf(d, h), body{"cloudflare_tunnel_integration_token_id": dns.ID(), "cloudflare_tunnel_id": "tunnel", "is_cloudflare_tunnel": true, "is_reachable": true, "is_usable": true})
	env := d.One("environments", "project_id=?", d.Create("projects", body{"name": "sea", "team_id": 0}).ID())
	at := body{"environment_id": env.ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": d.One("standalone_dockers", "server_id=?", h.ID()).ID()}
	pg := d.Create("standalone_postgresqls", with(at, body{"name": "pg", "postgres_password": "x"}))
	volume := d.Create("local_persistent_volumes", body{"name": "data", "mount_path": "/data", "resource_type": app.Class("standalone_postgresqls"), "resource_id": pg.ID()})
	plan := body{"team_id": 0, "frequency": "* * * * *", "enabled": true, "missing_backup_notification_days": 1}
	d.Create("scheduled_database_backups", with(plan, body{"database_type": app.Class("standalone_postgresqls"), "database_id": pg.ID()}))
	d.Create("scheduled_volume_backups", with(plan, body{"backupable_type": app.Class("local_persistent_volumes"), "backupable_id": volume.ID()}))
	zone := d.Create("dns_provider_zones", body{"integration_token_id": dns.ID(), "name": "example.test", "provider_zone_id": "z"})
	record := d.Create("managed_dns_records", body{"team_id": 0, "integration_token_id": dns.ID(), "dns_provider_zone_id": zone.ID(), "provider_record_id": "r", "type": "A", "name": "db.example.test", "content": "192.0.2.155", "owned": true})
	d.Create("managed_dns_record_references", body{"managed_dns_record_id": record.ID(), "resource_type": app.Class("servers"), "resource_id": h.ID()})
	for _, table := range []string{"scheduled_database_backups", "scheduled_volume_backups"} {
		d.Exec("UPDATE "+table+" SET created_at=?", store.Now().AddDate(0, 0, -9))
	}
	d.Exec("UPDATE email_notification_settings SET smtp_enabled=1")
	d.Exec("DELETE FROM jobs")
	for _, kind := range []string{"check_missing_database_backups", "check_missing_volume_backups", "server_manager", "server_cloud_provider_status_check"} {
		x.app.Jobs.Push(kind, body{"server": h.ID()})
	}
	x.app.Jobs.Drain()
	for _, call := range asked {
		if strings.Contains(call, "hetzner") || strings.Contains(call, "cloudflare") {
			t.Error("asked", call)
		}
	}
	if d.Exists("notification_throttles", "notification LIKE '%backup_missing'") || d.Find("servers", h.ID()).Str("hetzner_server_status") != "off" {
		t.Error("reported the backups or the cloud state of an archive")
	}
	asked = nil
	b.sees("/server/"+h.UUID(), "Take management")
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	b.must("DELETE", "/servers/"+h.UUID()+"?force=true&delete_from_hetzner=true", nil)
	x.app.Jobs.Drain()
	if err := x.app.Jobs.Kind("delete_server").Run(app.Job{Context: t.Context(), Args: body{"server": h.ID(), "delete_from_provider": true}}); err != nil {
		t.Fatal(err)
	}
	if d.Value("SELECT 1 FROM servers WHERE id=?", h.ID()) != nil || d.Value("SELECT 1 FROM standalone_postgresqls WHERE id=?", pg.ID()) != nil {
		t.Error("the records stayed")
	}
	if len(asked) != 0 {
		t.Error("asked", asked)
	}
	for _, call := range fake.Calls() {
		if strings.Contains(call, "192.0.2.155") {
			t.Error("ran on the archive:", call)
		}
	}
}

func with(base, more body) body {
	out := maps.Clone(base)
	maps.Copy(out, more)
	return out
}
