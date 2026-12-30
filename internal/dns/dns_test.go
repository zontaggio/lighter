package dns

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/store"
)

func TestPublicAddresses(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.0.0.1", "100.64.0.1", "100.127.255.255", "192.168.0.1", "169.254.1.1", "224.0.0.1", "240.0.0.1", "::1", "::ffff:192.168.1.2", "fc00::1", "fe80::1", "ff01::1", "2001:db8::1"} {
		if PublicAddress(netip.MustParseAddr(s)) {
			t.Error(s)
		}
	}
	for _, s := range []string{"8.8.8.8", "100.128.0.1", "2606:4700:4700::1111"} {
		if !PublicAddress(netip.MustParseAddr(s)) {
			t.Error(s)
		}
	}
	if !same("2606:4700:0:0:0:0:0:1", "2606:4700::1") || !same("2001:DB8::A", "2001:db8::a") || same("8.8.8.8", "::ffff:8.8.8.8") || same("2001:db8::1", "2001:db8::2") {
		t.Error("ipv6")
	}
}
func TestDNSCheck(t *testing.T) {
	if directQueryTimeout != 5*time.Second {
		t.Fatal("incorrect direct DNS timeout")
	}
	a := apptest.New(t)
	server := a.DB.Find("servers", 0)
	a.UpdateSettings(map[string]any{"custom_dns_servers": "", "is_dns_validation_enabled": true})
	for _, test := range []struct {
		url, want string
		multiple  bool
	}{
		{"http://test.sslip.io", "ok", false}, {"http://8.8.8.8", "ok", false}, {"http://8.8.4.4", "failed", false}, {"http://8.8.4.4", "skipped", true}, {"invalid", "failed", false},
	} {
		out := CheckDomainDNS(t.Context(), a, map[string]string{"key": test.url}, server, "8.8.8.8", test.multiple, time.Second)
		if out["key"].(map[string]any)["status"] != test.want {
			t.Error(out)
		}
	}
}
func TestZoneSyncAndWildcard(t *testing.T) {
	a := apptest.New(t)
	token := a.DB.Create("integration_tokens", map[string]any{"team_id": 0, "name": "test", "token": "dummy", "capabilities": []string{"dns"}, "provider": "cloudflare"})
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		if r.URL.Query().Get("page") == "1" {
			return 200, `{"result":[{"id":"root","name":"test"},{"id":"child","name":"example.test"}],"result_info":{"total_pages":1}}`
		}
		if r.URL.Query().Get("name") == "*.example.test" {
			return 200, `{"result":[{"type":"A","content":"8.8.4.4"}]}`
		}
		return 200, `{"result":[]}`
	})
	if count, err := SyncZones(t.Context(), a, token); count != 2 || err != nil {
		t.Fatal(count, err)
	}
	if z := Zones(a.DB, 0, "one.example.test"); len(z) != 1 || z[0].Zone.Str("name") != "example.test" {
		t.Fatal(z)
	}
	if !anotherServer(t.Context(), a, a.DB.Find("servers", 0), "one.example.test", "8.8.8.8") {
		t.Fatal("wrong server")
	}
	a.HTTP = apptest.HTTP(func(*http.Request) (int, string) { return 403, "" })
	if anotherServer(t.Context(), a, a.DB.Find("servers", 0), "one.example.test", "8.8.8.8") {
		t.Fatal("unavailable origin treated as a mismatch")
	}
}

func TestDNSOwnership(t *testing.T) {
	a := apptest.New(t)
	token := a.DB.Create("integration_tokens", map[string]any{"team_id": 0, "provider": "cloudflare", "name": "example", "token": "test", "capabilities": []string{"dns"}})
	zone := a.DB.Create("dns_provider_zones", map[string]any{"integration_token_id": token.ID(), "name": "example.test", "provider_zone_id": "zone"})
	r := a.DB.Create("managed_dns_records", map[string]any{"team_id": 0, "integration_token_id": token.ID(), "dns_provider_zone_id": zone.ID(), "name": "a.example.test", "provider_record_id": "id", "type": "A", "content": "1.1.1.1"})
	old := "managed-by: coolify old/" + r.UUID()
	for _, test := range []struct {
		marker, expected, address string
		ok                        bool
	}{
		{"other", "", "1.1.1.1", false}, {old, "", "8.8.8.8", false}, {old, "different", "1.1.1.1", false}, {old, old, "1.1.1.1", true}, {old, "", "1.1.1.1", true},
	} {
		patched := false
		a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
			if req.Method == "PATCH" {
				patched = true
				return 200, "{}"
			}
			return 200, `{"result":{"type":"A","name":"A.example.test","content":"` + test.address + `","comment":"` + test.marker + `"}}`
		})
		err := AdoptRecord(t.Context(), a, r, test.expected)
		if (err == nil) != test.ok || patched != test.ok {
			t.Error(test, err)
		}
	}
}

func TestDNSGuidance(t *testing.T) {
	for _, tc := range []struct{ ip, network, message string }{
		{"172.16.0.3", "ip4", "Required DNS record type A pointing to 172.16.0.3"},
		{"2001:db8::1", "ip6", "Required DNS record type AAAA pointing to 2001:db8::1"},
		{"", "ip4", "DNS validation failed. Check your DNS records."},
		{"example-host", "ip4", "DNS validation failed. Check your DNS records."},
	} {
		if _, network, message := dnsTarget(tc.ip); network != tc.network || message != tc.message {
			t.Error(tc, network, message)
		}
	}
	if !app.Cloudflare(netip.MustParseAddr("2606:4700:3037::6815:4f2b")) || app.Cloudflare(netip.MustParseAddr("2001:db8::1")) {
		t.Error("Cloudflare IPv6 ranges")
	}

}

func TestOrphanRecords(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	Register(a)
	project := d.Create("projects", map[string]any{"name": "p", "team_id": 0})
	const name = "example.test"
	resource := d.Create("applications", map[string]any{"id": 0, "name": "root", "environment_id": d.One("environments", "project_id=?", project.ID()).ID(), "git_repository": "", "git_branch": "", "build_pack": "dockerimage", "fqdn": "https://" + name})
	token := d.Create("integration_tokens", map[string]any{"team_id": 0, "provider": "cloudflare", "name": "example", "token": "test", "capabilities": []string{"dns"}})
	zone := d.Create("dns_provider_zones", map[string]any{"integration_token_id": token.ID(), "name": name, "provider_zone_id": "zone"})
	record := func(id int64, host string, owned bool) *store.Row {
		return d.Create("managed_dns_records", map[string]any{"id": id, "team_id": 0, "integration_token_id": token.ID(), "dns_provider_zone_id": zone.ID(), "name": host, "provider_record_id": host, "type": "A", "content": "1.1.1.1", "owned": owned})
	}
	zero := record(0, name, true)
	later := record(1, "later.example.test", true)
	record(2, "unowned.example.test", false)
	var calls []string
	failed := true
	a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
		calls = append(calls, req.Method)
		if failed {
			return 503, ""
		}
		if req.Method == "DELETE" {
			return 200, "{}"
		}
		r := later
		if d.Find("managed_dns_records", later.ID()) == nil {
			r = zero
		}
		return 200, `{"result":{"type":"A","name":"` + r.Str("name") + `","content":"1.1.1.1","comment":"` + comment(r.UUID()) + `"}}`
	})
	run := func() error { return a.Jobs.RunStep(t.Context(), "release_orphaned_records", nil) }
	if run() != nil || len(calls) != 0 || d.Count("managed_dns_records", "") != 3 {
		t.Fatal("grace period")
	}
	d.Exec("UPDATE managed_dns_records SET created_at=?", store.Now().Add(-2*time.Hour))
	unlock, err := lock(0, later.Str("name"))
	if err != nil {
		t.Fatal(err)
	}
	busy := run()
	unlock()
	if busy == nil || len(calls) != 0 || d.Count("managed_dns_records", "") != 2 || !d.Exists("managed_dns_record_references", "resource_id=0 AND managed_dns_record_id=0") {
		t.Fatal("lock, ownership or reference")
	}
	if run() == nil || len(calls) != 1 || d.Find("managed_dns_records", 1) == nil {
		t.Fatal("retry after provider error")
	}
	failed = false
	if run() != nil || len(calls) != 3 || calls[2] != "DELETE" || d.Find("managed_dns_records", 1) != nil {
		t.Fatal(calls)
	}
	d.Exec("UPDATE applications SET deleted_at=? WHERE id=?", store.Now(), resource.ID())
	if run() != nil || len(calls) != 5 || calls[4] != "DELETE" || d.Exists("managed_dns_records", "") {
		t.Fatal(calls)
	}
}

func TestServerResolution(t *testing.T) {
	a := apptest.New(t)
	h := a.DB.Create("servers", map[string]any{"name": "server", "ip": "localhost", "team_id": 0, "private_key_id": 0})
	Addresses(t.Context(), a, h)
	if _, ok := a.ServerProgress.Load("resolved-ip:localhost"); !ok {
		t.Fatal("hostname not cached")
	}
	for _, addr := range []string{"8.8.8.8", "2606:4700:4700::1111"} {
		h.Set("ip", "["+addr+"]")
		ips := Addresses(t.Context(), a, h)
		if len(ips) != 1 || ips[0] != addr {
			t.Error(ips)
		}
		if _, ok := a.ServerProgress.Load("resolved-ip:" + addr); ok {
			t.Error("cached literal")
		}
	}
}

func TestResolverOrder(t *testing.T) {
	a := apptest.New(t)
	server := a.DB.Find("servers", 0)
	const expected = "2001:db8::1"
	a.UpdateSettings(map[string]any{"is_dns_validation_enabled": true, "custom_dns_servers": "192.0.2.1,192.0.2.2"})
	out := CheckDomainDNS(t.Context(), a, map[string]string{"app": "https://example.test"}, server, expected, false, 0)
	if out["app"].(map[string]any)["message"] != "Could not validate DNS for this domain." {
		t.Fatal(out)
	}
	for _, tc := range []struct{ answer, via, want string }{
		{"2001:0db8:0::1", "::1", "ok"}, {"2001:db8::2", "::1,::2", "failed"}, {"", "::1,::2,", "ok"}, {"timeout", "::1", "failed"},
	} {
		ctx, cancel := context.WithCancel(t.Context())
		var seen []string
		lookup := func(_ context.Context, network, host, ns string) []netip.Addr {
			seen = append(seen, ns)
			if network != "ip6" || host != "example.test" {
				t.Error(network, host)
			}
			if ns == "" {
				return []netip.Addr{netip.MustParseAddr("2001:0db8::1")}
			}
			if tc.answer == "timeout" {
				cancel()
				return nil
			}
			if tc.answer == "" {
				return nil
			}
			return []netip.Addr{netip.MustParseAddr(tc.answer)}
		}
		status, _ := check(ctx, a, server, "example.test", expected, "[::1],::2", lookup)
		cancel()
		if status != tc.want || strings.Join(seen, ",") != tc.via {
			t.Error(tc, status, seen)
		}
	}
}

func TestDNSAnswers(t *testing.T) {
	for _, tc := range []struct {
		network, ip string
		record      []byte
	}{
		{"ip4", "192.0.2.1", []byte{0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1}},
		{"ip6", "::1", []byte{0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}},
		{"ip4", "", []byte{0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 60, 0, 2, 1, 'x'}},
		{"ip4", "", []byte{0xc0, 30}}, {"ip4", "", []byte{0xc0, 32, 0xc0, 30}},
		{"ip4", "", nil}, {"ip4", "", []byte{0xc0, 12, 0, 1, 0}},
	} {
		conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			var buf [1024]byte
			for {
				n, peer, err := conn.ReadFrom(buf[:])
				if err != nil || n < 30 {
					return
				}
				// The question for test.example. ends at byte 30. Drop any EDNS options.
				buf[2], buf[3], buf[7], buf[11] = 0x81, 0x80, 1, 0
				conn.WriteTo(append(buf[:30], tc.record...), peer)
			}
		}()
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		ips, _ := directResolver(conn.LocalAddr().String()).LookupNetIP(ctx, tc.network, "test.example.")
		cancel()
		conn.Close()
		if tc.ip == "" && len(ips) != 0 || tc.ip != "" && (len(ips) != 1 || ips[0].String() != tc.ip) {
			t.Error(tc.ip, ips)
		}
	}
}

func TestArchivedDNS(t *testing.T) {
	a := apptest.New(t)
	h := a.DB.Find("servers", 0)
	a.UpdateSettings(map[string]any{"public_ipv4": "8.8.8.8"})
	a.DB.Update(h, map[string]any{"server_metadata": map[string]any{"transfer": map[string]any{"status": "transferred"}}})
	if len(Addresses(t.Context(), a, h)) != 0 {
		t.Fatal("archive offered as DNS target")
	}
	if err := (Zone{}).TunnelRecord(t.Context(), a, h, Request{Host: "a.example.test"}, "id"); err == nil {
		t.Fatal("managed archived tunnel")
	}
}

func TestQueuedDNSCheck(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	db := a.DB
	type fields = map[string]any
	server := db.Find("servers", 0)
	p := db.Create("projects", fields{"team_id": 0, "name": "demo"})
	r := db.Create("applications", fields{"name": "app", "environment_id": db.One("environments", "project_id=?", p.ID()).ID(), "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "build_pack": "dockerimage", "git_repository": "", "git_branch": ""})
	preview := db.Create("application_previews", fields{"application_id": r.ID(), "pull_request_id": 1, "pull_request_html_url": "https://example.org/pull/1"})
	const domain = "https://8.8.8.8"
	for _, row := range []*store.Row{r, preview} {
		state := func() fields {
			entry, _ := db.Find(row.T.Name, row.ID()).Map("domain_dns_statuses")[domain].(fields)
			return entry
		}
		queue := func() app.Job {
			QueueCheck(a, db, row, server, domain, domain, "8.8.8.8", false)
			return app.Job{Context: t.Context(), Args: fields{"table": row.T.Name, "id": row.ID(), "server_id": 0, "status_key": domain, "check_id": state()["check_id"], "url": domain, "expected_ip": "8.8.8.8"}}
		}
		run := func(j app.Job) {
			t.Helper()
			if err := checkJob(a, j); err != nil {
				t.Fatal(err)
			}
		}
		a.UpdateSettings(fields{"is_dns_validation_enabled": false})
		run(queue())
		if state()["status"] != "skipped" {
			t.Fatal(state())
		}
		a.UpdateSettings(fields{"is_dns_validation_enabled": true})
		removed := queue()
		db.Update(db.Find(row.T.Name, row.ID()), fields{"domain_dns_statuses": nil})
		run(removed)
		if state() != nil {
			t.Fatal("restored a removed status")
		}
		old, current := queue(), queue()
		old.Args["expected_ip"] = "8.8.4.4"
		run(old)
		if state()["check_id"] != current.Str("check_id") {
			t.Fatal("stale job", state())
		}
		run(current)
		if state()["status"] != "ok" {
			t.Fatal(state())
		}
	}
}

func TestZoneBoundaries(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	other := d.Create("teams", map[string]any{"name": "Other"})
	for i, team := range []int64{0, 0, other.ID()} {
		token := d.Create("integration_tokens", map[string]any{"team_id": team, "name": "cloud", "provider": "cloudflare", "token": "fixture", "capabilities": []string{"dns"}})
		for _, name := range []string{"example.test", "app.example.test"} {
			d.Create("dns_provider_zones", map[string]any{"integration_token_id": token.ID(), "name": name, "provider_zone_id": name})
		}
		if i == 1 {
			d.Update(token, map[string]any{"metadata": map[string]any{"automatic_dns": false}})
		}
	}
	for host, want := range map[string]string{"app.example.test": "app.example.test", "x.app.example.test": "app.example.test", "myapp.example.test": "example.test", "notexample.test": ""} {
		zones := Zones(d, 0, host)
		if want == "" {
			if len(zones) != 0 {
				t.Error(host)
			}
			continue
		}
		if len(zones) != 2 || zones[0].Zone.Str("name") != want || zones[0].Automatic() == zones[1].Automatic() {
			t.Error(host, zones)
		}
	}
}

func TestServerAddressFamilies(t *testing.T) {
	a := apptest.New(t)
	h := a.DB.Create("servers", map[string]any{"team_id": 0, "name": "Test", "ip": "95.217.1.10", "private_key_id": 0})
	st := app.SettingsOf(a.DB, h)
	for _, tc := range []struct {
		ip, v4, v6 string
		tunnel     bool
		want       string
	}{
		{"95.217.1.10", "", "", false, "95.217.1.10"},
		{"10.0.0.1", "95.217.1.10", "", false, "95.217.1.10"},
		{"95.217.1.10", "", "2a01:4f8::10", false, "95.217.1.10,2a01:4f8::10"},
		{"2a01:4f8::10", "95.217.1.10", "", false, "95.217.1.10,2a01:4f8::10"},
		{"95.217.1.10", "", "", true, ""},
		{"95.217.1.10", "8.8.8.8", "", true, "8.8.8.8"},
	} {
		h.Set("ip", tc.ip)
		a.DB.Update(st, map[string]any{"public_ipv4": tc.v4, "public_ipv6": tc.v6, "is_cloudflare_tunnel": tc.tunnel})
		if got := strings.Join(Addresses(t.Context(), a, h), ","); got != tc.want {
			t.Error(tc, got)
		}
	}
}

func TestDNSAudit(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	token := d.Create("integration_tokens", map[string]any{"team_id": 0, "provider": "cloudflare", "name": "example", "token": "test", "capabilities": []string{"dns"}})
	zone := d.Create("dns_provider_zones", map[string]any{"integration_token_id": token.ID(), "name": "example.test", "provider_zone_id": "zone"})
	status := 200
	var current *store.Row
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		return status, `{"result":{"type":"A","name":"` + current.Str("name") + `","content":"1.1.1.1","comment":"` + comment(current.UUID()) + `"}}`
	})
	for _, tc := range []struct {
		name          string
		owned, remove bool
		status        int
		event, reason string
	}{
		{"hand", false, true, 200, "delete_skipped", "not_owned"}, {"kept", true, false, 200, "delete_skipped", "kept_by_user"}, {"gone", true, true, 404, "already_deleted", ""}, {"deleted", true, true, 200, "deleted", ""},
	} {
		current = d.Create("managed_dns_records", map[string]any{"team_id": 0, "integration_token_id": token.ID(), "dns_provider_zone_id": zone.ID(), "name": tc.name + ".example.test", "provider_record_id": tc.name, "type": "A", "content": "1.1.1.1", "owned": tc.owned})
		status = tc.status
		ctx, source := t.Context(), "system"
		if tc.name == "kept" {
			ctx, source = app.WithOrigin(ctx, d.As(&app.By{Actor: &access.Actor{User: d.Find("users", 0)}})), "ui"
		}
		if _, err := release(ctx, a, current, nil, tc.remove); err != nil {
			t.Fatal(tc.name, err)
		}
		e := d.One("audit_events", "event=? ORDER BY id DESC", source+".dns_record."+tc.event)
		if e == nil || e.Map("metadata")["hostname"] != tc.name+".example.test" || store.String(e.Map("metadata")["reason"]) != tc.reason || e.Int("team_id") != 0 || (e.Str("actor_type") == "user") != (source == "ui") {
			t.Error(tc.name, e)
		}
	}
}
