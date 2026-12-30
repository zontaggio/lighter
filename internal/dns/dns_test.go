package dns

import (
	"jangada/internal/app"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"jangada/internal/apptest"
	"jangada/internal/store"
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
	if !same("2606:4700:0:0:0:0:0:1", "2606:4700::1") {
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
