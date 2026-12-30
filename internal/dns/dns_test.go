package dns

import (
	"net/http"
	"net/netip"
	"testing"
	"time"

	"jangada/internal/apptest"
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
