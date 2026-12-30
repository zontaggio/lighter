package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/zontaggio/jangada/internal/apptest"
)

func TestManagedDNS(t *testing.T) {
	for _, scenario := range []string{"round-robin", "ipv6", "delete", "changed", "unowned", "retry", "keep", "conflict", "service-conflict", "service-automatic", "service-keep", "automatic", "shared", "purge", "orphan"} {
		t.Run(scenario, func(t *testing.T) {
			table := "applications"
			if name, ok := strings.CutPrefix(scenario, "service-"); ok {
				scenario, table = name, "services"
			}
			f := commonFixture(t, table)
			f.UpdateSettings(map[string]any{"public_ipv4": "8.8.8.8"})
			token := f.DB.Create("integration_tokens", map[string]any{"name": "test", "provider": "cloudflare", "team_id": 0, "token": "dummy", "capabilities": []string{"dns"}, "metadata": map[string]any{"automatic_dns": scenario == "automatic"}})
			f.DB.Create("dns_provider_zones", map[string]any{"name": "example.test", "provider_zone_id": "zone", "integration_token_id": token.ID()})
			host := "one.example.test"
			var record map[string]any
			deleted := false
			f.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
				if r.Header.Get("Authorization") != "Bearer dummy" {
					t.Fatal("token")
				}
				switch r.Method {
				case "GET":
					if r.URL.Query().Get("name") != "" {
						if scenario == "round-robin" {
							return 200, `{"result":[{"id":"first","name":"one.example.test","type":"A","content":"1.1.1.1"},{"id":"second","name":"one.example.test","type":"A","content":"8.8.8.8"}]}`
						}
						if scenario == "unowned" {
							return 200, `{"result":[{"id":"old","name":"one.example.test","content":"8.8.8.8","type":"A"}]}`
						}
						if scenario == "conflict" {
							return 200, `{"result":[{"id":"old","name":"one.example.test","content":"1.1.1.1","type":"A"}]}`
						}
						return 200, `{"result":[]}`
					}
					if scenario == "retry" {
						return 503, ""
					}
					if scenario == "ipv6" {
						record["content"] = "2606:4700:4700:0:0:0:0:1111"
					}
					if scenario == "changed" {
						record["comment"] = "someone else"
					}
					b, _ := json.Marshal(record)
					return 200, `{"result":` + string(b) + "}"
				case "POST":
					if err := json.NewDecoder(r.Body).Decode(&record); err != nil {
						t.Fatal(err)
					}
					return 200, `{"result":{"id":"created"}}`
				case "DELETE":
					deleted = true
				}
				return 200, "{}"
			})
			if table == "services" {
				f.DB.Create("service_applications", card{"service_id": f.row.ID(), "name": "app", "image": "nginx", "fqdn": "https://" + host})
			} else {
				f.DB.Update(f.row, map[string]any{"fqdn": "https://" + host})
			}
			f.call("GET", "/dns", "", 200)
			body := `{"hostname":"One.example.test."}`
			switch scenario {
			case "round-robin":
				f.call("POST", "/dns/replace", `{"hostname":"one.example.test","record_id":"first","current":"1.1.1.1"}`, 400)
				f.call("POST", "/dns", body, 201)
				if record != nil || !f.DB.Exists("managed_dns_records", "provider_record_id='second' AND owned=0") {
					t.Error("did not adopt matching record")
				}
			case "ipv6":
				f.UpdateSettings(card{"public_ipv6": "2606:4700:4700::1111"})
				f.call("POST", "/dns", `{"hostname":"one.example.test","address":"2606:4700:4700::1111"}`, 201)
				if record["type"] != "AAAA" {
					t.Fatal(record)
				}
			case "automatic":
				f.Jobs.Drain()
			case "conflict":
				f.call("POST", "/dns", `{"hostname":"other.example.test"}`, 422)
				f.call("POST", "/dns/replace", `{"hostname":"other.example.test","record_id":"old","current":"1.1.1.1"}`, 422)
				f.call("POST", "/dns", body, 409)
				f.call("POST", "/dns/replace", `{"hostname":"one.example.test","record_id":"old","current":"8.8.4.4"}`, 400)
				f.call("POST", "/dns/replace", `{"hostname":"one.example.test","record_id":"old","current":"1.1.1.1"}`, 200)
			default:
				f.call("POST", "/dns", body, 201)
			}
			if f.DB.Count("managed_dns_record_references", "") != 1 {
				t.Fatal("missing reference")
			}
			if scenario == "shared" {
				f.DB.Create("applications", map[string]any{"name": "next", "build_pack": "dockerimage", "git_repository": "", "git_branch": "", "environment_id": f.row.Int("environment_id"), "fqdn": "https://" + host})
			}
			if scenario == "purge" || scenario == "orphan" {
				if scenario == "purge" {
					f.DB.Delete(f.row)
					f.Jobs.Drain()
				} else {
					f.DB.Exec("UPDATE applications SET deleted_at = CURRENT_TIMESTAMP WHERE id = ?", f.row.ID())
					if err := f.Jobs.RunStep(t.Context(), "release_orphaned_records", nil); err != nil {
						t.Fatal(err)
					}
				}
				if !deleted || f.DB.Exists("managed_dns_records", "") {
					t.Fatal("record not released")
				}
				return
			}
			if scenario == "automatic" && table == "applications" {
				f.call("PATCH", "", `{"domains":null}`, 200)
			} else {
				if table == "services" {
					f.DB.Update(f.DB.One("service_applications", "service_id=?", f.row.ID()), card{"fqdn": nil})
				} else {
					f.DB.Update(f.row, card{"fqdn": nil})
				}
			}
			if scenario == "automatic" {
				f.Jobs.Drain()
			} else {
				status := 200
				if scenario == "retry" {
					status = 502
				}
				path := "/dns/" + host
				if scenario == "keep" {
					path += "?delete_record=false"
				}
				f.call("DELETE", path, "", status)
			}
			if deleted != (scenario == "ipv6" || scenario == "delete" || scenario == "automatic") {
				t.Fatalf("deleted=%v", deleted)
			}
			if f.DB.Exists("managed_dns_records", "") != (scenario == "retry" || scenario == "shared") {
				t.Fatal("unexpected tracking state")
			}
		})
	}
}

type offlineDNS struct{ calls int }

func (o *offlineDNS) RoundTrip(*http.Request) (*http.Response, error) {
	o.calls++
	return nil, errors.New("offline")
}

func TestCloudflareToken(t *testing.T) {
	f := commonFixture(t, "applications")
	d := f.DB
	root := f.token
	f.path = "/api/v1/security/integration-tokens"
	calls := 0
	reject := true
	f.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		calls++
		if reject {
			return 403, ""
		}
		if strings.HasSuffix(r.URL.Path, "/verify") {
			return 200, `{"result":{"status":"active"}}`
		}
		return 200, `{"result":[{"name":"example.test","id":"zone"}]}`
	})
	f.call("POST", "", `{"provider":"cloudflare","token":"fixture","name":"Unused","capabilities":["tunnel"]}`, 422)
	if calls != 0 {
		t.Fatal("invalid capability reached provider")
	}
	const create = `{"provider":"cloudflare","token":"synthetic-credential","name":"Cloud","proxied_dns":true}`
	f.call("POST", "", create, 400)
	if d.Exists("integration_tokens", "name='Cloud'") {
		t.Fatal("rejected token saved")
	}
	reject = false
	path := "/" + f.call("POST", "", create, 201).(map[string]any)["uuid"].(string)
	for _, p := range []string{"", path} {
		data, _ := json.Marshal(f.call("GET", p, "", 200))
		for _, want := range []string{`"automatic_dns":true`, `"proxied_dns":true`, `"dns_zones_count":1`} {
			if !strings.Contains(string(data), want) || strings.Contains(string(data), "synthetic-credential") {
				t.Fatal("token settings or secret")
			}
		}
	}
	f.call("PATCH", path, `{"name":"Renamed","automatic_dns":false}`, 200)
	f.call("POST", path+"/sync-zones", "{}", 200)
	other := d.Create("teams", card{"name": "Other"})
	d.Create("team_user", card{"user_id": 0, "team_id": other.ID(), "role": "owner"})
	f.token, _ = CreateToken(d, 0, other.ID(), "foreign", []string{"root"}, nil)
	f.call("GET", path, "", 404)
	member := d.Create("users", card{"name": "Member", "email": "dns@example.test", "password": "x"})
	d.Create("team_user", card{"user_id": member.ID(), "team_id": 0, "role": "member"})
	f.token, _ = CreateToken(d, member.ID(), 0, "member", []string{"read"}, nil)
	f.call("GET", "", "", 403)
	f.call("GET", path, "", 403)
	f.call("PATCH", path, `{"name":"forged"}`, 403)
	f.token = root
	offline := &offlineDNS{}
	f.HTTP = &http.Client{Transport: offline}
	f.call("POST", path+"/sync-zones", "{}", 502)
	if offline.calls != 2 {
		t.Fatal("zone reads", offline.calls)
	}
	f.call("PATCH", path, `{"name":"Offline","token":"replacement"}`, 502)
	f.call("POST", "", create, 502)
	token := d.One("integration_tokens", "name='Renamed'")
	zone := d.One("dns_provider_zones", "integration_token_id=?", token.ID())
	rec := d.Create("managed_dns_records", card{"team_id": 0, "integration_token_id": token.ID(), "dns_provider_zone_id": zone.ID(), "name": "one.example.test", "type": "A", "provider_record_id": "record", "content": "8.8.8.8"})
	f.call("DELETE", path, "", 409)
	d.Delete(rec)
	f.call("DELETE", path, "", 200)
}

func TestDNSRecordGuards(t *testing.T) {
	f := commonFixture(t, "applications")
	d := f.DB
	token := d.Create("integration_tokens", card{"team_id": 0, "name": "dns", "provider": "cloudflare", "token": "fixture", "capabilities": []string{"dns"}, "metadata": card{"proxied_dns": true}})
	d.Create("dns_provider_zones", card{"integration_token_id": token.ID(), "name": "example.test", "provider_zone_id": "zone"})
	calls := 0
	const request = `{"hostname":"app.example.test"}`
	f.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		calls++
		if r.Method == "GET" {
			if calls == 1 {
				f.call("POST", "/dns", request, 423)
			}
			return 200, `{"result":[]}`
		}
		var record card
		if err := json.NewDecoder(r.Body).Decode(&record); err != nil || record["proxied"] != true || record["content"] != "8.8.8.8" {
			t.Error(record)
		}
		return 200, `{"result":{"id":"remote"}}`
	})
	f.UpdateSettings(card{"public_ipv4": "192.168.0.2"})
	d.Update(f.row, card{"fqdn": "https://app.example.test"})
	f.call("POST", "/dns", request, 422)
	f.Jobs.Drain()
	f.UpdateSettings(card{"public_ipv4": "8.8.8.8"})
	f.call("POST", "/dns", `{"hostname":"app.example.test","address":"1.1.1.1"}`, 422)
	f.call("POST", "/dns", `{"hostname":"app.example.test","proxied":false}`, 422)
	member := d.Create("users", card{"name": "Reader", "email": "dns-reader@example.test", "password": "x"})
	d.Create("team_user", card{"user_id": member.ID(), "team_id": 0, "role": "member"})
	root := f.token
	f.token, _ = CreateToken(d, member.ID(), 0, "reader", []string{"read"}, nil)
	f.call("GET", "/dns", "", 200)
	f.call("POST", "/dns", request, 403)
	f.call("POST", "/dns/replace", request, 403)
	f.token = root
	if calls != 0 {
		t.Fatal("guard reached Cloudflare")
	}
	f.call("POST", "/dns", request, 201)
	if calls != 2 {
		t.Fatal(calls)
	}
	d.Update(token, card{"metadata": card{"automatic_dns": false}})
	d.Update(f.row, card{"fqdn": "https://app.example.test,https://other.example.test"})
	f.Jobs.Drain()
	if calls != 2 {
		t.Fatal("disabled automatic DNS")
	}
}
