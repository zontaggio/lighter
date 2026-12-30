package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"jangada/internal/apptest"
)

func TestManagedDNS(t *testing.T) {
	for _, scenario := range []string{"delete", "changed", "unowned", "retry", "keep", "conflict", "service-conflict", "service-keep", "automatic", "shared", "purge", "orphan"} {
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
			if scenario == "automatic" {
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
			if deleted != (scenario == "delete" || scenario == "automatic") {
				t.Fatalf("deleted=%v", deleted)
			}
			if f.DB.Exists("managed_dns_records", "") != (scenario == "retry" || scenario == "shared") {
				t.Fatal("unexpected tracking state")
			}
		})
	}
}
