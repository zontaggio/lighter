package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/store"
)

func TestProviderProvisioning(t *testing.T) {
	for _, p := range []string{"digitalocean", "vultr"} {
		t.Run(p, func(t *testing.T) {
			a := apptest.New(t)
			d := a.DB
			api := providers[p]
			ctx := t.Context()
			team := d.Create("teams", payload{"name": "other"})
			token := func(team int64, secret string) *store.Row {
				return d.Create("cloud_provider_tokens", payload{"team_id": team, "name": "example", "token": secret, "provider": p})
			}
			foreign := token(team.ID(), "foreign")
			key := token(0, "example")
			status, calls, orders, deleted := 200, 0, 0, 0
			change := false
			var host *store.Row
			a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
				if req.Header.Get("Authorization") != "Bearer example" {
					t.Error("token from wrong team")
				}
				if strings.HasSuffix(req.URL.Path, "keys") {
					return 201, `{"ssh_key":{"id":22}}`
				}
				calls++
				switch req.Method {
				case "POST":
					orders++
					var input payload
					if err := json.NewDecoder(req.Body).Decode(&input); err != nil {
						t.Fatal(err)
					}
					if p == "vultr" && input["user_data"] != "ZXhhbXBsZQ==" || p == "digitalocean" && input["user_data"] != "example" {
						t.Error("user_data", input)
					}
					if status == 500 {
						return 500, ""
					}
					return 201, `{"` + api.key + `":{"id":987,"status":"new"}}`
				case "DELETE":
					deleted++
					if status == 403 {
						return 403, `{"message":"deletion failed","error":"deletion failed"}`
					}
					return 204, ""
				}
				if change {
					d.Update(d.Find("servers", host.ID()), payload{"ip": "admin.example.test"})
				}
				return status, `{"` + api.key + `":{"status":"active","main_ip":"203.0.113.10","networks":{"v4":[{"type":"public","ip_address":"203.0.113.10"}]}}}`
			})
			provision := func() (*store.Row, error) {
				r, _, err := Provision(ctx, a, d, key, d.Find("private_keys", 0), payload{"name": "example", "cloud_init_script": "example"})
				return r, err
			}
			status = 500
			if _, err := provision(); err == nil || orders != 1 || deleted != 0 {
				t.Fatal("retried unknown order")
			}
			status = 200
			var err error
			host, err = provision()
			if err != nil || host.Str("ip") != "1.2.3.4" {
				t.Fatal("missing placeholder", err)
			}
			for _, tc := range []struct {
				before, want string
				edit         bool
			}{
				{"1.2.3.4", "203.0.113.10", false}, {"192.0.2.9", "192.0.2.9", false},
				{"10.10.0.12", "10.10.0.12", false}, {"2001:db8::10", "2001:db8::10", false},
				{"server.internal.example.com", "server.internal.example.com", false}, {"1.2.3.4", "admin.example.test", true},
			} {
				d.Update(host, payload{"ip": tc.before})
				change = tc.edit
				if err := cloudStatus(ctx, a, host); err != nil || d.Find("servers", host.ID()).Str("ip") != tc.want || host.Str(api.field+"_status") != "active" {
					t.Fatal(tc, err)
				}
			}
			change = false
			status = 500
			calls = 0
			if cloudStatus(ctx, a, host) == nil || calls != 3 || host.Str(api.field+"_status") != "active" {
				t.Fatal("transient failure", calls)
			}
			status = 404
			if cloudStatus(ctx, a, host) != nil || host.Str(api.field+"_status") != "deleted" {
				t.Fatal("missing instance")
			}
			d.Update(host, payload{"cloud_provider_token_id": foreign.ID()})
			d.Delete(host)
			job := app.Job{Context: ctx, Args: payload{"server": host.ID(), "delete_from_provider": true}}
			status = 403
			if err := deleteHost(a, job); err == nil || !strings.Contains(err.Error(), providerName[p]+" API error: deletion failed") || d.Value("SELECT id FROM servers WHERE id=?", host.ID()) == nil {
				t.Fatal("failed deletion", err)
			}
			d.Purge(key)
			if err := deleteHost(a, job); err == nil || !strings.Contains(err.Error(), "No "+providerName[p]+" token found") || deleted != 1 {
				t.Fatal("missing token", err)
			}
			key = token(0, "example")
			status = 200
			if err := deleteHost(a, job); err != nil || deleted != 2 || d.Value("SELECT id FROM servers WHERE id=?", host.ID()) != nil {
				t.Fatal("deletion", err)
			}
			d.On("servers", func(_ *store.DB, event store.Event, _ *store.Row) {
				if event == store.Created {
					panic("insert failure")
				}
			})
			func() {
				defer func() {
					if recover() != "insert failure" {
						t.Error("expected rollback")
					}
				}()
				_, _ = provision()
			}()
			if deleted != 3 || d.Exists("servers", api.field+"_id=?", 987) {
				t.Fatal("orphaned cloud instance", deleted)
			}
		})
	}
}

func TestHostingerOrders(t *testing.T) {
	for _, mode := range []string{"pending", "recover", "setup-failed", "ambiguous", "billing", "denied", "rate"} {
		t.Run(mode, func(t *testing.T) {
			a := apptest.New(t)
			d := a.DB
			token := d.Create("cloud_provider_tokens", payload{"name": "test", "provider": "hostinger", "team_id": 0, "token": "fixture"})
			lists, charges, setups, attachments := 0, 0, 0, 0
			a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
				var v payload
				if r.Body != nil {
					json.NewDecoder(r.Body).Decode(&v)
				}
				switch {
				case strings.HasSuffix(r.URL.Path, "/catalog"):
					return 200, `[{"id":"other"},{"id":"plan-vps-kvm2","prices":[{"id":"long","period":1,"period_unit":"year"},{"id":"short","period":3,"period_unit":"month"}]}]`
				case r.Method == "GET":
					lists++
					if lists > 1 {
						switch mode {
						case "recover", "setup-failed":
							return 200, `[{"id":1},{"id":42,"state":"initial"}]`
						case "ambiguous":
							return 200, `[{"id":1},{"id":42},{"id":43}]`
						}
					}
					return 200, `[{"id":1}]`
				case strings.HasSuffix(r.URL.Path, "/42/setup"):
					setups++
					if mode == "setup-failed" {
						return 400, "{}"
					}
					return 200, `{"id":42,"state":"creating","ipv4":[{"address":"192.0.2.42"}]}`
				case strings.HasSuffix(r.URL.Path, "/attach/42"):
					attachments++
					if len(list(v["ids"])) != 1 {
						t.Error(v)
					}
					return 200, "{}"
				default:
					charges++
					s := object(v["setup"])
					if s["hostname"] != nil || s["enable_backups"] != false || s["public_key"] == nil {
						t.Error("setup")
					}
					switch mode {
					case "pending":
						return 200, `{"id":7}`
					case "denied":
						return 403, "{}"
					case "rate":
						return 429, "{}"
					}
					return 400, `{"message":"billing"}`
				}
			})
			items, err := CloudList(t.Context(), a, token, "catalog", "")
			prices := HostingerPrices(items)
			if err != nil || len(items) != 1 || len(prices) != 2 || object(prices[0])["id"] != "short" {
				t.Fatal(items, err)
			}
			h, _, err := Provision(t.Context(), a, d, token, d.Find("private_keys", 0), payload{"name": "bare", "item_id": "short", "public_key_ids": []any{1}})
			if charges != 1 {
				t.Fatal(charges)
			}
			if mode == "setup-failed" {
				if err != nil || h.Int("hostinger_virtual_machine_id") != 42 || h.Str("ip") != "1.2.3.4" || setups != 1 {
					t.Fatal("charged machine was lost", err)
				}
				return
			}
			if mode == "recover" {
				if err != nil || h.Str("ip") != "192.0.2.42" || setups != 1 || attachments != 1 {
					t.Fatal(err, setups, attachments)
				}
				return
			}
			if err == nil || h != nil || attachments+setups != 0 {
				t.Fatal(err)
			}
			if mode == "pending" && !strings.Contains(err.Error(), "hPanel") {
				t.Fatal(err)
			}
			if _, ok := err.(Denied); ok != (mode == "denied") {
				t.Fatal(err)
			}
			if _, ok := err.(*RateLimitError); ok != (mode == "rate") {
				t.Fatal(err)
			}
		})
	}
}

func TestHetznerNetworks(t *testing.T) {
	for _, tc := range []struct {
		v4, v6 bool
		ip     string
	}{{true, true, "192.0.2.5"}, {false, true, "2001:db8::1"}, {true, false, "192.0.2.5"}, {false, false, "1.2.3.4"}} {
		a := apptest.New(t)
		d := a.DB
		token := d.Create("cloud_provider_tokens", payload{"name": "test", "provider": "hetzner", "team_id": 0, "token": "fixture"})
		a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
			if strings.HasSuffix(r.URL.Path, "/ssh_keys") {
				return 200, `{"ssh_keys":[],"ssh_key":{"id":1}}`
			}
			var params payload
			json.NewDecoder(r.Body).Decode(&params)
			keys := list(params["ssh_keys"])
			if len(keys) != 2 || store.ToInt(keys[0]) != 2 || store.ToInt(keys[1]) != 1 {
				t.Error(keys)
			}
			net := object(params["public_net"])
			if net["enable_ipv4"] != tc.v4 || net["enable_ipv6"] != tc.v6 {
				t.Error(net)
			}
			return 201, `{"server":{"id":23,"public_net":{"ipv4":{"ip":"192.0.2.5"},"ipv6":{"ip":"2001:db8::/64"}}}}`
		})
		h, _, err := Provision(t.Context(), a, d, token, d.Find("private_keys", 0), payload{"name": "example", "hetzner_ssh_key_ids": []any{float64(2), float64(1)}, "enable_ipv4": tc.v4, "enable_ipv6": tc.v6})
		if err != nil || h.Str("ip") != tc.ip {
			t.Fatal(tc, err, h.Str("ip"))
		}
	}
}
