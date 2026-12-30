package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/store"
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
			}{{"1.2.3.4", "203.0.113.10", false}, {"192.0.2.9", "192.0.2.9", false}, {"1.2.3.4", "admin.example.test", true}} {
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
