package server

import (
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/remote"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestDeleteCloudServer(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	called := 0
	notices := 0
	a.Jobs.Register("notify", app.Kind{Run: func(j app.Job) error {
		if j.Str("event") == "hetzner_deletion_failed" {
			notices++
		}
		return nil
	}})
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		called++
		if r.Method != "DELETE" || r.URL.Path != "/v1/servers/123" {
			t.Error("wrong request")
		}
		if called == 1 {
			return 403, `{"error":"denied"}`
		}
		return 204, ""
	})
	token := a.DB.Create("cloud_provider_tokens", map[string]any{"team_id": 0, "name": "test", "provider": "hetzner", "token": "fake"})
	h := a.DB.Create("servers", map[string]any{"name": "test", "ip": "192.0.2.123", "team_id": 0, "private_key_id": 0, "user": "root", "port": 22, "cloud_provider_token_id": token.ID(), "hetzner_server_id": 123})
	j := app.Job{Context: t.Context(), Args: map[string]any{"server": h.ID(), "delete_from_provider": true}}
	if e := deleteHost(a, j); e != nil || called != 0 {
		t.Fatal("active server", e)
	}
	a.DB.Delete(h)
	a.DB.Update(token, payload{"team_id": a.DB.Create("teams", payload{"name": "other"}).ID()})
	if e := deleteHost(a, j); e == nil || called != 0 {
		t.Fatal("missing team token", e)
	}
	a.Jobs.Drain()
	if notices != 1 {
		t.Fatal("missing notification for deleted token")
	}
	notices = 0
	a.DB.Update(token, payload{"team_id": 0})
	if e := deleteHost(a, j); e == nil {
		t.Fatal("provider refused the deletion")
	}
	a.Jobs.Drain()
	if notices != 1 {
		t.Fatal("missing deletion failure notification")
	}
	if e := deleteHost(a, j); e != nil || called != 2 || a.DB.Value("SELECT 1 FROM servers WHERE id=?", h.ID()) != nil {
		t.Fatal("deleted server", e)
	}
}

func TestWaitForCloudIP(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	db := a.DB
	token := db.Create("cloud_provider_tokens", payload{"team_id": 0, "name": "Test", "provider": "hetzner", "token": "example"})
	h := db.Create("servers", payload{"user": "root", "name": "Provisioning", "ip": "1.2.3.4", "team_id": 0, "private_key_id": 0, "port": 22, "cloud_provider_token_id": token.ID(), "hetzner_server_id": 8})
	result := `{"server":{"status":"initializing"}}`
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		if r.URL.Path != "/v1/servers/8" {
			t.Fatal(r.URL)
		}
		return 200, result
	})
	a.Jobs.Push("validate_new_cloud_server", payload{"server": h.ID()})
	a.Jobs.Drain()
	if len(db.Rows("SELECT 1 FROM jobs WHERE kind='validate_new_cloud_server'")) != 1 || db.Find("servers", h.ID()).Str("hetzner_server_status") != "initializing" {
		t.Fatal("no retry for missing IP")
	}
	result = `{"server":{"status":"running","public_net":{"ipv6":{"ip":"2001:db8::/64"}}}}`
	a.Jobs.Push("server_cloud_provider_status_check", payload{"server": h.ID()})
	a.Jobs.Drain()
	if db.Find("servers", h.ID()).Str("ip") != "2001:db8::1" {
		t.Fatal("missing IPv6 address")
	}
}

func TestProviderLifecycle(t *testing.T) {
	a := apptest.New(t)
	db := a.DB
	for _, tc := range []struct{ name, reply, ip, blocked string }{
		{"digitalocean", `{"droplet":{"status":"off","networks":{"v4":[{"type":"private","ip_address":"10.0.0.2"},{"type":"public","ip_address":"192.0.2.10"}]}}}`, "192.0.2.10", "off"},
		{"hetzner", `{"server":{"status":"initializing","public_net":{"ipv6":{"ip":"2001:db8::/64"}}}}`, "2001:db8::1", "initializing"},
		{"vultr", `{"instance":{"status":"stopped","main_ip":"0.0.0.0","v6_main_ip":"2001:db8::2"}}`, "2001:db8::2", "stopped"},
		{"hostinger", `{"state":"stopped","subscription_id":"example","ipv4":[{"address":"192.0.2.11"}]}`, "192.0.2.11", "stopped"},
	} {
		p := providers[tc.name]
		token := db.Create("cloud_provider_tokens", payload{"team_id": 0, "name": tc.name, "provider": tc.name, "token": "example"})
		h := db.Create("servers", payload{"user": "root", "private_key_id": 0, "team_id": 0, "name": tc.name, "ip": "1.2.3.4", "port": 22, "cloud_provider_token_id": token.ID(), p.field + "_id": 42})
		deleted := ""
		a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
			if r.Method == "DELETE" {
				deleted = r.URL.String()
				return 204, ""
			}
			if r.URL.String() != p.base+p.machines+"/42" {
				t.Error(r.URL)
			}
			return 200, tc.reply
		})
		if err := cloudStatus(t.Context(), a, h); err != nil || h.Str("ip") != tc.ip || h.Str(p.field+"_status") != tc.blocked || providerReady(h) == nil {
			t.Error(tc.name, err, h.Str("ip"), h.Str(p.field+"_status"))
		}
		if tc.name == "hostinger" {
			keep := db.Create("servers", payload{"name": "keep", "ip": "192.0.2.177", "team_id": 0, "private_key_id": 0, "cloud_provider_token_id": token.ID(), "hostinger_virtual_machine_id": 99})
			db.Delete(keep)
			if err := deleteHost(a, app.Job{Context: t.Context(), Args: payload{"server": keep.ID(), "delete_from_provider": false}}); err != nil || deleted != "" {
				t.Fatal("unexpected deletion", err)
			}
			saved := a.HTTP
			a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
				if r.Method == "DELETE" {
					return 403, `{"message":"denied"}`
				}
				return 200, tc.reply
			})
			db.Delete(h)
			if err := deleteHost(a, app.Job{Context: t.Context(), Args: payload{"server": h.ID(), "delete_from_provider": true}}); err == nil || db.Value("SELECT id FROM servers WHERE id=?", h.ID()) == nil {
				t.Fatal("lost server on provider failure")
			}
			a.HTTP = saved
		} else {
			db.Delete(h)
		}
		if err := deleteHost(a, app.Job{Context: t.Context(), Args: payload{"server": h.ID(), "delete_from_provider": true}}); err != nil {
			t.Fatal(err)
		}
		want := p.base + p.machines + "/42"
		if tc.name == "hostinger" {
			want = p.base + "/api/billing/v1/subscriptions/example/auto-renewal/disable"
		}
		if deleted != want {
			t.Error(deleted, want)
		}
	}
}

func TestCloudErrors(t *testing.T) {
	a := apptest.New(t)
	for _, p := range []string{"vultr", "digitalocean"} {
		for _, code := range []int{401, 422, 429} {
			a.HTTP = apptest.HTTP(func(*http.Request) (int, string) { return code, `{"message":"fixture","error":"fixture"}` })
			_, status, err := cloudRequest(t.Context(), a, p, "example", "GET", "/regions", nil)
			if status != code || err == nil {
				t.Fatal(status, err)
			}
			if code == 429 {
				if _, ok := err.(*RateLimitError); !ok {
					t.Error(err)
				}
			} else if err.Error() != map[string]string{"vultr": "Vultr", "digitalocean": "DigitalOcean"}[p]+" API error: fixture" {
				t.Error(err)
			}
		}
	}
}

func TestHetznerAddress(t *testing.T) {
	for network, want := range map[string]string{"2001:db8::3/128": "2001:db8::3", "2a01:4f8::/64": "2a01:4f8::1", "2a01:4f8::1": "2a01:4f8::1", "192.0.2.5": "", "": ""} {
		if got := hetznerIPv6(network); got != want {
			t.Error(network, got)
		}
	}
}

func TestCloudRetries(t *testing.T) {
	a := apptest.New(t)
	synctest.Test(t, func(t *testing.T) {
		for provider := range providers {
			for _, method := range []string{"GET", "DELETE", "POST"} {
				for _, code := range []int{403, 429, 503, 0} {
					calls := 0
					a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
						calls++
						if calls == 3 {
							return 200, "{}"
						}
						return code, "{}"
					})
					if code == 0 {
						a.HTTP.Transport = failedDial{&calls}
					}
					_, _, err := cloudRequest(t.Context(), a, provider, "test", method, "/test", payload{"name": "test"})
					retry := code == 429 && provider != "hostinger" || (code == 503 || code == 0) && (method == "GET" || method == "DELETE" && provider != "hostinger")
					if retry && (calls != 3 || code != 0 && err != nil) || !retry && (calls != 1 || err == nil) {
						t.Error(provider, method, code, calls, err)
					}
				}
			}
			reset := strconv.FormatInt(time.Now().Unix()+500, 10)
			delay, _ := cloudRetry(provider, "GET", 429, reset, 1)
			if (delay == time.Minute) != (provider == "hetzner" || provider == "digitalocean") {
				t.Error(provider, delay)
			}
		}
	})
}

type failedDial struct{ calls *int }

func (d failedDial) RoundTrip(*http.Request) (*http.Response, error) { *d.calls++; return nil, io.EOF }

func TestCloudAddressLookup(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	const machines = `{"servers":[{"id":5,"public_net":{"ipv4":{"ip":"192.0.2.10"}}},{"id":7,"public_net":{"ipv4":{"ip":"192.0.2.11"},"ipv6":{"ip":"2001:db8:aa::/64"}}}]}`
	for _, tc := range []struct {
		provider, ip, reply string
		want                int
	}{
		{"hetzner", "192.0.2.11", machines, 7},
		{"hetzner", "192.0.2.12", machines, 0},
		{"hetzner", "192.0.2.13", `{"servers":[]}`, 0},
		{"hetzner", "[2001:db8:aa::1]", machines, 7},
		{"hetzner", "2001:db8:aa::f", machines, 7},
		{"hetzner", "2001:db8:ab::1", machines, 0},
		{"hostinger", "192.0.2.14", `[{"id":3,"ipv4":[{"address":"192.0.2.19"},{"address":"192.0.2.14"}]}]`, 3},
	} {
		token := d.Create("cloud_provider_tokens", payload{"team_id": 0, "name": tc.ip, "provider": tc.provider, "token": "fixture"})
		h := d.Create("servers", payload{"team_id": 0, "name": tc.ip, "ip": tc.ip, "private_key_id": 0})
		a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) { return 200, tc.reply })
		err := AssignCloudToken(t.Context(), a, h, token)
		if (err != nil) != (tc.want == 0) || d.Find("servers", h.ID()).Int(providers[tc.provider].field+"_id") != int64(tc.want) {
			t.Errorf("%s: %v", tc.ip, err)
		}
	}
}

func TestProviderValidation(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	d := a.DB
	token := d.Create("cloud_provider_tokens", payload{"team_id": 0, "name": "test", "provider": "hetzner", "token": "fixture"})
	h := d.Create("servers", payload{"team_id": 0, "name": "test", "ip": "192.0.2.122", "private_key_id": 0, "cloud_provider_token_id": token.ID(), "hetzner_server_id": 8})
	for _, state := range []string{"initializing", "off", "unavailable"} {
		a.HTTP = apptest.HTTP(func(*http.Request) (int, string) {
			if state == "unavailable" {
				return 403, `{}`
			}
			return 200, `{"server":{"status":"` + state + `"}}`
		})
		fake := &apptest.Remote{}
		a.Remote = fake
		err := Validate(t.Context(), a, h, false, 0)
		if state == "unavailable" {
			if len(fake.Calls()) == 0 {
				t.Error("stale status prevented SSH", err)
			}
		} else if err == nil || !strings.Contains(err.Error(), state) || len(fake.Calls()) > 0 {
			t.Error(state, err)
		}
	}
}

func TestCloudValidationReadiness(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	d := a.DB
	token := d.Create("cloud_provider_tokens", payload{"team_id": 0, "name": "Cloud", "provider": "hetzner", "token": "example"})
	h := d.Create("servers", payload{"team_id": 0, "name": "Cloud", "ip": "192.0.2.30", "private_key_id": 0, "cloud_provider_token_id": token.ID(), "hetzner_server_id": 8})
	state := "starting"
	calls := 0
	a.HTTP = apptest.HTTP(func(*http.Request) (int, string) { calls++; return 200, `{"server":{"status":"` + state + `"}}` })
	ssh := &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Code: 255} }}
	a.Remote = ssh
	run := func(attempt int, kind string) {
		t.Helper()
		d.Exec("DELETE FROM jobs")
		if err := a.Jobs.Kind("validate_new_cloud_server").Run(app.Job{Context: t.Context(), Args: payload{"server": h.ID(), "tries": attempt}}); err != nil {
			t.Fatal(err)
		}
		if jobs := d.Rows("SELECT kind FROM jobs"); kind == "" && len(jobs) != 0 || kind != "" && (len(jobs) != 1 || jobs[0][0] != kind) {
			t.Fatal(attempt, jobs)
		}
	}
	d.Update(h, payload{"is_validating": true})
	run(1, "")
	if calls != 0 {
		t.Fatal("checked while already validating")
	}
	d.Update(h, payload{"is_validating": false})
	run(3, "validate_new_cloud_server")
	if len(ssh.Calls()) != 0 {
		t.Fatal("SSH before server starts")
	}
	state = "running"
	run(4, "validate_new_cloud_server")
	run(40, "")
	if !strings.Contains(d.Find("servers", h.ID()).Str("validation_logs"), "Validate it manually.") {
		t.Fatal("missing final guidance")
	}
	ssh.Reply = func(string) remote.Result { return remote.Result{Stdout: "up"} }
	run(5, "validate_and_install_server")
}
