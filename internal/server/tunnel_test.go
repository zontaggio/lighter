package server

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/dns"
	"github.com/zontaggio/lighter/internal/remote"
)

func TestTunnel(t *testing.T) {
	for _, mode := range []string{"new", "existing", "conflict", "denied", "no-token", "replace", "failed", "reuse-failed"} {
		t.Run(mode, func(t *testing.T) {
			a := apptest.New(t)
			db := a.DB
			h := db.Create("servers", payload{"name": "remote", "team_id": 0, "ip": "192.0.2.123", "user": "deploy", "port": 2200, "private_key_id": 0})
			st := app.SettingsOf(db, h)
			db.Update(st, payload{"is_reachable": true, "is_usable": true})
			token := db.Create("integration_tokens", payload{"team_id": 0, "name": "test", "provider": "cloudflare", "token": "test", "capabilities": []string{"dns", "tunnel"}})
			db.Create("dns_provider_zones", payload{"integration_token_id": token.ID(), "name": "example.test", "provider_zone_id": "zone", "account_id": "account"})
			created, deleted, patched, proxied := false, false, false, false
			a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
				if r.Header.Get("Authorization") != "Bearer test" || r.Host != "api.cloudflare.com" {
					t.Error("unexpected API request")
				}
				data, _ := io.ReadAll(r.Body)
				path := r.URL.Path
				switch {
				case strings.HasSuffix(path, "/cfd_tunnel") && r.Method == "GET":
					if mode == "denied" {
						return 403, "{}"
					}
					if mode == "existing" || mode == "reuse-failed" {
						return 200, fmt.Sprintf(`{"result":[{"id":"abc","name":"coolify-%s"}]}`, h.UUID())
					}
					return 200, `{"result":[]}`
				case strings.HasSuffix(path, "/cfd_tunnel") && r.Method == "POST":
					created = true
					if mode == "no-token" {
						return 200, `{"result":{"id":"abc"}}`
					}
					return 200, `{"result":{"id":"abc","token":"sample"}}`
				case strings.HasSuffix(path, "/abc/token"):
					return 200, `{"result":"sample"}`
				case strings.HasSuffix(path, "/abc/configurations"):
					if !strings.Contains(string(data), "ssh://localhost:2200") {
						t.Error("incorrect SSH port")
					}
					return 200, "{}"
				case strings.HasSuffix(path, "/abc") && r.Method == "DELETE":
					deleted = true
					return 200, "{}"
				case strings.Contains(path, "/dns_records"):
					if mode == "failed" || mode == "reuse-failed" {
						return 500, "{}"
					}
					if r.Method == "GET" {
						if mode == "existing" {
							return 200, `{"result":[{"id":"rec","type":"CNAME","name":"ssh.example.test","content":"abc.cfargotunnel.com"}]}`
						}
						if mode == "conflict" || mode == "replace" {
							return 200, `{"result":[{"id":"rec","type":"A","name":"ssh.example.test","content":"192.0.2.3"}]}`
						}
						return 200, `{"result":[]}`
					}
					patched = r.Method == "PATCH"
					proxied = strings.Contains(string(data), `"proxied":true`) && strings.Contains(string(data), "abc.cfargotunnel.com")
					return 200, `{"result":{"id":"rec"}}`
				}
				t.Error(path)
				return 500, "{}"
			})
			fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
				if strings.Contains(cmd, "docker inspect") {
					return remote.Result{Stdout: "healthy"}
				}
				return remote.Result{}
			}}
			a.Remote = fake
			req := dns.Request{Host: "ssh.example.test", Token: token.UUID()}
			if mode == "replace" {
				req.RecordID = "rec"
				req.Current = "192.0.2.3"
			}
			err := InstallTunnel(t.Context(), a, h, req, "")
			success := mode == "new" || mode == "existing" || mode == "replace"
			if (err == nil) != success || deleted != (mode == "conflict" || mode == "failed" || mode == "no-token") || created != (mode != "existing" && mode != "reuse-failed" && mode != "denied") || patched != (mode == "replace") || proxied != (mode == "replace" || mode == "new") {
				t.Fatal(mode, err, created, deleted, patched, proxied)
			}
			if app.SettingsOf(db, h).Bool("is_cloudflare_tunnel") != success || (db.Find("servers", h.ID()).Str("ip") == req.Host) != success {
				t.Error("connection settings")
			}
			if !success && len(fake.Calls()) != 0 {
				t.Error("installed after failure")
			}
		})
	}
}

func TestUpdateTunnel(t *testing.T) {
	a := apptest.New(t)
	h := a.DB.Create("servers", payload{"name": "remote", "team_id": 0, "ip": "192.0.2.122", "user": "deploy", "port": 22, "private_key_id": 0})
	for _, dir := range []string{"", connectorDir, "/tmp/cloudflared"} {
		f := &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Stdout: dir} }}
		a.Remote = f
		err := UpdateTunnel(t.Context(), a, h)
		calls := strings.Join(f.Calls(), " ")
		if (err == nil) != (dir != "") || strings.Contains(calls, "--force-recreate") != (dir != "") || dir != "" && (!strings.Contains(calls, "nohup setsid") || !strings.Contains(calls, dir+"/docker-compose.yml pull")) {
			t.Error(dir, err, calls)
		}
	}
}

func TestTunnelHealth(t *testing.T) {
	a := apptest.New(t)
	db := a.DB
	h := db.Create("servers", payload{"name": "test", "team_id": 0, "private_key_id": 0, "ip": "192.0.2.98", "user": "deploy", "port": 22})
	db.Update(app.SettingsOf(db, h), payload{"is_reachable": true, "is_usable": true})
	attempts := 0
	a.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "docker inspect") {
			if !strings.Contains(cmd, "sudo docker inspect") {
				t.Fatal("health check ran without sudo")
			}
			attempts++
			if attempts == 5 {
				return remote.Result{Stdout: "healthy"}
			}
		}
		return remote.Result{}
	}}
	req := dns.Request{Host: "test.example.test"}
	stale := db.Find("servers", h.ID()).Set("team_id", 99)
	if InstallTunnel(t.Context(), a, stale, req, "sample") == nil || len(a.Remote.(*apptest.Remote).Calls()) != 0 {
		t.Fatal("contacted a server outside the event team")
	}
	if InstallTunnel(t.Context(), a, h, req, "sample") == nil || attempts != 3 || app.SettingsOf(db, h).Bool("is_cloudflare_tunnel") {
		t.Error("unhealthy tunnel activated")
	}
	if err := InstallTunnel(t.Context(), a, h, req, "sample"); err != nil || attempts != 5 {
		t.Fatal("health retry", err)
	}
	h = db.Find("servers", h.ID())
	if warning, err := DisableTunnel(t.Context(), a, h); err != nil || warning != "" || h.Str("ip") != "192.0.2.98" || app.SettingsOf(db, h).Bool("is_cloudflare_tunnel") {
		t.Error(err, warning, h.Str("ip"))
	}
}
