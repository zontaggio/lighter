package server

import (
	"net/http"
	"os"
	"testing"
	"time"

	"jangada/internal/apptest"
)

func TestCredentialJobs(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	d := a.DB
	token := d.Create("cloud_provider_tokens", map[string]any{"team_id": 0, "name": "test", "provider": "hetzner", "token": "fixture-token"})
	server := d.Find("servers", 0)
	d.Update(server, map[string]any{"cloud_provider_token_id": token.ID(), "hetzner_server_id": "2"})
	for _, status := range []string{"running", "deleted"} {
		a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
			if req.URL.Path != "/v1/servers/2" {
				t.Error(req.URL.Path)
			}
			if status == "deleted" {
				return 404, "{}"
			}
			return 200, `{"server":{"status":"running"}}`
		})
		a.Jobs.Push("server_cloud_provider_status_check", map[string]any{"server": server.ID()})
		a.Jobs.Drain()
		if d.Find("servers", server.ID()).Str("hetzner_server_status") != status {
			t.Error(status)
		}
	}
	old := time.Now().Add(-25 * time.Hour)
	live := a.KeyPath(d.Find("private_keys", 0).UUID())
	if err := os.Chtimes(live, old, old); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"stale", "fresh"} {
		file := a.KeyPath(id)
		if err := os.WriteFile(file, []byte("unused"), 0600); err != nil {
			t.Fatal(err)
		}
		if id == "stale" {
			if err := os.Chtimes(file, old, old); err != nil {
				t.Fatal(err)
			}
		}
	}
	a.Jobs.Push("cleanup_unused_ssh_keys", nil)
	a.Jobs.Drain()
	if _, err := os.Stat(a.KeyPath("stale")); !os.IsNotExist(err) {
		t.Error("stale file kept")
	}
	for _, file := range []string{live, a.KeyPath("fresh")} {
		if _, err := os.Stat(file); err != nil {
			t.Error(err)
		}
	}
}
