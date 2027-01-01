package server

import (
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/sshkey"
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
	var keys []int64
	for _, name := range []string{"old", "next", "unused", "git", "deleted"} {
		key, _, err := sshkey.Generate(0)
		if err != nil {
			t.Fatal(err)
		}
		k := d.Create("private_keys", payload{"name": name, "team_id": 0, "private_key": key})
		keys = append(keys, k.ID())
		if err := os.Chtimes(a.KeyPath(k.UUID()), old, old); err != nil {
			t.Fatal(err)
		}
	}
	d.Create("github_apps", payload{"name": "test", "team_id": 0, "api_url": "https://api.github.com", "html_url": "https://github.com", "private_key_id": keys[3]})
	h := d.Create("servers", payload{"name": "deleted", "ip": "192.0.2.3", "team_id": 0, "private_key_id": keys[4]})
	d.Delete(h)
	a.Jobs.PushAt(time.Now().Add(time.Hour), "", "rotate_private_key", payload{"old_private_key_id": keys[0], "new_private_key_id": keys[1]})
	a.KeyFiles.Lock()
	a.Jobs.Push("cleanup_unused_ssh_keys", nil)
	a.Jobs.Drain()
	a.KeyFiles.Unlock()
	if _, err := os.Stat(a.KeyPath("stale")); err != nil {
		t.Fatal("removed key during write", err)
	}
	a.Jobs.Push("cleanup_unused_ssh_keys", nil)
	a.Jobs.Drain()
	for i, id := range keys {
		k := d.Find("private_keys", id)
		if k == nil || k.Blank("private_key") {
			t.Fatal("deleted database key")
		}
		if _, err := os.Stat(a.KeyPath(k.UUID())); os.IsNotExist(err) != (i == 2 || i == 4) {
			t.Error(k.Str("name"), err)
		}
	}
	if _, err := os.Stat(a.KeyPath("stale")); !os.IsNotExist(err) {
		t.Error("stale file kept")
	}
	for _, file := range []string{live, a.KeyPath("fresh")} {
		if _, err := os.Stat(file); err != nil {
			t.Error(err)
		}
	}
}
