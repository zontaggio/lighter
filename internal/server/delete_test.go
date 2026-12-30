package server

import (
	"jangada/internal/app"
	"jangada/internal/apptest"
	"net/http"
	"testing"
)

func TestDeleteCloudServer(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	called := 0
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		called++
		if r.Method != "DELETE" || r.URL.Path != "/v1/servers/123" {
			t.Error("wrong request")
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
	if e := deleteHost(a, j); e != nil || called != 1 || a.DB.Value("SELECT 1 FROM servers WHERE id=?", h.ID()) != nil {
		t.Fatal("deleted server", e)
	}
}
