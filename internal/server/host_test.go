package server_test

import (
	"context"
	"encoding/json"
	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/server"
	"io"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// Run only inside the disposable baseline host. Its SSH private key is supplied on stdin.
func TestDisposableHost(t *testing.T) {
	if os.Getenv("LIGHTER_TEST_DIND") != "1" {
		t.Skip("requires an isolated Docker host")
	}
	key, e := io.ReadAll(os.Stdin)
	if e != nil {
		t.Fatal(e)
	}
	a := apptest.New(t)
	handler := api.New(a)
	a.UpdateSettings(map[string]any{"is_api_enabled": true})
	token, _ := api.CreateToken(a.DB, 0, 0, "host", []string{"root"}, nil)
	k := a.DB.Create("private_keys", map[string]any{"team_id": 0, "name": "host", "private_key": string(key)})
	req := httptest.NewRequest("POST", "/api/v1/servers", strings.NewReader(`{"ip":"127.0.0.1","name":"disposable","private_key_uuid":"`+k.UUID()+`"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	var result struct{ UUID string }
	json.Unmarshal(w.Body.Bytes(), &result)
	s := a.DB.ByUUID("servers", result.UUID)
	ctx := context.Background()
	if e := server.Validate(ctx, a, s, false, 0); e != nil {
		t.Fatal(e)
	}
	if !app.Functional(a.DB, s) {
		t.Fatal("host unusable")
	}
	if e := server.StartProxy(ctx, a, s, false); e != nil {
		t.Fatal(e)
	}
	if got, e := remote.Run(ctx, a.Remote, s, "docker inspect --format '{{.State.Health.Status}}' coolify-proxy"); e != nil || got != "healthy" {
		t.Fatal(e, got)
	}

	var status string
	for i := 0; i < 12; i++ {
		status = remote.Try(ctx, a.Remote, s, `curl --max-time 3 -sS -o /dev/null -w "%{http_code}" -H "Host: unassigned.example.test" http://127.0.0.1/`)
		if status == "503" {
			return
		}
		time.Sleep(time.Second)
	}
	t.Fatalf("unexpected catch-all response %q", status)
}
