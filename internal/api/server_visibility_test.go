package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/server"
)

func TestServerVisibility(t *testing.T) {
	a := apptest.New(t)
	db := a.DB
	s := New(a)
	a.UpdateSettings(map[string]any{"is_api_enabled": true})
	h := db.Find("servers", 0)
	server.SetProxy(db, h, map[string]any{"last_saved_proxy_configuration": "test-private-config"})
	db.Update(h, map[string]any{"server_metadata": map[string]any{"migration": map[string]any{"status": "failed", "error": "test-private-transfer", "log": []string{"test-private-log"}}}})
	db.Update(app.SettingsOf(db, h), map[string]any{"patch_check_error": "test-private-patch", "patch_check_result": map[string]any{"updates": []string{"test-private-package"}}})
	for _, privileged := range []bool{false, true} {
		ability := "read"
		if privileged {
			ability = "root"
		}
		token, _ := CreateToken(db, 0, 0, ability, []string{ability}, nil)
		req := httptest.NewRequest("GET", "/api/v1/servers/"+h.UUID(), nil)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "failed") {
			t.Fatal(w.Code)
		}
		for _, value := range []string{"config", "transfer", "log", "patch", "package"} {
			if strings.Contains(w.Body.String(), "test-private-"+value) != privileged {
				t.Error(ability, value)
			}
		}
		ctx := Ctx{App: a, DB: db, ServerSensitive: privileged, Sensitive: privileged}
		raw, err := json.Marshal(ctx.nestedServer(db.Find("servers", 0), true).ToMap())
		if err != nil || strings.Contains(string(raw), "test-private-config") != privileged {
			t.Error("nested proxy", ability, err)
		}
	}
}
