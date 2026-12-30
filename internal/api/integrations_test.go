package api

import (
	"encoding/json"
	"jangada/internal/apptest"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIntegrationLifecycle(t *testing.T) {
	a := apptest.New(t)
	s := New(a)
	a.UpdateSettings(map[string]any{"is_api_enabled": true})
	token, _ := CreateToken(a.DB, 0, 0, "root", []string{"root"}, nil)
	calls := 0
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		calls++
		if r.URL.Path != "/v1/auth/token/lookup-self" {
			t.Fatal(r.URL.Path)
		}
		return 200, "{}"
	})
	request := func(method, path, body string, status int) string {
		req := httptest.NewRequest(method, "/api/v1/security/integration-tokens"+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		out := w.Body.String()
		if w.Code != status || strings.Contains(out, "test-credential") {
			t.Fatalf("%s %d %s", method, w.Code, out)
		}
		return out
	}
	var created struct{ UUID string }
	json.Unmarshal([]byte(request("POST", "", `{"provider":"vault","token":"test-credential","name":"vault","metadata":{"base_url":"https://example.com"}}`, 201)), &created)
	path := "/" + created.UUID
	request("GET", path, "", 200)
	request("GET", "", "", 200)
	request("PATCH", path, `{"name":"renamed"}`, 200)
	request("PATCH", path, `{"metadata":{"base_url":"https://other.example.com"}}`, 422)
	if calls != 1 {
		t.Fatal("unexpected credential validation", calls)
	}
	request("POST", path+"/sync-zones", "", 422)
	request("DELETE", path, "", 200)
	request("GET", path, "", 404)
}
