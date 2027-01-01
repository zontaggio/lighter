package api

import (
	"encoding/json"
	"github.com/zontaggio/lighter/internal/apptest"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestIntegrationLifecycle(t *testing.T) {
	a := apptest.New(t)
	s := New(a)
	a.UpdateSettings(map[string]any{"is_api_enabled": true})
	token, _ := CreateToken(a.DB, 0, 0, "root", []string{"root"}, nil)
	calls := 0
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		calls++
		if calls == 2 {
			if deadline, ok := r.Context().Deadline(); !ok || time.Until(deadline) < 119*time.Second {
				t.Error("provider timeout clipped")
			}
		}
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
	a.HTTP.Timeout = 30 * time.Second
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
	request("PATCH", path, `{"metadata":{"namespace":"other"}}`, 422)
	for _, timeout := range []string{"0", "301"} {
		request("PATCH", path, `{"metadata":{"timeout":`+timeout+`}}`, 422)
	}
	request("PATCH", path, `{"token":"","metadata":{"timeout":120}}`, 200)
	if calls != 2 || a.DB.ByUUID("integration_tokens", created.UUID).Str("token") != "test-credential" {
		t.Fatal("timeout did not preserve credential")
	}
	request("PATCH", path, `{"token":"new-test-credential","metadata":{"namespace":"prod","base_url":"https://other.example.com"}}`, 200)
	if calls != 3 {
		t.Fatal("replacement was not validated")
	}
	request("POST", path+"/sync-zones", "", 422)
	request("DELETE", path, "", 200)
	request("GET", path, "", 404)
	if !a.DB.Exists("audit_events", "event='api.integration_token.deleted'") || a.DB.Exists("audit_events", "metadata LIKE '%test-credential%'") {
		t.Error("unsafe deletion audit")
	}
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) { calls++; return 200, `{"accessToken":"fixture"}` })
	json.Unmarshal([]byte(request("POST", "", `{"name":"inf","provider":"infisical","token":"test-credential","metadata":{"client_id":"test","base_url":"https://example.com"}}`, 201)), &created)
	for _, patch := range []string{`{"metadata":{"base_url":"https://other.example.com"}}`, `{"metadata":{"client_id":"other"}}`} {
		request("PATCH", "/"+created.UUID, patch, 422)
	}
	if calls != 4 {
		t.Fatal("stored credential sent after identity change")
	}

	for _, body := range []string{
		`{"name":"bad","provider":"infisical","token":"test-credential","metadata":{"base_url":"https://example.org"}}`,
		`{"name":"bad","provider":"vault","token":"test-credential","metadata":{"base_url":"ftp://example.org"}}`,
		`{"name":"bad","provider":"doppler","token":"dp.pt.test-credential"}`,
		`{"name":"bad","provider":"doppler","token":"dp.st.test-credential","capabilities":["dns"]}`,
	} {
		request("POST", "", body, 422)
	}
	if calls != 4 {
		t.Fatal("invalid input sent to provider")
	}
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		if r.URL.Host != "api.doppler.com" || r.URL.Path != "/v3/me" || r.Method != "GET" {
			t.Fatal(r.URL)
		}
		if r.Header.Get("Authorization") == "Bearer dp.st.rejected" {
			return 401, "{}"
		}
		calls++
		return 200, "{}"
	})
	request("POST", "", `{"name":"rejected","provider":"doppler","token":"dp.st.rejected"}`, 400)
	for _, kind := range []string{"sa", "st"} {
		request("POST", "", `{"name":"`+kind+`","provider":"doppler","token":"dp.`+kind+`.test-credential"}`, 201)
	}
	if calls != 6 || a.DB.Count("integration_tokens", "provider='doppler' AND capabilities LIKE '%secrets%'") != 2 {
		t.Fatal("Doppler validation", calls)
	}
}
