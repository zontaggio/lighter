package api

import (
	"jangada/internal/app"
	"jangada/internal/apptest"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSentinelPush(t *testing.T) {
	a := apptest.New(t)
	handler := New(a)
	s := a.DB.Find("servers", 0)
	st := app.SettingsOf(a.DB, s)
	push := func(token, body string, status, jobs int) {
		t.Helper()
		req := httptest.NewRequest("POST", "/api/v1/sentinel/push", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != status || len(a.DB.Rows("SELECT id FROM jobs WHERE kind='push_server_update'")) != jobs {
			t.Fatal(w.Code, w.Body.String(), jobs)
		}
	}
	token := st.Str("sentinel_token")
	push("", "{}", 401, 0)
	push("invalid", "{}", 401, 0)
	push(token, "{}", 422, 0)
	push(token, `{"containers":[]}`, 200, 1)
	push(token, `{"containers":[],"cpu":2}`, 200, 1)
	push(token, `{"containers":[],"snapshot":{"complete":false}}`, 200, 2)
	push(token, `{"containers":[{"name":"example","state":"running"}]}`, 200, 3)
	a.DB.Update(st, map[string]any{"sentinel_token": "rotated"})
	push(token, `{"containers":[]}`, 401, 3)
}
