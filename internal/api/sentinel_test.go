package api

import (
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/server"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSentinelPush(t *testing.T) {
	a := apptest.New(t)
	server.Register(a)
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
	a.DB.Update(st, map[string]any{"is_reachable": false})
	push(token, `{"containers":[]}`, 401, 0)
	key := "sentinel-problem:" + s.UUID()
	if !strings.Contains(server.SentinelProblem(a, s), "marked unreachable") {
		t.Error("missing failure")
	}
	a.DB.Update(st, map[string]any{"is_reachable": true})
	push(token, `{"containers":[]}`, 200, 1)
	push(token, `{"containers":[],"cpu":2}`, 200, 1)
	push(token, `{"containers":"invalid"}`, 422, 1)
	push(token, `{"containers":[],"snapshot":{"complete":false}}`, 200, 2)
	push(token, `{"containers":[{"name":"example","state":"running"}]}`, 200, 3)
	push(token, `{"containers":[{"name":"coolify-proxy","state":"running","labels":{"coolify.managed":"true"}}]}`, 200, 4)
	push(token, `{"containers":[{"name":"app","state":"running"},{"name":"other"}]}`, 200, 5)
	push(token, `{"containers":[{"name":"other"},{"name":"app","state":"running"}],"filesystem_usage_root":{"used_percentage":41}}`, 200, 5)
	push(token, `{"containers":[{"name":"other"},{"name":"app","state":"running","restart_count":1}]}`, 200, 6)
	push(token, `{"containers":[{"name":"other"},{"name":"app","state":"running","restart_count":1,"health_status":"healthy"}]}`, 200, 7)
	push(token, `{"containers":[{"name":"coolify-proxy","state":"running","labels":{"coolify.managed":"true"}}]}`, 200, 8)
	a.Jobs.Drain()
	if a.DB.Find("servers", 0).Map("proxy")["status"] != "running" {
		t.Fatal("proxy status not updated")
	}
	if _, ok := a.ServerProgress.Load(key); ok {
		t.Error("stale failure")
	}
	a.DB.Update(st, map[string]any{"sentinel_token": "rotated"})
	push(token, `{"containers":[]}`, 401, 0)
	if !strings.Contains(server.SentinelProblem(a, s), "token does not match") {
		t.Error("missing token failure")
	}
}
