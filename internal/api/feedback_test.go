package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/zontaggio/lighter/internal/apptest"
)

func TestFeedback(t *testing.T) {
	s := New(apptest.New(t))
	var calls atomic.Int32
	discord := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var body map[string]any
		if json.NewDecoder(r.Body).Decode(&body) != nil || body["content"] != "@everyone please help" {
			t.Error(body)
		}
		mentions, _ := json.Marshal(body["allowed_mentions"])
		if string(mentions) != `{"parse":[]}` {
			t.Error(string(mentions))
		}
		if r.URL.Path == "/fail" {
			w.WriteHeader(500)
		}
	}))
	defer discord.Close()
	post := func(ip int, body string, status int) {
		req := httptest.NewRequest("POST", "/api/feedback", strings.NewReader(body))
		req.RemoteAddr = fmt.Sprintf("192.0.2.%d:2000", ip)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		if w.Code != status || status == 422 && !strings.Contains(w.Body.String(), "content") || status == 200 && !strings.Contains(w.Body.String(), "Feedback sent.") {
			t.Errorf("want %d, got %d %s", status, w.Code, w.Body.String())
		}
	}
	t.Setenv("FEEDBACK_DISCORD_WEBHOOK", discord.URL)
	for i, body := range []string{`{}`, `{"content":[]}`, `{"content":"short"}`, `{"content":"` + strings.Repeat("x", 2001) + `"}`} {
		post(i+1, body, 422)
	}
	const body = `{"content":"@everyone please help"}`
	post(5, body, 200)
	t.Setenv("FEEDBACK_DISCORD_WEBHOOK", discord.URL+"/fail")
	post(6, body, 502)
	t.Setenv("FEEDBACK_DISCORD_WEBHOOK", "")
	for _, status := range []int{200, 200, 200, 429} {
		post(7, body, status)
	}
	if calls.Load() != 2 {
		t.Fatal(calls.Load())
	}
}
