package session

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/zontaggio/lighter/internal/apptest"
)

func TestConcurrentSessions(t *testing.T) {
	a := apptest.New(t)
	s := New(a)
	req := httptest.NewRequest("GET", "/", nil)
	w := httptest.NewRecorder()
	s.Start(w, req, Session{User: 0, Team: 0})
	req.AddCookie(w.Result().Cookies()[0])
	slow, change, other := s.Get(req), s.Get(req), s.Get(req)
	change.Team = 1
	s.Save(change)
	s.Save(slow)
	if s.Get(req).Team != 1 {
		t.Error("slow response undid a switch")
	}
	other.Team = 2
	s.Save(other)
	if s.Get(req).Team != 2 {
		t.Error("explicit switch ignored")
	}
	a.DB.Update(a.DB.Find("users", 0), map[string]any{"password": "changed"})
	s.Save(slow)
	if s.Get(req) != nil || s.User(slow) != nil {
		t.Fatal("session restored after password reset")
	}
}

func TestSessionRotation(t *testing.T) {
	s := New(apptest.New(t))
	for _, scheme := range []string{"http", "https"} {
		req := httptest.NewRequest("GET", scheme+"://example.org/", nil)
		start := func(user int64) *http.Cookie {
			w := httptest.NewRecorder()
			s.Start(w, req, Session{User: user})
			c := w.Result().Cookies()[0]
			if c.Secure != (scheme == "https") || c.SameSite != http.SameSiteLaxMode || !c.HttpOnly || c.Path != "/" || c.Domain != "" {
				t.Fatal("unexpected session cookie flags", scheme)
			}
			return c
		}
		before := start(-1)
		req.AddCookie(before)
		if s.Get(req) == nil {
			t.Fatal("missing login session")
		}
		after := start(0)
		if before.Value == after.Value || s.Get(req) != nil {
			t.Fatal("old session survived login")
		}
		req.Header.Del("Cookie")
		req.AddCookie(after)
		if x := s.Get(req); x == nil || x.User != 0 {
			t.Fatal("login failed")
		}
		s.End(httptest.NewRecorder(), req)
		if s.Get(req) != nil {
			t.Fatal("session survived logout")
		}
	}
}

func TestConcurrentTeamSwitch(t *testing.T) {
	a := apptest.New(t)
	s := New(a)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "https://example.org/", nil)
	s.Start(w, r, Session{User: 0, Team: 1, Data: map[string]string{"challenge": "pending"}})
	r.AddCookie(w.Result().Cookies()[0])
	old, second, third := s.Get(r), s.Get(r), s.Get(r)
	second.Team = 2
	delete(second.Data, "challenge")
	if old.Data["challenge"] == "" {
		t.Fatal("requests share session data")
	}
	s.Save(second)
	old.ConfirmedAt = 123
	s.Save(old)
	if x := s.Get(r); x.Team != 2 || len(x.Data) != 0 {
		t.Fatal("stale session restored")
	}
	third.Team = 3
	s.Save(third)
	for _, sessions := range []*Store{s, New(a)} {
		if x := sessions.Get(r); x.Team != 3 || len(x.Data) != 0 || x.ConfirmedAt != 123 {
			t.Fatal("lost concurrent changes")
		}
	}
}

func TestCookieSecurity(t *testing.T) {
	s := New(apptest.New(t))
	for _, tc := range []struct {
		setting, proto, name string
		secure               bool
	}{
		{"", "", "lighter_session_http", false}, {"", "https", "lighter_session", true}, {"false", "https", "lighter_session", false}, {"false", "", "lighter_session", false}, {"true", "", "lighter_session", true},
	} {
		t.Setenv("SESSION_SECURE_COOKIE", tc.setting)
		req := httptest.NewRequest("GET", "/", nil)
		req.Header.Set("X-Forwarded-Proto", tc.proto)
		w := httptest.NewRecorder()
		s.Start(w, req, Session{User: 0})
		c := w.Result().Cookies()[0]
		req.AddCookie(c)
		if c.Name != tc.name || c.Secure != tc.secure || s.Get(req) == nil {
			t.Errorf("%v: %s secure=%t", tc, c.Name, c.Secure)
		}
	}
}
