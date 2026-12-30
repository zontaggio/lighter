package session

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"jangada/internal/apptest"
)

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
