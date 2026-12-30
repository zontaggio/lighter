package api

import (
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"jangada/internal/apptest"
	"jangada/internal/session"
	"jangada/internal/store"
)

// Exercise the real router and middleware. Stop at handler entry so this
// also covers destructive methods without running a single mutation.
func TestRouteAbilities(t *testing.T) {
	a := apptest.New(t)
	s := New(a)
	a.UpdateSettings(card{"is_api_enabled": true, "is_mcp_server_enabled": true})
	a.Answered = nil // Middleware checks do not count as parity for the handlers.
	a.RateLimit, a.FailedLimit = 0, 0
	tokens := map[string]string{}
	for _, level := range strings.Fields("read read:sensitive deploy write write:sensitive delete root") {
		tokens[level], _ = CreateToken(a.DB, 0, 0, level, []string{level}, nil)
	}
	w := httptest.NewRecorder()
	s.Sessions.Start(w, httptest.NewRequest("GET", "/", nil), session.Session{User: 0, Team: 0})
	cookie := w.Result().Cookies()[0]
	check := func(method, path, level string, want int) {
		t.Helper()
		req := httptest.NewRequest(method, path, nil)
		switch level {
		case "guest":
		case "cookie":
			req.AddCookie(cookie)
		case "anonymous page":
			req.Header.Set("X-Requested-With", "Jangada")
		default:
			req.Header.Set("Authorization", "Bearer "+tokens[level])
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		if w.Code != want {
			t.Errorf("%s %s as %s: got %d, want %d", method, path, level, w.Code, want)
		}
	}
	check("POST", "/mcp", "guest", 401)
	for _, group := range s.routes.groups {
		for _, rt := range group {
			parts := slices.Clone(rt.parts)
			for i, p := range parts {
				if strings.HasPrefix(p, "{") {
					parts[i] = "fixture"
				}
			}
			path := "/" + strings.Join(parts, "/")
			switch path {
			case "/feedback", "/sentinel/push":
				continue // public feedback and agent authentication
			}
			if rt.ui {
				continue
			}
			if rt.noAuth || len(rt.ability) == 0 {
				t.Errorf("missing ability on %s", path)
				continue
			}
			rt.run = func(*Ctx) (int, any) { return 200, card{} }
			url := "/api/v1" + path
			for _, level := range []string{"guest", "cookie", "anonymous page"} {
				check(rt.method, url, level, 401)
			}
			for level := range tokens {
				want := 403
				if level == "root" || slices.Contains(rt.ability, level) {
					want = 200
				}
				check(rt.method, url, level, want)
			}
		}
	}
}

func TestScopedResourceReads(t *testing.T) {
	f := commonFixture(t, "applications")
	d := f.DB
	e := d.Find("environments", f.row.Int("environment_id"))
	p := d.Find("projects", e.Int("project_id"))
	d.Update(f.row, card{"git_https_password": "private-column-fixture", "manual_webhook_secret_github": "private-column-fixture"})
	for scope, id := range map[string]string{"resource": f.row.UUID(), "environment": e.UUID(), "project": p.UUID()} {
		for _, allowed := range []bool{true, false} {
			uuid, want := id, 200
			if !allowed {
				uuid, want = "other", 404
			}
			f.token, _ = CreateToken(d, 0, 0, scope+uuid, []string{"read"}, card{"scopes": []any{card{"scope": scope, "uuid": uuid}}})
			data := f.call("GET", "", "", want)
			if strings.Contains(string(store.AppendJSON(nil, data)), "private-column-fixture") {
				t.Fatal(scope)
			}
		}
	}
}

func TestCanvasPermissions(t *testing.T) {
	f := commonFixture(t, "applications")
	e := f.DB.Find("environments", f.row.Int("environment_id"))
	p := f.DB.Find("projects", e.Int("project_id"))
	w := httptest.NewRecorder()
	f.Sessions.Start(w, httptest.NewRequest("GET", "/", nil), session.Session{User: 0, Team: 0})
	cookie := w.Result().Cookies()[0]
	for kind, group := range canvasRoutes.groups {
		for _, rt := range group {
			id := p.UUID()
			if kind == "servers" {
				id = f.DB.Find("servers", 0).UUID()
			}
			path := "/canvas/api/" + strings.NewReplacer("{uuid}", id, "{environment}", e.UUID(), "{link}", "1", "{scope}", "project").Replace(strings.Join(rt.parts, "/"))
			req := httptest.NewRequest(rt.method, path, nil)
			req.Header.Set("X-Requested-With", "Jangada")
			rec := httptest.NewRecorder()
			f.ServeCanvas(rec, req)
			if rec.Code != 401 {
				t.Errorf("guest %s %s = %d", rt.method, path, rec.Code)
			}
			if rt.method != "GET" {
				req.Header.Del("X-Requested-With")
				req.AddCookie(cookie)
				rec = httptest.NewRecorder()
				f.ServeCanvas(rec, req)
				if rec.Code != 403 {
					t.Errorf("missing header %s %s = %d", rt.method, path, rec.Code)
				}
			}
		}
	}
}
