package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRecoveryLimits(t *testing.T) {
	x := start(t)
	b := x.browser()
	b.sees("/login", "Forgot password?", "aria-disabled=\"true\"", mailOff)
	for _, provider := range []string{"resend", "smtp"} {
		x.app.UpdateSettings(body{"resend_enabled": provider == "resend", "smtp_enabled": provider == "smtp"})
		b.sees("/login", `href="/forgot-password"`)
	}
	for _, domain := range []string{"gmail.com", "example.com"} {
		for i, local := range []string{"a.b", "ab+test", "ab", "a.b+mail"} {
			req := httptest.NewRequest("POST", "/api/ui/forgot-password", strings.NewReader(`{"email":"`+local+"@"+domain+`"}`))
			req.Header.Set("X-Requested-With", "Lighter")
			req.Header.Set("Content-Type", "application/json")
			req.RemoteAddr = fmt.Sprintf("192.0.2.%d:2000", i+1)
			w := httptest.NewRecorder()
			x.web.api.ServeHTTP(w, req)
			want := 200
			if domain == "gmail.com" && i == 3 {
				want = 429
			}
			if w.Code != want {
				t.Fatal(domain, i, w.Code, w.Body)
			}
		}
	}
}

func TestRetiredAccountRoutes(t *testing.T) {
	x := start(t)
	b := x.root()
	d := x.app.DB
	d.Exec("UPDATE users SET email_verified_at=NULL WHERE id=0")
	b.sees("/profile", "root@example.com")
	if status, _ := b.open("/email/verify"); status != 404 {
		t.Fatal(status)
	}
	for _, sso := range []bool{false, true} {
		if sso {
			d.Create("oauth_identities", body{"user_id": 0, "provider": "github", "provider_user_id": "123", "issuer": "github", "email": "root@example.com"})
		}
		req, _ := http.NewRequest("PUT", b.url+"/user/profile-information", strings.NewReader(`{"email":"other@example.com","name":"Changed"}`))
		req.Header.Set("Content-Type", "application/json")
		res, err := b.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 404 && res.StatusCode != 405 || d.Find("users", 0).Str("email") != "root@example.com" {
			t.Fatal(res.StatusCode)
		}
	}
}
