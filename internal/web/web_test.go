package web

import (
	"bufio"
	"crypto/sha1"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zontaggio/lighter/internal/account"
	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/store"
)

type site struct {
	*testing.T
	app *app.App
	web *Server
	url string
}

func start(t *testing.T) *site {
	a := apptest.New(t)
	a.HTTP = apptest.HTTP(func(*http.Request) (int, string) { return 200, "" })
	s := api.New(a)
	w := newServer(a, s, &pagePatterns{})
	x := &site{T: t, app: a, web: w}
	w.Mail = func(string, string, map[string]string) error { return nil }
	mux := http.NewServeMux()
	mux.Handle("/api/", s)
	mux.Handle("/", w)
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	x.url = server.URL
	return x
}

type browser struct {
	*site
	http *http.Client
}

func (x *site) browser() *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{x, &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// open returns the page, or where it redirects to.
var forms = regexp.MustCompile(`(?s)<form [^>]*data-action=.*?</form>`)

func (b *browser) open(path string) (int, string) {
	b.Helper()
	res, err := b.http.Get(b.url + path)
	if err != nil {
		b.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode == 302 {
		return 302, res.Header.Get("Location")
	}
	for _, form := range forms.FindAllString(string(raw), -1) {
		if strings.Contains(form, " disabled") && !strings.Contains(form, " data-auto") {
			continue // the user may only read
		}
		if !strings.Contains(form, `<button class="primary"`) && !strings.Contains(form, " data-auto") && !strings.Contains(form, " data-submits") {
			b.Errorf("GET %s has a form that nobody can send: %.300s", path, form)
		}
	}
	return res.StatusCode, string(raw)
}

func (b *browser) send(method, path string, in any) (int, map[string]any) {
	b.Helper()
	raw, _ := json.Marshal(in)
	r, _ := http.NewRequest(method, b.url+"/api"+path, strings.NewReader(string(raw)))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Requested-With", "Lighter")
	res, err := b.http.Do(r)
	if err != nil {
		b.Fatal(err)
	}
	defer res.Body.Close()
	out := map[string]any{}
	json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func (b *browser) must(method, path string, in any) map[string]any {
	b.Helper()
	status, out := b.send(method, path, in)
	if status >= 300 {
		b.Fatalf("%s %s = %d %v", method, path, status, out)
	}
	return out
}

func (b *browser) refused(want int, text, method, path string, in any) {
	b.Helper()
	status, out := b.send(method, path, in)
	raw, _ := json.Marshal(out)
	if status != want || !strings.Contains(string(raw), text) {
		b.Errorf("%s %s = %d %s, want %d with %q", method, path, status, raw, want, text)
	}
}

func (b *browser) sees(path string, texts ...string) {
	b.Helper()
	status, page := b.open(path)
	for _, text := range texts {
		if status != 200 || !strings.Contains(page, text) {
			b.Errorf("GET %s = %d without %q", path, status, text)
		}
	}
}

func (b *browser) redirects(path, want string) {
	b.Helper()
	if status, to := b.open(path); status != 302 || to != want {
		b.Errorf("GET %s = %d %.80q, want a redirect to %s", path, status, to, want)
	}
}

const rootPassword = "Str0ng!pass"

// root is a signed-in browser of the root user, after the onboarding.
func (x *site) root() *browser {
	x.app.DB.Exec("UPDATE teams SET show_boarding = 0")
	return x.login("root@example.com", rootPassword)
}

func (x *site) login(email, password string) *browser {
	x.Helper()
	b := x.browser()
	b.must("POST", "/ui/login", body{"email": email, "password": password})
	return b
}

func (x *site) user(email string) *store.Row {
	u := account.Create(x.app, x.app.DB, strings.Split(email, "@")[0], email, rootPassword)
	x.app.DB.Exec("UPDATE teams SET show_boarding = 0")
	return u
}

// Every page of the menu and every tab opens for the root user, and a guest gets none of them.
func TestPages(t *testing.T) {
	x := start(t)
	root, guest := x.root(), x.browser()
	paths := strings.Fields(`
		/
		/analytics
		/dashboard/canvas
		/help
		/notifications/discord
		/notifications/email
		/notifications/pushover
		/notifications/slack
		/notifications/telegram
		/notifications/webhook
		/onboarding
		/profile
		/profile/appearance
		/projects
		/projects/canvas
		/security/api-tokens
		/security/cloud-init-scripts
		/security/cloud-tokens
		/security/integration-tokens
		/security/private-key
		/settings
		/settings/advanced
		/settings/backup
		/settings/email
		/settings/image-scanning
		/settings/oauth
		/settings/oauth/oidc
		/settings/updates
		/shared-variables
		/shared-variables/environments
		/shared-variables/projects
		/shared-variables/servers
		/shared-variables/team
		/servers
		/servers/canvas
		/servers/new
		/servers/new/manual
		/destinations
		/fleet
		/shared-variables/team/canvas
		/sources
		/storages
		/tags
		/canvas/tags
		/team
		/team/admin
		/team/audit
		/team/image-scanning
		/team/members
		/user/confirm-password
		/vulnerabilities
	`)
	paths = append(paths, strings.Split(x.resources()["application"], "/application/")[0]+"/new")
	for _, p := range paths {
		root.sees(p, "<h1>")
		guest.redirects(p, "/login")
	}
	if status, _ := root.open("/no-such-page"); status != 404 {
		t.Errorf("unknown page = %d", status)
	}
	member := x.login(x.user("m@example.com").Str("email"), rootPassword)
	for _, p := range []string{"/settings", "/settings/advanced", "/settings/email"} {
		if status, _ := member.open(p); status != 403 {
			t.Errorf("GET %s as a user without the root team = %d", p, status)
		}
	}
	member.redirects("/team/admin", "/")
	member.refused(403, "", "PATCH", "/ui/settings/advanced", body{"is_api_enabled": true})
}

func TestForgedRequest(t *testing.T) {
	x := start(t)
	b := x.root()
	r, _ := http.NewRequest("POST", x.url+"/api/v1/projects", strings.NewReader(`{"name":"forged"}`))
	r.Header.Set("Content-Type", "application/json")
	res, _ := b.http.Do(r)
	if res.StatusCode != 401 {
		t.Errorf("a session without the header of the interface = %d, want 401", res.StatusCode)
	}
	token, _ := api.CreateToken(x.app.DB, 0, 0, "x", []string{"root"}, nil)
	r, _ = http.NewRequest("GET", x.url+"/api/ui/confirmed", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	if res, _ = http.DefaultClient.Do(r); res.StatusCode != 404 {
		t.Errorf("an API token on an action of the interface = %d, want 404", res.StatusCode)
	}
}

func TestLoginLimits(t *testing.T) {
	x := start(t)
	b := x.browser()
	for range 5 {
		b.refused(422, wrongLogin, "POST", "/ui/login", body{"email": "root@example.com", "password": "wrong"})
	}
	b.refused(429, "Too many login attempts", "POST", "/ui/login", body{"email": "root@example.com", "password": rootPassword})
	x.user("other@example.com")
	b.refused(422, wrongLogin, "POST", "/ui/login", body{"email": "other@example.com", "password": "wrong"})
	b.must("POST", "/ui/login", body{"email": "other@example.com", "password": rootPassword})
}

func TestRegistration(t *testing.T) {
	x := start(t)
	b := x.browser()
	account := body{"name": "Ana", "email": "ana@example.com", "password": "Aa1!aaaa", "password_confirmation": "Aa1!aaaa"}
	b.redirects("/register", "/login")
	b.refused(403, "Registration is disabled", "POST", "/ui/register", account)
	x.app.UpdateSettings(body{"is_registration_enabled": true})
	b.refused(422, "at least 8 characters", "POST", "/ui/register", body{"name": "Ana", "email": "ana@example.com", "password": "short", "password_confirmation": "short"})
	b.refused(422, "already been taken", "POST", "/ui/register", body{"name": "Ana", "email": "ROOT@example.com", "password": "Aa1!aaaa", "password_confirmation": "Aa1!aaaa"})
	b.must("POST", "/ui/register", account)
	if !x.app.DB.One("users", "email=?", account["email"]).Null("email_verified_at") {
		t.Fatal("password registration verified an email address")
	}
	b.redirects("/", "/onboarding")
	b.must("POST", "/ui/onboarding/skip", nil)
	b.sees("/team", "Ana Team")
	x.browser().refused(429, "Too many registration attempts", "POST", "/ui/register", body{"name": "Eva", "email": "eva@example.com", "password": "Aa1!aaaa", "password_confirmation": "Aa1!aaaa"})
	// While a sign-in provider is on, it can be the only way to register.
	x.app.UpdateSettings(body{"disable_registration_when_oauth_enabled": true})
	x.browser().sees("/register", "Create account")
	x.app.DB.Exec("UPDATE oauth_settings SET enabled = 1 WHERE provider = 'github'")
	x.browser().redirects("/register", "/login")
}

func TestFirstUser(t *testing.T) {
	x := start(t)
	x.app.DB.Exec("DELETE FROM team_user")
	x.app.DB.Exec("DELETE FROM users")
	x.app.UpdateSettings(body{"is_registration_enabled": true})
	b := x.browser()
	b.redirects("/", "/register")
	b.redirects("/login", "/register")
	t.Setenv("ROOT_USER_EMAIL", "")
	x.web.RootWindowEnds = time.Now().Add(-time.Second)
	in := body{"name": "Ana", "email": "ana@example.com", "password": "Aa1!aaaa", "password_confirmation": "Aa1!aaaa"}
	b.sees("/register", "Restart the program")
	b.refused(422, "setup window", "POST", "/ui/register", in)
	x.web.RootWindowEnds = time.Time{}
	b.refused(422, "setup window", "POST", "/ui/register", in)
	x.web.RootWindowEnds = time.Now().Add(time.Minute)
	t.Setenv("ROOT_USER_EMAIL", "installer@example.com")
	t.Setenv("ROOT_USER_PASSWORD", "weak")
	if _, page := b.open("/register"); !strings.Contains(page, "Root user not created") || !strings.Contains(page, "at least one symbol") || strings.Contains(page, "Create account") {
		t.Fatal("predefined account offered registration")
	}
	b.refused(422, "Root user not created", "POST", "/ui/register", in)
	t.Setenv("ROOT_USER_PASSWORD", "")
	b.sees("/register", "Create the root account", "Create account")
	if out := b.must("POST", "/ui/register", in); out["redirect"] != "/settings" {
		t.Errorf("the first user goes to %v", out["redirect"])
	}
	if x.app.DB.Find("users", 0) == nil || account.Role(x.app.DB, 0, 0) != "owner" || x.app.Settings().Bool("is_registration_enabled") {
		t.Error("the first user is not the root user, or the registration stays open")
	}
}

func TestPasswordReset(t *testing.T) {
	x := start(t)
	x.app.URL = "https://fallback.example/"
	for _, tc := range []struct{ v4, v6, want string }{
		{"", "", "https://fallback.example"}, {"", "2001:db8::1", "http://[2001:db8::1]:8000"}, {"192.0.2.1", "", "http://192.0.2.1:8000"},
	} {
		x.app.UpdateSettings(body{"fqdn": nil, "public_ipv4": tc.v4, "public_ipv6": tc.v6})
		if got := account.BaseURL(x.app); got != tc.want {
			t.Error(got)
		}
	}
	mail := make(chan map[string]string, 2)
	x.web.Mail = func(to, event string, data map[string]string) error {
		data["to"] = to
		mail <- data
		return nil
	}
	old := x.root()
	b := x.browser()
	b.sees("/login", mailOff, `aria-disabled="true"`)
	x.app.UpdateSettings(body{"resend_enabled": true})
	b.sees("/login", `href="/forgot-password"`)
	x.app.UpdateSettings(body{"resend_enabled": false})
	b.refused(400, "Transactional emails are not active", "POST", "/ui/forgot-password", body{"email": "root@example.com"})
	x.app.UpdateSettings(body{"smtp_enabled": true})
	b.sees("/login", `href="/forgot-password"`)
	x.app.UpdateSettings(body{"fqdn": "https://control.example.test"})
	for _, email := range []string{"nobody@example.com", "Root@example.com", "root@example.com"} {
		if got := b.must("POST", "/ui/forgot-password", body{"email": email}); len(got) != 0 {
			t.Fatal("distinct reset response")
		}
	}
	b.refused(429, "Too many", "POST", "/ui/forgot-password", body{"email": "another@example.com"})
	var message map[string]string
	select {
	case message = <-mail:
		if message["to"] != "root@example.com" {
			t.Fatal("unexpected recipient")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("reset mail was not delivered")
	}
	link, _ := url.Parse(message["url"])
	if link.Host != "control.example.test" || link.Query().Get("email") != "root@example.com" {
		t.Fatal("wrong reset destination")
	}
	b.sees(link.RequestURI(), "Reset password")
	token := strings.TrimPrefix(link.Path, "/reset-password/")
	in := body{"email": "root@example.com", "token": token, "password": "N3w!password", "password_confirmation": "N3w!password"}
	b.refused(422, "token is invalid", "POST", "/ui/reset-password", body{"email": "root@example.com", "token": "x", "password": "N3w!password", "password_confirmation": "N3w!password"})
	b.refused(422, "token is invalid", "POST", "/ui/reset-password", body{"email": "absent@example.com", "token": "x", "password": "N3w!password", "password_confirmation": "N3w!password"})
	u := x.app.DB.Find("users", 0)
	x.app.DB.Update(u, body{"force_password_reset": true, "created_by_invitation": true})
	b.must("POST", "/ui/reset-password", in)
	if x.app.DB.Find("users", 0).Bool("force_password_reset") {
		t.Fatal("still requires a password reset")
	}
	b.refused(422, "token is invalid", "POST", "/ui/reset-password", in)
	old.redirects("/profile", "/login") // the reset ends every session
	x.login("root@example.com", "N3w!password")
}

func TestInvitationOfNewUser(t *testing.T) {
	x := start(t)
	root := x.root()
	root.sees("/team/members", "Invite member")
	show := root.must("POST", "/ui/team/invitations", body{"email": "New@example.com", "role": "admin", "via": "link"})["show"].(map[string]any)
	root.sees("/team/members", "Invitation link", "data-copy")
	root.refused(400, "Pending invitation already exists", "POST", "/ui/team/invitations", body{"email": "new@example.com", "role": "member"})
	root.refused(400, "already a member", "POST", "/ui/team/invitations", body{"email": "root@example.com", "role": "member"})
	link, _ := url.Parse(show["value"].(string))
	b := x.browser()
	b.sees(link.RequestURI(), "Root Team", "Accept invitation")
	token := body{"token": link.Query().Get("token")}
	b.must("POST", "/ui/auth/link", token)
	if !x.app.DB.One("users", "email='new@example.com'").Null("email_verified_at") {
		t.Fatal("link verified an address without an email")
	}
	x.browser().redirects(link.RequestURI(), "/login?notice=invitation")
	b.redirects("/", "/force-password-reset")
	b.sees("/force-password-reset", "Save password")
	b.refused(403, "Set a new password", "POST", "/v1/projects", body{"name": "early"})
	b.refused(422, "", "POST", "/ui/force-password", body{"password": "short"})
	if x.app.DB.Exists("audit_events", "event='ui.user.password_changed'") || !x.app.DB.Exists("audit_events", "event='ui.team_invitation.accepted' AND team_id=0 AND actor_email='new@example.com' AND metadata NOT LIKE ?", "%"+link.Query().Get("token")+"%") {
		t.Fatal("failed reset or magic invitation audit")
	}
	b.must("POST", "/ui/force-password", body{"password": "N3w!password", "password_confirmation": "N3w!password"})
	b.sees("/team", "Root Team")
	if !x.app.DB.Exists("audit_events", "event='ui.user.password_changed' AND metadata LIKE '%forced_reset%' AND metadata NOT LIKE '%N3w!password%'") {
		t.Fatal("forced password change audit")
	}
	if out := x.browser().must("POST", "/ui/auth/link", token); out["redirect"] != "/login?notice=invitation" {
		t.Errorf("the link works twice: %v", out)
	}
	id := x.app.DB.One("users", "email = 'new@example.com'").Str("id")
	b.refused(403, "not authorized", "PATCH", "/ui/team/members/0", body{"role": "member"}) // an admin cannot change an owner
	b.refused(400, "Admins cannot invite owners", "POST", "/ui/team/invitations", body{"email": "x@example.com", "role": "owner"})
	key, _ := api.CreateToken(x.app.DB, store.ToInt(id), 0, "admin's", []string{"root"}, nil)
	root.must("PATCH", "/ui/team/members/"+id, body{"role": "member"})
	if x.app.DB.Exists("personal_access_tokens", "name = ?", "admin's") {
		t.Error("the token of a demoted admin still exists: " + key[:2])
	}
	for _, role := range []string{"admin", "owner", "member"} {
		b.refused(403, "", "POST", "/ui/team/invitations", body{"email": "next@example.com", "role": role})
	}
	root.must("DELETE", "/ui/team/members/"+id, nil)
	b.sees("/team", "new Team")
}

func TestInvitationOfKnownUser(t *testing.T) {
	x := start(t)
	root := x.root()
	u := x.user("ana@example.com")
	other := x.login(x.user("eva@example.com").Str("email"), rootPassword)
	link := func() string {
		show := root.must("POST", "/ui/team/invitations", body{"email": "Ana@Example.com", "role": "member", "access": []any{body{"scope": "team", "uuid": nil, "levels": []any{"read", "write"}}}})["show"].(map[string]any)
		to, _ := url.Parse(show["value"].(string))
		return to.RequestURI()
	}
	first := link()
	ana := x.login("ana@example.com", rootPassword)
	if account.Role(x.app.DB, 0, u.ID()) != "" || !x.app.DB.Exists("team_invitations", "email=?", u.Str("email")) {
		t.Fatal("login consumed a pending invitation")
	}
	path, _, _ := strings.Cut(first, "?")
	x.app.DB.Update(u, body{"email_verified_at": store.Now()})
	ana.sees("/", "Root Team invited you as Member.", "Review invitation", path)
	x.app.DB.Update(u, body{"email_verified_at": nil})
	hidden := func(b *browser) {
		t.Helper()
		if _, page := b.open("/"); strings.Contains(page, "Review invitation") {
			t.Error("unexpected pending invitation")
		}
	}
	hidden(other)
	x.app.DB.Update(u, body{"created_by_invitation": true})
	hidden(ana)
	x.app.DB.Update(u, body{"created_by_invitation": false})
	if status, _ := other.open(first); status != 400 {
		t.Errorf("another user sees the invitation: %d", status)
	}
	if status, _ := ana.open(path); status != 400 { // the address is not verified, so the token of the link is needed
		t.Errorf("the invitation without its token = %d", status)
	}
	x.app.DB.Exec("UPDATE team_invitations SET created_at = ?", store.Now().AddDate(0, 0, -4))
	hidden(ana)
	if !x.app.DB.Exists("team_invitations", "email=?", u.Str("email")) {
		t.Fatal("dashboard deleted invitation")
	}
	if status, page := ana.open(first); status != 400 || !strings.Contains(page, "Invitation expired.") {
		t.Errorf("the expired invitation = %d", status)
	}
	first = link()
	path, query, _ := strings.Cut(first, "?")
	ana.sees(first, "Accept invitation")
	ana.refused(400, "", "POST", "/ui"+path, body{"token": "wrong"})
	if account.Role(x.app.DB, 0, u.ID()) != "" {
		t.Fatal("invitation accepted without the token")
	}
	ana.sees(first+"&reset-password=1", "Accept invitation")
	if account.Role(x.app.DB, 0, u.ID()) != "" || x.app.DB.Find("users", u.ID()).Str("password") != u.Str("password") {
		t.Fatal("GET changed account")
	}
	other.refused(400, "", "POST", "/ui"+path, body{"token": strings.TrimPrefix(query, "token=")})
	ana.refused(400, "", "POST", "/ui"+path, nil)
	inv := x.app.DB.One("team_invitations", "email=?", u.Str("email"))
	linkValue := inv.Str("link")
	x.app.DB.Update(inv, body{"link": path})
	ana.refused(400, "", "POST", "/ui"+path, nil)
	x.app.DB.Update(inv, body{"link": linkValue})
	req, _ := http.NewRequest("POST", x.url+"/api/ui"+first, nil)
	res, err := ana.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode < 400 || account.Role(x.app.DB, 0, u.ID()) != "" {
		t.Fatal("unprotected invitation")
	}
	ana.must("POST", "/ui"+path, body{"token": strings.TrimPrefix(query, "token=")})
	ana.sees("/team", "Root Team")
	if !x.app.DB.Exists("audit_events", "event='ui.team_invitation.accepted' AND actor_id=? AND team_id=0 AND json_extract(metadata,'$.role')='member'", u.ID()) {
		t.Fatal("invitation audit")
	}
	hidden(ana)
	if got := x.app.DB.Value("SELECT access FROM team_user WHERE team_id = 0 AND user_id = ?", u.ID()); !strings.Contains(store.String(got), "write") {
		t.Errorf("access = %v", got)
	}
	ana.must("POST", "/v1/projects", body{"name": "allowed"})
}

func TestTeamNeedsTwoFactor(t *testing.T) {
	old := store.Now
	store.Now = func() time.Time { return time.Unix(1111111109, 0) }
	defer func() { store.Now = old }()
	x := start(t)
	root := x.root()
	root.refused(400, "Enable two-factor authentication on your profile", "PATCH", "/ui/team", body{"is_two_factor_required": true})
	x.app.DB.Exec("UPDATE teams SET is_two_factor_required = 1 WHERE id = 0")
	root.redirects("/projects", "/two-factor-required")
	root.sees("/select-team", "Root Team")
	root.refused(403, "requires two-factor", "GET", "/v1/projects", nil)
	x.app.UpdateSettings(body{"disable_two_step_confirmation": true})
	root.refused(423, "Confirm your password", "POST", "/ui/profile/two-factor", nil)
	root.refused(422, "password is incorrect", "POST", "/ui/confirm-password", body{"password": "wrong"})
	root.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	root.must("POST", "/ui/profile/two-factor", nil)
	if !x.app.DB.Exists("audit_events", "event='auth.user.two_factor_enabled' AND actor_id=0 AND team_id=0") {
		t.Fatal("two factor audit")
	}
	_, page := root.open("/two-factor-required")
	if !strings.Contains(page, "otpauth://totp/") || !strings.Contains(page, "&amp;issuer=") || strings.Contains(page, "&amp;amp;issuer=") {
		t.Error("incorrect escaping in setup URL")
	}
	if !regexp.MustCompile(`<svg[^>]+aria-label="QR code"`).MatchString(page) {
		t.Error("the page has no QR code")
	}
	root.refused(422, "code was invalid", "POST", "/ui/profile/two-factor/confirm", body{"code": "000000"})
	d := x.app.DB
	user := d.Find("users", 0)
	secrets := append(account.RecoveryCodes(d, user), account.TwoFactorSecret(d, user))
	// Use the RFC 6238 vector at 1111111109.
	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	d.Update(user, body{"two_factor_secret": d.Crypt().Encrypt(secret)})
	root.must("POST", "/ui/profile/two-factor/confirm", body{"code": "081804"})
	root.sees("/projects", "<h1>")
	root.must("POST", "/ui/profile/recovery-codes", nil)
	secrets = append(secrets, account.RecoveryCodes(d, d.Find("users", 0))...)
	root.must("DELETE", "/ui/profile/two-factor", nil)
	for _, event := range []string{"two_factor_enabled", "two_factor_confirmed", "recovery_codes_regenerated", "two_factor_disabled"} {
		row := d.One("audit_events", "event=? AND actor_id=0 AND team_id=0", "auth.user."+event)
		if row == nil {
			t.Fatal(event)
		}
		for _, value := range append(secrets, secret) {
			if value == "" || strings.Contains(row.Str("metadata")+row.Str("description"), value) {
				t.Fatal(event, "leaked credential")
			}
		}
	}
}

func TestEmailChange(t *testing.T) {
	x := start(t)
	x.app.UpdateSettings(body{"smtp_enabled": true})
	x.user("ana@example.com")
	b := x.root()
	b.sees("/profile", "Change email")
	if _, page := b.open("/profile"); strings.Contains(page, "Signed in with SSO") {
		t.Error("unexpected provider")
	}
	b.refused(422, "already been taken", "POST", "/ui/profile/email", body{"new_email": "ana@example.com"})
	b.must("POST", "/ui/profile/email", body{"new_email": "Next@example.com"})
	b.refused(429, "Please wait", "POST", "/ui/profile/email", body{"new_email": "next@example.com"})
	b.refused(400, "more minutes", "POST", "/ui/profile/email/resend", nil)
	b.refused(400, "Invalid or expired", "POST", "/ui/profile/email/verify", body{"code": "x"})
	b.sees("/profile", "Verify and update")
	u := x.app.DB.Find("users", 0)
	code := u.Str("email_change_code")
	if !regexp.MustCompile("^[0-9]{6}$").MatchString(code) {
		t.Fatal("expected a six-digit verification code")
	}
	expiry := u.Time("email_change_code_expires_at")
	x.app.DB.Update(u, body{"email_change_code_expires_at": store.Now().Add(-time.Minute)})
	b.refused(400, "Invalid or expired", "POST", "/ui/profile/email/verify", body{"code": code})
	x.app.DB.Update(u, body{"email_change_code_expires_at": expiry})
	b.must("POST", "/ui/profile/email/verify", body{"code": code})
	updated := x.login("next@example.com", rootPassword)
	if status, html := updated.open("/profile"); status != 200 || strings.Contains(html, "Verify and update") {
		t.Error("verification form remained open")
	}
}

func TestDeleteAccounts(t *testing.T) {
	x := start(t)
	root := x.root()
	ana, eva := x.user("ana@example.com"), x.user("eva@example.com")
	team := x.app.DB.Ints("SELECT team_id FROM team_user WHERE user_id = ?", ana.ID())[0]
	b := x.login("ana@example.com", rootPassword)
	b.must("POST", "/v1/projects", body{"name": "kept"})
	x.app.DB.Exec("INSERT INTO team_user (team_id, user_id, role) VALUES (?,?,'admin')", team, eva.ID())
	root.sees("/team/admin", "ana@example.com")
	root.refused(423, "Confirm your password", "DELETE", "/ui/users/"+ana.Str("id"), nil)
	if x.app.DB.Exists("audit_events", "event='ui.user.deleted'") {
		t.Fatal("refused deletion recorded")
	}
	root.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	root.refused(400, "root user cannot", "DELETE", "/ui/users/0", nil)
	admin := x.user("admin@site.test")
	owner := x.user("owner@site.test")
	for id, role := range map[int64]string{admin.ID(): "admin", owner.ID(): "owner", ana.ID(): "admin"} {
		x.app.DB.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,?)", id, role)
	}
	mgr := x.login(admin.Str("email"), rootPassword)
	mgr.must("POST", "/ui/team/switch", body{"team": 0})
	mgr.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	mgr.refused(400, "root user", "DELETE", "/ui/users/0", nil)
	mgr.refused(400, "own account", "DELETE", "/ui/users/"+admin.Str("id"), nil)
	mgr.refused(403, "higher role", "DELETE", "/ui/users/"+owner.Str("id"), nil)
	mgr.must("DELETE", "/ui/users/"+x.user("outside@site.test").Str("id"), nil)
	for _, key := range []string{"target_user_id", "deleted_user_id", "member_id"} {
		x.app.DB.Create("audit_events", body{"source": "ui", "action": "removed", "description": "Member removed", "event": "ui.team_member.removed", "actor_type": "token", "actor_id": ana.ID(), "actor_name": "Automation", "metadata": body{key: ana.ID(), "details": []string{"ANA@example.com", "keep"}}})
	}
	mgr.must("DELETE", "/ui/users/"+ana.Str("id"), nil)
	if x.app.DB.Count("audit_events", "actor_type='token' AND actor_name='Automation' AND json_extract(metadata,'$.details[0]')='[deleted user]' AND json_extract(metadata,'$.details[1]')='keep'") != 3 || !x.app.DB.Exists("audit_events", "event='ui.user.deleted' AND actor_id=? AND json_extract(metadata,'$.deleted_user_id')=?", admin.ID(), ana.ID()) {
		t.Fatal("incorrect actor or nested deletion references")
	}
	root.must("DELETE", "/ui/users/"+admin.Str("id"), nil)
	root.must("DELETE", "/ui/users/"+owner.Str("id"), nil)
	b.redirects("/", "/login")
	if account.Role(x.app.DB, team, eva.ID()) != "owner" || !x.app.DB.Exists("projects", "name = 'kept'") {
		t.Error("the team of a deleted user did not go to its admin")
	}
	if x.app.DB.Exists("audit_events", "actor_email = 'ana@example.com' OR metadata LIKE '%ana@example.com%'") {
		t.Error("the audit log still has the address of the deleted user")
	}
	e := x.login("eva@example.com", rootPassword)
	e.must("POST", "/ui/team/switch", body{"team": team})
	e.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	e.refused(400, "Delete all projects", "DELETE", "/ui/profile", nil)
	e.must("POST", "/v1/projects", body{"name": "second"})
	e.sees("/team/danger", "2 projects")
	x.app.DB.Delete(x.app.DB.One("projects", "name='second'"))
	e.sees("/team/danger", "1 project")
	x.app.DB.Delete(x.app.DB.One("projects", "name = 'kept'"))
	e.sees("/team/danger", "Delete team")
	member := x.user("member-delete@example.com")
	other := x.login(member.Str("email"), rootPassword)
	x.app.DB.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(?,?,'member')", team, member.ID())
	e.must("DELETE", "/ui/team", nil)
	other.redirects("/profile", "/login")
	root.sees("/profile", "root@example.com")
	root.must("DELETE", "/ui/users/"+member.Str("id"), nil)
	e.sees("/profile", "Delete account", "Confirm Account Deletion?")
	e.must("DELETE", "/ui/profile", nil)
	e.redirects("/profile", "/login")
	if x.app.DB.Find("users", eva.ID()) != nil {
		t.Error("deleted account retained")
	}
	if x.app.DB.Exists("teams", "id != 0") {
		t.Error("the teams of deleted users are still there")
	}
}

func TestTokenOrder(t *testing.T) {
	x := start(t)
	b := x.root()
	b.sees("/security/api-tokens", "data-abilities", "aria-describedby", "Everything, also secrets", "Read sensitive data")
	for name, permissions := range map[string][]any{"delete": {"delete"}, "deploy,read": {"read", "deploy"}} {
		b.must("POST", "/ui/tokens", body{"description": name, "permissions": permissions, "scope_mode": "team", "expires_in": "7"})
		token := x.app.DB.One("personal_access_tokens", "name=?", name)
		if !slices.EqualFunc(token.List("abilities"), strings.Split(name, ","), func(v any, key string) bool { return v == key }) {
			t.Error(token.Get("abilities"))
		}
	}
}

func TestTokenLimits(t *testing.T) {
	x := start(t)
	u := x.user("ana@example.com")
	x.app.DB.Exec("DELETE FROM team_user WHERE user_id = ?", u.ID())
	root := x.root()
	project := root.must("POST", "/v1/projects", body{"name": "mine"})["uuid"].(string)
	root.must("POST", "/v1/projects", body{"name": "secret-plan"})
	x.app.DB.Exec(`INSERT INTO team_user (team_id, user_id, role, access) VALUES (0, ?, 'member', ?)`, u.ID(), `[{"scope":"project","uuid":"`+project+`","levels":["read","deploy"]}]`)
	ana := x.login("ana@example.com", rootPassword)
	_, page := ana.open("/projects")
	if !strings.Contains(page, "mine") || strings.Contains(page, "secret-plan") {
		t.Error("a member sees other projects than the granted one")
	}
	ask := func(permissions []any, mode string, scopes ...any) body {
		return body{"description": "ana's", "permissions": permissions, "scope_mode": mode, "scopes": scopes, "expires_in": "7"}
	}
	ana.refused(400, "more access than you have", "POST", "/ui/tokens", ask([]any{"read"}, "team"))
	ana.refused(400, "more access than you have", "POST", "/ui/tokens", ask([]any{"write"}, "selected", "project:"+project))
	ana.refused(422, "Select at least one", "POST", "/ui/tokens", ask([]any{"read"}, "selected"))
	ana.refused(400, "does not exist in this team", "POST", "/ui/tokens", ask([]any{"read"}, "selected", "project:other"))
	ana.must("POST", "/ui/tokens", ask([]any{"deploy"}, "selected", "project:"+project))
	id := x.app.DB.One("personal_access_tokens", "name = ?", "ana's").Str("id")
	root.refused(404, "not found", "DELETE", "/ui/tokens/"+id, nil)
	ana.must("POST", "/ui/tokens/"+id+"/pause", nil)
	ana.sees("/security/api-tokens", "Paused")
	ana.must("DELETE", "/ui/tokens/"+id, nil)
}

func TestSettings(t *testing.T) {
	x := start(t)
	b := x.root()
	const warning = "API access is open to every source"
	const advanced = "/ui/settings/advanced"
	b.must("PATCH", advanced, body{"is_api_enabled": true, "is_registration_enabled": true, "disable_two_step_confirmation": true, "image_cdn_url": "https://cdn.example.com/"})
	b.must("PATCH", advanced, body{"image_cdn_url": "https://cdn.example.com"})
	if x.app.DB.Count("audit_events", "event='ui.instance.settings.updated' AND metadata LIKE '%image_cdn_url%' AND metadata NOT LIKE '%cdn.example.com%'") != 1 {
		t.Fatal("instance audit")
	}
	b.sees("/settings/advanced", warning)
	if r := x.app.Settings(); !r.Bool("is_registration_enabled") || !r.Bool("disable_two_step_confirmation") || r.Str("image_cdn_url") != "https://cdn.example.com" {
		t.Error("settings not saved")
	}
	b.must("PATCH", advanced, body{"is_api_enabled": false})
	if _, page := b.open("/settings/advanced"); strings.Contains(page, warning) {
		t.Error("warning when disabled")
	}
	b.must("PATCH", advanced, body{"is_api_enabled": true, "is_mcp_server_enabled": true, "allowed_ips": "10.0.0.1, 10.0.0.0/8,::1"})
	b.refused(422, "not valid IP addresses", "PATCH", advanced, body{"is_mcp_server_enabled": false, "allowed_ips": "10.0.0.1/2.5"})
	if _, page := b.open("/settings/advanced"); strings.Contains(page, warning) {
		t.Error("warning when restricted")
	}
	if got := x.app.Settings().Str("allowed_ips"); got != "10.0.0.0/8,::1" {
		t.Errorf("allowed_ips = %q", got)
	}
	b.refused(422, "not valid IP addresses", "PATCH", "/ui/settings/advanced", body{"allowed_ips": "10.0.0.300"})
	b.refused(422, "not valid DNS server", "PATCH", "/ui/settings/advanced", body{"custom_dns_servers": "dns.example.com"})
	b.refused(422, "Invalid timezone", "PATCH", "/ui/settings", body{"instance_timezone": "Mars/Base"})
	b.refused(422, "lower than the maximum", "PATCH", "/ui/settings", body{"public_port_min": 20000, "public_port_max": 10000})
	b.refused(422, "not allowed", "PATCH", "/ui/settings", body{"smtp_password": "x"})
	b.must("PATCH", "/ui/settings", body{"instance_name": "Mine", "instance_timezone": "America/Sao_Paulo"})
	b.sees("/", "| Mine</title>")
	x.resources()
	b.sees("/settings", "Detect public IPs")
	x.login(x.user("member@test.com").Str("email"), rootPassword).refused(403, "", "POST", "/ui/settings/detect", nil)
	x.app.UpdateSettings(body{"public_ipv6": "2001:db8::1"})
	b.refused(422, "Could not detect", "POST", "/ui/settings/detect", nil)
	x.app.HTTP = apptest.HTTP(func(r *http.Request) (int, string) { return 200, "203.0.113.1\n" })
	b.must("POST", "/ui/settings/detect", nil)
	b.sees("/settings", "203.0.113.1", "2001:db8::1")
	b.sees("/settings/advanced", "Maximum failures per team", "Sponsorship popup")
	b.refused(409, "conflicts", "PATCH", "/ui/settings", body{"fqdn": "https://web.example.com"})
	b.must("PATCH", "/ui/settings", body{"fqdn": "https://127.0.0.1.sslip.io"})
	b.refused(422, "60", "PATCH", "/ui/settings/advanced", body{"server_validation_rate_limit_seconds": 5})
	b.must("PATCH", "/ui/settings/advanced", body{"is_sponsorship_popup_enabled": false, "server_validation_max_failures_per_team": 45})
	if x.app.Settings().Bool("is_sponsorship_popup_enabled") || x.app.Settings().Int("server_validation_max_failures_per_team") != 45 {
		t.Fatal("settings not saved")
	}
	b.sees("/team/audit?search=settings", "nstance")
}

func TestEditorControls(t *testing.T) { runScript(t, "controls") }
func TestAppearance(t *testing.T) {
	x := start(t)
	b := x.root()
	siteURL, _ := url.Parse(b.url)
	b.http.Jar.SetCookies(siteURL, []*http.Cookie{{Name: "theme", Value: "custom"}, {Name: "accent", Value: "purple"}})
	b.sees("/profile", "--accent:#6b16ed", "--main-text:#fff")
	b.sees("/profile/appearance", "Theme", "Light or dark", "UI scale", "Navigation style", "Share code", "Chart times")
	b.refused(422, "hex", "PATCH", "/ui/profile/appearance", body{"share": "red,blue,green,white"})
	b.must("PATCH", "/ui/profile/appearance", body{"console": "nord", "scale": "90", "width": "full", "times": "utc", "share": "#123456,#234567,#345678,#456789"})
	b.sees("/profile", `data-console="nord"`, `data-scale="90"`, `data-theme="custom"`, `data-width="full"`, `data-chart-times="utc"`, "--bg:#456789")
	runScript(t, "theme")
	b.refused(422, "Enter four hex colors", "PATCH", "/ui/profile/appearance", body{"share": "#123,#456"})
	b.must("PATCH", "/ui/profile/appearance", body{"preset": presets[1].Value})
	b.sees("/", `data-theme="custom"`, "--bg:#1a2338")
	b.must("PATCH", "/ui/profile/appearance", body{"preset": presets[0].Value})
	b.sees("/profile/appearance", `data-theme="dark"`)
	b.must("PATCH", "/ui/profile/appearance", body{"preset": presets[1].Value})
	b.sees("/profile/appearance", presets[1].Value, `data-theme="custom"`)
	b.must("PATCH", "/ui/profile/appearance", body{"theme": "dark"})
	b.sees("/profile", `data-theme="dark"`)
	x.root().sees("/profile", `data-scale="100"`)
}

func TestStarAndSearch(t *testing.T) {
	x := start(t)
	b := x.root()
	pages := x.resources()
	path := pages["service"]
	action := "/ui/star/service/" + x.app.DB.One("services", "name='blog'").UUID()
	b.sees(path, "Star")
	b.must("POST", action, nil)
	b.sees(path, "Unstar")
	b.sees("/", "Starred", path)
	for _, q := range []string{"production", "web.example.com", "blog", "db", "apps", "services", "sso", "passkeys"} {
		if len(b.must("GET", "/ui/search?q="+q, nil)["items"].([]any)) == 0 {
			t.Error(q)
		}
	}
	for q, want := range map[string]string{"new+canvas": "/canvas", "new+postgres": "?type=postgresql", "new+compose": "?type=compose", "new+grafana": "?type=service&template=grafana"} {
		results := b.must("GET", "/ui/search?q="+q, nil)["items"].([]any)
		if len(results) == 0 || !strings.HasSuffix(results[0].(body)["url"].(string), want) {
			t.Error(q, results)
		}
	}
	other := x.login(x.user("outside@example.com").Str("email"), rootPassword)
	if status, _ := other.send("POST", action, nil); status != 404 {
		t.Fatal(status)
	}
	b.must("POST", action, nil)
	if x.app.DB.Count("stars", "1") != 0 {
		t.Fatal("star remained")
	}
}

func TestBoarding(t *testing.T) {
	x := start(t)
	b := x.root()
	db := x.app.DB
	db.Exec("UPDATE teams SET show_boarding=1 WHERE id=0")
	b.redirects("/", "/onboarding")
	b.sees("/onboarding", "localhost", "Add a server", "Restart setup")
	b.sees("/onboarding?new=manual", "SSH private key", "Save and validate")
	b.sees("/onboarding?new=cloud", "Cloud provider", "Add token")
	uuid := db.Find("servers", 0).UUID()
	at := "/onboarding?server=" + uuid
	db.Exec("UPDATE server_settings SET is_reachable=0 WHERE server_id=0")
	b.sees(at, "Validate server")
	b.must("POST", "/v1/servers/"+uuid+"/validate", body{})
	db.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1 WHERE server_id=0")
	b.sees(at, "Create a project")
	project := b.must("POST", "/v1/projects", body{"name": "first"})["uuid"].(string)
	b.sees(at+"&project="+project, "New service", "production")
	u := x.user("outsider@site.test")
	other := x.login(u.Str("email"), rootPassword)
	for _, path := range []string{at, "/onboarding?project=" + project} {
		if code, _ := other.open(path); code != 404 {
			t.Error(path, code)
		}
	}
	db.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", u.ID())
	other.must("POST", "/ui/team/switch", body{"team": 0})
	if code, page := other.open(at); code != 200 || strings.Contains(page, "Create a project") {
		t.Error("member boarding", code)
	}
	other.refused(403, "", "POST", "/v1/servers/"+uuid+"/validate", body{})
	b.must("POST", "/ui/onboarding/skip", body{})
	b.sees("/", "first")
}

func TestHelpAndVerification(t *testing.T) {
	x := start(t)
	b := x.root()
	b.sees("/help", "Send message")
	b.refused(422, "subject", "POST", "/ui/help", body{})
	msg := body{"subject": "Feedback", "description": "Something went wrong."}
	b.refused(400, "Transactional emails are not active", "POST", "/ui/help", msg)
	x.app.UpdateSettings(body{"smtp_enabled": true})
	x.web.Mail = func(to, event string, data map[string]string) error {
		if to != "root@example.com" || event != "help" || data["from"] != to {
			t.Error("recipient", to, event, data)
		}
		return nil
	}
	b.must("POST", "/ui/help", msg)
	x.app.DB.Exec("UPDATE users SET email_verified_at=NULL WHERE id=0")
	b.sees("/verify", "Send verification email")
	mail := make(chan string, 1)
	x.web.Mail = func(to, event string, data map[string]string) error { mail <- data["url"]; return nil }
	x.app.URL = "https://instance.example.com"
	b.must("POST", "/ui/verify", nil)
	select {
	case link := <-mail:
		u, _ := url.Parse(link)
		if u.Host != "instance.example.com" || u.Scheme != "https" {
			t.Fatal("untrusted verification host")
		}
		legacy := fmt.Sprintf("/email/verify/0/%x?expires=%s", sha1.Sum([]byte("root@example.com")), u.Query().Get("expires"))
		if status, _ := b.open(legacy + "&signature=" + x.web.sign(legacy)); status != 403 || !x.app.DB.Find("users", 0).Null("email_verified_at") {
			t.Fatal("accepted legacy link")
		}
		if status, _ := b.open(u.RequestURI() + "bad"); status != 403 {
			t.Fatal(status)
		}
		b.redirects(u.RequestURI(), "/")
		b.redirects("/verify", "/")
	case <-time.After(time.Second):
		t.Fatal("missing verification email")
	}
}

func TestTeamMenu(t *testing.T) {
	x := start(t)
	b := x.root()
	b.sees("/", "New team")
	for _, name := range []string{"Team's", "<b>name</b>"} {
		b.refused(422, "name", "POST", "/ui/team", body{"name": name})
	}
	search := func(user *browser, query string, visible bool, paths ...string) {
		t.Helper()
		found := map[string]bool{}
		for _, item := range user.must("GET", "/ui/search?q="+query, nil)["items"].([]any) {
			found[item.(body)["url"].(string)] = true
		}
		for _, path := range paths {
			if found[path] != visible {
				t.Error(query, path, found)
			}
		}
	}
	settings := []string{"/settings", "/settings/advanced", "/settings/backup", "/settings/oauth", "/settings/updates", "/settings/image-scanning", "/settings/email"}
	search(b, "settings", true, settings...)
	b.must("POST", "/ui/team", body{"name": "Studio"})
	b.sees("/team", "Studio", "Delete team")
	d := x.app.DB
	studio := d.One("teams", "name='Studio'")
	if studio == nil || !studio.Bool("is_mcp_server_enabled") || account.Role(d, studio.ID(), 0) != "owner" {
		t.Fatal("new team must enable MCP and give its creator ownership")
	}
	member := x.user("switch@example.org")
	m := x.login(member.Str("email"), rootPassword)
	m.refused(404, "", "POST", "/ui/team/switch", body{"team": studio.ID()})
	b.refused(422, "", "POST", "/ui/team/switch", body{"team": "phpinfo"})
	d.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(?,?,'member')", studio.ID(), member.ID())
	if result := m.must("POST", "/ui/team/switch", body{"team": studio.ID()}); result["redirect"] != "/" || d.Find("users", member.ID()).Int("current_team_id") != studio.ID() {
		t.Fatal("team switch")
	}
	m.sees("/team", "Studio")
	search(b, "settings", false, settings...)
	search(b, "notifications", true, "/notifications/discord", "/notifications/slack", "/notifications/telegram", "/notifications/pushover", "/notifications/webhook")
	search(b, "shared", true, "/shared-variables/servers")
	search(b, "scanning", true, "/team/image-scanning")
	for query, path := range map[string]string{"registries": "/registries", "danger": "/team/danger", "audit": "/team/audit", "cloud": "/security/cloud-tokens", "integration": integrationPath, "init": "/security/cloud-init-scripts", "terminal": "/terminal"} {
		search(b, query, true, path)
		search(m, query, false, path)
	}
	search(m, "members", true, "/team/members")
	search(m, "tokens", true, "/security/api-tokens")
	if status, _ := m.open("/registries"); status != 403 {
		t.Fatal(status)
	}
	m.redirects("/settings/oauth", "/")
	for _, path := range []string{"/security/cloud-tokens", "/security/cloud-init-scripts", "/team/audit"} {
		if status, _ := m.open(path); status != 403 {
			t.Error(path, status)
		}
	}
	m.refused(403, "", "POST", "/v1/cloud-tokens", body{"name": "Secret", "provider": "hetzner", "token": "test"})
	b.sees("/security/cloud-tokens", "Add cloud token")
	if status, _ := m.open("/team/danger"); status != 403 {
		t.Error(status)
	}
	m.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	m.refused(403, "", "DELETE", "/ui/team", nil)
	m.refused(403, "", "PATCH", "/ui/team", body{"name": "renamed"})
	m.refused(403, "", "DELETE", "/ui/team/members/0", nil)
	m.refused(403, "", "PATCH", "/ui/team/members/0", body{"role": "member"})
	b.must("PATCH", "/ui/team", body{"is_mcp_server_enabled": false, "is_build_server_fallback_enabled": true})
	if saved := d.Find("teams", studio.ID()); saved.Bool("is_mcp_server_enabled") || !saved.Bool("is_build_server_fallback_enabled") {
		t.Error("team preferences")
	}
	b.must("PATCH", "/ui/team", body{"is_mcp_server_enabled": true})
	d.Exec("UPDATE team_user SET role='admin' WHERE team_id=? AND user_id=?", studio.ID(), member.ID())
	m.sees("/security/cloud-tokens", "Add cloud token")
	m.sees("/team/audit", "Audit log")
	m.redirects("/settings/oauth", "/")
	m.refused(403, "", "DELETE", "/ui/team", nil)
	for _, path := range []string{"/v1/projects", "/v1/security/keys", "/v1/cloud-tokens", "/v1/security/integration-tokens", "/v1/s3-storages", "/v1/cloud-init-scripts", "/ui/sources/github", "/ui/sources/gitlab", "/ui/sources/gitea"} {
		req, _ := http.NewRequest("POST", x.url+"/api"+path, strings.NewReader(`{"name":"wrong-team"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Requested-With", "Lighter")
		req.Header.Set("X-Page-Team", "0")
		res, err := b.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 409 || x.app.DB.Exists("projects", "name='wrong-team'") {
			t.Error(path, res.StatusCode)
		}
	}
	b.must("PATCH", "/ui/team", body{"name": "Workshop"})
	b.sees("/select-team", "Workshop", "Root Team")
	b.must("POST", "/ui/team/switch", body{"team": 0})
	b.sees("/team", "Root Team")
}

func TestReminders(t *testing.T) {
	x := start(t)
	const releaseNotice = "announcement:4.7.13"
	if !x.app.DB.Exists("user_changelog_reads", "user_id=? AND release_tag=?", x.user("new@example.org").ID(), releaseNotice) {
		t.Fatal("new account sees the installed release")
	}
	x.app.DB.Exec("DELETE FROM user_changelog_reads WHERE user_id=0 AND release_tag=?", releaseNotice)
	b := x.root()
	b.sees("/", "Safer database imports", "Support Coolify", "Set up notifications", "View full changelog", "Got it", "/changelog")
	for _, k := range []string{"release", "sponsor", "notifications"} {
		b.must("POST", "/ui/reminders/"+k, nil)
	}
	_, page := b.open("/")
	for _, title := range []string{"Safer database imports", "Support Coolify", "Set up notifications"} {
		if strings.Contains(page, title) {
			t.Fatal(title)
		}
	}
	if !x.app.DB.Exists("user_changelog_reads", "user_id=0 AND release_tag=?", releaseNotice) {
		t.Fatal("not read")
	}
	if x.app.DB.Exists("user_changelog_reads", "user_id=0 AND release_tag='v4.7.13'") {
		t.Fatal("dismissal marked the full release read")
	}
	previous := app.Version
	defer func() { app.Version = previous; delete(app.Announcements, "4.8.2") }()
	app.Version = "4.8.1"
	if _, page := b.open("/"); strings.Contains(page, "Got it") {
		t.Fatal("missing announcement")
	}
	app.Version = "4.8.2"
	app.Announcements[app.Version] = app.Announcements[previous]
	b.sees("/", "Got it")
	b.must("POST", "/ui/reminders/release", nil)
	if _, page := b.open("/"); strings.Contains(page, "Got it") {
		t.Fatal("dismissed twice")
	}
}

func TestTokenEditor(t *testing.T) {
	x := start(t)
	b := x.root()
	b.sees("/security/api-tokens", "New token", "new-token", "data-abilities", "read:sensitive")
	form := body{"description": "Example", "permissions": []any{"read", "deploy"}, "scope_mode": "team", "expires_in": "8"}
	b.refused(422, "", "POST", "/ui/tokens", form)
	form["expires_in"] = "7"
	b.must("POST", "/ui/tokens", form)
	token := x.app.DB.One("personal_access_tokens", "name = ?", "Example")
	if token.Time("expires_at").Before(time.Now().AddDate(0, 0, 6)) || !slices.Equal(token.List("abilities"), []any{"deploy", "read"}) {
		t.Fatal("expiration or order")
	}
	path := "/ui/tokens/" + token.Str("id")
	b.sees("/security/api-tokens", "Edit", "Example")
	form["description"], form["permissions"], form["expires_in"] = "Updated", []any{"delete"}, nil
	b.must("PATCH", path, form)
	b.must("POST", path+"/pause", nil)
	b.sees("/security/api-tokens", "Resume", "Updated")
	b.must("POST", path+"/resume", nil)
	token = x.app.DB.Find("personal_access_tokens", token.ID())
	if !token.Null("paused_at") || !token.Null("expires_at") || len(token.List("abilities")) != 1 || token.List("abilities")[0] != "delete" {
		t.Error("saved token")
	}
}

func TestTokenScopeChanges(t *testing.T) {
	x := start(t)
	b := x.root()
	d := x.app.DB
	x.app.UpdateSettings(body{"is_api_enabled": true, "is_mcp_server_enabled": true})
	p := d.Create("projects", body{"team_id": 0, "name": "first"})
	other := d.Create("projects", body{"team_id": 0, "name": "second"})
	team := d.Create("teams", body{"name": "other"})
	foreign := d.Create("projects", body{"team_id": team.ID(), "name": "foreign"})
	form := body{"description": "scope changes", "scope_mode": "team", "permissions": []any{"read"}, "expires_in": "7"}
	secret := b.must("POST", "/ui/tokens", form)["show"].(body)["value"].(string)
	token := d.One("personal_access_tokens", "name='scope changes'")
	path := "/ui/tokens/" + token.Str("id")
	check := func(paused, scoped bool) {
		t.Helper()
		for _, endpoint := range []string{"/api/v1/projects", "/mcp"} {
			method := "GET"
			if endpoint == "/mcp" {
				method = "POST"
			}
			req := httptest.NewRequest(method, endpoint, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+secret)
			rec := httptest.NewRecorder()
			x.web.api.ServeHTTP(rec, req)
			if paused {
				if rec.Code != 401 {
					t.Error(endpoint, rec.Code)
				}
				continue
			}
			visible, hidden := p.UUID(), other.UUID()
			if endpoint == "/mcp" {
				visible, hidden = `"name":"list_applications"`, `"name":"list_team_members"`
			}
			text := rec.Body.String()
			if rec.Code != 200 || !strings.Contains(text, visible) || strings.Contains(text, hidden) == scoped || strings.Contains(text, foreign.UUID()) {
				t.Fatalf("%s scoped=%v HTTP %d %.180s", endpoint, scoped, rec.Code, text)
			}
		}
	}
	check(false, false)
	form["expires_in"], form["scope_mode"], form["scopes"] = "keep", "selected", []string{"project:" + foreign.UUID()}
	b.refused(400, "does not exist", "PATCH", path, form)
	form["scopes"] = []string{"project:" + p.UUID()}
	b.must("PATCH", path, form)
	if !d.Find("personal_access_tokens", token.ID()).Time("expires_at").Equal(token.Time("expires_at")) {
		t.Fatal("expiry changed")
	}
	check(false, true)
	b.must("POST", path+"/pause", nil)
	check(true, true)
	b.must("POST", path+"/resume", nil)
	check(false, true)
}

func TestTokenOwnership(t *testing.T) {
	x := start(t)
	db := x.app.DB
	root := x.root()
	u := x.user("member@example.org")
	other := db.One("team_user", "user_id=?", u.ID()).Int("team_id")
	db.Exec("DELETE FROM team_user WHERE user_id=?", u.ID())
	db.Create("team_user", body{"user_id": u.ID(), "team_id": 0, "role": "member"})
	member := x.login(u.Str("email"), rootPassword)
	form := body{"description": "fixture token", "scope_mode": "team", "expires_in": "7", "canUseRootPermissions": true}
	for _, ability := range []string{"root", "write", "read:sensitive", "delete", "deploy", "*", "invalid", "read"} {
		form["permissions"] = []any{ability}
		switch ability {
		case "read":
			member.must("POST", "/ui/tokens", form)
		case "*", "invalid":
			member.refused(422, "", "POST", "/ui/tokens", form)
		default:
			member.refused(400, "", "POST", "/ui/tokens", form)
		}
	}
	member.sees("/security/api-tokens", "fixture token")
	mine := db.One("personal_access_tokens", "name='fixture token'")
	_, foreign := api.CreateToken(db, u.ID(), other, "foreign token", nil, nil)
	if _, html := member.open("/security/api-tokens"); strings.Contains(html, "foreign token") {
		t.Fatal("foreign token listed")
	}
	for _, action := range []string{"DELETE", "PATCH"} {
		root.refused(404, "", action, "/ui/tokens/"+mine.Str("id"), form)
		member.refused(404, "", action, "/ui/tokens/"+foreign.Str("id"), form)
	}
	member.must("DELETE", "/ui/tokens/"+mine.Str("id"), nil)
	if _, html := member.open("/security/api-tokens"); strings.Contains(html, "fixture token") {
		t.Fatal("revoked token listed")
	}
	for _, abilities := range [][]any{{"root"}, {"write", "deploy"}, {"read", "write", "deploy"}} {
		form["permissions"] = abilities
		root.must("POST", "/ui/tokens", form)
	}
}

func TestCloudBoarding(t *testing.T) {
	x := start(t)
	b := x.root()
	token := x.app.DB.Create("cloud_provider_tokens", body{"team_id": 0, "provider": "hetzner", "name": "Compute", "token": "secret-token"})
	x.app.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		if r.Header.Get("Authorization") != "Bearer secret-token" {
			t.Error("wrong account")
		}
		key := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		return 200, `{"` + key + `":[{"id":9,"name":"choice-` + key + `","locations":[{"name":"test"}]}]}`
	})
	page := "/onboarding?new=cloud"
	b.sees(page, "Compute")
	b.sees(page+"&token="+token.UUID(), "choice-locations", "choice-server_types", "choice-images", "choice-ssh_keys", "choice-firewalls", "choice-networks", "Provision server")
}

func TestSignInAudit(t *testing.T) {
	x := start(t)
	d := x.app.DB
	for email, want := range map[string]string{"typed-my-password": "[invalid]", "user@example.com": "user@example.com"} {
		x.browser().refused(422, wrongLogin, "POST", "/ui/login", body{"email": email, "password": "wrong"})
		if !d.Exists("audit_events", "event='auth.user.login_failed' AND json_extract(metadata,'$.attempted_email')=?", want) {
			t.Error(want)
		}
	}
	u := x.user("alice@example.org")
	account.StartTwoFactor(d, u)
	d.Update(u, body{"two_factor_confirmed_at": store.Now()})
	code := account.RecoveryCodes(d, u)[0]
	login := func() *browser { return x.login(u.Str("email"), rootPassword) }
	b := login()
	b.refused(422, "invalid", "POST", "/ui/two-factor", body{"code": "wrong"})
	if !d.Exists("audit_events", "event='auth.user.two_factor_failed' AND actor_id=?", u.ID()) {
		t.Error("missing challenge audit")
	}
	in := body{"recovery_code": code}
	d.Update(u, body{"password": app.HashPassword(rootPassword)})
	if b.must("POST", "/ui/two-factor", in)["redirect"] != "/login" {
		t.Error("stale challenge")
	}
	b = login()
	b.must("POST", "/ui/two-factor", in)
	b.sees("/profile", "alice@example.org")
	login().refused(422, "invalid", "POST", "/ui/two-factor", in)
}

func TestPasswordSessions(t *testing.T) {
	x := start(t)
	d := x.app.DB
	root := x.root()
	u := x.user("invitee@example.com")
	email := u.Str("email")
	b := x.login(email, rootPassword)
	addr, _ := url.Parse(x.url)
	req, _ := http.NewRequest("GET", x.url, nil)
	for _, cookie := range b.http.Jar.Cookies(addr) {
		req.AddCookie(cookie)
	}
	sessions := x.web.api.Sessions
	stale := sessions.Get(req)
	second := x.login(email, rootPassword)
	d.Update(u, body{"name": "Updated", "password": u.Str("password")})
	sessions.Save(stale)
	b.sees("/profile", "Updated")
	second.sees("/profile", "Updated")
	d.Update(u, body{"force_password_reset": true, "created_by_invitation": true})
	token := account.ResetToken(d, email)
	if !account.Reset(x.app, d, email, token, "Own-Passw0rd!") {
		t.Fatal("reset failed")
	}
	sessions.Save(stale)
	b.redirects("/profile", "/login")
	second.redirects("/profile", "/login")
	root.sees("/profile", "root@example.com")
	u = d.Find("users", u.ID())
	if u.Bool("force_password_reset") || u.Bool("created_by_invitation") || u.Null("email_verified_at") {
		t.Fatal("account handover incomplete")
	}
	x.login(email, "Own-Passw0rd!").sees("/profile", "Updated")
}

func TestMemberViews(t *testing.T) {
	x := start(t)
	x.resources()
	d := x.app.DB
	owner := x.root()
	u := x.user("member@example.org")
	b := x.login(u.Str("email"), rootPassword)
	d.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", u.ID())
	b.must("POST", "/ui/team/switch", body{"team": 0})
	d.Update(u, body{"two_factor_confirmed_at": store.Now()})
	b.refused(403, "", "POST", "/ui/server/"+d.Find("servers", 0).UUID()+"/tunnel", body{"operation": "update"})
	b.refused(403, "", "POST", "/ui/settings/detect", nil)
	for _, field := range strings.Fields("id email email_verified_at remember_token two_factor_secret two_factor_recovery_codes") {
		b.refused(422, "", "PATCH", "/ui/profile", body{"name": "safe", field: "other@example.com"})
	}
	if d.Find("users", u.ID()).Str("email") != u.Str("email") {
		t.Error("changed email through profile")
	}
	project := "/v1/projects/" + d.One("projects", "name='sea'").UUID() + "/environments"
	b.refused(403, "", "POST", project, body{"name": "forbidden"})
	b.must("POST", "/ui/team/switch", body{"team": d.One("team_user", "user_id=? AND team_id<>0", u.ID()).Int("team_id")})
	b.refused(404, "", "POST", project, body{"name": "forbidden"})
	b.must("POST", "/ui/team/switch", body{"team": 0})
	owner.sees("/team/members", "2FA", "1 of 2 members does not have two-factor authentication enabled", "Two-factor authentication is enabled", "Two-factor authentication is disabled")
	for path, terms := range map[string][]string{"/team/members": {"2FA", "Two-factor authentication is", "Invite member"}, "/": {"Add server", "Add resource to sea", "New Project"}} {
		status, html := b.open(path)
		if status != 200 {
			t.Fatal(status)
		}
		for _, term := range terms {
			if strings.Contains(html, term) {
				t.Error(path, term)
			}
		}
	}
	d.Exec("UPDATE team_user SET role='admin' WHERE team_id=0 AND user_id=?", u.ID())
	b.must("POST", project, body{"name": "allowed"})
	b.sees("/", "Add resource to sea", "Add server")
	b.sees("/team/members", "(You)", "Two-factor authentication is enabled", "Two-factor authentication is disabled")
	d.Exec("UPDATE users SET two_factor_confirmed_at=?", store.Now())
	b.sees("/team/members", "All members have two-factor authentication enabled")
}

func TestPendingInvitations(t *testing.T) {
	x := start(t)
	d := x.app.DB
	root := x.root()
	u := x.user("review@example.com")
	root.must("POST", "/ui/team/invitations", body{"role": "member", "email": u.Str("email")})
	inv := d.One("team_invitations", "team_id=0")
	path := "/invitations/" + inv.UUID()
	b := x.browser()
	b.redirects(path, "/login")
	if b.must("POST", "/ui/login", body{"email": u.Str("email"), "password": rootPassword})["redirect"] != path {
		t.Error("invitation target lost")
	}
	hidden := func(b *browser) {
		if _, page := b.open("/"); strings.Contains(page, "Review invitation") {
			t.Error("unexpected invitation")
		}
	}
	hidden(b)
	hidden(root)
	d.Update(u, body{"email_verified_at": store.Now(), "created_by_invitation": true})
	hidden(b)
	d.Update(u, body{"created_by_invitation": false})
	b.sees("/", "Review invitation", path)
	d.Exec("UPDATE team_invitations SET created_at=?", store.Now().AddDate(0, 0, -4))
	hidden(b)
	d.Exec("UPDATE team_invitations SET created_at=?", store.Now())
	d.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", u.ID())
	hidden(b)
	d.Exec("DELETE FROM team_user WHERE team_id=0 AND user_id=?", u.ID())
	b.sees(path, "Accept invitation")
	b.must("POST", "/ui"+path, nil)
	hidden(b)
	again := d.Create("team_invitations", body{"link": "again", "team_id": 0, "email": u.Str("email"), "role": "admin"})
	b.must("POST", "/ui/invitations/"+again.UUID(), nil)
	if d.Find("team_invitations", again.ID()) != nil || account.Role(d, 0, u.ID()) != "member" || d.Count("team_user", "user_id=? AND team_id=0", u.ID()) != 1 {
		t.Error("duplicate invitation changed membership")
	}
	if d.Find("team_invitations", inv.ID()) != nil {
		t.Error("invitation remains")
	}
}

func TestCurrentPasswordLimits(t *testing.T) {
	x := start(t)
	for _, path := range []string{"/ui/confirm-password", "/ui/profile/password"} {
		email := "confirm@example.org"
		if strings.HasSuffix(path, "/password") {
			email = "change@example.org"
		}
		b := x.login(x.user(email).Str("email"), rootPassword)
		bad := body{"password": "bad", "current_password": "bad", "new_password": "An0ther!password", "new_password_confirmation": "An0ther!password"}
		b.refused(422, "incorrect", "POST", path, bad)
		b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
		for range 5 {
			b.refused(422, "incorrect", "POST", path, bad)
		}
		b.refused(429, "Too many attempts", "POST", path, bad)
	}
}

func TestIdentityLimits(t *testing.T) {
	x := start(t)
	x.app.UpdateSettings(body{"is_registration_enabled": true})
	x.app.UpdateSettings(body{"smtp_enabled": true})
	for path, limit := range map[string]int{"login": 5, "register": 3, "forgot-password": 3} {
		for domain, shared := range map[string]bool{"gmail.com": true, "example.com": false} {
			for i := 0; i <= limit; i++ {
				email := "First.Name+" + string(rune('a'+i)) + "@" + domain
				req := httptest.NewRequest("POST", "/api/ui/"+path, strings.NewReader(`{"email":"`+email+`","password":"short"}`))
				req.RemoteAddr = "127.0.0.1:1234"
				req.Header.Set("X-Forwarded-For", "192.0.2."+strconv.Itoa(i+1))
				req.Header.Set("X-Requested-With", "Lighter")
				req.Header.Set("Content-Type", "application/json")
				w := httptest.NewRecorder()
				x.web.api.ServeHTTP(w, req)
				want := 422
				if path == "forgot-password" {
					want = 200
				}
				if shared && i == limit {
					want = 429
				}
				if w.Code != want {
					t.Error(path, email, w.Code, w.Body.String())
				}
			}
		}
	}
}

func TestLegacyInvitation(t *testing.T) {
	x := start(t)
	d := x.app.DB
	b := x.browser()
	email := "invitee@example.org"
	u := x.user(email)
	d.Update(u, body{"force_password_reset": true})
	token := d.Crypt().Encrypt(email + "@@@" + rootPassword)
	path := "/auth/link?token=" + url.QueryEscape(token)
	invalid := body{"token": "malformed"}
	accept := body{"token": token}
	const action = "/ui/auth/link"
	for range 5 {
		if b.must("POST", action, invalid)["redirect"] != "/login?notice=invitation" {
			t.Fatal("malformed link")
		}
	}
	b.refused(429, "", "POST", action, invalid)
	d.Create("team_invitations", body{"team_id": d.Create("teams", body{"name": "Other"}).ID(), "email": email, "link": "https://old.test/auth/link?token=different", "role": "admin"})
	b.redirects(path, "/login?notice=invitation")
	inv := d.Create("team_invitations", body{"team_id": 0, "email": email, "link": "https://old.test" + path, "role": "member"})
	d.Update(inv, body{"created_at": store.Now().AddDate(0, 0, -5)})
	b.redirects(path, "/login?notice=invitation")
	d.Update(inv, body{"created_at": store.Now()})
	for range 5 {
		b.sees(path, "Accept invitation")
	}
	d.Exec("CREATE TRIGGER prevent_rotation BEFORE UPDATE OF password ON users BEGIN SELECT RAISE(ABORT, 'rotation failed'); END")
	b.refused(500, "", "POST", action, accept)
	d.Exec("DROP TRIGGER prevent_rotation")
	if d.Find("team_invitations", inv.ID()) == nil || account.Role(d, 0, u.ID()) != "" {
		t.Fatal("partial redemption")
	}
	b.must("POST", action, accept)
	if account.Role(d, 0, u.ID()) != "member" || d.Find("team_invitations", inv.ID()) != nil || app.CheckPassword(d.Find("users", u.ID()).Str("password"), rootPassword) {
		t.Fatal("wrong membership or password")
	}
	b.sees("/force-password-reset", "Log out")
	b.must("POST", "/ui/logout", nil)
	b.redirects("/profile", "/login")
	b.redirects(path, "/login?notice=invitation")
}

func TestSecondInvitation(t *testing.T) {
	x := start(t)
	d := x.app.DB
	first := d.Find("teams", 0)
	second := d.Create("teams", body{"name": "Second", "show_boarding": false})
	for _, via := range []string{"link", "email"} {
		email := via + "@example.org"
		magic := account.Invite(x.app, d, first, email, "member", via, nil)
		other := account.Invite(x.app, d, second, email, "member", "link", nil)
		link, _ := url.Parse(magic.Str("link"))
		plain, _ := url.Parse(other.Str("link"))
		path := "/invitations/" + other.UUID()
		token := body{"token": plain.Query().Get("token")}
		if plain.Path != path || token["token"] == "" {
			t.Fatal("expected an invitation without automatic login")
		}
		b := x.browser()
		b.must("POST", "/ui/auth/link", body{"token": link.Query().Get("token")})
		u := d.One("users", "email=?", email)
		if u.Null("email_verified_at") != (via == "link") {
			t.Error("email verification", via)
		}
		b.refused(400, "Set your password", "POST", "/ui"+path, token)
		if via == "link" {
			b.must("POST", "/ui/force-password", body{"password": "New-Passw0rd!", "password_confirmation": "New-Passw0rd!"})
			b.refused(400, "Open the invitation link", "POST", "/ui"+path, nil)
			b.must("POST", "/ui"+path, token)
		} else {
			if !account.Reset(x.app, d, email, account.ResetToken(d, email), "New-Passw0rd!") {
				t.Fatal("reset failed")
			}
			b = x.login(email, "New-Passw0rd!")
			b.must("POST", "/ui"+path, nil)
		}
		if account.Role(d, second.ID(), u.ID()) != "member" {
			t.Error("missing membership")
		}
	}
	u := x.user("verified@example.com")
	d.Update(u, body{"email_verified_at": store.Now()})
	invite := account.Invite(x.app, d, first, u.Str("email"), "member", "link", nil)
	if strings.Contains(invite.Str("link"), "token=") {
		t.Error("unexpected link token")
	}
}

func TestResourceLinks(t *testing.T) {
	x := start(t)
	d := x.app.DB
	u := x.user("links@example.org")
	own := d.Ints("SELECT team_id FROM team_user WHERE user_id=?", u.ID())[0]
	b := x.login(u.Str("email"), rootPassword)
	p := d.Create("projects", body{"name": "shared", "team_id": 0})
	project := "/project/" + p.UUID()
	if status, _ := b.open(project); status != 404 {
		t.Fatal(status)
	}
	d.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'admin')", u.ID())
	source := d.Create("github_apps", body{"name": "github", "team_id": 0, "is_public": false, "html_url": "https://example.org", "api_url": "https://example.org"})
	storage := d.Create("s3_storages", body{"team_id": 0, "name": "archive", "key": "test", "secret": "secret", "bucket": "archive", "endpoint": "https://example.org", "region": "test"})
	git := "/source/github/" + source.UUID()
	for _, path := range []string{project, "/server/" + d.Find("servers", 0).UUID(), "/destination/" + d.Find("standalone_dockers", 0).UUID() + "/resources", "/storages/" + storage.UUID(), git} {
		b.must("POST", "/ui/team/switch", body{"team": own})
		if code, _ := b.open(path); code != 200 || d.Find("users", u.ID()).Int("current_team_id") != 0 {
			t.Error(path, code)
		}
	}
	b.must("POST", "/ui/team/switch", body{"team": own})
	d.Update(source, body{"is_system_wide": true})
	b.open(git)
	if d.Find("users", u.ID()).Int("current_team_id") != own {
		t.Fatal("shared source changed team")
	}
	d.Exec("UPDATE teams SET is_two_factor_required=1 WHERE id=0")
	b.redirects(project, "/two-factor-required")
}

func TestBrowserDialogs(t *testing.T) {
	native := regexp.MustCompile(`(^|[^\w.$])(window\.)?(alert|confirm|prompt)\s*\(`)
	err := fs.WalkDir(files, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || path == "assets/xterm.js" || !(strings.HasPrefix(path, "templates/") || strings.HasSuffix(path, ".js")) {
			return nil
		}
		data, err := files.ReadFile(path)
		if native.Match(data) {
			t.Error("native dialog in", path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestDatabaseMessage(t *testing.T) {
	x := start(t)
	x.web.api.UI("POST /broken", api.Ready, func(c *api.Ctx) (int, any) {
		return 200, c.DB.Value("SELECT * FROM missing_table WHERE name='private-value'")
	})
	status, result := x.root().send("POST", "/ui/broken", nil)
	if status != 500 || result["message"] != "A database error occurred." || len(result) != 1 {
		t.Fatal(status, result)
	}
}

func TestAdminDeletion(t *testing.T) {
	x := start(t)
	d := x.app.DB
	add := func(name, role string) *store.Row {
		u := x.user(name + "@example.com")
		if role != "" {
			d.Exec("INSERT INTO team_user (team_id,user_id,role) VALUES (0,?,?)", u.ID(), role)
			d.Update(u, body{"current_team_id": 0})
		}
		return u
	}
	owner, admin := add("owner", "owner"), add("admin", "admin")
	for _, u := range []*store.Row{admin, owner} {
		b := x.login(u.Str("email"), rootPassword)
		b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
		b.refused(400, "root user cannot", "DELETE", "/ui/users/0", nil)
		b.refused(400, "your own account", "DELETE", "/ui/users/"+u.Str("id"), nil)
		if u == admin {
			b.refused(403, "higher role", "DELETE", "/ui/users/"+owner.Str("id"), nil)
		}
		for _, role := range []string{"admin", "member", ""} {
			target := add(u.Str("name")+"-target-"+role, role)
			b.must("DELETE", "/ui/users/"+target.Str("id"), nil)
			if d.Find("users", target.ID()) != nil {
				t.Error("not removed", role)
			}
		}
	}
}

func TestTeamLifecycle(t *testing.T) {
	x := start(t)
	d := x.app.DB
	u := x.user("operator@example.org")
	own := api.StoredTeam(d, u)
	if own <= 0 {
		t.Fatal("missing personal team")
	}
	d.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES (0,?,'owner')", u.ID())
	d.Update(u, body{"current_team_id": nil})
	if api.StoredTeam(d, u) != -1 {
		t.Fatal("missing team picker")
	}
	b := x.login(u.Str("email"), rootPassword)
	b.redirects("/", "/select-team")
	b.must("POST", "/ui/team/switch", body{"team": 0})
	b.sees("/team/admin", "Search users")
	if active := d.Find("users", u.ID()); active.Null("current_team_id") || api.StoredTeam(d, active) != 0 {
		t.Fatal("selection not saved")
	}
	_, token := api.CreateToken(d, u.ID(), 0, "test", []string{"write"}, nil)
	_, other := api.CreateToken(d, u.ID(), own, "personal", nil, nil)
	for _, remove := range []bool{true, false} {
		d.Exec("CREATE TRIGGER reject_revocation BEFORE DELETE ON personal_access_tokens BEGIN SELECT RAISE(ABORT,'reject'); END")
		func() {
			defer func() {
				if recover() == nil {
					t.Error("expected trigger failure")
				}
			}()
			if remove {
				account.Leave(x.app, d, 0, u.ID(), "removed")
			} else {
				account.SetRole(x.app, d, 0, u.ID(), "admin")
			}
		}()
		d.Exec("DROP TRIGGER reject_revocation")
		if account.Role(d, 0, u.ID()) != "owner" || d.Find("personal_access_tokens", token.ID()) == nil {
			t.Fatal("partial change")
		}
	}
	account.SetRole(x.app, d, 0, u.ID(), "admin")
	if d.Find("personal_access_tokens", token.ID()) != nil || !d.Exists("audit_events", "event='system.api_token.revoked' AND team_id=0") {
		t.Fatal("downgrade")
	}
	_, token = api.CreateToken(d, u.ID(), 0, "promoted", nil, nil)
	account.SetRole(x.app, d, 0, u.ID(), "owner")
	if d.Find("personal_access_tokens", token.ID()) == nil {
		t.Error("promotion revoked token")
	}
	account.SetRole(x.app, d, 0, u.ID(), "member")
	b.redirects("/team/admin", "/")
	account.Leave(x.app, d, 0, u.ID(), "removed")
	fresh := d.Find("users", u.ID())
	if !fresh.Null("current_team_id") || api.StoredTeam(d, fresh) != own || d.Find("personal_access_tokens", other.ID()) == nil {
		t.Error("wrong team cleared")
	}
}

func TestLiveAccess(t *testing.T) {
	x := start(t)
	db := x.app.DB
	own, stop := x.app.Events.Subscribe(0)
	defer stop()
	foreign, stopOther := x.app.Events.Subscribe(17)
	defer stopOther()
	host := db.Find("servers", 0)
	db.Update(host, body{"proxy": body{"type": "TRAEFIK", "status": "exited"}})
	select {
	case m := <-own:
		if m.Type != "servers" || m.UUID != host.UUID() {
			t.Error(m)
		}
	default:
		t.Error("missing server event")
	}
	select {
	case <-foreign:
		t.Error("foreign event")
	default:
	}
	if status, _ := x.browser().open("/events?team=0"); status != 401 {
		t.Error(status)
	}
	b := x.root()
	b.http.Timeout = 3 * time.Second
	res, err := b.http.Get(x.url + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	lines := bufio.NewScanner(res.Body)
	x.app.Events.Send(app.Message{Team: 0, Type: "before"})
	for lines.Scan() && !strings.HasPrefix(lines.Text(), "data:") {
	}
	if !strings.Contains(lines.Text(), "before") {
		t.Fatal(lines.Text(), lines.Err())
	}
	team := db.Create("teams", body{"name": "another"})
	db.Create("team_user", body{"user_id": 0, "team_id": team.ID(), "role": "owner"})
	b.must("POST", "/ui/team/switch", body{"team": team.ID()})
	x.app.Events.Send(app.Message{Team: 0, Type: "after"})
	for lines.Scan() {
		if strings.Contains(lines.Text(), "after") {
			t.Fatal("old team event delivered")
		}
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
}

func TestInvitationOrder(t *testing.T) {
	x := start(t)
	b := x.root()
	d := x.app.DB
	for _, v := range []struct{ email, role, via string }{{"carol", "member", "email"}, {"alice", "owner", "link"}, {"bob", "admin", "email"}} {
		d.Create("team_invitations", body{"email": v.email + "@example.test", "role": v.role, "via": v.via, "team_id": 0, "link": "https://example.test/" + v.email})
	}
	for key, order := range map[string]string{"": "cab", "email-asc": "abc", "role-desc": "abc", "role-asc": "cba", "via-desc": "abc", "link-asc": "cab"} {
		_, page := b.open("/team/members?sort=" + key)
		for _, c := range order {
			email := map[rune]string{'a': "alice", 'b': "bob", 'c': "carol"}[c] + "@example.test"
			var found bool
			_, page, found = strings.Cut(page, email)
			if !found {
				t.Fatal(key, email)
			}
		}
	}
}

func TestTeamNames(t *testing.T) {
	x := start(t)
	b := x.root()
	for name, want := range map[string]string{"Andras": "Andras Team", "O'Brien": "OBrien Team", "<b>Bob</b>": "Bob Team", "🚀": "Personal Team", strings.Repeat("a", 255): strings.Repeat("a", 250) + " Team"} {
		if got := app.PersonalTeamName(name); got != want {
			t.Errorf("%q: %q", name, got)
		}
		b.must("PATCH", "/ui/team", body{"name": want, "description": "Updated description"})
	}
	for _, bad := range []string{"O'Brien", "<b>Bob</b>"} {
		b.refused(422, "", "POST", "/ui/team", body{"name": bad})
	}
}

func TestSettingsNavigation(t *testing.T) {
	x := start(t)
	b := x.root()
	b.sees(x.resources()["application"], `class="side"`, "data-search", "Domains", "General")
	for asset, parts := range map[string][]string{
		"app.css": {"body > nav {", "height: 100vh; overflow: auto", "max-height: calc(100dvh - 2rem); overflow-y: auto"},
		"app.js":  {"#main nav a", "#main h2, #main h3", "links.has(label)", "Tab for global search", "field.focus()"},
	} {
		data, err := files.ReadFile("assets/" + asset)
		if err != nil {
			t.Fatal(err)
		}
		for _, part := range parts {
			if !strings.Contains(string(data), part) {
				t.Error(part)
			}
		}
	}
}

func TestAddressRanges(t *testing.T) {
	for raw, want := range map[string]string{
		"10.0.0.5,10.0.0.0/16,10.0.0.0/8, 192.0.2.1":  "10.0.0.0/8,192.0.2.1",
		"2001:db8::1,2001:db8::/48,2001:db8::/32,::1": "2001:db8::/32,::1",
		"2001:db8::1,10.0.0.1,0.0.0.0":                "0.0.0.0",
		"192.0.2.42/24,192.0.2.0/24,::1,::1/128":      "192.0.2.42/24,::1",
		"192.0.2.2,192.0.2.2":                         "192.0.2.2", "": "",
	} {
		list, bad := entries(raw, isRange)
		if got := strings.Join(withoutCovered(list), ","); len(bad) > 0 || got != want {
			t.Error(raw, got, bad)
		}
	}
	for _, invalid := range []string{"192.0.2.0/33", "192.0.2.0/-1", "::1/129", "0.0.0.0/invalid", "invalid.ip"} {
		if isRange(invalid) {
			t.Error(invalid)
		}
	}
}

func TestEmptyScenes(t *testing.T) {
	x := start(t)
	x.browser().sees("/login", `class="coast" aria-hidden="true"`)
	b := x.root()
	b.sees("/projects", "No projects yet.", `data-opens="new-project"`)
	for _, scene := range []string{"barge", "buoy", "net", "wind", "search", "light"} {
		html, err := render(Empty{scene, []any{Text("No entries."), Button{Label: "Add one", URL: "/new"}}})
		svg, _, found := strings.Cut(string(html), "</svg>")
		if err != nil || !found || len(svg) > 1494 || !strings.Contains(svg, `aria-hidden="true"`) || strings.Count(svg, "<path") < 2 || !strings.Contains(string(html), "No entries.") || !strings.Contains(string(html), "Add one") {
			t.Errorf("%s: %v %s", scene, err, html)
		}
	}
}

func TestStaleChallenge(t *testing.T) {
	x := start(t)
	guest := x.browser()
	guest.redirects("/two-factor-challenge", "/login")
	root := x.root()
	root.redirects("/two-factor-challenge", "/")
	if got := root.must("POST", "/ui/two-factor", body{"code": "000000"}); got["redirect"] != "/" {
		t.Fatal(got)
	}
	x.app.DB.Exec("UPDATE users SET force_password_reset=1 WHERE id=0")
	root.redirects("/two-factor-challenge", "/")
}

func TestTwoFactorSwitch(t *testing.T) {
	x := start(t)
	root := x.root()
	db := x.app.DB
	team := func(name string, required, member bool) int64 {
		r := db.Create("teams", body{"name": name, "is_two_factor_required": required, "show_boarding": false})
		if member {
			db.Create("team_user", body{"team_id": r.ID(), "user_id": 0, "role": "member"})
		}
		return r.ID()
	}
	open, locked, foreign := team("Available", false, true), team("Restricted", true, true), team("Hidden", false, false)
	db.Exec("UPDATE teams SET is_two_factor_required=1 WHERE id=0")
	root.sees("/select-team", "Available")
	for _, id := range []int64{locked, foreign} {
		if root.must("POST", "/ui/team/switch", body{"team": id})["redirect"] != "/two-factor-required" {
			t.Error(id)
		}
		root.sees("/two-factor-required", "Root Team")
	}
	root.must("POST", "/ui/team/switch", body{"team": open})
	root.sees("/projects", "Available")
	root.refused(403, "", "PATCH", "/ui/team", body{"is_two_factor_required": true})
	root.must("POST", "/ui/team/switch", body{"team": 0})
	root.redirects("/projects", "/two-factor-required")
	root.refused(403, "requires two-factor", "PATCH", "/ui/team", body{"is_two_factor_required": false})
	db.Exec("UPDATE users SET force_password_reset=1 WHERE id=0")
	root.redirects("/two-factor-required", "/force-password-reset")
	db.Exec("UPDATE users SET force_password_reset=0 WHERE id=0")

	// The canvas of another team checks the rule of that team.
	root.must("POST", "/ui/team/switch", body{"team": open})
	canvas := func(team int64) (int, string) {
		req, _ := http.NewRequest("GET", x.url+"/canvas/api/projects/canvas", nil)
		req.Header.Set("X-Canvas-Team", fmt.Sprint(team))
		res, err := root.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(raw)
	}
	for team, want := range map[int64]int{open: 200, 0: 403, locked: 403, foreign: 401} {
		if status, text := canvas(team); status != want || strings.Contains(text, "two-factor") != (want == 403) {
			t.Error(team, status, text)
		}
	}
	db.Exec("UPDATE users SET two_factor_confirmed_at='2026-01-01 00:00:00' WHERE id=0")
	if status, text := canvas(locked); status != 200 {
		t.Error(status, text)
	}
	db.Exec("UPDATE users SET two_factor_confirmed_at=NULL WHERE id=0")

	// A member that signs in with a provider has no password to confirm.
	root.must("POST", "/ui/team/switch", body{"team": 0})
	root.refused(423, "Confirm your password", "POST", "/ui/profile/two-factor", nil)
	db.Create("oauth_identities", body{"user_id": 0, "provider": "oidc", "issuer": "https://idp.example.com", "provider_user_id": "one", "email": "root@example.com"})
	root.must("POST", "/ui/profile/two-factor", nil)
}

func TestDashboardRedirectControl(t *testing.T) {
	x := start(t)
	b := x.root()
	for _, scheme := range []string{"http", "https"} {
		x.app.UpdateSettings(body{"fqdn": scheme + "://example.org"})
		if code, page := b.open("/settings"); code != 200 || strings.Contains(page, "Redirect HTTP to HTTPS") != (scheme == "https") {
			t.Fatal(scheme, code)
		}
	}
	b.must("PATCH", "/ui/settings", body{"is_dashboard_force_https_enabled": false})
	if x.app.Settings().Bool("is_dashboard_force_https_enabled") {
		t.Fatal("redirect remains enabled")
	}
}

func TestFormControls(t *testing.T) {
	for asset, parts := range map[string][]string{
		"app.js":  {"e.target.value.length >= e.target.dataset.submits", "dialog.showModal()", "onclick: () => dialog.close()", "dialog.remove()"},
		"app.css": {"min-height: 100vh", ".plain-page main", `input[autocomplete="one-time-code"]`, "letter-spacing: .6em"},
	} {
		raw, err := files.ReadFile("assets/" + asset)
		if err != nil {
			t.Fatal(err)
		}
		for _, part := range parts {
			if !strings.Contains(string(raw), part) {
				t.Error(part)
			}
		}
	}
}

func TestPasswordChangeAudit(t *testing.T) {
	x := start(t)
	b := x.root()
	fields := body{"current_password": "bad", "new_password": "An0ther!password", "new_password_confirmation": "An0ther!password"}
	b.refused(422, "incorrect", "POST", "/ui/profile/password", fields)
	fields["current_password"] = rootPassword
	b.must("POST", "/ui/profile/password", fields)
	if x.app.DB.Count("audit_events", "event='ui.user.password_changed' AND team_id=0 AND actor_id=0") != 1 || x.app.DB.Exists("audit_events", "metadata LIKE '%An0ther!password%'") {
		t.Fatal("password audit")
	}
}
