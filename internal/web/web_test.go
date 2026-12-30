package web

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"jangada/internal/account"
	"jangada/internal/api"
	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/store"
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
	r.Header.Set("X-Requested-With", "Jangada")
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
		/canvas/tags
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
		/servers/canvas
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
		/servers/new
		/servers/new/manual
		/destinations
		/fleet
		/shared-variables/team/canvas
		/sources
		/storages
		/tags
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
	for _, p := range []string{"/settings", "/settings/advanced", "/settings/email", "/settings/updates"} {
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
	b.redirects("/", "/onboarding")
	b.must("POST", "/ui/onboarding/skip", nil)
	b.sees("/team", "Ana Team")
	x.browser().refused(429, "Too many registration attempts", "POST", "/ui/register", body{"name": "Eva", "email": "eva@example.com", "password": "Aa1!aaaa", "password_confirmation": "Aa1!aaaa"})
	// While a sign-in provider is on, it can be the only way to register.
	x.app.UpdateSettings(body{"disable_registration_when_oauth_enabled": true})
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
	x.web.RootWindowEnds = time.Now().Add(-time.Second)
	in := body{"name": "Ana", "email": "ana@example.com", "password": "Aa1!aaaa", "password_confirmation": "Aa1!aaaa"}
	b.refused(422, "setup window", "POST", "/ui/register", in)
	x.web.RootWindowEnds = time.Now().Add(time.Minute)
	if out := b.must("POST", "/ui/register", in); out["redirect"] != "/settings" {
		t.Errorf("the first user goes to %v", out["redirect"])
	}
	if x.app.DB.Find("users", 0) == nil || account.Role(x.app.DB, 0, 0) != "owner" || x.app.Settings().Bool("is_registration_enabled") {
		t.Error("the first user is not the root user, or the registration stays open")
	}
}

func TestPasswordReset(t *testing.T) {
	x := start(t)
	mail := make(chan map[string]string, 2)
	x.web.Mail = func(to, event string, data map[string]string) error {
		data["to"] = to
		mail <- data
		return nil
	}
	old := x.root()
	b := x.browser()
	b.refused(400, "Transactional emails are not active", "POST", "/ui/forgot-password", body{"email": "root@example.com"})
	x.app.UpdateSettings(body{"smtp_enabled": true})
	b.must("POST", "/ui/forgot-password", body{"email": "nobody@example.com"})
	b.must("POST", "/ui/forgot-password", body{"email": "Root@example.com"})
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
	b.sees(link.RequestURI(), "Reset password")
	token := strings.TrimPrefix(link.Path, "/reset-password/")
	in := body{"email": "root@example.com", "token": token, "password": "N3w!password", "password_confirmation": "N3w!password"}
	b.refused(422, "token is invalid", "POST", "/ui/reset-password", body{"email": "root@example.com", "token": "x", "password": "N3w!password", "password_confirmation": "N3w!password"})
	b.must("POST", "/ui/reset-password", in)
	b.refused(422, "token is invalid", "POST", "/ui/reset-password", in)
	old.redirects("/profile", "/login") // the reset ends every session
	x.login("root@example.com", "N3w!password")
}

func TestInvitationOfNewUser(t *testing.T) {
	x := start(t)
	root := x.root()
	root.sees("/team/members", "Invite member")
	show := root.must("POST", "/ui/team/invitations", body{"email": "New@example.com", "role": "admin", "via": "link"})["show"].(map[string]any)
	root.refused(400, "Pending invitation already exists", "POST", "/ui/team/invitations", body{"email": "new@example.com", "role": "member"})
	root.refused(400, "already a member", "POST", "/ui/team/invitations", body{"email": "root@example.com", "role": "member"})
	link, _ := url.Parse(show["value"].(string))
	b := x.browser()
	b.sees(link.RequestURI(), "Root Team", "Accept invitation")
	token := body{"token": link.Query().Get("token")}
	b.must("POST", "/ui/auth/link", token)
	b.redirects("/", "/force-password-reset")
	b.sees("/force-password-reset", "Save password")
	b.refused(403, "Set a new password", "POST", "/v1/projects", body{"name": "early"})
	b.must("POST", "/ui/force-password", body{"password": "N3w!password", "password_confirmation": "N3w!password"})
	b.sees("/team", "Root Team")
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
	root.must("DELETE", "/ui/team/members/"+id, nil)
	b.sees("/team", "new Team")
}

func TestInvitationOfKnownUser(t *testing.T) {
	x := start(t)
	root := x.root()
	u := x.user("ana@example.com")
	ana, other := x.login("ana@example.com", rootPassword), x.login(x.user("eva@example.com").Str("email"), rootPassword)
	link := func() string {
		show := root.must("POST", "/ui/team/invitations", body{"email": "ana@example.com", "role": "member", "access": []any{body{"scope": "team", "uuid": nil, "levels": []any{"read", "write"}}}})["show"].(map[string]any)
		to, _ := url.Parse(show["value"].(string))
		return to.RequestURI()
	}
	first := link()
	path, _, _ := strings.Cut(first, "?")
	if status, _ := other.open(first); status != 400 {
		t.Errorf("another user sees the invitation: %d", status)
	}
	if status, _ := ana.open(path); status != 400 { // the address is not verified, so the token of the link is needed
		t.Errorf("the invitation without its token = %d", status)
	}
	x.app.DB.Exec("UPDATE team_invitations SET created_at = ?", store.Now().AddDate(0, 0, -4))
	if status, page := ana.open(first); status != 400 || !strings.Contains(page, "Invitation expired.") {
		t.Errorf("the expired invitation = %d", status)
	}
	first = link()
	path, query, _ := strings.Cut(first, "?")
	ana.sees(first, "Accept invitation")
	ana.must("POST", "/ui"+path, body{"token": strings.TrimPrefix(query, "token=")})
	ana.sees("/team", "Root Team")
	if got := x.app.DB.Value("SELECT access FROM team_user WHERE team_id = 0 AND user_id = ?", u.ID()); !strings.Contains(store.String(got), "write") {
		t.Errorf("access = %v", got)
	}
	ana.must("POST", "/v1/projects", body{"name": "allowed"})
}

func TestTeamNeedsTwoFactor(t *testing.T) {
	x := start(t)
	root := x.root()
	root.refused(400, "Enable two-factor authentication on your profile", "PATCH", "/ui/team", body{"is_two_factor_required": true})
	x.app.DB.Exec("UPDATE teams SET is_two_factor_required = 1 WHERE id = 0")
	root.redirects("/projects", "/two-factor-required")
	root.sees("/select-team", "Root Team")
	root.refused(403, "requires two-factor", "GET", "/v1/projects", nil)
	root.refused(423, "Confirm your password", "POST", "/ui/profile/two-factor", nil)
	root.refused(422, "password is incorrect", "POST", "/ui/confirm-password", body{"password": "wrong"})
	root.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	root.must("POST", "/ui/profile/two-factor", nil)
	_, page := root.open("/two-factor-required")
	if !regexp.MustCompile(`<svg[^>]+aria-label="QR code"`).MatchString(page) {
		t.Error("the page has no QR code")
	}
	root.refused(422, "code was invalid", "POST", "/ui/profile/two-factor/confirm", body{"code": "000000"})
	x.app.DB.Exec("UPDATE users SET two_factor_confirmed_at = '2026-01-01 00:00:00'")
	root.sees("/projects", "<h1>")
}

func TestEmailChange(t *testing.T) {
	x := start(t)
	x.app.UpdateSettings(body{"smtp_enabled": true})
	x.user("ana@example.com")
	b := x.root()
	b.refused(422, "already been taken", "POST", "/ui/profile/email", body{"new_email": "ana@example.com"})
	b.must("POST", "/ui/profile/email", body{"new_email": "Next@example.com"})
	b.refused(429, "Please wait", "POST", "/ui/profile/email", body{"new_email": "next@example.com"})
	b.refused(400, "more minutes", "POST", "/ui/profile/email/resend", nil)
	b.refused(400, "Invalid or expired", "POST", "/ui/profile/email/verify", body{"code": "x"})
	b.must("POST", "/ui/profile/email/verify", body{"code": x.app.DB.Find("users", 0).Str("email_change_code")})
	x.login("next@example.com", rootPassword)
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
	root.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	root.refused(400, "root user cannot", "DELETE", "/ui/users/0", nil)
	root.must("DELETE", "/ui/users/"+ana.Str("id"), nil)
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
	x.app.DB.Delete(x.app.DB.One("projects", "name = 'kept'"))
	e.sees("/team/danger", "Delete team")
	e.must("DELETE", "/ui/team", nil)
	e.must("DELETE", "/ui/profile", nil)
	if x.app.DB.Exists("teams", "id != 0") {
		t.Error("the teams of deleted users are still there")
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
	b.must("PATCH", "/ui/settings/advanced", body{"allowed_ips": "10.0.0.1, 10.0.0.0/8,::1"})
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
	b.refused(422, "Could not detect", "POST", "/ui/settings/detect", nil)
	x.app.HTTP = apptest.HTTP(func(r *http.Request) (int, string) { return 200, "203.0.113.1\n" })
	b.must("POST", "/ui/settings/detect", nil)
	b.sees("/settings", "203.0.113.1")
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

func TestAppearance(t *testing.T) {
	x := start(t)
	b := x.root()
	b.sees("/profile/appearance", "Color theme", "UI scale", "Navigation style", "Share code", "Chart times")
	b.refused(422, "hex", "PATCH", "/ui/profile/appearance", body{"share": "red,blue,green,white"})
	b.must("PATCH", "/ui/profile/appearance", body{"console": "nord", "scale": "90", "width": "full", "times": "utc", "share": "#123456,#234567,#345678,#456789"})
	b.sees("/profile", `data-console="nord"`, `data-scale="90"`, `data-theme="custom"`, `data-width="full"`, `data-chart-times="utc"`, "--bg:#456789")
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
	for _, q := range []string{"production", "web.example.com", "blog"} {
		if len(b.must("GET", "/ui/search?q="+q, nil)["items"].([]any)) == 0 {
			t.Error(q)
		}
	}
	for q, want := range map[string]string{"new+postgres": "?type=postgresql", "new+compose": "?type=compose", "new+grafana": "?type=service&template=grafana"} {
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
	b.must("POST", "/ui/verify", nil)
	select {
	case link := <-mail:
		u, _ := url.Parse(link)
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
	b.must("POST", "/ui/team", body{"name": "Studio"})
	b.sees("/team", "Studio", "Delete team")
	req, _ := http.NewRequest("POST", x.url+"/api/v1/projects", strings.NewReader(`{"name":"wrong-team"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "Jangada")
	req.Header.Set("X-Page-Team", "0")
	res, err := b.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 409 || x.app.DB.Exists("projects", "name='wrong-team'") {
		t.Fatal("stale page changed teams")
	}
	b.must("PATCH", "/ui/team", body{"name": "Workshop"})
	b.sees("/select-team", "Workshop", "Root Team")
	b.must("POST", "/ui/team/switch", body{"team": 0})
	b.sees("/team", "Root Team")
}

func TestReminders(t *testing.T) {
	x := start(t)
	b := x.root()
	b.sees("/", "Safer database imports", "Support Coolify", "Set up notifications")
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
}
