package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/account"
	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/oauth"
	"github.com/zontaggio/lighter/internal/session"
	"github.com/zontaggio/lighter/internal/store"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func (b *browser) beginOAuth(provider string) url.Values {
	b.Helper()
	status, to := b.open("/auth/" + provider + "/redirect")
	target, err := url.Parse(to)
	if err != nil || status != 302 || target.Query().Get("state") == "" {
		b.Fatalf("redirect %d %.100s", status, to)
	}
	return target.Query()
}

func TestOAuthSettings(t *testing.T) {
	x := start(t)
	b := x.root()
	const path = "/ui/settings/oauth/oidc"
	x.app.DB.Create("oauth_settings", body{"provider": "unsupported"})
	_, list := b.open("/settings/oauth")
	if !strings.Contains(list, "</svg> OpenID Connect") || strings.Contains(list, "/settings/oauth/unsupported") || strings.Index(list, "/settings/oauth/oidc") > strings.Index(list, "/settings/oauth/azure") {
		t.Fatal("provider list")
	}
	b.refused(404, "", "PATCH", "/ui/settings/oauth/unsupported", body{"enabled": true})
	b.must("PATCH", "/ui/settings/oauth", body{"disable_registration_when_oauth_enabled": true})
	if !x.app.DB.Exists("audit_events", "event='ui.instance.authentication.updated' AND team_id IS NULL") {
		t.Error("missing instance audit")
	}
	b.refused(422, "not complete", "PATCH", path, body{"enabled": true})
	b.refused(422, "must end", "PATCH", path, body{"redirect_uri": "https://site.example/auth/github/callback"})
	b.refused(422, "openid", "PATCH", path, body{"enabled": true, "client_id": "id", "client_secret": "very-private", "base_url": "https://id.example", "scopes": "email"})
	b.must("PATCH", path, body{"scopes": "openid, email profile groups", "custom_label": "Login with Okta", "enabled": true, "client_secret": ""})
	x.browser().sees("/login", "Login with Okta")
	if got := oauth.Scopes(x.app.DB.One("oauth_settings", "provider='oidc'")); got != "openid email profile groups" {
		t.Error(got)
	}
	_, page := b.open("/settings/oauth/oidc")
	if strings.Contains(page, "very-private") || strings.Contains(store.String(x.app.DB.Value("SELECT client_secret FROM oauth_settings WHERE provider='oidc'")), "very-private") {
		t.Fatal("secret exposed")
	}
	b.sees("/settings/oauth", "OpenID Connect", "Enabled")
	b.refused(422, "invalid", "PATCH", path, body{"base_url": "file:///wrong"})
	b.refused(422, "not complete", "PATCH", path, body{"client_id": ""})
	if x.app.DB.Exists("oauth_settings", "provider='oidc' AND enabled=1") {
		t.Error("incomplete provider still enabled")
	}
	b.must("PATCH", path, body{"client_id": "id", "redirect_uri": "https://site.example/auth/oidc/callback", "enabled": true})
	x.login(x.user("test@site.com").Str("email"), rootPassword).refused(403, "", "PATCH", path, body{"enabled": false})
}

func TestOAuthGitlab(t *testing.T) {
	x := start(t)
	b := x.browser()
	root := x.root()
	const path = "/ui/settings/oauth/gitlab"
	if status, _ := b.open("/auth/gitlab/redirect"); status != 403 {
		t.Fatal(status)
	}
	b.redirects("/auth/gitlab/callback", "/login?notice=oauth")
	root.must("PATCH", path, body{"enabled": true, "client_id": "id", "client_secret": "secret", "base_url": "https://GIT.example:443/path/"})
	raw := body{"id": 13, "email": "New@site.com"}
	x.app.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		switch r.URL.String() {
		case "https://git.example/path/oauth/token":
			if r.FormValue("client_secret") == "secret" {
				return 200, `{"access_token":"test"}`
			}
		case "https://git.example/path/api/v4/user":
			if r.Header.Get("Authorization") == "Bearer test" {
				v, _ := json.Marshal(raw)
				return 200, string(v)
			}
		}
		t.Errorf("unexpected %v", r.URL)
		return 400, ""
	})
	login := func(want string) {
		q := b.beginOAuth("gitlab")
		if q.Get("redirect_uri") != account.BaseURL(x.app)+"/auth/gitlab/callback" {
			t.Fatal(q)
		}
		b.redirects("/auth/gitlab/callback?state=old", "/login?notice=callback")
		b.redirects("/auth/gitlab/callback?code=ok&state="+q.Get("state"), want)
	}
	login("/login?notice=unverified")
	raw["confirmed_at"] = "2026"
	login("/login?notice=registration")
	root.must("PATCH", path, body{"allow_registration": true, "auto_join_root_team": true})
	login("/")
	b.sees("/profile", "Signed in with SSO", "Email is managed by your SSO provider.")
	b.redirects("/profile/passkeys/confirm", "/profile")
	if _, page := b.open("/profile"); strings.Contains(page, "Change email") {
		t.Error("SSO email editable")
	}
	b.refused(400, "managed by SSO", "POST", "/ui/profile/email", body{"new_email": "other@test.com"})
	db := x.app.DB
	u := db.One("users", "email='new@site.com'")
	if u == nil || account.Role(db, 0, u.ID()) != "member" || db.Count("team_user", "user_id=?", u.ID()) != 1 {
		t.Fatal("root team provisioning")
	}
	if !db.Exists("audit_events", "event='auth.user.registered' AND actor_id=? AND json_extract(metadata,'$.via')='oauth' AND json_extract(metadata,'$.provider')='gitlab'", u.ID()) {
		t.Fatal("missing OAuth registration audit")
	}
	raw["id"] = 14
	login("/login?notice=linked")
	db.Update(u, body{"two_factor_confirmed_at": "2026-01-01 00:00:00"})
	raw["id"] = 13
	raw["email"] = "root@example.com"
	delete(raw, "confirmed_at")
	login("/two-factor-challenge")
	b.redirects("/profile", "/login")
}

func TestOIDC(t *testing.T) {
	x := start(t)
	root, b := x.root(), x.browser()
	root.must("PATCH", "/ui/settings/oauth/oidc", body{"enabled": true, "client_id": "id", "client_secret": "secret", "base_url": "https://id.example", "require_email_verified": false})
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	enc := base64.RawURLEncoding.EncodeToString
	part := func(m body) string { raw, _ := json.Marshal(m); return enc(raw) }
	claims := body{"iss": "https://id.example", "sub": "one", "aud": "id", "exp": store.Now().Unix() + 120, "email": "root@example.com"}
	var q url.Values
	exchanges := 0
	info := `{"sub":"one","email":"other@example.com","email_verified":true}`
	x.app.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			return 200, `{"issuer":"https://id.example","authorization_endpoint":"https://id.example/auth","token_endpoint":"https://id.example/token","userinfo_endpoint":"https://id.example/me","jwks_uri":"https://id.example/keys"}`
		case "/keys":
			return 200, `{"keys":[{"kid":"a","kty":"EC","crv":"P-256","x":"` + enc(key.X.FillBytes(make([]byte, 32))) + `","y":"` + enc(key.Y.FillBytes(make([]byte, 32))) + `"}]}`
		case "/token":
			exchanges++
			hash := sha256.Sum256([]byte(r.FormValue("code_verifier")))
			if enc(hash[:]) != q.Get("code_challenge") {
				t.Error("PKCE")
			}
			signed := part(body{"alg": "ES256", "kid": "a"}) + "." + part(claims)
			digest := sha256.Sum256([]byte(signed))
			a, b, _ := ecdsa.Sign(rand.Reader, key, digest[:])
			sig := make([]byte, 64)
			a.FillBytes(sig[:32])
			b.FillBytes(sig[32:])
			return 200, `{"access_token":"test","id_token":"` + signed + "." + enc(sig) + `"}`
		case "/me":
			return 200, info
		}
		return 400, ""
	})
	login := func(want string) {
		q = b.beginOAuth("oidc")
		claims["nonce"] = q.Get("nonce")
		b.redirects("/auth/oidc/callback?code=a&state="+q.Get("state"), want)
	}
	old := b.beginOAuth("oidc")
	fresh := b.beginOAuth("oidc")
	for _, key := range []string{"state", "nonce", "code_challenge"} {
		if old.Get(key) == "" || fresh.Get(key) == old.Get(key) {
			t.Error("reused", key)
		}
	}
	b.redirects("/auth/oidc/callback?code=a&state="+old.Get("state"), "/login?notice=callback")
	q = b.beginOAuth("oidc")
	req, _ := http.NewRequest("GET", x.url, nil)
	for _, cookie := range b.http.Jar.Cookies(req.URL) {
		req.AddCookie(cookie)
	}
	expired := x.web.api.Sessions.Get(req)
	expired.Data["until"] = "1"
	x.web.api.Sessions.Save(expired)
	b.redirects("/auth/oidc/callback?code=a&state="+q.Get("state"), "/login?notice=callback")
	if exchanges != 0 {
		t.Fatal("stale OIDC flow reached token exchange")
	}
	login("/login?notice=unverified")
	claims["xms_edov"] = true
	claims["aud"] = "other"
	login("/login?notice=callback")
	claims["aud"] = "id"
	info = `{"sub":"two"}`
	login("/login?notice=callback")
	info = `{"sub":"one"}`
	login("/")
	b.sees("/profile", "OIDC")
}

func TestOAuthInvitation(t *testing.T) {
	x := start(t)
	root := x.root()
	db := x.app.DB
	root.must("POST", "/ui/team/invitations", body{"role": "member", "email": "new@site.com"})
	root.must("PATCH", "/ui/settings/oauth/discord", body{"enabled": true, "client_id": "id", "client_secret": "secret"})
	x.app.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		if r.Method == "POST" {
			return 200, `{"access_token":"test"}`
		}
		return 200, `{"id":"a","verified":true,"email":"new@site.com"}`
	})
	b := x.browser()
	login := func(want string) {
		q := b.beginOAuth("discord")
		b.redirects("/auth/discord/callback?code=a&state="+q.Get("state"), want)
	}
	u := db.One("users", "email='new@site.com'")
	db.Update(u, body{"force_password_reset": false})
	login("/login?notice=used")
	team := db.One("team_user", "user_id=? AND role='owner'", u.ID()).Int("team_id")
	db.Create("team_user", body{"team_id": team, "user_id": 0, "role": "member"})
	account.Invite(x.app, db, db.Find("teams", team), "extra@site.com", "member", "link", nil)
	db.Update(u, body{"force_password_reset": true, "two_factor_secret": app.Secret(10)})
	login("/")
	u = db.Find("users", u.ID())
	if !u.Blank("password") || u.Bool("force_password_reset") || u.Bool("created_by_invitation") || !u.Blank("two_factor_secret") {
		t.Fatal("handover incomplete")
	}
	if db.Exists("team_invitations", "team_id=?", team) || account.Role(db, team, 0) != "" || account.Role(db, team, u.ID()) != "owner" {
		t.Fatal("unexpected access to the personal team after SSO handover")
	}
}

func TestOAuthTeamSelection(t *testing.T) {
	x := start(t)
	db := x.app.DB
	root, b := x.root(), x.browser()
	root.must("PATCH", "/ui/settings/oauth/discord", body{"enabled": true, "client_id": "id", "client_secret": "secret"})
	u := x.user("member@example.com")
	team := db.Ints("SELECT team_id FROM team_user WHERE user_id=?", u.ID())[0]
	db.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", u.ID())
	guest := x.user("guest@example.org")
	db.Create("team_user", body{"team_id": team, "user_id": guest.ID(), "role": "member"})
	db.Create("team_invitations", body{"team_id": team, "email": "invite@example.org", "role": "member", "link": "fixture"})
	db.Create("passkeys", body{"user_id": u.ID(), "credential_id": "fixture", "name": "fixture", "credential": body{}})
	_, token := api.CreateToken(db, u.ID(), team, "fixture", []string{"read"}, nil)
	old := x.login(u.Str("email"), rootPassword)
	x.app.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		if r.Method == "POST" {
			return 200, `{"access_token":"test"}`
		}
		return 200, `{"id":"1","verified":true,"email":"MEMBER@example.com"}`
	})
	login := func() {
		q := b.beginOAuth("discord")
		addr, _ := url.Parse(x.url)
		before := b.http.Jar.Cookies(addr)[0].Value
		b.redirects("/auth/discord/callback?code=ok&state="+q.Get("state"), "/")
		if b.http.Jar.Cookies(addr)[0].Value == before {
			t.Error("session not regenerated")
		}
	}
	login()
	b.redirects("/", "/select-team")
	old.redirects("/profile", "/login")
	if !db.Find("users", u.ID()).Null("password") {
		t.Fatal("unverified local password survived")
	}
	if db.Find("users", u.ID()).Null("email_verified_at") || db.Find("personal_access_tokens", token.ID()) != nil || db.Exists("passkeys", "user_id=?", u.ID()) || db.Exists("team_invitations", "team_id=?", team) || db.Count("team_user", "team_id=?", team) != 1 {
		t.Fatal("unverified account access survived the handover")
	}
	b.must("POST", "/ui/team/switch", body{"team": team})
	login()
	b.sees("/team", "member Team")
	if db.Find("users", u.ID()).Int("current_team_id") != team {
		t.Error("lost last team")
	}
	b.must("POST", "/ui/team/switch", body{"team": 0})
	login()
	b.sees("/team", "Root Team")
}

func TestOAuthFirstUser(t *testing.T) {
	x := start(t)
	db := x.app.DB
	x.root().must("PATCH", "/ui/settings/oauth/gitlab", body{"enabled": true, "client_id": "id", "client_secret": "secret", "allow_registration": true, "auto_join_root_team": true})
	db.Exec("DELETE FROM team_user")
	db.Exec("DELETE FROM users")
	x.app.UpdateSettings(body{"is_registration_enabled": true})
	x.app.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		if r.Method == "POST" {
			return 200, `{"access_token":"test"}`
		}
		return 200, `{"id":42,"confirmed_at":"now","email":"owner@example.com"}`
	})
	b := x.browser()
	q := b.beginOAuth("gitlab")
	b.redirects("/auth/gitlab/callback?code=ok&state="+q.Get("state"), "/")
	if account.Role(db, 0, 0) != "owner" || x.app.Settings().Bool("is_registration_enabled") {
		t.Fatal("root provisioning")
	}
}

func TestIdentityBinding(t *testing.T) {
	x := start(t)
	d := x.app.DB
	u := x.user("verified@example.com")
	d.Update(u, body{"email_verified_at": store.Now()})
	before := u.Str("password")
	r := d.New("oauth_settings", body{"provider": "oidc", "require_email_verified": false})
	i := oauth.Identity{Issuer: "https://one.example", Subject: "42", Email: u.Str("email")}
	if _, notice := account.OAuth(x.app, d, r, &i); notice != "unverified" {
		t.Fatal(notice)
	}
	i.Verified = true
	results := make(chan *store.Row, 2)
	for range 2 {
		go func() { user, _ := account.OAuth(x.app, d, r, &i); results <- user }()
	}
	for range 2 {
		if got := <-results; got == nil || got.ID() != u.ID() || got.Str("password") != before {
			t.Fatal("verified account changed")
		}
	}
	if d.Count("oauth_identities", "user_id=?", u.ID()) != 1 {
		t.Fatal("duplicate identity")
	}
	if d.Count("audit_events", "event='auth.user.oauth_identity_linked' AND actor_id=? AND json_extract(metadata,'$.issuer')=?", u.ID(), i.Issuer) != 1 {
		t.Fatal("missing or duplicate identity link audit")
	}
	i.Issuer = "https://two.example"
	if _, notice := account.OAuth(x.app, d, r, &i); notice != "linked" {
		t.Fatal("second issuer", notice)
	}
	i.Issuer = "https://one.example"
	i.Email = "other@example.com"
	i.Verified = false
	if got, notice := account.OAuth(x.app, d, r, &i); notice != "" || got.ID() != u.ID() || got.Str("email") != u.Str("email") {
		t.Fatal("identity moved")
	}
	b := x.login(u.Str("email"), rootPassword)
	b.must("POST", "/ui/profile/two-factor", nil)
}

func TestOAuthInstanceAndConfirmation(t *testing.T) {
	x := start(t)
	d := x.app.DB
	for _, name := range []string{"gitlab", "oidc", "azure"} {
		u := x.user(name + "@example.org")
		d.Update(u, body{"email_verified_at": store.Now()})
		c := api.Ctx{App: x.app, DB: d, Session: &session.Session{}, Actor: &access.Actor{DB: d, User: u}}
		x.app.UpdateSettings(body{"disable_two_step_confirmation": false})
		if c.SkipsPassword() || c.SecurityConfirmed() {
			t.Fatal("unlinked password skipped")
		}
		x.app.UpdateSettings(body{"disable_two_step_confirmation": true})
		if !c.SkipsPassword() || c.SecurityConfirmed() {
			t.Fatal("security action bypass")
		}
		x.app.UpdateSettings(body{"disable_two_step_confirmation": false})
		r := d.New("oauth_settings", body{"provider": name, "require_email_verified": false})
		i := oauth.Identity{Issuer: "one", Subject: "subject", Email: u.Str("email"), Verified: true, Raw: body{"sub": "subject"}}
		results := make(chan *store.Row, 2)
		for range 2 {
			go func() { v, _ := account.OAuth(x.app, d, r, &i); results <- v }()
		}
		for range 2 {
			if got := <-results; got == nil || got.ID() != u.ID() {
				t.Fatal(name, "concurrent link")
			}
		}
		if !c.SkipsPassword() || !c.SecurityConfirmed() || c.Session.PasswordConfirmed() {
			t.Error(name, "linked confirmation")
		}
		i.Issuer = "two"
		if _, notice := account.OAuth(x.app, d, r, &i); notice != "linked" {
			t.Error(name, "new issuer", notice)
		}
		if d.Count("oauth_identities", "user_id=?", u.ID()) != 1 || d.One("oauth_identities", "user_id=?", u.ID()).Map("raw_claims")["sub"] != "subject" {
			t.Error(name, "claims")
		}
	}
}
