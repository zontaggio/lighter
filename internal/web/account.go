package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html/template"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zontaggio/lighter/internal/account"
	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/oauth"
	"github.com/zontaggio/lighter/internal/session"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

type body = map[string]any

func (s *Server) accountPages() {
	s.oauthPages()
	s.passkeyPages()
	s.guest("/login", s.loginPage)
	s.guest("/register", s.registerPage)
	s.guest("/two-factor-challenge", s.challengePage)
	s.guest("/forgot-password", s.forgotPage)
	s.guest("/reset-password/{token}", s.resetPage)
	s.guest("/auth/link", s.linkPage)
	s.page("/verify", s.verifyPage)
	s.page("/email/verify/{id}/{hash}", s.verifyLink)
	s.page("/invitations/{uuid}", s.invitationPage)
	s.page("/force-password-reset", s.forcePage)
	s.page("/select-team", s.selectTeamPage)
	s.page("/two-factor-required", s.twoFactorPage)
	s.page("/onboarding", s.onboardingPage)
	s.page("/profile", s.profilePage)
	s.page("/profile/appearance", s.appearancePage)
	s.api.UI("PATCH /profile/appearance", api.InSetup, s.saveAppearance)

	ui := s.api.UI
	ui("POST /login", api.Always, s.login)
	ui("POST /two-factor", api.Always, s.secondFactor)
	ui("POST /register", api.Always, s.register)
	ui("POST /forgot-password", api.Always, s.forgot)
	ui("POST /reset-password", api.Always, s.reset)
	ui("POST /auth/link", api.Always, s.acceptLink)
	ui("POST /logout", api.Always, func(c *api.Ctx) (int, any) { c.API.Sessions.End(c.W, c.R); return 200, body{} })
	ui("GET /confirmed", api.InSetup, func(c *api.Ctx) (int, any) {
		return 200, body{"passkey": canConfirm(c), "confirmed": c.SkipsPassword(), "security": c.SecurityConfirmed()}
	})
	ui("POST /confirm-password", api.InSetup, func(c *api.Ctx) (int, any) {
		c.ConfirmPassword(c.Str("password"))
		confirmed(c)
		return 200, body{}
	})
	ui("POST /force-password", api.InSetup, s.forcePassword)
	ui("POST /team/switch", api.InSetup, func(c *api.Ctx) (int, any) {
		c.Check([]string{"team"}, valid.Rules{"team": {"required", "integer", "min:0"}})
		target := store.ToInt(c.In["team"])
		if c.NeedsTwoFactor() && (!c.Actor.Member(target) || c.DB.Exists("teams", "id=? AND is_two_factor_required=1", target)) {
			return 200, body{"redirect": "/two-factor-required"}
		}
		c.SwitchTeam(target)
		return 200, body{"redirect": "/"}
	})
	ui("POST /invitations/{uuid}", api.InSetup, s.acceptInvitation)
	ui("POST /verify", api.InSetup, s.sendVerification)
	ui("POST /onboarding/skip", api.Ready, func(c *api.Ctx) (int, any) {
		if c.Actor.Admin(c.Team) {
			c.DB.Update(c.DB.Find("teams", c.Team), body{"show_boarding": false})
		}
		return 200, body{}
	})
	ui("PATCH /profile", api.InSetup, s.saveProfile)
	ui("POST /profile/password", api.InSetup, s.changePassword)
	ui("POST /profile/email", api.InSetup, s.askEmail)
	ui("POST /profile/email/resend", api.InSetup, s.askEmailAgain)
	ui("POST /profile/email/verify", api.InSetup, s.changeEmail)
	ui("DELETE /profile/email", api.InSetup, func(c *api.Ctx) (int, any) { clearEmailChange(c); return 200, body{} })
	ui("POST /profile/two-factor", api.InSetup, func(c *api.Ctx) (int, any) {
		c.NeedPasswordAlways()
		account.StartTwoFactor(c.DB, c.Actor.User)
		c.Audit("auth.user.two_factor_enabled", body{"team_id": c.Team})
		return 200, body{}
	})
	ui("POST /profile/two-factor/confirm", api.InSetup, func(c *api.Ctx) (int, any) {
		if !account.ConfirmTwoFactor(c.App, c.DB, c.Actor.User, c.Str("code")) {
			panic(app.Invalid("code", "The provided two factor authentication code was invalid."))
		}
		c.Audit("auth.user.two_factor_confirmed", body{"team_id": c.Team})
		c.Session.Data = map[string]string{"codes": "show"}
		c.API.Sessions.Save(c.Session)
		return 200, body{}
	})
	ui("DELETE /profile/two-factor", api.InSetup, func(c *api.Ctx) (int, any) {
		c.NeedPasswordAlways()
		account.StopTwoFactor(c.DB, c.Actor.User)
		c.Audit("auth.user.two_factor_disabled", body{"team_id": c.Team})
		return 200, body{}
	})
	ui("POST /profile/recovery-codes", api.InSetup, func(c *api.Ctx) (int, any) {
		c.NeedPasswordAlways()
		account.RenewRecoveryCodes(c.DB, c.Actor.User)
		c.Audit("auth.user.recovery_codes_regenerated", body{"team_id": c.Team})
		c.Session.Data = map[string]string{"codes": "show"}
		c.API.Sessions.Save(c.Session)
		return 200, body{}
	})
	ui("DELETE /profile", api.InSetup, func(c *api.Ctx) (int, any) {
		c.NeedPassword()
		if why := account.AccountBlockers(c.DB, c.Actor.User); len(why) > 0 {
			c.Fail(400, strings.Join(why, " "))
		}
		account.DeleteUser(c.App, c.DB, c.Actor.User)
		c.Audit("ui.user.account_deleted", body{"resource": "user"})
		c.API.Sessions.End(c.W, c.R)
		return 200, body{}
	})
}

// ---- login

// tooMany counts an attempt and ends the request above the limit. Text can have %d for the seconds.
func (s *Server) tooMany(key string, max int, period time.Duration, text string) {
	if n, left := s.Limits.Hit(key, period); n > max {
		if strings.Contains(text, "%d") {
			text = fmt.Sprintf(text, int(left/time.Second)+1)
		}
		panic(app.Fail(429, text))
	}
}

func confirmed(c *api.Ctx) {
	c.Session.ConfirmedAt = store.Now().Unix()
	c.API.Sessions.Save(c.Session)
}

func (s *Server) passwordRegistration() bool {
	settings := s.Settings()
	if !settings.Bool("is_registration_enabled") {
		return false
	}
	return !settings.Bool("disable_registration_when_oauth_enabled") || !s.DB.Exists("oauth_settings", "enabled = 1")
}

func (s *Server) loginPage(c *api.Ctx) *Page {
	if signedIn(c) {
		goTo("/")
	}
	if s.passwordRegistration() && s.DB.Count("users", "1") == 0 {
		goTo("/register")
	}
	p := &Page{Title: "Login", Coast: true}
	switch c.R.URL.Query().Get("notice") {
	case "invitation":
		p.Body = append(p.Body, Alert{Kind: "bad", Text: "Invitation has expired or been revoked."})
	case "reset":
		p.Body = append(p.Body, Alert{Kind: "ok", Text: "Your password has been reset. Log in with the new one."})
	case "callback":
		p.Body = append(p.Body, Alert{Kind: "bad", Text: "Failed to process callback from login provider."})
	case "linked":
		p.Body = append(p.Body, Alert{Kind: "bad", Text: "This account already uses another sign-in method. Sign in with that method."})
	case "used":
		p.Body = append(p.Body, Alert{Kind: "bad", Text: "An invitation created this account, and it is already in use. Sign in with its password, or reset the password with the email link, then sign in with this provider. If email is not set up, ask your administrator."})
	case "unverified":
		p.Body = append(p.Body, Alert{Kind: "bad", Text: "Your sign-in provider did not verify your email address. Verify it with the provider and try again."})
	case "registration":
		p.Body = append(p.Body, Alert{Kind: "bad", Text: "Registration is disabled. Please contact the administrator."})
	case "oauth":
		p.Body = append(p.Body, Alert{Kind: "bad", Text: "Sign-in with this provider failed. Contact your administrator if the problem continues."})
	}
	p.Body = append(p.Body, Form{Action: "POST /ui/login", Submit: "Login", Then: "/", Fields: []any{
		Field{Name: "email", Label: "Email", Type: "email", Required: true, Complete: "username webauthn"},
		Field{Name: "password", Label: "Password", Type: "password", Required: true, Complete: "current-password"},
	}})
	if rp, _ := relyingParty(c); rp != "" {
		p.Body = append(p.Body, Button{Label: "Sign in with a passkey", Action: "POST /ui/passkeys/login"})
	}
	for _, o := range s.DB.All("oauth_settings", "enabled = 1") {
		if !oauth.Supported(o.Str("provider")) {
			continue
		}
		label := o.Str("custom_label")
		if label == "" {
			label = "Login with " + providerName(o.Str("provider"))
		}
		p.Body = append(p.Body, Button{Label: label, URL: "/auth/" + o.Str("provider") + "/redirect", Kind: "wide"})
	}
	links := HTML(`<p class="muted"><a href="/forgot-password">Forgot password?</a>`)
	if !account.MailOn(s.App) {
		links = HTML(`<p class="muted"><span aria-disabled="true" title="` + mailOff + `">Forgot password?</span>`)
	}
	if s.passwordRegistration() {
		links += ` · <a href="/register">Register</a>`
	}
	p.Body = append(p.Body, links+"</p>")
	return p
}

var providerNames = map[string]string{"azure": "Microsoft", "github": "GitHub", "gitlab": "GitLab", "oidc": "SSO"}

func providerName(p string) string {
	if n := providerNames[p]; n != "" {
		return n
	}
	return headline(p)
}

const wrongLogin = "These credentials do not match our records."

// dummyHash makes the answer for an unknown address take as long as for a wrong password.
var dummyHash = sync.OnceValue(func() string { return app.HashPassword("no user has this password") })

func (s *Server) login(c *api.Ctx) (int, any) {
	c.Check(nil, valid.Rules{"email": {"required", "string"}, "password": {"required", "string"}})
	email := strings.ToLower(c.Str("email"))
	const throttled = "Too many login attempts. Please try again in %d seconds."
	s.tooMany("login:"+email+"|"+app.ClientIP(c.R), 5, time.Minute, throttled)
	s.tooMany("login:"+account.Identity(email), 5, time.Minute, throttled)
	user := s.DB.One("users", "email = ?", email)
	hash := dummyHash()
	if user != nil && !user.Blank("password") {
		hash = user.Str("password")
	}
	if !app.CheckPassword(hash, c.Str("password")) || user == nil {
		if !account.ValidEmail(email) {
			email = "[invalid]"
		}
		c.Audit("auth.user.login_failed", body{"attempted_email": email}, "warning")
		panic(app.Invalid("email", wrongLogin))
	}
	return s.signIn(c, user)
}

// signIn starts the session of a user who proved who they are, or asks for the second factor first.
func (s *Server) signIn(c *api.Ctx, user *store.Row) (int, any) {
	if !user.Null("two_factor_confirmed_at") {
		s.api.Sessions.Start(c.W, c.R, session.Session{User: -1, Team: -1, Data: map[string]string{"user": user.Str("id"), "proof": proof(user), "until": strconv.FormatInt(store.Now().Add(10*time.Minute).Unix(), 10)}})
		return 200, body{"redirect": "/two-factor-challenge"}
	}
	return s.enterAs(c, user, "")
}

// proof ends a waiting login when the password changes.
func proof(user *store.Row) string {
	sum := sha256.Sum256([]byte(user.Str("password")))
	return hex.EncodeToString(sum[:8])
}

func (s *Server) enterAs(c *api.Ctx, user *store.Row, target string) (int, any) {
	s.api.Sessions.Start(c.W, c.R, session.Session{User: user.ID(), Team: api.StoredTeam(s.DB, user)})
	if next, err := c.R.Cookie("next"); err == nil {
		http.SetCookie(c.W, &http.Cookie{Name: "next", Path: "/", MaxAge: -1})
		if to, err := url.QueryUnescape(next.Value); err == nil && strings.HasPrefix(to, "/") && !strings.HasPrefix(to, "//") && !strings.ContainsAny(to, "\\\r\n") && target == "" {
			target = to
		}
	}
	if target == "" {
		target = "/"
	}
	return 200, body{"redirect": target}
}

// waiting returns the user whose login waits for the second factor.
func (s *Server) waiting(c *api.Ctx) *store.Row {
	x := c.Session
	if x == nil || x.User >= 0 || x.Data["user"] == "" || store.ToInt(x.Data["until"]) < store.Now().Unix() {
		return nil
	}
	user := s.DB.Find("users", x.Data["user"])
	if user == nil || proof(user) != x.Data["proof"] {
		return nil
	}
	return user
}

func (s *Server) challengePage(c *api.Ctx) *Page {
	if signedIn(c) {
		goTo("/")
	}
	if s.waiting(c) == nil {
		goTo("/login")
	}
	return &Page{Title: "Two-factor authentication", Note: Text("Enter the code of your authenticator app."), Body: []any{
		Form{Action: "POST /ui/two-factor", Then: "/", Fields: []any{
			Field{Name: "code", Label: "Two-factor authentication code", Complete: "one-time-code", Mode: "numeric", Max: 6, Submits: 6},
		}},
		Fold{Label: "Use a recovery code", Fields: []any{Form{Action: "POST /ui/two-factor", Then: "/", Submit: "Verify and continue",
			Fields: []any{Field{Name: "recovery_code", Label: "Recovery code", Complete: "off"}}}}},
	}}
}

func (s *Server) secondFactor(c *api.Ctx) (int, any) {
	if signedIn(c) {
		return 200, body{"redirect": "/"}
	}
	user := s.waiting(c)
	if user == nil {
		return 200, body{"redirect": "/login"}
	}
	s.tooMany("two-factor:"+user.Str("id"), 5, time.Minute, "Too many attempts. Please try again in %d seconds.")
	field := "code"
	message := "The provided two factor authentication code was invalid."
	var ok bool
	if c.Filled("recovery_code") {
		field = "recovery_code"
		message = "The provided two factor recovery code was invalid."
		// Re-read under the write lock so simultaneous requests cannot spend the same code.
		if err := c.DB.Tx(func(d *store.DB) error {
			fresh := d.Find("users", user.ID())
			ok = fresh != nil && proof(fresh) == proof(user) && account.UseRecoveryCode(d, fresh, c.Str(field))
			return nil
		}); err != nil {
			panic(err)
		}
	} else {
		ok = account.CodeValid(s.App, account.TwoFactorSecret(s.DB, user), c.Str(field))
	}
	if !ok {
		c.Audit("auth.user.two_factor_failed", body{"actor_id": user.ID(), "actor_name": user.Str("name"), "actor_email": user.Str("email")}, "warning")
		panic(app.Invalid(field, message))
	}
	return s.enterAs(c, user, "")
}

// ---- registration and lost passwords

const passwordHelp = "At least 8 characters with upper and lower case letters, a number, and a symbol."

func newPasswordFields(name, label string) []any {
	return []any{Field{Name: name, Label: label, Type: "password", Required: true, Complete: "new-password", Help: passwordHelp},
		Field{Name: name + "_confirmation", Label: label + " again", Type: "password", Required: true, Complete: "new-password"}}
}

func (s *Server) registerPage(c *api.Ctx) *Page {
	if signedIn(c) {
		goTo("/")
	}
	if !s.passwordRegistration() {
		goTo("/login")
	}
	p := &Page{Title: "Create an account"}
	if s.DB.Count("users", "1") == 0 {
		p.Title = "Create the root account"
		if why := s.rootWindow(); why != "" {
			p.Body = []any{Alert{Kind: "bad", Text: why}}
			return p
		}
		p.Body = append(p.Body, Alert{Kind: "", Text: "This account controls the instance and every server of the root team."})
	}
	p.Body = append(p.Body, Form{Action: "POST /ui/register", Submit: "Create account", Then: "/", Fields: append([]any{
		Field{Name: "name", Label: "Name", Required: true, Complete: "name"},
		Field{Name: "email", Label: "Email", Type: "email", Required: true, Complete: "username"},
	}, newPasswordFields("password", "Password")...)}, HTML(`<p class="muted"><a href="/login">Already registered?</a></p>`))
	return p
}

func (s *Server) rootWindow() string {
	if data, problems := app.RootAccount(); data != nil {
		return "Root user not created. " + strings.Join(append(problems, "Run the installer again with other values for ROOT_USER_EMAIL and ROOT_USER_PASSWORD."), " ")
	}
	if time.Now().After(s.RootWindowEnds) {
		return "The setup window for the root account is closed. Restart the program on the server to open it again."
	}
	return ""
}

func (s *Server) register(c *api.Ctx) (int, any) {
	if !s.passwordRegistration() {
		c.Fail(403, "Registration is disabled. Please contact the administrator.")
	}
	if s.DB.Count("users", "1") == 0 {
		if why := s.rootWindow(); why != "" {
			panic(app.Invalid("email", why))
		}
	}
	const throttled = "Too many registration attempts. Please try again later."
	s.tooMany("registration:ip:"+app.ClientIP(c.R), 3, 10*time.Minute, throttled)
	if id := account.Identity(c.Str("email")); id != "" {
		s.tooMany("registration:email:"+id, 3, time.Hour, throttled)
	}
	errs := valid.Check(c.In, valid.Rules{"name": {"required", "string", "max:255"}, "email": {"required", "string", "email", "max:255"}})
	if len(errs) == 0 && s.DB.Exists("users", "email = ?", strings.ToLower(c.Str("email"))) {
		errs = valid.Errors{"email": {"The email has already been taken."}}
	}
	if len(errs) == 0 {
		errs = account.NewPassword(s.App, c.In, "password")
	}
	if len(errs) > 0 {
		panic(app.InvalidAll(errs))
	}
	user := account.Create(s.App, c.DB, c.Str("name"), c.Str("email"), c.Str("password"))
	s.mailVerification(user)
	target := ""
	if user.ID() == 0 {
		target = "/settings"
	}
	return s.enterAs(c, user, target)
}

const mailOff = "Password reset is unavailable because transactional email (SMTP or Resend) is not configured on this instance."

func (s *Server) forgotPage(c *api.Ctx) *Page {
	p := &Page{Title: "Password recovery"}
	if !account.MailOn(s.App) {
		p.Body = []any{Alert{Kind: "warn", Text: mailOff}}
	} else {
		p.Body = []any{Form{Action: "POST /ui/forgot-password", Submit: "Send password reset email", Then: "-",
			Done:   "If an account exists with this email address, you will receive a password reset link shortly.",
			Fields: []any{Field{Name: "email", Label: "Email", Type: "email", Required: true, Complete: "username"}}}}
	}
	p.Body = append(p.Body, HTML(`<p class="muted"><a href="/login">Back to the login</a></p>`))
	return p
}

func (s *Server) forgot(c *api.Ctx) (int, any) {
	if !account.MailOn(s.App) {
		c.Fail(400, "Transactional emails are not active")
	}
	c.Check(nil, valid.Rules{"email": {"required", "email"}})
	email := strings.ToLower(c.Str("email"))
	s.tooMany("forgot:ip:"+app.ClientIP(c.R), 3, 10*time.Minute, "Too many attempts. Please try again later.")
	s.tooMany("forgot:email:"+account.Identity(email), 3, time.Hour, "Too many attempts. Please try again later.")
	// Repeated requests must not invalidate a link while its email is in transit.
	if n, _ := s.Limits.Hit("forgot:sent:"+email, time.Minute); n > 1 {
		return 200, body{}
	}
	app.Go("password reset mail", func() { // later, so the time of the answer does not tell whether the account exists
		if s.DB.Exists("users", "email = ?", email) {
			link := account.BaseURL(s.App) + "/reset-password/" + account.ResetToken(s.DB, email) + "?email=" + url.QueryEscape(email)
			s.mail(email, "reset_password", map[string]string{"url": link, "minutes": strconv.Itoa(account.ResetMinutes)})
		}
	})
	return 200, body{}
}

func (s *Server) resetPage(c *api.Ctx) *Page {
	return &Page{Title: "Reset password", Body: []any{Form{Action: "POST /ui/reset-password", Submit: "Reset password", Then: "/login?notice=reset", Extra: body{"token": c.Param("token")},
		Fields: append([]any{Field{Name: "email", Label: "Email", Type: "email", Value: c.R.URL.Query().Get("email"), Required: true, Complete: "username"}}, newPasswordFields("password", "Password")...)}}}
}

func (s *Server) reset(c *api.Ctx) (int, any) {
	s.tooMany("reset:"+app.ClientIP(c.R), 5, time.Minute, "Too many attempts. Please try again in %d seconds.")
	if errs := account.NewPassword(s.App, c.In, "password"); len(errs) > 0 {
		panic(app.InvalidAll(errs))
	}
	if !account.Reset(s.App, c.DB, c.Str("email"), c.Str("token"), c.Str("password")) {
		panic(app.Invalid("email", "This password reset token is invalid."))
	}
	return 200, body{}
}

func (s *Server) forcePage(c *api.Ctx) *Page {
	if !c.Actor.User.Bool("force_password_reset") {
		goTo("/")
	}
	return &Page{Title: "Set your password", Plain: true, Note: Text("Your account needs a password that only you know."), Body: []any{
		Form{Action: "POST /ui/force-password", Submit: "Save password", Then: "/", Fields: newPasswordFields("password", "Password")}, logoutButton}}
}

var logoutButton = Button{Label: "Log out", Kind: "plain", Action: "POST /ui/logout", Then: "/login"}

func (s *Server) forcePassword(c *api.Ctx) (int, any) {
	u := c.Actor.User
	if !u.Bool("force_password_reset") {
		c.Fail(400, "Change your password in your profile.")
	}
	s.tooMany("force-password:"+u.Str("id"), 15, time.Minute, "Too many attempts. Please try again in %d seconds.")
	if errs := account.NewPassword(s.App, c.In, "password"); len(errs) > 0 {
		panic(app.InvalidAll(errs))
	}
	c.DB.Update(u, body{"password": app.HashPassword(c.Str("password")), "force_password_reset": false})
	c.Audit("ui.user.password_changed", body{"team_id": c.Team, "reason": "forced_reset"})
	return s.enterAs(c, u, "/")
}

// ---- the address of the user

func (s *Server) mail(to, event string, data map[string]string) {
	if s.Mail == nil || !account.MailOn(s.App) {
		return
	}
	if err := s.Mail(to, event, data); err != nil {
		slog.Error("mail failed", "event", event, "error", err)
	}
}

func (s *Server) sign(text string) string {
	h := hmac.New(sha256.New, []byte(s.AppKey))
	h.Write([]byte(text))
	return hex.EncodeToString(h.Sum(nil))
}

func (s *Server) mailVerification(user *store.Row) {
	sum := sha256.Sum256([]byte(user.Str("email")))
	path := "/email/verify/" + user.Str("id") + "/" + hex.EncodeToString(sum[:])
	query := "?expires=" + strconv.FormatInt(store.Now().Add(time.Hour).Unix(), 10)
	link := account.BaseURL(s.App) + path + query + "&signature=" + s.sign(path+query)
	to := user.Str("email")
	app.Go("verification mail", func() { s.mail(to, "email_verification", map[string]string{"url": link}) })
}

func (s *Server) verifyPage(c *api.Ctx) *Page {
	if !c.Actor.User.Null("email_verified_at") {
		goTo("/")
	}
	return &Page{Title: "Verify your email", Plain: true, Note: Text("We send a link to " + c.Actor.User.Str("email") + "."),
		Body: []any{Button{Label: "Send verification email", Kind: "primary", Action: "POST /ui/verify", Then: "-", Done: "Verification email sent."}, logoutButton}}
}

func (s *Server) sendVerification(c *api.Ctx) (int, any) {
	if !account.MailOn(s.App) {
		c.Fail(400, "Transactional emails are not active")
	}
	s.tooMany("verify-mail:"+c.Actor.User.Str("id"), 1, 5*time.Minute, "Too many email verification requests. Please try again in %d seconds.")
	s.mailVerification(c.Actor.User)
	return 200, body{}
}

func (s *Server) verifyLink(c *api.Ctx) *Page {
	q, u := c.R.URL.Query(), c.Actor.User
	sum := sha256.Sum256([]byte(u.Str("email")))
	want := s.sign(c.R.URL.Path + "?expires=" + q.Get("expires"))
	if !hmac.Equal([]byte(want), []byte(q.Get("signature"))) || store.ToInt(q.Get("expires")) < store.Now().Unix() || c.Param("id") != u.Str("id") || c.Param("hash") != hex.EncodeToString(sum[:]) {
		c.Fail(403, "This link is not valid for your account, or it has expired.")
	}
	if u.Null("email_verified_at") {
		c.DB.Update(u, body{"email_verified_at": store.Now()})
	}
	return goTo("/")
}

// ---- invitations and teams

func (s *Server) offer(title string, invitation *store.Row, already bool, action string, extra body) *Page {
	team := s.DB.Find("teams", invitation.Get("team_id")).Str("name")
	text := "You have been invited to join the team " + team + " as " + invitation.Str("role") + "."
	if already {
		text = "You are already a member of the team " + team + "."
	}
	return &Page{Title: title, Plain: true, Note: Text(text), Body: []any{Button{Label: "Accept invitation", Kind: "primary", Action: action, Body: extra, Then: "/team"}, Button{Label: "Not now", URL: "/"}}}
}

func (s *Server) linkPage(c *api.Ctx) *Page {
	token := c.R.URL.Query().Get("token")
	user, invitation := account.FromLink(s.DB, token)
	if user == nil {
		goTo("/login?notice=invitation")
	}
	return s.offer("Team invitation", invitation, account.Role(s.DB, invitation.Int("team_id"), user.ID()) != "", "POST /ui/auth/link", body{"token": token})
}

func (s *Server) acceptLink(c *api.Ctx) (int, any) {
	s.tooMany("magic-link:"+s.sign(c.Str("token")+"|"+app.ClientIP(c.R)), 5, time.Minute, "Too many attempts. Please try again in %d seconds.")
	var user *store.Row
	if err := c.DB.Tx(func(d *store.DB) error {
		var invitation *store.Row
		user, invitation = account.FromLink(d, c.Str("token"))
		if user == nil {
			return nil
		}
		account.Join(s.App, d, user, invitation)
		changes := body{"password": app.HashPassword(app.Secret(64)), "current_team_id": invitation.Get("team_id")} // the link works once
		if invitation.Str("via") == "email" && user.Null("email_verified_at") {
			changes["email_verified_at"] = store.Now()
		}
		d.Update(user, changes)
		return nil
	}); err != nil {
		panic(err)
	}
	if user == nil {
		return 200, body{"redirect": "/login?notice=invitation"}
	}
	return s.enterAs(c, user, "/")
}

// invitation returns the invitation of the URL when the user may accept it.
func (s *Server) invitation(c *api.Ctx) *store.Row {
	i := s.DB.One("team_invitations", "uuid = ?", c.Param("uuid"))
	if i == nil {
		c.Fail(404, "This invitation does not exist.")
	}
	u := c.Actor.User
	switch {
	case i.Str("email") != u.Str("email"):
		c.Fail(400, "You are not allowed to accept this invitation.")
	case u.Bool("force_password_reset"):
		c.Fail(400, "Set your password before you accept another invitation.")
	case account.NeedsLink(u) && !account.LinkMatches(i, c.R.URL.Query().Get("token")+c.Str("token")):
		if u.Bool("created_by_invitation") {
			c.Fail(400, "Open the invitation link that you received, or reset your password through email.")
		}
		c.Fail(400, "Verify your email address, or open the invitation link that you received. If the link does not work, ask the team admin who invited you for a new link.")
	case account.Expired(i):
		account.Withdraw(s.App, c.DB, i)
		c.Fail(400, "Invitation expired.")
	}
	return i
}

func (s *Server) invitationPage(c *api.Ctx) *Page {
	i := s.invitation(c)
	return s.offer("Team invitation", i, c.Actor.Member(i.Int("team_id")), "POST /ui/invitations/"+i.Str("uuid"), body{"token": c.R.URL.Query().Get("token")})
}

func (s *Server) acceptInvitation(c *api.Ctx) (int, any) {
	i := s.invitation(c)
	account.Join(s.App, c.DB, c.Actor.User, i)
	c.Session.Team = i.Int("team_id")
	s.api.Sessions.Save(c.Session)
	c.DB.Exec("UPDATE users SET current_team_id = ? WHERE id = ?", i.Get("team_id"), c.Actor.User.ID())
	return 200, body{}
}

func (s *Server) selectTeamPage(c *api.Ctx) *Page {
	p := &Page{Title: "Select a team", Plain: true}
	if c.NeedsTwoFactor() {
		p.Note = Text("The team " + s.DB.Find("teams", c.Team).Str("name") + " requires two-factor authentication. Choose another team or finish setup.")
		p.Body = append(p.Body, Link{Label: "Finish setup", URL: "/two-factor-required"})
	}
	for _, r := range s.DB.Rows("SELECT t.id, t.name FROM teams t JOIN team_user u ON u.team_id = t.id WHERE u.user_id = ? AND (?=0 OR t.is_two_factor_required=0) ORDER BY t.name", c.Actor.User.ID(), c.NeedsTwoFactor()) {
		p.Body = append(p.Body, Button{Label: store.String(r[1]), Kind: "wide", Action: "POST /ui/team/switch", Body: body{"team": r[0]}, Then: "/"})
	}
	p.Body = append(p.Body, logoutButton)
	return p
}

// ---- profile

func (s *Server) twoFactorPage(c *api.Ctx) *Page {
	if !c.NeedsTwoFactor() {
		goTo("/")
	}
	team := s.DB.Find("teams", c.Team).Str("name")
	return &Page{Title: "Two-factor authentication required", Plain: true, Note: Text("The team " + team + " requires two-factor authentication. Configure it to continue."),
		Body: []any{s.twoFactorSection(c), HTML(`<p><a href="/select-team">Use another team</a></p>`), logoutButton}}
}

func (s *Server) twoFactorSection(c *api.Ctx) Section {
	u := c.Actor.User
	secret := account.TwoFactorSecret(s.DB, u)
	out := Section{Title: "Two-factor authentication", Note: Text("A code from an authenticator app protects your account when somebody knows your password.")}
	confirm := func(title, text string) *Confirm {
		return &Confirm{Title: title, Text: text, Password: true, Security: true}
	}
	configure := Button{Label: "Configure 2FA", Kind: "primary", Action: "POST /ui/profile/two-factor", Then: "",
		Confirm: confirm("Configure two-factor authentication?", "You need an authenticator app on your phone or computer.")}
	switch {
	case secret == "":
		out.Body = []any{Badge{"Disabled", ""}, configure}
	case u.Null("two_factor_confirmed_at"):
		issuer := s.Settings().Str("instance_name")
		if issuer == "" {
			issuer = "Lighter"
		}
		setupURL := account.TwoFactorURL(issuer, u.Str("email"), secret)
		out.Body = []any{Text("Scan the code with your authenticator app, and enter the code that it shows."),
			HTML(account.QR(setupURL)),
			Fold{Label: "Show manual setup", Fields: []any{Field{Name: "", Label: "Setup key", Value: secret, ReadOnly: true}, Field{Label: "Setup URL", Value: setupURL, ReadOnly: true}}},
			Form{Action: "POST /ui/profile/two-factor/confirm", Submit: "Validate 2FA", Fields: []any{Field{Name: "code", Label: "One-time code", Required: true, Complete: "one-time-code", Mode: "numeric", Max: 6}}},
			Button{Label: "Cancel", Kind: "plain", Action: "DELETE /ui/profile/two-factor"}}
	default:
		out.Body = []any{Badge{"Enabled", "ok"}}
		if c.Session.Data["codes"] == "show" { // once
			c.Session.Data = nil
			s.api.Sessions.Save(c.Session)
			var list strings.Builder
			for _, code := range account.RecoveryCodes(s.DB, u) {
				list.WriteString("<li><code>" + template.HTMLEscapeString(code) + "</code></li>")
			}
			out.Body = append(out.Body, Text("Keep these recovery codes in a safe place. Each one lets you in once without the app. They are not shown again."),
				HTML(`<ul class="codes" aria-label="Recovery codes">`+list.String()+`</ul>`))
		}
		out.Body = append(out.Body,
			Button{Label: "Regenerate recovery codes", Action: "POST /ui/profile/recovery-codes", Confirm: confirm("Regenerate recovery codes?", "The old recovery codes stop working.")},
			Button{Label: "Disable 2FA", Kind: "danger", Action: "DELETE /ui/profile/two-factor", Confirm: confirm("Disable two-factor authentication?", "Your password alone opens your account then.")})
	}
	return out
}

func (s *Server) profilePage(c *api.Ctx) *Page {
	u := c.Actor.User
	p := &Page{Title: "Profile", Tabs: profileTabs(c), Plain: c.Team < 0, Body: []any{
		pictureEditor(c, u, "/profile/avatar"), Section{Title: "Profile details", Body: []any{Form{Action: "PATCH /ui/profile", Submit: "Save changes", Done: "Profile updated.", Fields: []any{Field{Name: "name", Label: "Name", Value: u.Str("name"), Required: true, Complete: "name"}}}}},
		s.emailSection(c),
	}}
	if !u.Blank("password") {
		p.Body = append(p.Body, Section{Title: "Password", Note: HTML(`Changing your password signs out every active session. Your API tokens keep working, so check them on the <a href="/security/api-tokens">API tokens</a> page and revoke the ones that you do not know.`), Body: []any{Form{Action: "POST /ui/profile/password", Submit: "Change password", Then: "/profile", Done: "Password updated.", Fields: append([]any{
			Field{Name: "current_password", Label: "Current password", Type: "password", Required: true, Complete: "current-password"}}, newPasswordFields("new_password", "New password")...)}}})
	}
	p.Body = append(p.Body, s.twoFactorSection(c))
	if s.Settings().Bool("is_passkey_enabled") {
		p.Body = append(p.Body, s.passkeySection(c))
	}
	danger := Section{Title: "Danger zone", Kind: "danger"}
	if why := account.AccountBlockers(s.DB, u); len(why) > 0 {
		danger.Note = Text("You cannot delete your account yet. " + strings.Join(why, " "))
	} else {
		danger.Body = []any{Button{Label: "Delete account", Kind: "danger", Action: "DELETE /ui/profile", Then: "/login", Confirm: &Confirm{Title: "Confirm Account Deletion?",
			Text: "This cannot be undone.", Points: []string{"Your account and the teams where you are the only member will be deleted."}, Label: "Email", Value: u.Str("email"), Password: true, PasswordOK: "Permanently Delete", Button: "Permanently Delete"}}}
	}
	p.Body = append(p.Body, danger)
	return p
}

func (s *Server) emailSection(c *api.Ctx) Section {
	u := c.Actor.User
	out := Section{Title: "Email"}
	switch {
	case account.SSO(s.DB, u):
		provider := store.String(s.DB.Value("SELECT provider FROM oauth_identities WHERE user_id = ?", u.ID()))
		label := headline(provider)
		if provider == "oidc" {
			label = "OIDC"
		}
		out.Body = []any{Facts{{"Address", u.Str("email")}}, Text("Signed in with SSO (" + label + "). Email is managed by your SSO provider.")}
	case !u.Blank("pending_email") && u.Time("email_change_code_expires_at").After(store.Now()):
		out.Body = []any{Facts{{"Address", u.Str("email")}, {"New address", u.Str("pending_email")}},
			Form{Action: "POST /ui/profile/email/verify", Submit: "Verify and update", Done: "Email address updated successfully.", Fields: []any{Field{Name: "code", Label: "Verification code", Required: true, Max: 6, Mode: "numeric", Complete: "one-time-code"}}},
			Button{Label: "Resend code", Action: "POST /ui/profile/email/resend", Done: "New verification code sent to " + u.Str("pending_email")},
			Button{Label: "Cancel change", Kind: "plain", Action: "DELETE /ui/profile/email", Done: "Email change request cancelled."}}
	default:
		out.Body = []any{Facts{{"Address", u.Str("email")}},
			Fold{Label: "Change email", Fields: []any{Form{Action: "POST /ui/profile/email", Submit: "Send verification code", Fields: []any{Field{Name: "new_email", Label: "New email address", Type: "email", Required: true}}}}}}
	}
	return out
}

func (s *Server) saveProfile(c *api.Ctx) (int, any) {
	c.Check([]string{"name"}, valid.Rules{"name": {"required", "string", "max:255"}})
	c.DB.Update(c.Actor.User, c.Only("name"))
	c.Audit("ui.user.profile_updated", body{"team_id": c.Team, "resource": "user", "user_name": c.Str("name"), "changed_fields": []any{"name"}})
	return 200, body{}
}

func (s *Server) changePassword(c *api.Ctx) (int, any) {
	c.Check(nil, valid.Rules{"current_password": {"required"}})
	if errs := account.NewPassword(s.App, c.In, "new_password"); len(errs) > 0 {
		panic(app.InvalidAll(errs))
	}
	func() {
		defer func() {
			if p, ok := recover().(*app.Problem); ok {
				if p.Status == 422 {
					p = app.Invalid("current_password", "Current password is incorrect.")
				}
				panic(p)
			}
		}()
		c.ConfirmPassword(c.Str("current_password"))
	}()
	c.DB.Update(c.Actor.User, body{"password": app.HashPassword(c.Str("new_password"))})
	c.Audit("ui.user.password_changed", body{"team_id": c.Team, "resource": "user", "user_name": c.Actor.User.Str("name")})
	team := c.Session.Team
	s.api.Sessions.Start(c.W, c.R, session.Session{User: c.Actor.User.ID(), Team: team}) // the other browsers are signed out
	return 200, body{}
}

func (s *Server) needOwnEmail(c *api.Ctx) {
	if account.SSO(s.DB, c.Actor.User) {
		c.Fail(400, "Email addresses managed by SSO cannot be changed here.")
	}
}

const tooManyForAddress = "This email address has received too many verification requests. Please try again later."

func (s *Server) askEmail(c *api.Ctx) (int, any) {
	s.needOwnEmail(c)
	if !account.MailOn(s.App) {
		c.Fail(400, "Email functionality is not configured. Please contact your administrator.")
	}
	c.Check(nil, valid.Rules{"new_email": {"required", "email"}})
	email := strings.ToLower(c.Str("new_email"))
	if s.DB.Exists("users", "email = ?", email) {
		panic(app.Invalid("new_email", "The new email has already been taken."))
	}
	s.tooMany("email-change:user:"+c.Actor.User.Str("id"), 1, 2*time.Minute, "Too many requests. Please wait %d seconds before trying again.")
	s.tooMany("email-change:email:"+email, 3, time.Hour, tooManyForAddress)
	s.tooMany("email-change:ip:"+app.ClientIP(c.R), 5, time.Hour, "Too many requests from your IP address. Please try again later.")
	s.sendCode(c, email)
	c.Audit("ui.user.email_change_requested", body{"team_id": c.Team, "resource": "user", "user_name": c.Actor.User.Str("name")})
	return 200, body{"toast": "Verification code sent to " + email}
}

func (s *Server) sendCode(c *api.Ctx, email string) {
	n, _ := rand.Int(rand.Reader, big.NewInt(1000000))
	code := fmt.Sprintf("%06d", n)
	c.DB.Update(c.Actor.User, body{"pending_email": email, "email_change_code": code, "email_change_code_expires_at": store.Now().Add(10 * time.Minute)})
	app.Go("email change mail", func() {
		s.mail(email, "email_change_verification", map[string]string{"code": code, "minutes": "10"})
	})
}

func (s *Server) askEmailAgain(c *api.Ctx) (int, any) {
	s.needOwnEmail(c)
	s.needOwnEmail(c)
	u := c.Actor.User
	left := u.Time("email_change_code_expires_at").Sub(store.Now())
	if u.Blank("pending_email") || left <= 0 {
		c.Fail(400, "No pending email change request.")
	}
	if left > 5*time.Minute {
		c.Fail(400, fmt.Sprintf("Please wait %d more minutes before requesting a new code.", int((left-5*time.Minute)/time.Minute)+1))
	}
	s.tooMany("email-change:email:"+u.Str("pending_email"), 3, time.Hour, tooManyForAddress)
	s.sendCode(c, u.Str("pending_email"))
	return 200, body{}
}

func clearEmailChange(c *api.Ctx) {
	c.DB.Update(c.Actor.User, body{"pending_email": nil, "email_change_code": nil, "email_change_code_expires_at": nil})
}

func (s *Server) changeEmail(c *api.Ctx) (int, any) {
	s.needOwnEmail(c)
	s.needOwnEmail(c)
	u := c.Actor.User
	key := "email-verify:user:" + u.Str("id")
	n, left := s.Limits.Hit(key, 10*time.Minute)
	if n > 10 {
		clearEmailChange(c)
		c.Fail(429, "Email change request cancelled due to too many failed attempts. Please start over.")
	}
	if n > 5 {
		c.Fail(429, fmt.Sprintf("Too many verification attempts. Please wait %d minutes before trying again.", int(left/time.Minute)+1))
	}
	if u.Blank("email_change_code") || !hmac.Equal([]byte(u.Str("email_change_code")), []byte(c.Str("code"))) || u.Time("email_change_code_expires_at").Before(store.Now()) {
		c.Fail(400, "Invalid or expired verification code.")
	}
	s.Limits.Clear(key)
	email := u.Str("pending_email")
	if s.DB.Exists("users", "email = ?", email) {
		c.Fail(400, "Failed to update email address.")
	}
	clearEmailChange(c)
	c.DB.Update(u, body{"email": email})
	c.Audit("ui.user.email_changed", body{"team_id": c.Team, "resource": "user", "user_name": u.Str("name")})
	return 200, body{}
}
