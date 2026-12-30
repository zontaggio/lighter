package web

import (
	"crypto/hmac"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/jangada/internal/account"
	"github.com/zontaggio/jangada/internal/api"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/oauth"
	"github.com/zontaggio/jangada/internal/session"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

func (s *Server) oauthPages() {
	s.guest("/auth/{provider}/redirect", s.oauthRedirect)
	s.guest("/auth/{provider}/callback", s.oauthCallback)
	s.page("/settings/oauth", s.oauthPage)
	s.page("/settings/oauth/{provider}", s.oauthPage)
	s.api.UI("PATCH /settings/oauth", api.Ready, func(c *api.Ctx) (int, any) {
		needInstanceAdmin(c)
		key := "disable_registration_when_oauth_enabled"
		c.Check([]string{key}, valid.Rules{key: {"required", "boolean"}})
		s.UpdateSettings(c.Only(key))
		c.Audit("ui.instance.authentication.updated", body{"team_id": nil, "resource": "instance", "changed_fields": []any{key}})
		return 200, body{}
	})
	s.api.UI("PATCH /settings/oauth/{provider}", api.Ready, s.saveOAuth)
}

type OpenIDProvider struct{}

func oauthSetting(c *api.Ctx) *store.Row {
	if !oauth.Supported(c.Param("provider")) {
		return nil
	}
	return c.DB.One("oauth_settings", "provider = ?", c.Param("provider"))
}
func callbackURL(c *api.Ctx) string {
	return account.BaseURL(c.App) + "/auth/" + c.Param("provider") + "/callback"
}

func (s *Server) oauthRedirect(c *api.Ctx) *Page {
	r := oauthSetting(c)
	if !oauth.Complete(r) || !r.Bool("enabled") {
		c.Fail(403, "OAuth provider is not enabled")
	}
	p := s.providers.New(c.App, r, callbackURL(c))
	if p == nil {
		return goTo("/login?notice=callback")
	}
	to, data := p.Begin()
	s.api.Sessions.Start(c.W, c.R, session.Session{User: -1, Team: -1, Data: data})
	return goTo(to)
}

func (s *Server) oauthCallback(c *api.Ctx) *Page {
	name := c.Param("provider")
	fail := func(notice string) *Page {
		reason := "access_denied"
		if notice == "callback" {
			reason = "callback_error"
		}
		if s.Limits.Once("oauth-fail:"+app.ClientIP(c.R)+":"+notice, time.Minute) {
			c.Audit("auth.oauth.callback_failed", body{"provider": name, "reason": reason}, "warning")
		}
		return goTo("/login?notice=" + notice)
	}
	r := oauthSetting(c)
	if !oauth.Complete(r) || !r.Bool("enabled") {
		return fail("oauth")
	}
	if c.Session == nil {
		return fail("callback")
	}
	data, q := c.Session.Data, c.R.URL.Query()
	if data["provider"] != name || data["state"] == "" || !hmac.Equal([]byte(data["state"]), []byte(q.Get("state"))) || store.ToInt(data["until"]) <= store.Now().Unix() || !s.Limits.Once("oauth-state:"+data["state"], 10*time.Minute) {
		return fail("callback")
	}
	c.Session.Data = nil
	s.api.Sessions.Save(c.Session)
	p := s.providers.New(s.App, r, callbackURL(c))
	if p == nil {
		return fail("callback")
	}
	identity, notice := p.Exchange(data, q.Get("code"))
	if notice != "" {
		return fail(notice)
	}
	if !account.ValidEmail(identity.Email) {
		return fail("oauth")
	}
	user, notice := account.OAuth(s.App, c.DB, r, identity)
	if notice != "" {
		return fail(notice)
	}
	_, out := s.signIn(c, user)
	return goTo(out.(body)["redirect"].(string))
}

func (s *Server) oauthPage(c *api.Ctx) *Page {
	if !c.Actor.InstanceAdmin() {
		return goTo("/")
	}
	page := s.settingsTabs(c, &Page{})
	name := c.Param("provider")
	if name == "" {
		t := Table{Head: []string{"Provider", "Status", "", ""}}
		for _, o := range c.DB.All("oauth_settings", "1 ORDER BY provider != 'oidc', provider") {
			n := o.Str("provider")
			if !oauth.Supported(n) {
				continue
			}
			var label any = providerName(n)
			if n == "oidc" {
				label = OpenIDProvider{}
			}
			status := Badge{"Disabled", ""}
			if o.Bool("enabled") {
				status = Badge{"Enabled", "ok"}
			}
			t.Rows = append(t.Rows, Row{Cells: []any{label, status, Button{Label: "Edit", URL: "/settings/oauth/" + n}, Button{Label: map[bool]string{true: "Disable", false: "Enable"}[o.Bool("enabled")], Action: "PATCH /ui/settings/oauth/" + n, Body: body{"enabled": !o.Bool("enabled")}}}})
		}
		page.Body = []any{Section{Title: "OAuth", Body: []any{t}}, Form{Action: "PATCH /ui/settings/oauth", Auto: true, Done: "Authentication settings updated successfully!", Fields: []any{Field{Name: "disable_registration_when_oauth_enabled", Label: "Disable password registration when OAuth is enabled", Type: "check", Value: s.Settings().Bool("disable_registration_when_oauth_enabled")}}}}
		return page
	}
	o := oauthSetting(c)
	if o == nil {
		c.Fail(404, "OAuth provider not found.")
	}
	flag := func(k, label string) Field { return Field{Name: k, Label: label, Type: "check", Value: o.Bool(k)} }
	fields := []any{flag("enabled", "Enabled"), Field{Name: "client_id", Label: "Client ID", Value: o.Str("client_id")}, Field{Name: "client_secret", Label: "Client Secret", Type: "password", Complete: "new-password", Help: "Leave blank to keep the saved secret."}, Field{Name: "redirect_uri", Label: "Redirect URI", Value: o.Str("redirect_uri"), Placeholder: callbackURL(c)}, Field{Name: "custom_label", Label: "Custom Label", Value: o.Str("custom_label")}}
	if slices.Contains([]string{"authentik", "gitlab", "zitadel", "clerk", "oidc"}, name) {
		fields = append(fields, Field{Name: "base_url", Label: "Base URL", Value: o.Str("base_url")})
	}
	if name == "azure" || name == "google" {
		fields = append(fields, Field{Name: "tenant", Label: "Tenant", Value: o.Str("tenant")})
	}
	if name == "oidc" {
		fields = append(fields, Field{Name: "scopes", Label: "Scopes", Value: oauth.Scopes(o)}, flag("use_pkce", "Use PKCE"), Field{Name: "clock_skew_seconds", Label: "Clock skew (seconds)", Type: "number", Value: o.Int("clock_skew_seconds")})
	}
	fields = append(fields, flag("allow_registration", "Allow user creation"), flag("auto_join_root_team", "Auto join root team"), flag("require_email_verified", "Require verified email"))
	page.Body = []any{Form{Title: providerName(name), Action: "PATCH /ui/settings/oauth/" + name, Fields: fields, Submit: "Save", Done: "OAuth settings for " + name + " updated successfully!"}}
	return page
}

func (s *Server) saveOAuth(c *api.Ctx) (int, any) {
	needInstanceAdmin(c)
	o := oauthSetting(c)
	if o == nil {
		c.Fail(404, "OAuth provider not found.")
	}
	name := o.Str("provider")
	rules := valid.Rules{"client_id": {"nullable", "string"}, "client_secret": {"nullable", "string"}, "tenant": {"nullable", "string"}, "custom_label": {"nullable", "string", "max:255"}, "scopes": {"nullable", "string", "max:1000"}, "clock_skew_seconds": {"nullable", "integer", "min:0", "max:600"}}
	for _, field := range []string{"enabled", "auto_join_root_team", "allow_registration", "require_email_verified", "use_pkce"} {
		rules[field] = []any{"boolean"}
	}
	for _, field := range []string{"redirect_uri", "base_url"} {
		rules[field] = []any{"nullable", "string", "max:2048", "url"}
		if c.Filled(field) {
			u, err := url.Parse(c.Str(field))
			if err != nil || u.Hostname() == "" || u.Scheme != "https" && u.Scheme != "http" {
				panic(app.Invalid(field, "The URL is invalid."))
			}
			path := "/auth/" + name + "/callback"
			if field == "redirect_uri" && strings.TrimRight(u.Path, "/") != path {
				panic(app.Invalid(field, "The redirect URI must end with "+path+"."))
			}
		}
	}
	changes := checkSent(c, rules)
	delete(changes, "client_secret")
	if c.Filled("client_secret") {
		o.Set("client_secret", c.DB.Crypt().Encrypt(c.Str("client_secret")))
	}
	if c.Has("clock_skew_seconds") && !c.Filled("clock_skew_seconds") {
		changes["clock_skew_seconds"] = 60
	}
	o.Fill(changes)
	if o.Bool("enabled") {
		problem := ""
		if !oauth.Complete(o) {
			problem = "OAuth settings are not complete for " + name + ".<br/>Please fill in all required fields."
		} else if name == "oidc" && !slices.Contains(strings.Fields(oauth.Scopes(o)), "openid") {
			problem = "OIDC scopes must include 'openid'."
		}
		if problem != "" {
			o.Set("enabled", false)
			c.DB.Save(o)
			panic(app.Invalid("enabled", problem))
		}
	}
	var changed []any
	for k := range changes {
		if o.Dirty(k) {
			changed = append(changed, k)
		}
	}
	c.DB.Save(o)
	c.Audit("ui.oauth_setting.updated", body{"team_id": nil, "resource": "oauth_setting", "oauth_setting_name": name, "provider": name, "enabled": o.Bool("enabled"), "changed_fields": changed})
	return 200, body{}
}
