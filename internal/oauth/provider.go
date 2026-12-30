// Package oauth implements the authorization code flow and provider-specific identity checks.
package oauth

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"jangada/internal/app"
	"jangada/internal/store"
)

type claims = map[string]any
type Identity struct {
	Issuer, Subject, Email, Name string
	Verified                     bool
	Raw                          claims
}

type endpoints struct{ base, authorize, token, info, scopes, id, name string }

var providers = map[string]endpoints{
	"azure":      {"https://login.microsoftonline.com", "/oauth2/v2.0/authorize", "/oauth2/v2.0/token", "https://graph.microsoft.com/v1.0/me", "User.Read", "id", "displayName"},
	"bitbucket":  {"https://bitbucket.org/site/oauth2", "/authorize", "/access_token", "https://api.bitbucket.org/2.0/user", "email", "uuid", "display_name"},
	"clerk":      {"", "/oauth/authorize", "/oauth/token", "/oauth/userinfo", "email profile", "user_id", "name"},
	"discord":    {"https://discord.com/api", "/oauth2/authorize", "/oauth2/token", "/users/@me", "identify email", "id", "username"},
	"github":     {"https://github.com/login/oauth", "/authorize", "/access_token", "https://api.github.com/user", "user:email", "id", "name"},
	"gitlab":     {"https://gitlab.com", "/oauth/authorize", "/oauth/token", "/api/v4/user", "read_user", "id", "name"},
	"google":     {"https://accounts.google.com", "/o/oauth2/auth", "https://www.googleapis.com/oauth2/v4/token", "https://www.googleapis.com/oauth2/v3/userinfo", "openid profile email", "sub", "name"},
	"authentik":  {"", "/application/o/authorize/", "/application/o/token/", "/application/o/userinfo/", "openid goauthentik.io/api profile email", "sub", "name"},
	"infomaniak": {"https://login.infomaniak.com", "/authorize", "/token", "/oauth2/userinfo", "openid email profile", "sub", "name"},
	"zitadel":    {"", "/oauth/v2/authorize", "/oauth/v2/token", "/oidc/v1/userinfo", "openid profile email", "sub", "name"},
	"oidc":       {id: "sub", name: "name"},
}

func Supported(name string) bool { _, ok := providers[name]; return ok }

func Complete(r *store.Row) bool {
	if r == nil || r.Blank("client_id") || r.Blank("client_secret") {
		return false
	}
	switch r.Str("provider") {
	case "azure":
		return !r.Blank("tenant")
	case "authentik", "clerk", "oidc":
		return !r.Blank("base_url")
	}
	return Supported(r.Str("provider"))
}
func Scopes(r *store.Row) string {
	var list []string
	for _, s := range strings.Fields(strings.ReplaceAll(r.Str("scopes"), ",", " ")) {
		if !slices.Contains(list, s) {
			list = append(list, s)
		}
	}
	if len(list) == 0 {
		return "openid email profile"
	}
	return strings.Join(list, " ")
}

type Provider struct {
	endpoints
	client                                   http.Client
	setting                                  *store.Row
	provider, issuer, redirect, secret, jwks string
}

func base(raw string) string {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.Scheme != "https" && u.Scheme != "http" {
		return ""
	}
	host := strings.ToLower(u.Host)
	if u.Scheme == "https" {
		host = strings.TrimSuffix(host, ":443")
	} else {
		host = strings.TrimSuffix(host, ":80")
	}
	return u.Scheme + "://" + host + strings.TrimRight(u.EscapedPath(), "/")
}

// Issuer identifies the instance in a non-OIDC subject key.
func Issuer(name, address, tenant string) string {
	switch name {
	case "azure":
		tenant = strings.ToLower(strings.TrimSpace(tenant))
		if !slices.Contains([]string{"", "common", "organizations", "consumers"}, tenant) {
			return tenant
		}
	case "authentik", "clerk", "gitlab", "zitadel":
		if strings.TrimSpace(address) == "" {
			address = providers[name].base
		}
		return base(address)
	case "oidc":
		return ""
	}
	return name
}

func New(a *app.App, r *store.Row, callback string) *Provider {
	name := r.Str("provider")
	secret, err := a.DB.Crypt().Decrypt(r.Str("client_secret"))
	if err != nil || secret == "" {
		return nil
	}
	p := &Provider{endpoints: providers[name], client: *a.HTTP, setting: r, provider: name, issuer: Issuer(name, r.Str("base_url"), r.Str("tenant")), redirect: callback, secret: secret}
	p.client.Timeout = 10 * time.Second
	p.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if !r.Blank("redirect_uri") {
		p.redirect = r.Str("redirect_uri")
	}
	switch name {
	case "oidc":
		issuer := strings.TrimRight(r.Str("base_url"), "/")
		var d map[string]any
		if !strings.HasPrefix(issuer, "https://") || !p.request(issuer+"/.well-known/openid-configuration", nil, "", &d) {
			return nil
		}
		p.issuer, p.authorize, p.token, p.info, p.jwks = str(d, "issuer"), str(d, "authorization_endpoint"), str(d, "token_endpoint"), str(d, "userinfo_endpoint"), str(d, "jwks_uri")
		if strings.TrimRight(p.issuer, "/") != issuer {
			return nil
		}
		for _, v := range []string{p.authorize, p.token, p.info, p.jwks} {
			if !strings.HasPrefix(v, "https://") || base(v) == "" {
				return nil
			}
		}
		p.scopes = Scopes(r)
	case "azure":
		tenant := strings.ToLower(strings.TrimSpace(r.Str("tenant")))
		p.base += "/" + url.PathEscape(tenant)
	case "authentik", "clerk", "gitlab", "zitadel":
		p.base = p.issuer
		if p.base == "" {
			return nil
		}
	}
	for _, v := range []*string{&p.authorize, &p.token, &p.info} {
		if strings.HasPrefix(*v, "/") {
			*v = p.base + *v
		}
	}
	return p
}

var b64 = base64.RawURLEncoding

func (p *Provider) Begin() (string, map[string]string) {
	state := app.Secret(40)
	data := map[string]string{"state": state, "provider": p.provider, "issuer": p.issuer, "until": strconv.FormatInt(store.Now().Add(10*time.Minute).Unix(), 10)}
	q := url.Values{"response_type": {"code"}, "state": {state}, "scope": {p.scopes}, "client_id": {p.setting.Str("client_id")}, "redirect_uri": {p.redirect}}
	if p.provider == "google" && !p.setting.Blank("tenant") {
		q.Set("hd", p.setting.Str("tenant"))
	}
	if p.provider == "oidc" {
		data["nonce"] = app.Secret(40)
		q.Set("nonce", data["nonce"])
		if p.setting.Bool("use_pkce") {
			data["verifier"] = app.Secret(64)
			hash := sha256.Sum256([]byte(data["verifier"]))
			q.Set("code_challenge", b64.EncodeToString(hash[:]))
			q.Set("code_challenge_method", "S256")
		}
	}
	u, _ := url.Parse(p.authorize)
	values := u.Query()
	maps.Copy(values, q)
	u.RawQuery = values.Encode()
	return u.String(), data
}

func (p *Provider) request(endpoint string, form url.Values, token string, out any) bool {
	method := "GET"
	if form != nil {
		method = "POST"
	}
	r, err := http.NewRequest(method, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return false
	}
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if p.provider == "bitbucket" {
			r.SetBasicAuth(p.setting.Str("client_id"), p.secret)
		}
	}
	r.Header.Set("Accept", "application/json")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := p.client.Do(r)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	dec := json.NewDecoder(io.LimitReader(res.Body, 2<<20))
	dec.UseNumber()
	return res.StatusCode == 200 && dec.Decode(out) == nil
}

func str(m claims, k string) string { s, _ := m[k].(string); return s }

func (p *Provider) Exchange(data map[string]string, code string) (*Identity, string) {
	if code == "" || data["issuer"] != p.issuer || p.provider == "oidc" && p.setting.Bool("use_pkce") && data["verifier"] == "" {
		return nil, "callback"
	}
	form := url.Values{"code": {code}, "grant_type": {"authorization_code"}, "client_id": {p.setting.Str("client_id")}, "client_secret": {p.secret}, "redirect_uri": {p.redirect}}
	if data["verifier"] != "" {
		form.Set("code_verifier", data["verifier"])
	}
	var tokens, raw, id claims
	if !p.request(p.token, form, "", &tokens) || str(tokens, "access_token") == "" {
		return nil, "callback"
	}
	if p.provider == "oidc" {
		id = p.validate(str(tokens, "id_token"), data["nonce"])
		if id == nil {
			return nil, "callback"
		}
	}
	token := str(tokens, "access_token")
	if !p.request(p.info, nil, token, &raw) || raw == nil {
		return nil, "callback"
	}
	v := &Identity{Issuer: p.issuer, Raw: raw, Email: str(raw, "email"), Verified: raw["email_verified"] == true}
	switch p.provider {
	case "oidc":
		if raw["sub"] != nil && str(raw, "sub") != id["sub"] {
			return nil, "callback"
		}
		verified := raw["sub"] == id["sub"] && (v.Verified || raw["xms_edov"] == true)
		if id["email"] != nil {
			verified = id["email_verified"] == true || id["xms_edov"] == true || verified && strings.EqualFold(v.Email, str(id, "email"))
		}
		maps.Copy(raw, id)
		v.Email = str(raw, "email")
		v.Verified = verified
	case "google":
		hd := strings.TrimSpace(str(raw, "hd"))
		tenant := strings.TrimSpace(p.setting.Str("tenant"))
		if tenant != "" && (hd == "" || tenant != "*" && !strings.EqualFold(tenant, hd)) {
			return nil, "oauth"
		}
	case "github", "bitbucket":
		var emails []claims
		if p.provider == "github" {
			if !p.request(p.info+"/emails", nil, token, &emails) {
				return nil, "callback"
			}
		} else {
			var result struct{ Values []claims }
			if !p.request(p.info+"/emails", nil, token, &result) {
				return nil, "callback"
			}
			emails = result.Values
		}
		v.Email = ""
		for _, e := range emails {
			if p.provider == "github" && e["primary"] == true && e["verified"] == true || p.provider == "bitbucket" && e["type"] == "email" && e["is_primary"] == true && e["is_confirmed"] == true {
				v.Email = str(e, "email")
				v.Verified = true
				raw["email"] = v.Email
				break
			}
		}
	case "azure":
		v.Email = str(raw, "userPrincipalName")
		v.Verified = v.Email != ""
	case "gitlab":
		v.Verified = str(raw, "confirmed_at") != ""
	case "discord":
		v.Verified = raw["verified"] == true
	}
	v.Name = str(raw, p.name)
	if v.Name == "" && p.provider == "oidc" {
		v.Name = strings.TrimSpace(str(raw, "given_name") + " " + str(raw, "family_name"))
	}
	v.Subject = str(raw, p.id)
	if n, ok := raw[p.id].(json.Number); ok {
		if _, err := n.Int64(); err == nil {
			v.Subject = n.String()
		}
	}
	if strings.TrimSpace(v.Subject) == "" {
		return nil, "oauth"
	}
	v.Email = strings.ToLower(strings.TrimSpace(v.Email))
	if v.Name == "" {
		v.Name = v.Email
	}
	return v, ""
}
