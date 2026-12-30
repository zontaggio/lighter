package oauth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/store"
)

func TestProviders(t *testing.T) {
	a := apptest.New(t)
	for _, test := range []struct{ name, issuer, info, id string }{
		{"azure", "tenant", "https://graph.microsoft.com/v1.0/me", "id"},
		{"bitbucket", "bitbucket", "https://api.bitbucket.org/2.0/user", "uuid"},
		{"github", "github", "https://api.github.com/user", "id"},
		{"clerk", "https://id.example", "https://id.example/oauth/userinfo", "user_id"},
		{"authentik", "https://id.example", "https://id.example/application/o/userinfo/", "sub"},
		{"zitadel", "https://id.example", "https://id.example/oidc/v1/userinfo", "sub"},
		{"infomaniak", "infomaniak", "https://login.infomaniak.com/oauth2/userinfo", "sub"},
		{"discord", "discord", "https://discord.com/api/users/@me", "id"},
		{"google", "google", "https://www.googleapis.com/oauth2/v3/userinfo", "sub"},
		{"gitlab", "https://gitlab.com", "https://gitlab.com/api/v4/user", "id"},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := a.DB.One("oauth_settings", "provider=?", test.name)
			r.Fill(claims{"client_id": "client", "client_secret": a.DB.Crypt().Encrypt("secret"), "tenant": "Tenant"})
			if test.issuer == "https://id.example" {
				r.Set("base_url", "https://ID.example:443/")
			}
			required := []string{"client_id", "client_secret"}
			switch test.name {
			case "azure":
				required = append(required, "tenant")
			case "authentik", "clerk":
				required = append(required, "base_url")
			}
			if !Complete(r) {
				t.Fatal("provider incomplete")
			}
			for _, k := range required {
				v := r.Get(k)
				r.Set(k, nil)
				if Complete(r) {
					t.Error("enabled without", k)
				}
				r.Set(k, v)
			}
			raw := claims{test.id: "42", "email": "me@example.com", "userPrincipalName": "ME@example.com", "mail": "alias@example.com", "email_verified": true, "confirmed_at": "now", "verified": true, "hd": "TENANT"}
			a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
				if req.Method == "POST" && req.FormValue("code") == "code" {
					return 200, `{"access_token":"test"}`
				}
				if req.Header.Get("Authorization") != "Bearer test" {
					t.Error("bearer missing")
				}
				switch req.URL.String() {
				case test.info:
					b, _ := json.Marshal(raw)
					return 200, string(b)
				case "https://api.github.com/user/emails":
					return 200, `[{"primary":true,"verified":true,"email":"me@example.com"}]`
				case "https://api.bitbucket.org/2.0/user/emails":
					return 200, `{"values":[{"type":"email","is_primary":true,"is_confirmed":true,"email":"me@example.com"}]}`
				}
				t.Error(req.URL)
				return 404, ""
			})
			p := new(Cache).New(a, r, "https://app.example/callback")
			target, data := p.Begin()
			u, err := url.Parse(target)
			if err != nil || u.Scheme != "https" || u.Query().Get("scope") == "" || u.Query().Get("state") != data["state"] {
				t.Fatal(target)
			}
			identity, problem := p.Exchange(data, "code")
			if problem != "" || identity.Subject != "42" || identity.Issuer != test.issuer || identity.Email != "me@example.com" || !identity.Verified {
				t.Fatal(identity, problem)
			}
			if test.name == "google" {
				raw["hd"] = "other"
				if i, _ := p.Exchange(data, "code"); i != nil {
					t.Error("wrong Workspace")
				}
			}
			if test.name == "discord" {
				raw["verified"] = "true"
				if i, _ := p.Exchange(data, "code"); i.Verified {
					t.Error("trusted a string")
				}
			}
		})
	}
}

func TestRS256(t *testing.T) {
	a := apptest.New(t)
	r := a.DB.One("oauth_settings", "provider='oidc'")
	r.Set("client_id", "client")
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	enc := b64.EncodeToString
	p := Provider{cache: new(Cache), setting: r, issuer: "https://issuer.example", jwks: "https://issuer.example/keys", client: *apptest.HTTP(func(r *http.Request) (int, string) {
		return 200, `{"keys":[{"kty":"RSA","kid":"1","e":"AQAB","n":"` + enc(key.N.Bytes()) + `"}]}`
	})}
	now := store.Now().Unix()
	c := claims{"nonce": "nonce", "exp": now - 15, "iss": p.issuer, "aud": "client", "sub": "subject"}
	header := claims{"kid": "1", "alg": "RS256"}
	token := func() string {
		b, _ := json.Marshal(c)
		h, _ := json.Marshal(header)
		signed := enc(h) + "." + enc(b)
		digest := sha256.Sum256([]byte(signed))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		return signed + "." + enc(sig)
	}
	if p.validate(token(), "nonce") == nil {
		t.Fatal("rejected within clock skew")
	}
	for k, v := range (claims{"nonce": "bad", "iss": "other", "exp": now - 90, "nbf": now + 120, "iat": now + 120, "aud": []string{"client", "more"}, "azp": "other", "sub": ""}) {
		old := c[k]
		c[k] = v
		if p.validate(token(), "nonce") != nil {
			t.Error("accepted", k)
		}
		c[k] = old
	}
	for field, value := range map[string]string{"alg": "none", "kid": "unknown"} {
		old := header[field]
		header[field] = value
		if p.validate(token(), "nonce") != nil {
			t.Error("accepted", field)
		}
		header[field] = old
	}
	p.cache.keys[0]["use"] = "enc"
	if p.validate(token(), "nonce") != nil {
		t.Error("accepted non-signing key")
	}
	delete(p.cache.keys[0], "use")
	parts := strings.Split(token(), ".")
	parts[2] = enc(make([]byte, 256))
	if p.validate(strings.Join(parts, "."), "nonce") != nil {
		t.Error("accepted invalid signature")
	}
}

func TestIssuerNormalization(t *testing.T) {
	for _, tc := range []struct{ provider, host, tenant, want string }{
		{"azure", "", " Contoso ", "contoso"}, {"azure", "", "COMMON", "azure"}, {"azure", "", "consumers", "azure"}, {"azure", "", "organizations", "azure"},
		{"gitlab", "", "", "https://gitlab.com"}, {"gitlab", "HTTPS://Git.Example:443/org/", "", "https://git.example/org"},
		{"google", "", "", "google"}, {"oidc", "https://id.example", "", ""},
	} {
		if got := Issuer(tc.provider, tc.host, tc.tenant); got != tc.want {
			t.Error(tc, got)
		}
	}
	for raw, want := range map[string]string{
		"HTTPS://GitLab.Example.COM:443/":            "https://gitlab.example.com",
		"http://user@host.example:80/GitLab/?id=1#x": "http://host.example/GitLab",
		"gitlab.example.com":                         "https://gitlab.example.com",
		"https://auth.example:8443":                  "https://auth.example:8443",
		"  ":                                         "",
	} {
		if got := base(raw); got != want {
			t.Errorf("base(%s) = %s", raw, got)
		}
	}
}

func TestES256(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	jwk := claims{"kty": "EC", "crv": "P-256", "x": b64.EncodeToString(point[1:33]), "y": b64.EncodeToString(point[33:])}
	hash := sha256.Sum256([]byte("fixture"))
	r, s, err := ecdsa.Sign(rand.Reader, key, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	if !verify(jwk, "ES256", hash[:], sig) {
		t.Fatal("valid signature refused")
	}
	for _, x := range [][]byte{point[1:32], make([]byte, 32), point[1:34]} {
		jwk["x"] = b64.EncodeToString(x)
		if verify(jwk, "ES256", hash[:], sig) {
			t.Fatal("invalid key accepted")
		}
	}
}

func TestDiscovery(t *testing.T) {
	a := apptest.New(t)
	r := a.DB.One("oauth_settings", "provider='oidc'")
	r.Set("base_url", "https://id.example")
	r.Set("client_id", "client")
	r.Set("client_secret", a.DB.Crypt().Encrypt("fixture"))
	r.Set("scopes", "openid, email profile,groups, profile")
	if !Complete(r) || Scopes(r) != "openid email profile groups" {
		t.Fatal("settings")
	}
	var cache Cache
	docs, sets := 0, 0
	a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
		switch req.URL.Path {
		case "/.well-known/openid-configuration":
			docs++
			if docs == 1 {
				return 200, `{"issuer":"https://wrong.example"}`
			}
			return 200, `{"issuer":"https://id.example","authorization_endpoint":"https://id.example/auth","token_endpoint":"https://id.example/token","userinfo_endpoint":"https://id.example/me","jwks_uri":"https://id.example/keys"}`
		case "/keys":
			sets++
			switch sets {
			case 1:
				return 200, `{}`
			case 2:
				return 200, `{"keys":[{"kid":"a"}]}`
			default:
				return 200, `{"keys":[{"kid":"b"}]}`
			}
		}
		t.Fatal(req.URL)
		return 400, ""
	})
	if cache.New(a, r, "") != nil {
		t.Fatal("mismatched issuer")
	}
	p := cache.New(a, r, "")
	if p == nil || cache.New(a, r, "") == nil || docs != 2 {
		t.Fatal("discovery", docs)
	}
	r.Set("use_pkce", true)
	now := store.Now().Unix()
	_, data := p.Begin()
	if until := store.ToInt(data["until"]); until < now+600 || until > store.Now().Unix()+600 || data["nonce"] == "" || data["verifier"] == "" {
		t.Error("OIDC flow values or expiry")
	}
	if len(p.signingKeys(false)) != 0 {
		t.Fatal("empty keys")
	}
	for i, want := range []string{"a", "a", "b", "b"} {
		keys := p.signingKeys(i > 1)
		if len(keys) != 1 || keys[0]["kid"] != want {
			t.Fatal(i, keys)
		}
	}
	if sets != 3 {
		t.Error(sets)
	}
	p.jwks = "http://id.example/keys"
	r.Set("base_url", "http://id.example")
	if p.signingKeys(false) != nil || cache.New(a, r, "") != nil {
		t.Error("HTTP endpoint")
	}
}
