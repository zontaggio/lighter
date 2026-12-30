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

	"jangada/internal/apptest"
	"jangada/internal/store"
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
			p := New(a, r, "https://app.example/callback")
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
	p := Provider{setting: r, issuer: "https://issuer.example", jwks: "https://issuer.example/keys", client: *apptest.HTTP(func(r *http.Request) (int, string) {
		return 200, `{"keys":[{"kty":"RSA","kid":"1","e":"AQAB","n":"` + enc(key.N.Bytes()) + `"}]}`
	})}
	now := store.Now().Unix()
	c := claims{"nonce": "nonce", "exp": now - 15, "iss": p.issuer, "aud": "client", "sub": "subject"}
	token := func() string {
		b, _ := json.Marshal(c)
		signed := enc([]byte(`{"kid":"1","alg":"RS256"}`)) + "." + enc(b)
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
	parts := strings.Split(token(), ".")
	parts[2] = enc(make([]byte, 256))
	if p.validate(strings.Join(parts, "."), "nonce") != nil {
		t.Error("accepted invalid signature")
	}
}

func TestIssuerNormalization(t *testing.T) {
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
