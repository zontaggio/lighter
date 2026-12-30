package web

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestPasskeys(t *testing.T) {
	x := start(t)
	if !x.app.Settings().Bool("is_passkey_enabled") {
		t.Fatal("disabled by default")
	}
	x.root().sees("/profile", "Passkeys need HTTPS")
	x.browser().refused(404, "", "GET", "/ui/passkeys/login/options", nil)
	x.url = strings.Replace(x.url, "127.0.0.1", "localhost", 1)
	b := x.root()
	b.sees("/profile", "Add passkey")
	b.redirects("/profile/passkeys/confirm", "/user/confirm-password")
	b.refused(423, "", "GET", "/ui/user/passkeys/options", nil)
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	b.redirects("/profile/passkeys/confirm", "/profile")
	b.sees("/profile", "Passkey name")
	pub, private, _ := ed25519.GenerateKey(rand.Reader)
	enc := base64.RawURLEncoding.EncodeToString
	id := []byte("laptop")
	rp := sha256.Sum256([]byte("localhost"))
	response := body{}
	in := body{"name": "My laptop", "credential": body{"id": enc(id), "rawId": enc(id), "type": "public-key", "response": response}}
	client := func(b *browser, path, kind, origin string) []byte {
		options := b.must("GET", path+"/options", nil)["options"].(body)
		if kind == "create" {
			response["userHandle"] = options["user"].(body)["id"]
			raw, err := base64.RawURLEncoding.DecodeString(response["userHandle"].(string))
			if err != nil || len(raw) != 64 || string(raw) != x.web.sign("passkey:0") {
				t.Error("passkey handle")
			}
		}
		raw, _ := json.Marshal(body{"type": "webauthn." + kind, "origin": origin, "challenge": options["challenge"]})
		response["clientDataJSON"] = enc(raw)
		hash := sha256.Sum256(raw)
		return hash[:]
	}
	const register = "/ui/user/passkeys"
	client(b, register, "create", x.url)
	handle, _ := base64.RawURLEncoding.DecodeString(response["userHandle"].(string))
	if _, err := hex.DecodeString(string(handle)); err != nil || len(handle) != 64 {
		t.Fatal("invalid user handle")
	}
	client(b, register, "create", x.url)
	if response["userHandle"] != enc(handle) {
		t.Error("unstable user handle")
	}
	auth := append(rp[:], 0x45, 0, 0, 0, 0)
	auth = append(auth, make([]byte, 16)...)
	auth = append(auth, 0, byte(len(id)))
	auth = append(auth, id...)
	auth = append(auth, 0xa4, 1, 1, 3, 0x27, 0x20, 6, 0x21, 0x58, 32)
	auth = append(auth, pub...)
	att := append([]byte("\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58"), byte(len(auth)))
	response["attestationObject"] = enc(append(att, auth...))
	b.must("POST", register, in)
	b.sees("/profile", "My laptop")
	path := register + "/" + x.app.DB.One("passkeys", "1").Str("id")
	other := x.login(x.user("other@example.com").Str("email"), rootPassword)
	if _, page := other.open("/profile"); strings.Contains(page, "My laptop") {
		t.Error("key of another user")
	}
	other.refused(404, "", "PATCH", path, body{"name": "test"})
	other.refused(404, "", "DELETE", path, nil)
	b.refused(422, "", "PATCH", path, body{"name": "  "})
	b.refused(422, "", "PATCH", path, body{"name": strings.Repeat("a", 256)})
	b.must("PATCH", path, body{"name": "Office key"})
	b = x.browser()
	assert := func(mode, origin string, count, flags byte, ok bool) {
		route := "/ui/passkeys/" + mode
		hash := client(b, route, "get", origin)
		auth := append(rp[:], flags, 0, 0, 0, count)
		response["authenticatorData"] = enc(auth)
		response["signature"] = enc(ed25519.Sign(private, append(auth, hash...)))
		if ok {
			b.must("POST", route, in)
		}
		b.refused(422, "", "POST", route, in)
	}
	assert("login", "https://other.example", 1, 5, false)
	assert("login", x.url, 1, 1, false)
	assert("login", x.url, 1, 5, true)
	b.sees("/profile", "Office key")
	b.refused(423, "", "DELETE", path, nil)
	x.app.DB.Exec("UPDATE teams SET is_two_factor_required=1 WHERE id=0")
	b.sees("/two-factor-required", "Configure 2FA")
	b.refused(423, "", "POST", "/ui/profile/two-factor", nil)
	assert("confirm", x.url, 1, 5, false)
	assert("confirm", x.url, 2, 5, true)
	b.must("POST", "/ui/profile/two-factor", nil)
	b.sees("/two-factor-required", "Validate 2FA")
	x.app.DB.Exec("UPDATE teams SET is_two_factor_required=0 WHERE id=0")
	x.app.UpdateSettings(body{"is_passkey_enabled": false})
	if _, page := b.open("/profile"); strings.Contains(page, "Office key") || strings.Contains(page, "Add passkey") {
		t.Error("disabled passkeys visible")
	}
	b.refused(404, "", "PATCH", path, body{"name": "changed"})
	b.refused(404, "", "DELETE", path, nil)
	x.app.UpdateSettings(body{"is_passkey_enabled": true})
	b.must("DELETE", path, nil)
	for _, event := range []string{"registered", "verified", "deleted"} {
		if !x.app.DB.Exists("audit_events", "event=?", "auth.user.passkey_"+event) {
			t.Error(event)
		}
	}
	if x.app.DB.Exists("passkeys", "1") {
		t.Fatal("key remains")
	}
}

func TestRelyingParty(t *testing.T) {
	x := start(t)
	x.app.UpdateSettings(body{"fqdn": "https://instance.example", "is_passkey_enabled": true})
	for host, want := range map[string][]string{
		"instance.example":      {"https://instance.example"},
		"instance.example:8443": {"https://instance.example", "https://instance.example:8443"},
		"localhost:8000":        {"http://localhost:8000"},
		"192.0.2.1":             nil, "unknown.example": nil,
	} {
		req := httptest.NewRequest("GET", "http://"+host+"/", nil)
		_, origins := relyingParty(x.web.api.Open(httptest.NewRecorder(), req))
		if !slices.Equal(origins, want) {
			t.Errorf("%s: %v", host, origins)
		}
	}
	x.url = strings.Replace(x.url, "127.0.0.1", "localhost", 1)
	b := x.browser()
	for range 30 {
		if status, _ := b.open("/passkeys/login/options"); status != 200 {
			t.Fatalf("options: %d", status)
		}
	}
	if status, _ := b.open("/passkeys/login/options"); status != 429 {
		t.Error(status)
	}
}
