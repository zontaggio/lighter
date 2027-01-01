package account

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/store"
)

const step = 30 // seconds that one code lasts

func newSecret() string {
	raw := make([]byte, 10)
	rand.Read(raw)
	return base32.StdEncoding.EncodeToString(raw)
}

func code(secret string, at int64) string {
	key, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(strings.ToUpper(secret), "="))
	h := hmac.New(sha1.New, key)
	binary.Write(h, binary.BigEndian, at)
	sum := h.Sum(nil)
	at4 := sum[19] & 15
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(sum[at4:at4+4])&0x7fffffff%1000000)
}

// CodeValid checks a code of the authenticator app. Each code works once.
func CodeValid(a *app.App, secret, given string) bool {
	given = strings.ReplaceAll(given, " ", "")
	now := store.Now().Unix() / step
	for _, at := range []int64{now, now - 1, now + 1} {
		if subtle.ConstantTimeCompare([]byte(code(secret, at)), []byte(given)) == 1 {
			sum := sha256.Sum256([]byte(secret + "|" + strconv.FormatInt(at, 10)))
			return a.Limits.Once("two-factor-code:"+hex.EncodeToString(sum[:]), 4*step*time.Second)
		}
	}
	return false
}

// seal and open use the format of Laravel's encrypt(), which serializes the text first.
func seal(db *store.DB, text string) string {
	return db.Crypt().Encrypt(fmt.Sprintf(`s:%d:"%s";`, len(text), text))
}

func open(db *store.DB, sealed string) string {
	text, err := db.Crypt().Decrypt(sealed)
	if err != nil {
		return ""
	}
	if parts := strings.SplitN(text, ":", 3); len(parts) == 3 && parts[0] == "s" {
		return strings.TrimSuffix(strings.TrimPrefix(parts[2], `"`), `";`)
	}
	return text
}

// TwoFactorSecret is the key of the authenticator app, or "" without two-factor authentication.
func TwoFactorSecret(db *store.DB, user *store.Row) string {
	if user.Blank("two_factor_secret") {
		return ""
	}
	return open(db, user.Str("two_factor_secret"))
}

// TwoFactorURL is what the QR code holds.
func TwoFactorURL(issuer, email, secret string) string {
	return "otpauth://totp/" + url.PathEscape(issuer) + ":" + url.PathEscape(email) + "?secret=" + secret + "&issuer=" + url.QueryEscape(issuer)
}

func RecoveryCodes(db *store.DB, user *store.Row) []string {
	var codes []string
	json.Unmarshal([]byte(open(db, user.Str("two_factor_recovery_codes"))), &codes)
	return codes
}

func storeCodes(db *store.DB, user *store.Row, codes []string) {
	raw, _ := json.Marshal(codes)
	db.Update(user, map[string]any{"two_factor_recovery_codes": seal(db, string(raw))})
}

func newCodes() []string {
	codes := make([]string, 8)
	for i := range codes {
		codes[i] = app.Secret(10) + "-" + app.Secret(10)
	}
	return codes
}

// UseRecoveryCode accepts each recovery code once and puts a new one in its place.
func UseRecoveryCode(db *store.DB, user *store.Row, given string) bool {
	codes := RecoveryCodes(db, user)
	i := slices.IndexFunc(codes, func(c string) bool {
		return subtle.ConstantTimeCompare([]byte(c), []byte(strings.TrimSpace(given))) == 1
	})
	if i < 0 {
		return false
	}
	codes[i] = newCodes()[0]
	storeCodes(db, user, codes)
	return true
}

// StartTwoFactor makes a key that counts after ConfirmTwoFactor.
func StartTwoFactor(db *store.DB, user *store.Row) {
	db.Update(user, map[string]any{"two_factor_secret": seal(db, newSecret()), "two_factor_confirmed_at": nil})
	storeCodes(db, user, newCodes())
}

func ConfirmTwoFactor(a *app.App, db *store.DB, user *store.Row, given string) bool {
	secret := TwoFactorSecret(db, user)
	if secret == "" || !CodeValid(a, secret, given) {
		return false
	}
	db.Update(user, map[string]any{"two_factor_confirmed_at": store.Now().UTC().Format("2006-01-02 15:04:05")})
	return true
}

func StopTwoFactor(db *store.DB, user *store.Row) {
	db.Update(user, map[string]any{"two_factor_secret": nil, "two_factor_recovery_codes": nil, "two_factor_confirmed_at": nil})
}

func RenewRecoveryCodes(db *store.DB, user *store.Row) { storeCodes(db, user, newCodes()) }
