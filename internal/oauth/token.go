package oauth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"math/big"
	"slices"
	"strings"

	"github.com/zontaggio/lighter/internal/store"
)

func decode(s string) []byte {
	v, err := b64.Strict().DecodeString(s)
	if err != nil {
		return nil
	}
	return v
}

func verify(key claims, alg string, hash, sig []byte) bool {
	if key["use"] != nil && key["use"] != "sig" || key["alg"] != nil && key["alg"] != alg {
		return false
	}
	number := func(k string) *big.Int { return new(big.Int).SetBytes(decode(str(key, k))) }
	switch alg {
	case "RS256":
		n, e := number("n"), number("e")
		if key["kty"] != "RSA" || n.BitLen() < 2048 || n.BitLen() > 8192 || e.BitLen() > 31 {
			return false
		}
		return rsa.VerifyPKCS1v15(&rsa.PublicKey{N: n, E: int(e.Int64())}, crypto.SHA256, hash, sig) == nil
	case "ES256":
		x, y := decode(str(key, "x")), decode(str(key, "y"))
		if key["kty"] != "EC" || key["crv"] != "P-256" || len(sig) != 64 || len(x) != 32 || len(y) != 32 {
			return false
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		return err == nil && ecdsa.Verify(pub, hash, new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
	}
	return false
}
func (p *Provider) validate(token, nonce string) claims {
	parts := strings.Split(token, ".")
	var header, c claims
	if len(parts) != 3 || json.Unmarshal(decode(parts[0]), &header) != nil || str(header, "kid") == "" || json.Unmarshal(decode(parts[1]), &c) != nil {
		return nil
	}
	hash := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	keys := p.signingKeys(false)
	if len(keys) == 0 {
		return nil
	}
	match := func(k claims) bool { return k["kid"] == header["kid"] }
	if !slices.ContainsFunc(keys, match) {
		keys = p.signingKeys(true)
	}
	if !slices.ContainsFunc(keys, func(k claims) bool { return match(k) && verify(k, str(header, "alg"), hash[:], decode(parts[2])) }) {
		return nil
	}
	if nonce == "" || c["nonce"] != nonce || c["iss"] != p.issuer || str(c, "sub") == "" {
		return nil
	}
	client := p.setting.Str("client_id")
	aud, ok := c["aud"].([]any)
	if !ok {
		aud = []any{c["aud"]}
	}
	if !slices.Contains(aud, any(client)) || (len(aud) > 1 || c["azp"] != nil) && c["azp"] != client {
		return nil
	}
	now, skew := float64(store.Now().Unix()), float64(p.setting.Int("clock_skew_seconds"))
	if exp, ok := c["exp"].(float64); !ok || exp <= now-skew {
		return nil
	}
	for _, k := range []string{"iat", "nbf"} {
		if at, ok := c[k].(float64); c[k] != nil && (!ok || at > now+skew) {
			return nil
		}
	}
	return c
}
