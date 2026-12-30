package passkey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"testing"
)

func TestAssertionAlgorithms(t *testing.T) {
	encode := enc.EncodeToString
	c := Ceremony{Challenge: "challenge", RP: "example.com", Origins: []string{"https://example.com"}}
	c.Response.ClientDataJSON = encode([]byte(`{"type":"webauthn.get","challenge":"challenge","origin":"https://example.com"}`))
	rp := sha256.Sum256([]byte(c.RP))
	auth := append(rp[:], 5, 0, 0, 0, 1)
	c.Response.AuthenticatorData = encode(auth)
	digest := sha256.Sum256(append(auth, c.client("get")...))
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	point, err := ec.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	ecKey := append([]byte{0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32}, point[1:33]...)
	ecKey = append(ecKey, 0x22, 0x58, 32)
	ecKey = append(ecKey, point[33:]...)
	ecSig, _ := ecdsa.SignASN1(rand.Reader, ec, digest[:])
	rs, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsKey := append([]byte{0xa4, 1, 3, 3, 0x39, 1, 0, 0x20, 0x59, 1, 0}, rs.N.Bytes()...)
	rsKey = append(rsKey, 0x21, 0x43, 1, 0, 1)
	rsSig, _ := rsa.SignPKCS1v15(rand.Reader, rs, crypto.SHA256, digest[:])
	for _, pair := range []struct{ key, sig []byte }{{ecKey, ecSig}, {rsKey, rsSig}} {
		c.Response.Signature = encode(pair.sig)
		if n, ok := c.Verify(encode(pair.key), "", 0); !ok || n != 1 {
			t.Fatal("valid assertion refused")
		}
		if _, ok := c.Verify(encode(pair.key), "", 1); ok {
			t.Error("non-increasing counter accepted")
		}
		wrongOrigin := c
		wrongOrigin.Origins = []string{"https://other.example.org"}
		if _, ok := wrongOrigin.Verify(encode(pair.key), "", 0); ok {
			t.Error("unregistered origin accepted")
		}
		pair.sig[0] ^= 1
		c.Response.Signature = encode(pair.sig)
		if _, ok := c.Verify(encode(pair.key), "", 0); ok {
			t.Error("invalid signature accepted")
		}
	}
}
