// Package passkey verifies WebAuthn ceremonies with discoverable credentials and no attestation.
package passkey

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"slices"
)

type Response struct {
	ClientDataJSON, AuthenticatorData, AttestationObject, Signature, UserHandle string
}
type Ceremony struct {
	ID, RP, Challenge string
	Origins           []string
	Response          Response
}

var enc = base64.RawURLEncoding.Strict()

func decode(s string) []byte {
	v, err := enc.DecodeString(s)
	if err != nil || enc.EncodeToString(v) != s {
		return nil
	}
	return v
}

func (c Ceremony) client(kind string) []byte {
	raw := decode(c.Response.ClientDataJSON)
	var data struct {
		Type, Challenge, Origin string
		CrossOrigin             bool
	}
	if json.Unmarshal(raw, &data) != nil || data.Type != "webauthn."+kind || data.CrossOrigin || !slices.Contains(c.Origins, data.Origin) || data.Challenge != c.Challenge || c.Challenge == "" {
		return nil
	}
	h := sha256.Sum256(raw)
	return h[:]
}

func (c Ceremony) valid(auth []byte, flags byte) bool {
	rp := sha256.Sum256([]byte(c.RP))
	return len(auth) >= 37 && bytes.Equal(auth[:32], rp[:]) && auth[32]&0x45 == flags && auth[32]&0x18 != 0x10
}

func (c Ceremony) Register() (string, uint32) {
	data := cbor(decode(c.Response.AttestationObject))
	obj, _ := data.read(0).(object)
	auth := obj.bytes("authData")
	stmt, _ := obj["attStmt"].(object)
	if c.client("create") == nil || len(data) != 0 || obj["fmt"] != "none" || stmt == nil || len(stmt) != 0 || !c.valid(auth, 0x45) || len(auth) < 55 {
		return "", 0
	}
	n := int(binary.BigEndian.Uint16(auth[53:55]))
	if n < 1 || n > 1023 || len(auth) <= 55+n || enc.EncodeToString(auth[55:55+n]) != c.ID {
		return "", 0
	}
	raw := auth[55+n:]
	tail := cbor(raw)
	key, _ := tail.read(0).(object)
	if key.public() == nil || !extensions(auth, tail) {
		return "", 0
	}
	return enc.EncodeToString(raw[:len(raw)-len(tail)]), binary.BigEndian.Uint32(auth[33:37])
}

func extensions(auth []byte, tail cbor) bool {
	if auth[32]&0x80 != 0 {
		if _, ok := tail.read(0).(object); !ok {
			return false
		}
	}
	return len(tail) == 0
}

func (c Ceremony) Verify(key, handle string, previous uint32) (uint32, bool) {
	client := c.client("get")
	auth, sig := decode(c.Response.AuthenticatorData), decode(c.Response.Signature)
	if client == nil || !c.valid(auth, 5) || !extensions(auth, auth[37:]) || c.Response.UserHandle != "" && c.Response.UserHandle != handle {
		return 0, false
	}
	count := binary.BigEndian.Uint32(auth[33:37])
	if (previous != 0 || count != 0) && count <= previous {
		return 0, false
	}
	signed := append(auth, client...)
	digest := sha256.Sum256(signed)
	raw := cbor(decode(key))
	obj, _ := raw.read(0).(object)
	switch pub := obj.public().(type) {
	case ed25519.PublicKey:
		return count, ed25519.Verify(pub, signed, sig)
	case *ecdsa.PublicKey:
		return count, ecdsa.VerifyASN1(pub, digest[:], sig)
	case *rsa.PublicKey:
		return count, rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig) == nil
	}
	return 0, false
}

type object map[any]any

func (o object) bytes(k any) []byte { v, _ := o[k].([]byte); return v }
func (o object) public() any {
	x, y := o.bytes(-2), o.bytes(-3)
	switch o[3] {
	case -8:
		if o[1] == 1 && o[-1] == 6 && len(x) == 32 {
			return ed25519.PublicKey(x)
		}
	case -7:
		if o[1] == 2 && o[-1] == 1 && len(x) == 32 && len(y) == 32 {
			pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
			if pub.Curve.IsOnCurve(pub.X, pub.Y) {
				return pub
			}
		}
	case -257:
		n, e := new(big.Int).SetBytes(o.bytes(-1)), new(big.Int).SetBytes(x)
		if o[1] == 3 && n.BitLen() >= 2048 && n.BitLen() <= 8192 && e.BitLen() <= 31 && e.Int64() >= 3 && e.Bit(0) == 1 {
			return &rsa.PublicKey{N: n, E: int(e.Int64())}
		}
	}
	return nil
}

// Only definite lengths and integer or text map keys are needed for COSE and none attestation.
type cbor []byte

func (d *cbor) read(depth int) any {
	if len(*d) == 0 || depth > 8 {
		return nil
	}
	tag := (*d)[0]
	*d = (*d)[1:]
	n := int(tag & 31)
	if n >= 24 {
		if n > 26 {
			return nil
		}
		size := 1 << (n - 24)
		if len(*d) < size {
			return nil
		}
		n = 0
		for _, b := range (*d)[:size] {
			n = n*256 + int(b)
		}
		*d = (*d)[size:]
	}
	switch tag >> 5 {
	case 0:
		return n
	case 1:
		return -1 - n
	case 2, 3:
		if n > len(*d) {
			return nil
		}
		raw := (*d)[:n]
		*d = (*d)[n:]
		if tag>>5 == 3 {
			return string(raw)
		}
		return []byte(raw)
	case 5:
		if n > 64 {
			return nil
		}
		out := object{}
		for range n {
			k := d.read(depth + 1)
			switch k.(type) {
			case string, int:
			default:
				return nil
			}
			if out[k] != nil {
				return nil
			}
			v := d.read(depth + 1)
			if v == nil {
				return nil
			}
			out[k] = v
		}
		return out
	case 7:
		if tag == 244 || tag == 245 {
			return tag == 245
		}
	}
	return nil
}
