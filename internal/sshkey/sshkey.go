// Package sshkey checks, reads, and makes SSH private keys.
package sshkey

import (
	"bytes"
	"crypto/dsa" //nolint:staticcheck // recognized only to refuse it
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"

	"golang.org/x/crypto/ssh"
)

const invalid = "The private key is invalid. Paste an unencrypted private key, not a public key or a certificate."

// Format gives the text one line feed at the end and no space around it. OpenSSH needs that.
func Format(key string) string { return strings.TrimSpace(key) + "\n" }

func parse(key string) (any, error) {
	k, err := ssh.ParseRawPrivateKey([]byte(strings.ReplaceAll(Format(key), "\r\n", "\n")))
	if p, ok := k.(*ed25519.PrivateKey); ok {
		return *p, err
	}
	return k, err
}

// Check returns why the key cannot be used, or "". Legacy accepts any key that loads.
func Check(key string, legacy bool) string {
	k, err := parse(key)
	if err != nil {
		var missing *ssh.PassphraseMissingError
		if t := strings.TrimSpace(key); !errors.As(err, &missing) && strings.HasPrefix(t, "PuTTY-User-Key-File-") {
			return `PuTTY and other key formats are not supported. Paste the key in OpenSSH or PEM format. It starts with "-----BEGIN".`
		}
		return invalid
	}
	if legacy {
		return ""
	}
	switch x := k.(type) {
	case *dsa.PrivateKey:
		return "DSA keys are not supported. Use an Ed25519 or RSA key."
	case *rsa.PrivateKey:
		if x.N.BitLen() < 2048 {
			return "RSA keys must have at least 2048 bits."
		}
	case *ecdsa.PrivateKey, ed25519.PrivateKey:
	default:
		return "This key type is not supported. Use an Ed25519, ECDSA (nistp256, nistp384, or nistp521), or RSA key."
	}
	return ""
}

// Info returns the type (ed25519, ecdsa, rsa, dsa) and the size in bits.
func Info(key string) (string, int) {
	k, err := parse(key)
	if err != nil {
		return "", 0
	}
	switch x := k.(type) {
	case *dsa.PrivateKey:
		return "dsa", x.P.BitLen()
	case *rsa.PrivateKey:
		return "rsa", x.N.BitLen()
	case *ecdsa.PrivateKey:
		return "ecdsa", x.Curve.Params().BitSize
	case ed25519.PrivateKey:
		return "ed25519", 256
	}
	return "", 0
}

// Weak tells whether the key should be replaced: DSA, or RSA below 3072 bits.
func Weak(key string) bool {
	kind, bits := Info(key)
	return kind == "dsa" || kind == "rsa" && bits < 3072
}

func signer(key string) ssh.Signer {
	k, err := parse(key)
	if err != nil {
		return nil
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		return nil
	}
	return s
}

// Public returns "type data" for authorized_keys, or "" for a key that does not load.
func Public(key string) string {
	s := signer(key)
	if s == nil {
		return ""
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
}

// Fingerprint is the SHA-256 fingerprint without the prefix "SHA256:", as Coolify stores it.
func Fingerprint(key string) string {
	s := signer(key)
	if s == nil {
		return ""
	}
	sum := sha256.Sum256(s.PublicKey().Marshal())
	return base64.RawStdEncoding.EncodeToString(sum[:])
}

// MD5 is the fingerprint that some cloud providers use.
func MD5(key string) string {
	s := signer(key)
	if s == nil {
		return ""
	}
	sum := md5.Sum(s.PublicKey().Marshal())
	const hex = "0123456789abcdef"
	var b strings.Builder
	for i, c := range sum {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&15])
	}
	return b.String()
}

// Generate makes an Ed25519 key, or an RSA key of the given size when rsaBits is not zero.
func Generate(rsaBits int) (private, public string, err error) {
	var block *pem.Block
	if rsaBits > 0 {
		k, err := rsa.GenerateKey(rand.Reader, rsaBits)
		if err != nil {
			return "", "", err
		}
		block = &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}
	} else {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return "", "", err
		}
		if block, err = ssh.MarshalPrivateKey(k, ""); err != nil {
			return "", "", err
		}
	}
	private = string(bytes.TrimSpace(pem.EncodeToMemory(block))) + "\n"
	return private, Public(private), nil
}
