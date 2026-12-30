package account

import (
	"strings"
	"testing"
	"time"

	"jangada/internal/apptest"
	"jangada/internal/store"
)

// The values of RFC 6238, cut to six digits.
func TestCode(t *testing.T) {
	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	for at, want := range map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 20000000000: "353130"} {
		if got := code(secret, at/step); got != want {
			t.Errorf("code at %d = %s, want %s", at, got, want)
		}
	}
	a := apptest.New(t)
	now := time.Unix(1111111109, 0)
	store.Now = func() time.Time { return now }
	defer func() { store.Now = time.Now }()
	if !CodeValid(a, secret, "081 804") || CodeValid(a, secret, "081804") {
		t.Error("a code must work exactly once")
	}
	if now = now.Add(2 * time.Minute); CodeValid(a, secret, "081804") {
		t.Error("an old code works")
	}
}

// A decoder read these pictures correctly when the test was written: one version with a single block of data, and one
// with version bits and blocks of two sizes.
func TestQR(t *testing.T) {
	for n, want := range map[int]string{30: "a6c2", 260: "7fce"} {
		if got := sha256Hex(QR(strings.Repeat("aB3-x", 60)[:n]))[:4]; got != want {
			t.Errorf("QR of %d letters = %s, want %s", n, got, want)
		}
	}
	if QR(strings.Repeat("x", 300)) != "" {
		t.Error("a text that is too long must give no picture")
	}
}

func TestIdentity(t *testing.T) {
	for in, want := range map[string]string{"A.na+x@Gmail.com": "ana@gmail.com", "a.na+x@example.com": "a.na+x@example.com", "x": "", "+@gmail.com": ""} {
		if got := Identity(in); got != want {
			t.Errorf("Identity(%q) = %q, want %q", in, got, want)
		}
	}
}
