package account

import (
	"strings"
	"testing"
	"time"

	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/store"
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
	for _, offset := range []int64{-1, 1} {
		v := code(secret, now.Unix()/step+offset)
		if !CodeValid(a, secret, v) || CodeValid(a, secret, v) {
			t.Error(offset)
		}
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
	for in, want := range map[string]string{"A.na+x@Gmail.com": "ana@gmail.com", "a.na+x@example.com": "a.na+x@example.com", "x": "", "+@gmail.com": "", " J.a.ne+alerts@Googlemail.com ": "jane@googlemail.com", "": "", "@example.com": "", "local@": ""} {
		if got := Identity(in); got != want {
			t.Errorf("Identity(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWithdraw(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	root := d.Find("teams", 0)
	other := d.Create("teams", map[string]any{"name": "Other", "personal_team": false})
	for _, state := range []string{"unused", "joined", "pending", "expired", "joined-expired"} {
		email := state + "@example.org"
		invitation := Invite(a, d, root, email, "member", "link", nil)
		user := d.One("users", "email=?", email)
		if strings.HasPrefix(state, "joined") {
			d.Create("team_user", map[string]any{"team_id": other.ID(), "user_id": user.ID(), "role": "member"})
		}
		if state == "pending" {
			second := Invite(a, d, other, email, "member", "link", nil)
			if !strings.Contains(second.Str("link"), "/invitations/") {
				t.Fatal("second magic login")
			}
		}
		if strings.HasSuffix(state, "expired") {
			d.Exec("UPDATE team_invitations SET created_at=? WHERE id=?", store.Now().AddDate(0, 0, -5), invitation.ID())
			invitation = d.Find("team_invitations", invitation.ID())
			if !Expired(invitation) {
				t.Fatal("still valid")
			}
		}
		Withdraw(a, d, invitation)
		if (d.Find("users", user.ID()) == nil) != (state == "unused" || state == "expired") {
			t.Error(state)
		}
	}
}

func TestWithdrawRollback(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	i := Invite(a, d, d.Find("teams", 0), "pending@example.org", "member", "link", nil)
	d.Exec("CREATE TRIGGER refuse_withdraw BEFORE DELETE ON team_invitations BEGIN SELECT RAISE(ABORT,'blocked'); END")
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("expected blocked deletion")
			}
		}()
		Withdraw(a, d, i)
	}()
	if !d.Exists("users", "email=?", "pending@example.org") || d.Find("team_invitations", i.ID()) == nil {
		t.Fatal("partial revocation")
	}
}
