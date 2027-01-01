package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/sshkey"
	"github.com/zontaggio/lighter/internal/store"
)

// Preserve restrictions such as command="..." and from= on every replacement line.
const rotateLines = `
function token(    start,c,quoted,escaped) {
    while (substr($0,pos,1) ~ /[ \t]/ && pos <= length($0)) pos++
    start=pos; quoted=0; escaped=0
    while (pos <= length($0)) {
        c=substr($0,pos,1)
        if (escaped) escaped=0
        else if (c == "\\" && quoted) escaped=1
        else if (c == "\"") quoted=!quoted
        else if (!quoted && c ~ /[ \t]/) break
        pos++
    }
    return substr($0,start,pos-start)
}
{
    pos=1
    first=token()
    if (first == "" || substr(first,1,1) == "#") next
    prefix=""
    if (first != type) { prefix=first " "; first=token() }
    data=token()
    if (first == type && data == key) { print prefix replacement; found=1 }
}
END { if (!found) exit 3 }
`
const lockKeys = `set -eu
f="$HOME/.ssh/authorized_keys"
test -f "$f"
test -w "$HOME/.ssh" || { echo 'Cannot write to ~/.ssh' >&2; exit 1; }
lock=""
path="$HOME/.ssh/.coolify-authorized-keys.lock"
# Older versions used an empty directory. Never remove a fresh lock.
reap() {
 if test -n "$(find "$path" -prune -mmin +10 -print 2>/dev/null)" && mkdir "$path.reap" 2>/dev/null; then
  if test -n "$(find "$path" -prune -mmin +10 -print 2>/dev/null)"; then
   rmdir "$path" 2>/dev/null || rm -f "$path" 2>/dev/null || :
  fi
  rmdir "$path.reap"
 fi
}
if command -v flock >/dev/null; then
 exec 9<"$HOME/.ssh"
 flock -w 30 9
 reap
else
 lock="$path"
 reap
 attempt=0
 until (set -C; : > "$lock") 2>/dev/null; do
  attempt=$((attempt+1))
  test "$attempt" -lt 30 || exit 1
  sleep 1
 done
fi
tmp=""
trap 'if test -n "$lock"; then rm -f "$lock"; fi; if test -n "$tmp"; then rm -f "$tmp" "$tmp.lines"; fi' EXIT
tmp=$(mktemp "$f.cpk-XXXXXX")
cp -p "$f" "$tmp"
`

func Rotation(db *store.DB, h *store.Row, key *store.Row) string {
	q := "SELECT status FROM key_rotations WHERE server_id=?"
	if key != nil {
		return store.String(db.Value(q+" AND old_key=?", h.ID(), key.ID()))
	}
	return store.String(db.Value(q, h.ID()))
}

func BeginRotation(db *store.DB, h, old *store.Row, status string) {
	db.Exec("INSERT OR REPLACE INTO key_rotations(server_id,old_key,status) VALUES(?,?,?)", h.ID(), old.ID(), status)
}

func registerRotation(a *app.App) {
	a.DB.Exec("CREATE TABLE IF NOT EXISTS key_rotations(server_id INTEGER PRIMARY KEY,old_key INTEGER NOT NULL,status TEXT NOT NULL)")
	a.Jobs.Register("rotate_private_key", app.Kind{Run: func(j app.Job) error {
		old := a.DB.Find("private_keys", j.Int("old_private_key_id"))
		if old == nil {
			return nil
		}
		next := a.DB.One("private_keys", "team_id=? AND id=?", old.Int("team_id"), j.Int("new_private_key_id"))
		if next == nil || next.ID() == old.ID() {
			return errors.New("A different private key on the same team is required.")
		}
		var failures []error
		for _, h := range a.DB.All("servers", "team_id=? AND private_key_id=?", old.Int("team_id"), old.ID()) {

			if !canEditKeys(a, h) {
				BeginRotation(a.DB, h, old, "Skipped")
				continue
			}
			BeginRotation(a.DB, h, old, "Testing replacement key")
			err := rotateKey(j.Context, a, h, old, next)
			result := "moved_old_pending"
			if err != nil {
				result = "failed"
				failures = append(failures, err)
			}
			BeginRotation(a.DB, h, old, app.Headline(result))
			a.Audit(a.DB, "system.server.ssh_key_rotated", map[string]any{"team_id": h.Int("team_id"), "server_uuid": h.UUID(), "old_private_key_uuid": old.UUID(), "new_private_key_uuid": next.UUID(), "result": result})
		}
		return errors.Join(failures...)
	}})
	a.Jobs.Register("remove_rotated_authorized_key", app.Kind{Run: func(j app.Job) error {
		h := a.DB.Find("servers", j.Int("server"))
		if h == nil {
			return nil
		}
		setStatus := func(status string) {
			a.DB.Exec("UPDATE key_rotations SET status=? WHERE server_id=? AND old_key=?", status, h.ID(), j.Int("old_private_key_id"))
		}
		body := j.Str("old_public_key_body")
		if !canEditKeys(a, h) || len(strings.Fields(body)) != 2 || strings.ContainsAny(body, "\r\n") || h.Int("private_key_id") == j.Int("old_private_key_id") || keyShared(j.Context, a, h, body) {
			setStatus("Old key retained")
			return nil
		}
		_, err := remote.RunRaw(j.Context, a.Remote, h, lockKeys+"rc=0\ngrep -vF -- "+remote.Quote(body)+` "$f" > "$tmp" || rc=$?
test "$rc" -le 1
mv -f "$tmp" "$f"`)
		if err == nil {
			setStatus("Old key removed")
		} else {
			setStatus("Old key removal failed")
		}
		return err
	}})
}
func canEditKeys(a *app.App, h *store.Row) bool {
	return !Transferred(h) && !h.Blank("ip") && h.Str("ip") != "1.2.3.4" && !app.SettingsOf(a.DB, h).Bool("force_disabled")
}
func keyShared(ctx context.Context, a *app.App, h *store.Row, body string) bool {
	k := a.DB.Find("private_keys", h.Int("private_key_id"))
	return k == nil || sshkey.Public(k.Str("private_key")) == body || sharedKeyOnOtherHost(ctx, a, h, body)
}
func sharedKeyOnOtherHost(ctx context.Context, a *app.App, h *store.Row, body string) bool {
	for _, other := range a.DB.All("servers", "user=? AND id<>?", h.Str("user"), h.ID()) {
		k := a.DB.Find("private_keys", other.Int("private_key_id"))
		if k == nil {
			return true
		}
		if sshkey.Public(k.Str("private_key")) != body {
			continue
		}
		if other.ID() == h.ID() || strings.EqualFold(other.Str("ip"), h.Str("ip")) {
			return true
		}
		keys := strings.Split(strings.TrimSpace(app.SettingsOf(a.DB, h).Str("ssh_host_key")), "\n")
		otherKeys := strings.Split(strings.TrimSpace(app.SettingsOf(a.DB, other).Str("ssh_host_key")), "\n")
		for _, key := range keys {
			if key == "" || otherKeys[0] == "" || slices.Contains(otherKeys, key) {
				return true
			}
		}
		ips, _ := net.DefaultResolver.LookupHost(ctx, h.Str("ip"))
		others, _ := net.DefaultResolver.LookupHost(ctx, other.Str("ip"))
		if len(ips) == 0 || len(others) == 0 {
			return true
		}
		for _, ip := range ips {
			if slices.Contains(others, ip) {
				return true
			}
		}
	}
	return false
}
func rotateKey(ctx context.Context, a *app.App, h, old, next *store.Row) error {
	body := sshkey.Public(old.Str("private_key"))
	replacement := sshkey.Public(next.Str("private_key"))
	typ, data, ok := strings.Cut(body, " ")
	if !ok || replacement == "" {
		return errors.New("Invalid public key.")
	}
	line := replacement + " coolify-" + next.UUID()
	script := lockKeys + fmt.Sprintf("awk -v type=%s -v key=%s -v replacement=%s %s \"$f\" > \"$tmp.lines\"\n", remote.Quote(typ), remote.Quote(data), remote.Quote(line), remote.Quote(rotateLines))
	added, err := remote.RunRaw(ctx, a.Remote, h, script+`while IFS= read -r entry; do
 if ! grep -qxF -- "$entry" "$tmp"; then
  if test -n "$(tail -c 1 "$tmp")"; then printf '\n' >> "$tmp"; fi
  printf '%s\n' "$entry" >> "$tmp"
  printf '%s\n' "$entry"
 fi
done < "$tmp.lines"
mv -f "$tmp" "$f"`)
	if err != nil {
		return errors.New("Could not add the new key.")
	}
	probe := a.DB.Find("servers", h.ID())
	probe.Set("private_key_id", next.ID())
	runner := a.Remote
	// A pooled session would authenticate with the old key.
	if ssh, ok := runner.(*remote.SSH); ok {
		fresh := &remote.SSH{DB: ssh.DB, HostKeys: ssh.HostKeys, Address: ssh.Address}
		defer fresh.Drop(h.ID())
		runner = fresh
	}
	out, err := remote.RunRaw(ctx, runner, probe, "uptime")
	if err != nil || out == "" {
		if added != "" && !keyShared(ctx, a, h, replacement) {
			_, _ = remote.RunRaw(ctx, a.Remote, h, lockKeys+`printf '%s\n' `+remote.Quote(added)+` > "$tmp.lines"
rc=0
grep -vxF -f "$tmp.lines" -- "$f" > "$tmp" || rc=$?
test "$rc" -le 1
mv -f "$tmp" "$f"`)
		}
		return errors.New("The new key could not log in. Check the AuthorizedKeysFile setting of sshd.")
	}
	if err = a.DB.Tx(func(db *store.DB) error {
		current := db.Find("servers", h.ID())
		if current == nil || Transferred(current) || current.Int("private_key_id") != old.ID() || current.Str("ip") != h.Str("ip") || current.Str("user") != h.Str("user") || current.Int("port") != h.Int("port") {
			return errors.New("The server changed during rotation.")
		}
		db.Update(current, map[string]any{"private_key_id": next.ID()})
		return nil
	}); err != nil {
		return err
	}
	delay := max(3600, app.SettingsOf(a.DB, h).Int("dynamic_timeout")+300)
	a.Jobs.PushAt(store.Now().Add(time.Duration(delay)*time.Second), "", "remove_rotated_authorized_key", map[string]any{"server": h.ID(), "old_private_key_id": old.ID(), "old_public_key_body": body})
	return nil
}
