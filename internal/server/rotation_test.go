package server

import (
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/sshkey"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRotate(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	h := a.DB.Find("servers", 0)
	old := a.DB.Find("private_keys", 0)
	key, _, err := sshkey.Generate(0)
	if err != nil {
		t.Fatal(err)
	}
	next := a.DB.Create("private_keys", map[string]any{"team_id": 0, "name": "Next", "private_key": key})
	f := &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "$tmp.lines") {
			return remote.Result{Stdout: "restrict " + sshkey.Public(next.Str("private_key"))}
		}
		return remote.Result{}
	}}
	a.Remote = f
	if rotateKey(t.Context(), a, h, old, next) == nil || a.DB.Find("servers", 0).Int("private_key_id") != old.ID() || len(f.Calls()) != 3 {
		t.Fatal("rollback")
	}
	f.Reply = func(string) remote.Result { return remote.Result{Stdout: "up"} }
	if e := rotateKey(t.Context(), a, h, old, next); e != nil {
		t.Fatal(e)
	}
	if a.DB.Find("servers", 0).Int("private_key_id") != next.ID() || a.DB.Value("SELECT 1 FROM jobs WHERE kind='remove_rotated_authorized_key'") == nil {
		t.Fatal("delayed removal")
	}
	BeginRotation(a.DB, h, old, "Pending")
	reopened, err := app.New(a.Config)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	Register(reopened)
	if Rotation(reopened.DB, h, old) != "Pending" || Rotation(reopened.DB, h, next) != "" {
		t.Fatal("rotation after initialization")
	}
	a.DB.Exec("UPDATE jobs SET run_at=0 WHERE kind='remove_rotated_authorized_key'")
	a.Jobs.Drain()
	if !strings.Contains(strings.Join(f.Calls(), " "), "grep -vF") {
		t.Error("missing removal")
	}
	if v := Rotation(a.DB, h, old); v != "Old key removed" {
		t.Error(v)
	}
}

func TestAuthorizedKeys(t *testing.T) {
	home := t.TempDir()
	dir := home + "/.ssh"
	file := dir + "/authorized_keys"
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("recovery\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run := func(cmd string) error {
		c := exec.Command("sh", "-c", lockKeys+cmd)
		c.Env = append(os.Environ(), "HOME="+home)
		return c.Run()
	}
	lock := dir + "/.coolify-authorized-keys.lock"
	if err := os.Mkdir(lock, 0700); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-20 * time.Minute)
	if err := os.Chtimes(lock, past, past); err != nil {
		t.Fatal(err)
	}
	if err := run("true"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(lock); !os.IsNotExist(err) {
		t.Fatal("stale lock", err)
	}
	if run(`rm "$tmp"; mv "$tmp" "$f"`) == nil {
		t.Fatal("lost temporary file")
	}
	for _, key := range []string{"first", "second"} {
		t.Run(key, func(t *testing.T) {
			if err := run(`echo ` + key + ` >> "$tmp"; mv "$tmp" "$f"`); err != nil {
				t.Fatal(err)
			}
		})
	}
	b, err := os.ReadFile(file)
	if err != nil || !strings.Contains(string(b), "recovery\nfirst\nsecond") {
		t.Fatal("lost key", err)
	}
	if stat, err := os.Stat(file); err != nil || stat.Mode().Perm() != 0600 {
		t.Fatal("mode changed")
	}
}

func TestConcurrentAuthorizedKeys(t *testing.T) {
	home := t.TempDir()
	file := home + "/.ssh/authorized_keys"
	if err := os.Mkdir(home+"/.ssh", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("recovery\nold\n"), 0600); err != nil {
		t.Fatal(err)
	}
	edit := func(script string) error {
		cmd := exec.CommandContext(t.Context(), "sh", "-c", lockKeys+script)
		cmd.Env = append(os.Environ(), "HOME="+home)
		return cmd.Run()
	}
	if edit(`rm -f "$tmp"; mv -f "$tmp" "$f"`) == nil {
		t.Fatal("lost temporary file")
	}
	var wg sync.WaitGroup
	for _, script := range []string{`echo new >> "$tmp"`, `grep -v '^old$' "$f" > "$tmp"`} {
		wg.Go(func() {
			if err := edit(script + `
mv -f "$tmp" "$f"`); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	contents, err := os.ReadFile(file)
	info, statErr := os.Stat(file)
	if err != nil || statErr != nil || info.Mode().Perm() != 0600 || strings.TrimSpace(string(contents)) != "recovery\nnew" {
		t.Fatal(err, statErr, string(contents))
	}
}

func TestRotationLines(t *testing.T) {
	for _, tc := range []struct {
		input, want string
		code        int
	}{
		{`from="192.0.2.0/24",command="echo hello world",restrict ssh-ed25519 OLD comment
restrict ssh-ed25519 OLD second
ssh-ed25519 PERSONAL operator`, `from="192.0.2.0/24",command="echo hello world",restrict ssh-ed25519 NEW
restrict ssh-ed25519 NEW
`, 0},
		{"ssh-ed25519 PERSONAL operator\n", "", 3},
	} {
		cmd := exec.Command("awk", "-v", "type=ssh-ed25519", "-v", "key=OLD", "-v", "replacement=ssh-ed25519 NEW", rotateLines)
		cmd.Stdin = strings.NewReader(tc.input)
		out, err := cmd.CombinedOutput()
		if cmd.ProcessState.ExitCode() != tc.code || string(out) != tc.want {
			t.Fatal(err, string(out))
		}
	}
}
