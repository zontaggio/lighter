package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestInstallCredentials(t *testing.T) {
	raw, err := os.ReadFile("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, helper, _ := strings.Cut(string(raw), "root_credentials() {")
	helper, _, _ = strings.Cut(helper, "\n}")
	for _, initial := range []string{"", "ROOT_USER_PASSWORD=\n", "ROOT_USER_PASSWORD='old'\n"} {
		dir := t.TempDir()
		password := `it's "Quoted" \ $HOME #1|&`
		if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("APP_KEY=unchanged\r\nROOT_USERNAME=Jane Doe\r\nROOT_USER_EMAIL= admin@example.com\r\n"+initial), 0600); err != nil {
			t.Fatal(err)
		}
		run := func(value string) string {
			cmd := exec.Command("sh", "-ec", helper)
			cmd.Dir = dir
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "ROOT_USER_PASSWORD=" + value}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatal(err, string(out))
			}
			return string(out)
		}
		got := run(password)
		prefix := "APP_KEY=unchanged\r\nROOT_USERNAME=\"Jane Doe\"\r\nROOT_USER_EMAIL= admin@example.com\r\nROOT_USER_PASSWORD="
		if !strings.HasPrefix(got, prefix) {
			t.Fatal(got)
		}
		decoded, err := strconv.Unquote(strings.TrimSpace(strings.TrimPrefix(got, prefix)))
		if err != nil || !strings.Contains(decoded, "$$HOME") || strings.ReplaceAll(decoded, "$$", "$") != password {
			t.Fatal(got, err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(got), 0600); err != nil {
			t.Fatal(err)
		}
		if run("") != got {
			t.Fatal("upgrade changed quoted credentials")
		}
	}
}

func TestInstallArch(t *testing.T) {
	raw, err := os.ReadFile("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, body, _ := strings.Cut(string(raw), "is_arch_based() {")
	body, _, _ = strings.Cut(body, "\n}")
	file := filepath.Join(t.TempDir(), "os-release")
	for input, want := range map[string]bool{"ID=garuda\nID_LIKE=arch": true, "ID_LIKE=\"manjaro arch\"": true, "ID=artix": false, "ID_LIKE=debian": false, "ID_LIKE=archlinux-ish": false} {
		if err := os.WriteFile(file, []byte(input+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := exec.Command("sh", "-ec", body, "sh", file).Run(); (err == nil) != want {
			t.Error(input, err)
		}
	}
}

func TestInstallHost(t *testing.T) {
	raw, err := os.ReadFile("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	script := strings.NewReplacer("ssh-keygen", "fake_keygen", "/root/.ssh", dir+"/ssh", "/data/coolify", dir+"/resources").Replace(string(raw))
	script = strings.Replace(script, "set -eu", `set -eu
id() { echo 0; }
docker() { echo "$*" >> "$CALLS"; [ "$2" != build ] || [ "$FAIL" = 0 ]; }
fake_keygen() { touch "$key"; echo 'ssh-ed25519 fresh lighter' > "$key.pub"; }`, 1)
	file := filepath.Join(dir, "install.sh")
	if err = os.WriteFile(file, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(dir, "data")
	keys := filepath.Join(dir, "ssh", "authorized_keys")
	if err = os.Mkdir(filepath.Dir(keys), 0700); err != nil {
		t.Fatal(err)
	}
	const keep = "ssh-ed25519 admin lighter-ops\nssh-ed25519 host coolify\nno-pty ssh-ed25519 admin lighter\n"
	if err = os.WriteFile(keys, []byte(keep+"ssh-ed25519 old lighter\nssh-ed25519 older jangada\n"), 0600); err != nil {
		t.Fatal(err)
	}
	calls := filepath.Join(dir, "calls")
	run := func(fail string) {
		cmd := exec.Command("sh", file)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "DATA=" + data, "FAIL=" + fail, "CALLS=" + calls}
		if out, err := cmd.CombinedOutput(); (err != nil) != (fail == "1") {
			t.Fatal(err, string(out))
		}
	}
	run("1")
	if _, err = os.Stat(data); !os.IsNotExist(err) {
		t.Fatal("data changed before build")
	}
	run("0")
	for _, path := range []string{data, data + "/ssh/keys", dir + "/resources"} {
		if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0700 {
			t.Fatal(path, st, err)
		}
	}
	if err = os.Chmod(dir+"/resources", 0750); err != nil {
		t.Fatal(err)
	}
	run("0")
	if st, err := os.Stat(dir + "/resources"); err != nil || st.Mode().Perm() != 0750 {
		t.Fatal(st, err)
	}
	if got, err := os.ReadFile(keys); err != nil || string(got) != keep+"ssh-ed25519 fresh lighter\n" {
		t.Fatal(string(got), err)
	}
	// An installation with the old name keeps its key, and its container makes room for the new one.
	key := data + "/ssh/keys/id.root@host.docker.internal"
	if err = errors.Join(os.Remove(key), os.WriteFile(data+"/jangada.db", nil, 0600), os.Remove(calls)); err != nil {
		t.Fatal(err)
	}
	run("0")
	if _, err = os.Stat(key); !os.IsNotExist(err) {
		t.Fatal("a second key for the same installation")
	}
	got, _ := os.ReadFile(calls)
	if _, after, ok := strings.Cut(string(got), "rm -f jangada\n"); !ok || !strings.HasPrefix(after, "compose up ") {
		t.Fatal(string(got))
	}
}

func TestInstalledImages(t *testing.T) {
	compose, err := os.ReadFile("compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(compose), "${DATA:-/data/lighter}:/data/lighter") {
		t.Fatal("image storage is not persistent")
	}
	script, err := os.ReadFile("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(script), "\n") {
		if strings.HasPrefix(line, "mkdir -p ") && strings.Contains(line, `"$data/images"`) {
			return
		}
	}
	t.Fatal("image directory not created on install and upgrade")
}
