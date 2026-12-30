package main

import (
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
