package terminal

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestLoginShell(t *testing.T) {
	home := t.TempDir()
	for _, name := range []string{"nologin", "false", "zsh", "bash"} {
		if err := os.WriteFile(filepath.Join(home, name), []byte("#!/bin/sh\necho "+name+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"nologin", "false", "zsh"} {
		cmd := exec.Command("sh", "-c", login)
		cmd.Env = []string{"HOME=" + home, "PATH=" + home, "SHELL=" + filepath.Join(home, name)}
		want := "bash"
		if name == "zsh" {
			want = name
		}
		if out, err := cmd.CombinedOutput(); err != nil || string(out) != want+"\n" {
			t.Fatalf("%s: %s %v", name, out, err)
		}
	}
}
