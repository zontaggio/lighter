package web

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDynamicReload(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "site.caddy")
	for _, v := range []struct {
		op, content, exit, reload, want string
		ok                              bool
	}{
		{"edit", "unreadable", "0", "reload", "", false},
		{"create", "{ debug }", "1", "reload", "", false},
		{"create", "{ debug }", "0", "reload", "{ debug }", true},
		{"edit", "{$SITE} { respond ok }", "0", "reload", "{$SITE} { respond ok }", true},
		{"delete", "", "0", "reload", "", true},
		{"create", "invalid", "1", "reload", "", false},
		{"create", "original", "0", "reload", "original", true},
		{"create", "overwrite", "0", "reload", "original", false},
		{"edit", "invalid", "1", "reload", "original", false},
		{"edit", "stopped", "1", "", "stopped", true},
		{"delete", "", "1", "reload", "stopped", false},
		{"delete", "", "0", "reload", "", true},
	} {
		cmd := exec.Command("sh", "-c", "docker(){ return "+v.exit+"; }\n"+dynamicWrite, "sh", dir, "site.caddy", v.op, v.reload)
		cmd.Stdin = strings.NewReader(v.content)
		err := cmd.Run()
		raw, read := os.ReadFile(file)
		if (err == nil) != v.ok || string(raw) != v.want || os.IsNotExist(read) != (v.want == "") {
			t.Error(v, err, read, string(raw))
		}
	}
}

func TestWriteAuthorityFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca's certificate")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	var prev os.FileInfo
	for _, content := range []string{"certificate\n", "new certificate\n"} {
		cmd := exec.Command("sh", "-c", writeCA(path))
		cmd.Stdin = strings.NewReader(content)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatal(err, string(out))
		}
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0644 || prev != nil && !os.SameFile(info, prev) {
			t.Fatal(info, err)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != content {
			t.Error(err, string(got))
		}
		prev = info
	}
	if err := os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if exec.Command("sh", "-c", writeCA(path+".link")).Run() == nil {
		t.Fatal("wrote through symlink")
	}
}
