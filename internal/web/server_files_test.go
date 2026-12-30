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
