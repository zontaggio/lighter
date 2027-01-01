package deploy

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/remote"
)

func TestComposeGitRead(t *testing.T) {
	a, r := setup(t)
	dir := t.TempDir()
	run := func(args ...string) string {
		c := exec.Command("git", args...)
		c.Dir = dir
		c.Env = []string{"HOME=" + dir, "PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1"}
		b, err := c.CombinedOutput()
		if err != nil {
			t.Fatal(err, string(b))
		}
		return strings.TrimSpace(string(b))
	}
	run("init", "-q", "-b", "main")
	commit := func(text string) string {
		if err := os.WriteFile(dir+"/compose.yaml", []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		run("add", ".")
		run("-c", "user.name=Test", "-c", "user.email=test@example.org", "commit", "-qm", "fixture")
		return run("rev-parse", "HEAD")
	}
	module := dir
	if err := os.Symlink("compose.yaml", module+"/link.yaml"); err != nil {
		t.Fatal(err)
	}
	write := func(name, text string) {
		if err := os.WriteFile(dir+"/"+name+".yaml", []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("included", "include: [sub/compose.yaml]")
	commit("services: {web: {image: nested}}")
	dir = t.TempDir()
	run("init", "-q", "-b", "main")
	run("-c", "protocol.file.allow=always", "submodule", "add", "-q", "file://"+module, "sub")
	pin := commit("services: {web: {image: old}}")
	if err := os.Symlink("compose.yaml", dir+"/link.yaml"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/empty.yaml", nil, 0600); err != nil {
		t.Fatal(err)
	}
	write("outside", "include: [../outside.yaml]")
	write("symlink", "include: [link.yaml]")
	write("included", "include: [other.yaml]")
	write("other", "services: {api: {extends: {file: base.yaml, service: base}}}")
	write("base", "services: {base: {image: base}}")
	commit("services: {web: {image: new}}")
	const origin = "https://example.org/org/app"
	a.DB.Update(r, map[string]any{"git_repository": origin, "build_pack": "dockercompose"})
	tmp := t.TempDir()
	// Use the same sh as a Debian host. macOS sh (Bash 3) cannot parse
	// case patterns in command substitutions in the upstream script.
	if dash, err := exec.LookPath("dash"); err == nil {
		if err = os.Symlink(dash, tmp+"/sh"); err != nil {
			t.Fatal(err)
		}
	}
	// Read back the files staged from Git in place of Docker Compose.
	if err := os.WriteFile(tmp+"/docker", []byte(`#!/bin/sh
if [ "$2" = version ]; then echo 2.25.0
elif [ -f ./sub/included.yaml ]; then cat ./sub/compose.yaml
else cat ./base.yaml
fi
`), 0700); err != nil {
		t.Fatal(err)
	}
	a.Remote = &apptest.Remote{Reply: func(script string) remote.Result {
		script = strings.ReplaceAll(script, "/tmp/", tmp+"/")
		script = strings.ReplaceAll(script, origin, "file://"+dir)
		c := exec.Command("sh", "-ec", "sudo(){ \"$@\"; }\n"+script)
		c.Dir = tmp
		c.Env = []string{"HOME=" + tmp, "PATH=" + tmp + ":" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1", "GIT_ALLOW_PROTOCOL=file"}
		b, err := c.Output()
		if err != nil {
			return remote.Result{Code: 1, Stderr: string(err.(*exec.ExitError).Stderr)}
		}
		return remote.Result{Stdout: string(b)}
	}}
	for _, v := range []struct {
		file, sha, want string
		ok              bool
	}{
		{"sub/included", "HEAD", "image: nested", true},
		{"included", "HEAD", "image: base", true},
		{"outside", "HEAD", "invalid compose include", false},
		{"symlink", "HEAD", "", false},
		{"sub/compose", "HEAD", "image: nested", true},
		{"sub/link", "HEAD", "symbolic link", false},
		{"compose", pin, "image: old", true},
		{"compose", "HEAD", "image: new", true},
		{"link", "HEAD", "symbolic link", false},
		{"empty", "HEAD", "is empty", false},
		{"missing", "HEAD", "not found", false},
	} {
		if v.file == "compose" {
			a.DB.Update(a.DB.Find("servers", 0), map[string]any{"user": "deploy"})
		}
		r.Set("git_commit_sha", v.sha).Set("docker_compose_location", "/"+v.file+".yaml")
		got, err := LoadCompose(t.Context(), a, r)
		if err != nil {
			got = err.Error()
		}
		if (err == nil) != v.ok || !strings.Contains(got, v.want) {
			t.Errorf("%v: %s", v, got)
		}
	}
}

func TestComposeGitErrors(t *testing.T) {
	a, r := setup(t)
	r.Set("git_repository", "https://example.org/org/app").Set("docker_compose_location", "/compose.yml")
	settings := a.DB.One("application_settings", "application_id=?", r.ID())
	for _, v := range []struct {
		step, reason, want string
		shallow            bool
	}{
		{"ls-remote", "The requested URL returned error: 403", "Failed to read Git source", false},
		{"clone", "The requested URL returned error: 403", "returned error: 403", false},
		{"clone", "Connection reset by peer", "set Clone depth to Shallow clone", false},
		{"clone", "Connection reset by peer", "Connection reset by peer", true},
	} {
		a.DB.Update(settings, map[string]any{"is_git_shallow_clone_enabled": v.shallow})
		a.Remote = &apptest.Remote{Reply: func(script string) remote.Result {
			if strings.Contains(script, v.step) {
				return remote.Result{Code: 128, Stderr: "fatal: https://user:fixture@example.org/ " + v.reason + " <b>fixture</b>"}
			}
			return remote.Result{}
		}}
		_, err := LoadCompose(t.Context(), a, r)
		if err == nil || !strings.Contains(err.Error(), v.want) || strings.Contains(err.Error(), "fixture") || v.shallow && strings.Contains(err.Error(), "Clone depth") {
			t.Error(v, err)
		}
	}
}
