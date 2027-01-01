package resource

import (
	"context"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

func TestHostPaths(t *testing.T) {
	for _, bad := range []string{"/../../etc/passwd", "/foo/../bar", "/..", "/foo//../bar", "/foo/./bar", "\\..\\etc", "/app/config\x00/../../etc/passwd", "/tmp$(id)", "/data;id", "/a|b", "/a&b", "/a>b", "/a<b", "/a`id`", "/a/${IFS}cat"} {
		if _, err := Mount(bad, "file", false); err == nil {
			t.Error(bad)
		}
	}
	for raw, want := range map[string]string{"/etc/nginx/nginx.conf": "/etc/nginx/nginx.conf", "/app/.env": "/app/.env", "config/app.yaml": "/config/app.yaml", "/opt//app///config.json": "/opt/app/config.json", "/my_dir/data-2024": "/my_dir/data-2024"} {
		if got, err := Mount(raw, "file", false); err != nil || got != want {
			t.Error(raw, err)
		}
	}
	if got, err := Mount("/etc/nginx/nginx.conf", "host", true); err != nil || got != "/etc/nginx/nginx.conf" {
		t.Error(got, err)
	}

	for raw, want := range map[string]string{"./a/../b": "/base/b", "/base/./a": "/base/a", "/base2/file": "/base2/file", "../base2": "", "/": "", "~/.ssh": "", "/tmp/../x": "", "x;y": "", "a\x00b": ""} {
		got, err := Resolve("/base", raw, "source")
		if got != want || (err == nil) != (want != "") {
			t.Errorf("%s = %s %v", raw, got, err)
		}
	}
	for _, p := range []string{"../x", "/../x", "relative", "/home/", "a\\b", "/x$(id)"} {
		if _, err := Mount(p, "host", true); err == nil {
			t.Errorf("accepted %s", p)
		}
	}
}

func TestEnsureContentFiles(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	p := a.DB.Create("projects", map[string]any{"name": "project", "team_id": 0})
	r := a.DB.Create("services", map[string]any{"server_id": 0, "environment_id": a.DB.One("environments", "project_id = ?", p.ID()).ID(), "docker_compose_raw": "services: {}"})
	var files []*store.Row
	for _, name := range []string{"first", "second", "third"} {
		files = append(files, a.DB.Create(Files, map[string]any{"resource_type": app.Class("services"), "resource_id": r.ID(), "fs_path": name, "content": "example"}))
	}
	fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
		switch {
		case strings.Contains(cmd, "base=$(resolve"):
			return remote.Result{Stdout: "OK"}
		case strings.Contains(cmd, "state=missing") && !strings.Contains(cmd, "second"):
			return remote.Result{Stdout: "1:missing"}
		case strings.Contains(cmd, "1:") || strings.Contains(cmd, "state=missing"):
			return remote.Result{Stdout: "1:missing\n2:file\n3:other"}
		}
		return remote.Result{}
	}}
	a.Remote = fake
	if n := EnsureContentFilesOnServer(context.Background(), a, a.DB.Find("servers", 0), files, func(string, string) {}); n != 1 {
		t.Fatal(n)
	}
	if calls := strings.Join(fake.Calls(), "\n"); strings.Count(calls, "<<< example") != 1 {
		t.Fatal(calls)
	}
}

func TestFileJobs(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	p := a.DB.Create("projects", map[string]any{"name": "project", "team_id": 0})
	r := a.DB.Create("services", map[string]any{"server_id": 0, "environment_id": a.DB.One("environments", "project_id = ?", p.ID()).ID(), "docker_compose_raw": "services: {}"})
	file := a.DB.Create(Files, map[string]any{"resource_type": app.Class("services"), "resource_id": r.ID(), "fs_path": "settings", "content": "local-content", "chown": "1000:1000", "chmod": "0644"})
	fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
		switch {
		case strings.Contains(cmd, "base=$(resolve"):
			return remote.Result{Stdout: "OK"}
		case strings.Contains(cmd, "state=missing"):
			return remote.Result{Stdout: "1:file"}
		case strings.Contains(cmd, "head -c"):
			return remote.Result{Stdout: "cmVtb3Rl"}
		}
		return remote.Result{}
	}}
	a.Remote = fake
	a.Jobs.Drain()
	if calls := strings.Join(fake.Calls(), "\n"); !strings.Contains(calls, "local-content") || !strings.Contains(calls, "chmod a+rx ") || !strings.Contains(calls, "chown -- '1000:1000' ") || !strings.Contains(calls, "chmod -- '0644' ") {
		t.Fatal(calls)
	}
	if err := a.Jobs.RunStep(t.Context(), "server_files_from_server", map[string]any{"table": "services", "id": r.ID()}); err != nil {
		t.Fatal(err)
	}
	if got := a.DB.Find(Files, file.ID()).Str("content"); got != "remote" {
		t.Fatal(got)
	}
	for _, tc := range []struct{ raw, want string }{{"plain content", "plain content"}, {"\x00", Binary}, {strings.Repeat("a", limit+1), Large}} {
		fake.Reply = func(cmd string) remote.Result {
			switch {
			case strings.Contains(cmd, "base=$(resolve"):
				return remote.Result{Stdout: "OK"}
			case strings.Contains(cmd, "state=missing"):
				return remote.Result{Stdout: "1:file"}
			case strings.Contains(cmd, "head -c 5242881 "):
				return remote.Result{Stdout: base64.StdEncoding.EncodeToString([]byte(tc.raw))}
			}
			t.Fatal("unexpected operation")
			return remote.Result{}
		}
		if err := FileOperation(t.Context(), a, file, nil, "load"); err != nil || file.Str("content") != tc.want {
			t.Fatal(err, len(file.Str("content")))
		}
	}
}

func TestStorageScripts(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"base/full", "base/empty", "outside"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"base/full/file", "outside/file", "base/with space"} {
		if err := os.WriteFile(filepath.Join(root, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for name, target := range map[string]string{"link": "base", "base/inner": "full", "base/file": "full/file", "base/escape": "../outside", "base/other": "../outside/file", "base/dangling": "missing"} {
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	run := func(script string, paths ...string) string {
		args := []string{"-c", script, "sh"}
		for _, p := range paths {
			args = append(args, root+"/"+p)
		}
		cmd := exec.Command("sh", args...)
		cmd.Dir = root
		out, _ := cmd.CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	for _, p := range []string{"base", "base/full/file", "base/inner/file", "base/new/dir/app", "base/with space", "link/file", "new/dir/file"} {
		if run(confine, strings.Split(p, "/")[0], p) != "OK" {
			t.Error("rejected", p)
		}
	}
	for _, p := range []string{"base/escape/file", "base/other", "base/escape/missing", "base/dangling", "base/new/../../outside/file", "outside/file", "base-other/file"} {
		if run(confine, "base", p) == "OK" {
			t.Error("accepted", p)
		}
	}
	for range 2 {
		if got := run(fileStates, "base/full/file", "base/missing", "base/empty", "base/full", "base/file", "base/inner", "base/dangling", "base/with space", "$(touch marker)"); got != "1:file\n2:missing\n3:empty-directory\n4:directory\n5:file\n6:other\n7:other\n8:file\n9:missing" {
			t.Error(got)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "marker")); !os.IsNotExist(err) {
		t.Error("interpreted file name")
	}
	for _, script := range []string{confine, fileStates} {
		cmd := "sh -c " + remote.Quote(script) + " sh '/base' '/base/file'"
		if remote.Sudo([]string{cmd}, "deploy")[0] != "sudo bash -c "+remote.Quote(cmd) {
			t.Error("unexpected privilege handling")
		}
	}
}

func TestFilePaths(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	p := d.Create("projects", map[string]any{"name": "p", "team_id": 0})
	r := d.Create("services", map[string]any{"server_id": 0, "environment_id": d.One("environments", "project_id=?", p.ID()).ID(), "docker_compose_raw": "services: {}"})
	base := Directory(a.BasePath, d, r)
	for _, tc := range []struct {
		file, content, op, command string
		dir                        bool
	}{
		{"folder", "", "save", "mkdir -p '" + base + "/folder'", true},
		{"/absolute", "", "save", "mkdir -p '/absolute'", true},
		{"conf/a", "", "save", "touch -- '" + base + "/conf/a'", false},
		{"conf/b", "hello", "save", base + "/conf/b", false},
		{"conf/c", "", "delete", "rm -rf -- '" + base + "/conf/c'", false},
	} {
		fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
			if strings.Contains(cmd, "state=missing") {
				return remote.Result{Stdout: "1:missing"}
			}
			return remote.Result{Stdout: "OK"}
		}}
		a.Remote = fake
		v := d.New(Files, map[string]any{"resource_type": app.Class("services"), "resource_id": r.ID(), "fs_path": tc.file, "content": tc.content, "is_directory": tc.dir})
		if err := FileOperation(t.Context(), a, v, nil, tc.op); err != nil {
			t.Fatal(err)
		}
		calls := strings.Join(fake.Calls(), "\n")
		if !strings.Contains(calls, tc.command) {
			t.Error(tc.file, calls)
		}
	}
}
