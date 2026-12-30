package resource

import (
	"context"
	"strings"
	"testing"

	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/remote"
	"jangada/internal/store"
)

func TestHostPaths(t *testing.T) {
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
	file := a.DB.Create(Files, map[string]any{"resource_type": app.Class("services"), "resource_id": r.ID(), "fs_path": "settings", "content": "local-content"})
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
	if calls := strings.Join(fake.Calls(), "\n"); !strings.Contains(calls, "local-content") {
		t.Fatal(calls)
	}
	if err := a.Jobs.RunStep(t.Context(), "server_files_from_server", map[string]any{"table": "services", "id": r.ID()}); err != nil {
		t.Fatal(err)
	}
	if got := a.DB.Find(Files, file.ID()).Str("content"); got != "remote" {
		t.Fatal(got)
	}
}
