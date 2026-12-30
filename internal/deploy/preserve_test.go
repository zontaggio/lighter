package deploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/remote"
)

func TestMountCopy(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	base, dest, outside := root+"/checkout", root+"/mount", root+"/outside"
	write := func(file, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(cmd string) {
		t.Helper()
		if remote.SudoCommand(cmd, "deploy") != "sudo "+cmd {
			t.Fatal("sudo rewrote script")
		}
		if out, err := exec.CommandContext(t.Context(), "sh", "-c", cmd).CombinedOutput(); err != nil {
			t.Fatal(err, string(out))
		}
	}
	write(outside, "original")
	write(base+"/config/.hidden", "new")
	write(base+"/config/sub/file", "nested")
	write(dest+"/data", "keep")
	for _, p := range []string{base + "/foreign", dest + "/.hidden", dest + "/sub"} {
		if err := os.Symlink(outside, p); err != nil {
			t.Fatal(err)
		}
	}
	run(mountCopy(base, base+"/foreign", dest+"/ignored"))
	if _, err := os.Lstat(dest + "/ignored"); !os.IsNotExist(err) {
		t.Fatal("copied outside file")
	}
	run(mountCopy(base, base+"/config", dest))
	if err := os.Mkdir(dest+"/empty", 0700); err != nil {
		t.Fatal(err)
	}
	run(mountCopy(base, base+"/config/.hidden", dest+"/empty"))
	for file, want := range map[string]string{outside: "original", dest + "/data": "keep", dest + "/sub/file": "nested", dest + "/.hidden": "new", dest + "/empty": "new"} {
		if b, err := os.ReadFile(file); err != nil || string(b) != want {
			t.Error(file, err)
		}
	}
	if err := os.Symlink("config", base+"/local"); err != nil {
		t.Fatal(err)
	}
	run("sh -c " + remote.Quote("dir="+remote.Quote(base)+";"+removeOutsideLinks))
	if _, err := os.Stat(base + "/local"); err != nil {
		t.Error(err)
	}
	if _, err := os.Lstat(base + "/foreign"); !os.IsNotExist(err) {
		t.Error("outside link retained")
	}
}

func TestPreservedCheckout(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	s := db.One("application_settings", "application_id=?", r.ID())
	s.Set("is_preserve_repository_enabled", true)
	base := a.BasePath + "/applications/" + r.UUID()
	v := db.Create("local_file_volumes", map[string]any{"resource_type": app.Class("applications"), "resource_id": r.ID(), "fs_path": base + "/data/file", "mount_path": "/data/file", "is_directory": true, "is_preview_suffix_enabled": true})
	server := db.Find("servers", 0)
	Queue(a, db, r, Options{})
	d := deployment{ctx: t.Context(), a: a, r: r, s: s, q: db.One(queues, ""), builder: server, server: server, uuid: r.UUID(), work: "/artifacts/helper", id: "helper", dir: base + "-pr-3", pr: 3}
	for _, suffix := range []bool{true, false} {
		db.Update(v, map[string]any{"is_preview_suffix_enabled": suffix})
		fake := &apptest.Remote{Reply: func(cmd string) remote.Result { return remote.Result{Stdout: "regular file"} }}
		a.Remote = fake
		d.preserveCheckout()
		if err := d.save(); err != nil {
			t.Fatal(err)
		}
		cmds := strings.Join(fake.Calls(), "\n")
		if !strings.Contains(cmds, "docker cp") || !strings.Contains(cmds, d.dir+"/docker-compose-pr-3.yaml") || strings.Contains(cmds, "/data/file-pr-3") != suffix || !db.Find(v.T.Name, v.ID()).Bool("is_directory") {
			t.Fatal("preview affected production", cmds)
		}
	}
	d.dir, d.pr = base, 0
	d.preserveCheckout()
	if db.Find(v.T.Name, v.ID()).Bool("is_directory") {
		t.Error("file type was not synchronized")
	}
}

func TestPreviewCheckoutCompose(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	const base = "services: {web: {image: base-image}}"
	db.Update(r, map[string]any{"build_pack": "dockercompose", "docker_compose_location": "/compose.yaml", "docker_compose_raw": base, "git_repository": "org/repo", "compose_parsing_version": 3})
	d := deployment{}
	if d.fork() {
		t.Fatal("normal deployment")
	}
	d.pr = 3
	if !d.fork() {
		t.Fatal("unknown repository trusted")
	}
	d.preview = db.Create("application_previews", map[string]any{"application_id": r.ID(), "pull_request_id": 3, "pull_request_html_url": "https://example.org/pull/3", "is_same_repository": true})
	if d.fork() {
		t.Fatal("same repository")
	}
	d.preview.Set("is_same_repository", false)
	if !d.fork() {
		t.Fatal("fork trusted")
	}
	fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "__COOLIFY_COMPOSE_SYMLINK__") {
			return remote.Result{Stdout: "services: {web: {image: preview-image}}"}
		}
		return remote.Result{}
	}}
	a.Remote = fake
	Queue(a, db, r, Options{PullRequestID: 3, Commit: strings.Repeat("a", 40)})
	q := db.One(queues, "")
	if err := Run(a, q); err != "" {
		t.Fatal(err, db.Find(queues, q.ID()).Str("logs"))
	}
	calls := strings.Join(fake.Calls(), "\n")
	if db.Find("applications", r.ID()).Str("docker_compose_raw") != base || !strings.Contains(calls, "preview-image") || !strings.Contains(calls, r.UUID()+"-pr-3/.env") || strings.Contains(calls, r.UUID()+"/.env") {
		t.Fatal("preview crossed into production", db.Find("applications", r.ID()).Str("docker_compose_raw"), strings.Contains(calls, "preview-image"), strings.Contains(calls, r.UUID()+"-pr-3/.env"), strings.Contains(calls, r.UUID()+"/.env"))
	}
}
