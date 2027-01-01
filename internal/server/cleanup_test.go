package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

func TestCleanup(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	d := a.DB
	h := d.Find("servers", 0)
	st := app.SettingsOf(d, h)
	d.Update(st, payload{"docker_cleanup_threshold": 80})
	run := func(args payload, usage ...string) (string, *store.Row) {
		t.Helper()
		f := &apptest.Remote{Reply: func(command string) remote.Result {
			if strings.HasPrefix(command, "df ") {
				out := usage[0]
				if len(usage) > 1 {
					usage = usage[1:]
				}
				return remote.Result{Stdout: out}
			}
			return remote.Result{Stdout: "removed"}
		}}
		a.Remote = f
		args["server"] = 0
		a.Jobs.Push("docker_cleanup", args)
		a.Jobs.Drain()
		x := d.One("docker_cleanup_executions", "1 ORDER BY id DESC")
		if x.Str("status") != "success" || x.Null("finished_at") {
			t.Error(x.Str("status"), x.Str("message"))
		}
		return strings.Join(f.Calls(), "\n"), x
	}
	// The commands of a manual run, and its options.
	calls, x := run(payload{"manual": true, "delete_unused_networks": true}, "90", "70")
	for part, want := range map[string]bool{"docker image prune -f": true, "docker builder prune -af": true, "buildx prune --builder coolify-railpack": true, "xargs -r docker rm": true, "docker images --digests": true, "coolify-realtime": true, "docker network prune": true, "docker volume prune": false} {
		if strings.Contains(calls, part) != want {
			t.Error(part, want, calls)
		}
	}
	if x.Str("message") != "Manual Docker cleanup job executed successfully. Disk usage before: 90%, Disk usage after: 70%." || !strings.Contains(x.Str("cleanup_log"), "docker network prune") {
		t.Error(x.Str("message"), x.Str("cleanup_log"))
	}
	if calls, _ = run(payload{"manual": true, "delete_unused_volumes": true}, "10"); !strings.Contains(calls, "docker volume prune -af") || strings.Contains(calls, "network prune") {
		t.Error(calls)
	}
	// A scheduled run looks at the disk first.
	for _, tc := range []struct {
		forced       bool
		usage        string
		clean        bool
		first, after string
	}{
		{false, "79", false, "No cleanup needed for " + h.Str("name"), "79"},
		{false, "80", true, "Saved 30% disk space. Disk usage before: 80%, Disk usage after: 50%.", "50"},
		{false, "80", true, "Docker cleanup job executed successfully, but no disk space was saved. Disk usage before: 80%, Disk usage after: 80%.", "80"},
		{false, "", true, "Docker cleanup job executed successfully, but no disk usage could be determined.", ""},
		{true, "10", true, "Forced Docker cleanup job executed successfully. Disk usage before: 10%, Disk usage after: 10%.", "10"},
	} {
		d.Update(st, payload{"force_docker_cleanup": tc.forced})
		if calls, x = run(payload{}, tc.usage, tc.after); strings.Contains(calls, "docker builder prune") != tc.clean || x.Str("message") != tc.first {
			t.Error(tc, x.Str("message"), calls)
		}
	}
	// A deployment on the server, as target or builder, keeps the build cache of a run that nobody asked for, and
	// untagged images always: Docker would stop the downloads of the deployment.
	q := d.Create("application_deployment_queues", payload{"application_id": 1, "deployment_uuid": "busy"})
	for _, tc := range []struct {
		status          string
		target, builder int
		manual          bool
		stale, busy     bool
	}{
		{"queued", 0, 1, false, false, true}, {"in_progress", 1, 0, false, false, true}, {"in_progress", 0, 1, true, false, true},
		{"in_progress", 0, 1, false, true, false}, {"finished", 0, 1, false, false, false}, {"queued", 1, 2, false, false, false},
	} {
		d.Update(q, payload{"status": tc.status, "server_id": tc.target, "build_server_id": tc.builder})
		if tc.stale {
			d.Exec("UPDATE application_deployment_queues SET updated_at='2000-01-01 00:00:00'")
		}
		calls, x = run(payload{"manual": tc.manual}, "90")
		cache, kept := !tc.busy || tc.manual, strings.Contains(x.Str("message"), "the build cache was not pruned because deployment busy")
		if strings.Contains(calls, "docker builder prune") != cache || strings.Contains(calls, "buildx prune") != cache || kept == cache || strings.Contains(x.Str("cleanup_log"), "deployment busy") == cache {
			t.Error("build cache", tc, x.Str("message"), calls)
		}
		if strings.Contains(calls, "docker image prune") == tc.busy || !strings.Contains(calls, "docker images --digests") || !strings.Contains(calls, "xargs -r docker rm") {
			t.Error("images", tc, calls)
		}
	}
}

func TestCleanupStates(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	d := a.DB
	h := d.Find("servers", 0)
	left := d.Create("docker_cleanup_executions", payload{"server_id": 0, "status": "running"})
	orphan := d.Create("docker_cleanup_executions", payload{"server_id": 999, "status": "running"})
	done := d.Create("docker_cleanup_executions", payload{"server_id": 0, "status": "success", "message": "done", "finished_at": store.Now()})
	Recover(a)
	for _, x := range []*store.Row{left, orphan} {
		if x = d.Find(x.T.Name, x.ID()); x.Str("status") != "failed" || x.Null("finished_at") || !strings.Contains(x.Str("message"), "was interrupted") {
			t.Error(x.Str("status"), x.Str("message"))
		}
	}
	if d.Find(done.T.Name, done.ID()).Str("message") != "done" {
		t.Error("changed a finished cleanup")
	}
	records := func() int64 { return d.Count("docker_cleanup_executions", "") }
	was := records()
	// One cleanup per server: a schedule skips its turn, a stop does nothing, a manual run waits for a while.
	f := &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Stdout: "95"} }}
	a.Remote = f
	if !lockCleanup(a, h) {
		t.Fatal("locked")
	}
	job := app.Job{Context: t.Context(), Args: payload{}}
	if err := cleanup(a, job, h); err != nil || job.Args["task_result"] != "skipped" {
		t.Error(err, job.Args)
	}
	if err := cleanupAfterStop(a, job, h); err != nil {
		t.Error(err)
	}
	job.Args = payload{"manual": true}
	if later, ok := cleanup(a, job, h).(app.Later); !ok || later.After != time.Minute || later.Args["until"] == nil {
		t.Error("manual cleanup did not wait")
	}
	job.Args["until"] = 1
	if err := cleanup(a, job, h); err == nil || !strings.Contains(err.Error(), "still runs") {
		t.Error(err)
	}
	if records() != was || len(f.Calls()) > 0 {
		t.Error("ran during another cleanup", f.Calls())
	}
	unlockCleanup(a, h)
	// Stops share one delayed cleanup without a record, which needs a full disk and rests for an hour afterwards.
	for range 5 {
		a.CleanupAfterStop(0)
	}
	rows := d.Rows("SELECT run_at FROM jobs WHERE kind='docker_cleanup_after_stop'")
	if len(rows) != 1 || time.Until(time.UnixMilli(store.ToInt(rows[0][0]))) < 55*time.Second {
		t.Fatal(rows)
	}
	d.Exec("DELETE FROM jobs")
	d.Update(app.SettingsOf(d, h), payload{"docker_cleanup_threshold": 96})
	if err := cleanupAfterStop(a, job, h); err != nil || strings.Contains(strings.Join(f.Calls(), "\n"), "prune") {
		t.Error("cleaned below the threshold", err)
	}
	a.CleanupAfterStop(0)
	if len(d.Rows("SELECT id FROM jobs WHERE kind='docker_cleanup_after_stop'")) != 1 {
		t.Error("a run below the threshold blocks the next one")
	}
	d.Exec("DELETE FROM jobs")
	d.Update(app.SettingsOf(d, h), payload{"docker_cleanup_threshold": 95})
	if err := cleanupAfterStop(a, job, h); err != nil || !strings.Contains(strings.Join(f.Calls(), "\n"), "docker image prune") || records() != was {
		t.Error("no cleanup after a stop", err)
	}
	if a.CleanupAfterStop(0); d.Value("SELECT 1 FROM jobs WHERE kind='docker_cleanup_after_stop'") != nil {
		t.Error("cleaned twice in an hour")
	}
	// A start that downloads images keeps the untagged ones.
	d.Exec("INSERT INTO jobs (kind,args,run_at) VALUES ('database_start','{}',1)")
	f = &apptest.Remote{Reply: f.Reply}
	a.Remote = f
	if _, _, err := removeUnused(a, job, h, true); err != nil || strings.Contains(strings.Join(f.Calls(), "\n"), "docker image prune") {
		t.Error("pruned during a start", err)
	}
	d.Exec("DELETE FROM jobs")
	d.Update(app.SettingsOf(d, h), payload{"force_disabled": true})
	if err := cleanup(a, app.Job{Context: t.Context(), Args: payload{}}, h); err != nil || d.One("docker_cleanup_executions", "1 ORDER BY id DESC").Str("message") != errNotFunctional.Error() {
		t.Error(err)
	}
}

// The commands run in a real shell with a docker that lists the given images and prints what it should remove.
func TestCleanupImages(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte("#!/bin/sh\ncase $1 in images) cat \"$LIST\";; inspect) case $5$4 in *ours*) echo true;; esac;; rmi) shift; echo rmi \"$@\";; esac\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\nexec \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	a := apptest.New(t)
	apps := []*store.Row{a.DB.New("applications", payload{"uuid": "app-uuid"}), a.DB.New("applications", payload{"uuid": "x", "docker_registry_image_name": "evil'; touch " + bin + "/marker; echo '"})}
	run := func(command, images, want string) {
		t.Helper()
		list := filepath.Join(bin, "list")
		if err := os.WriteFile(list, []byte(strings.ReplaceAll(images, " ", "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, user := range []string{"root", "deploy"} {
			script := command
			if user != "root" {
				script = remote.SudoCommand(command, user)
			}
			cmd := exec.Command("/bin/sh", "-c", script)
			cmd.Env = []string{"PATH=" + bin + ":" + os.Getenv("PATH"), "LIST=" + list}
			out, err := cmd.CombinedOutput()
			if got := strings.ReplaceAll(strings.TrimSpace(string(out)), "\n", "; "); err != nil || got != want {
				t.Errorf("%s: %v\n%s\nwant %s", user, err, got, want)
			}
		}
	}
	const digest = "@sha256:2687085f718d3c628f7fdfb77c52a1d344332aed543110bb88088f2c70d43eb5"
	for _, rclone := range [][2]string{{"docker.io/rclone/rclone:1.75.2" + digest, "rclone/rclone" + digest}, {"ghcr.io/rclone/rclone:1.75.2" + digest, "ghcr.io/rclone/rclone" + digest}, {"registry.example.com/mirror/rclone:1.75.2", "registry.example.com/mirror/rclone:1.75.2"}} {
		run(unusedImages(apps, "docker.io/coollabsio/coolify-helper:1.0.17", rclone[0]),
			"gtstef/filebrowser@sha256:abc <none>@<none> app-uuid@sha256:def app-uuid:v1 app-uuid_web:v1 app-uuidother:v1 ours:1 ghcr.io/coollabsio/coolify-helper:1.0.17 coollabsio/coolify-helper:1.0.170 rclone/rclone:1.70.0 "+rclone[1]+" postgres:16",
			"rmi gtstef/filebrowser@sha256:abc; rmi app-uuidother:v1; rmi coollabsio/coolify-helper:1.0.170; rmi rclone/rclone:1.70.0; rmi postgres:16")
	}
	run(unusedImages(nil, "redis"), "redis:latest library/redis:latest redis:7 app-uuid:v1", "rmi redis:7; rmi app-uuid:v1")
	run(oldHelperImages("1.0.17"), "coollabsio/coolify-helper:1.0.17 ghcr.io/coollabsio/coolify-helper:1.0.17 coollabsio/coolify-helper:1.0.14 coollabsio/coolify-helper:1.0.170 ghcr.io/coollabsio/coolify-realtime:1.0.17 coollabsio/sentinel:1.0.1 coollabsio/sentinel:<none> coollabsio/coolify:4.4.6 postgres:16",
		"rmi coollabsio/coolify-helper:1.0.14 coollabsio/coolify-helper:1.0.170 ghcr.io/coollabsio/coolify-realtime:1.0.17 coollabsio/sentinel:1.0.1")
	if _, err := os.Stat(bin + "/marker"); err == nil {
		t.Error("an image name ran as a command")
	}
}

// An application that also runs here keeps its images, which a rollback needs.
func TestCleanupAdditionalApplications(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	d := a.DB
	p := d.Create("projects", payload{"team_id": 0, "name": "p"})
	e := d.One("environments", "project_id=?", p.ID())
	r := d.Create("applications", payload{"name": "web", "environment_id": e.ID(), "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "git_repository": "a/b", "git_branch": "main", "build_pack": "nixpacks"})
	h := d.Create("servers", payload{"team_id": 0, "name": "second", "ip": "192.0.2.7", "private_key_id": 0})
	d.Update(app.SettingsOf(d, h), payload{"is_reachable": true, "is_usable": true})
	d.Create("additional_destinations", payload{"application_id": r.ID(), "server_id": h.ID(), "standalone_docker_id": d.One("standalone_dockers", "server_id=?", h.ID()).ID()})
	fake := &apptest.Remote{}
	a.Remote = fake
	a.Jobs.Push("docker_cleanup", payload{"server": h.ID(), "manual": true})
	a.Jobs.Drain()
	for _, call := range fake.Calls() {
		if strings.Contains(call, "docker images --digests") && !strings.Contains(call, r.UUID()) {
			t.Error("removes the images of the application:", call)
		}
	}
	if x := d.One("docker_cleanup_executions", "1 ORDER BY id DESC"); x.Str("status") != "success" {
		t.Error(x.Str("message"))
	}
}

// A start takes minutes. What the user changes meanwhile stays.
func TestSetProxyKeepsChanges(t *testing.T) {
	a := apptest.New(t)
	old := a.DB.Find("servers", 0)
	SetProxy(a.DB, old, payload{"type": "TRAEFIK", "status": "starting"})
	SetProxy(a.DB, a.DB.Find("servers", 0), payload{"redirect_url": "https://example.org"})
	SetProxy(a.DB, old, payload{"status": "running"})
	for name, p := range map[string]payload{"stored": a.DB.Find("servers", 0).Map("proxy"), "in use": old.Map("proxy")} {
		if p["redirect_url"] != "https://example.org" || p["status"] != "running" || p["type"] != "TRAEFIK" {
			t.Error(name, p)
		}
	}
}

// The maintenance pages of Caddy are in the file that a start of the proxy also writes.
func TestStartKeepsCaddyfile(t *testing.T) {
	a := apptest.New(t)
	s := a.DB.Find("servers", 0)
	SetProxy(a.DB, s, payload{"type": "CADDY"})
	a.DB.Update(app.SettingsOf(a.DB, s), payload{"is_reachable": true, "is_usable": true})
	fake := &apptest.Remote{}
	a.Remote = fake
	StartProxy(t.Context(), a, s, true)
	file := filepath.Join(t.TempDir(), "Caddyfile")
	line := ""
	for _, l := range strings.Split(strings.Join(fake.Calls(), "\n"), "\n") {
		if strings.Contains(l, "tee ") && strings.Contains(l, "/dynamic/Caddyfile") {
			line = strings.ReplaceAll(l, ProxyPath(a, s)+"/dynamic/Caddyfile", file)
		}
	}
	for content, want := range map[string]string{"": "import /dynamic/*.caddy\n", "import /dynamic/*.caddy\nexample.org {\n}\n": "import /dynamic/*.caddy\nexample.org {\n}\n"} {
		os.WriteFile(file, []byte(content), 0o600)
		out, err := exec.Command("sh", "-c", line).CombinedOutput()
		if got, _ := os.ReadFile(file); string(got) != want || err != nil {
			t.Errorf("%q: %q %v %s", line, got, err, out)
		}
	}
}
