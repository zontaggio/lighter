package server

import (
	"context"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/remote"
	"os/exec"
	"strings"
	"testing"
)

func TestValidate(t *testing.T) {
	for os, want := range map[string]string{"ID=amzn\nVERSION_ID=2": "", "ID=amzn\nVERSION_ID=2023": "rhel", "ID=unknown\nID_LIKE=\"ubuntu debian\"": "debian", "ID=alpine": "alpine", "ID=windows": ""} {
		if got := supportedOS(os); got != want {
			t.Error(os, got, want)
		}
	}
	a := apptest.New(t)
	Register(a)
	s := a.DB.Find("servers", 0)
	fake := &apptest.Remote{}
	a.Remote = fake
	version := "29.1.1"
	missing := true
	missingDocker := false
	fake.Reply = func(cmd string) remote.Result {
		out := "ok"
		switch cmd {
		case "cat /etc/os-release":
			out = "ID=alpine"
		case "command -v docker":
			if missingDocker {
				out = ""
			}
		case "command -v bash", "command -v jq":
			if missing {
				out = ""
			}
		case "docker version --format json":
			out = `{"Server":{"Version":"` + version + `"}}`
		case "docker compose version --short":
			out = "v5.8.1"
		}
		return remote.Result{Stdout: out}
	}
	ctx := context.Background()
	if e := Validate(ctx, a, s, false, 0); e == nil || !strings.Contains(s.Str("validation_logs"), "jq") || s.Bool("is_validating") {
		t.Fatal(e)
	}
	if e := Validate(ctx, a, s, true, 0); e != nil || !s.Bool("is_validating") || len(a.DB.Rows("SELECT id FROM jobs WHERE kind='validate_and_install_server'")) != 1 {
		t.Fatal(e)
	}
	missing = false
	missingDocker = true
	if err := Validate(ctx, a, s, true, 1); err != nil {
		t.Fatal(err)
	}
	calls := strings.Join(fake.Calls(), "\n")
	for _, cmd := range []string{"apk add --no-cache git curl jq bash", "docker docker-cli-buildx docker-cli-compose", "rc-update add docker default", "rc-service docker restart"} {
		if !strings.Contains(calls, cmd) {
			t.Error(cmd)
		}
	}
	missingDocker = false
	updates := parseUpdates("apk", `docker-cli-compose-2.31.0-r5 x86_64 {docker-cli-compose} (Apache-2.0) [upgradable from: docker-cli-compose-2.31.0-r4]
libcrypto3-3.3.4-r0 aarch64 {openssl} (Apache-2.0) [upgradable from: libcrypto3-3.3.3-r0]`)
	if len(updates) != 2 || updates[0]["current_version"] != "2.31.0-r4" || updates[1]["package"] != "libcrypto3" {
		t.Error(updates)
	}

	if e := Validate(ctx, a, s, false, 0); e != nil || !app.Functional(a.DB, s) || s.Bool("is_validating") || app.SettingsOf(a.DB, s).Str("compose_version") != "5.8.1" {
		t.Fatal(e)
	}
	if app.SettingsOf(a.DB, s).Str("docker_version") != version || app.DockerStop(a.DB, s, 5, "db") != "docker stop --timeout=5 db" {
		t.Fatal("new engine")
	}
	version = "27.5.1"
	if err := probe(ctx, a, s); err != nil || app.DockerStop(a.DB, s, 5, "db") != "docker stop --time=5 db" {
		t.Fatal("old engine", err)
	}
	st := app.SettingsOf(a.DB, s)
	if st.Str("docker_version") != version || st.Blank("docker_version_checked_at") || st.Blank("compose_version_checked_at") {
		t.Fatal("missing engine details")
	}
	if RestoreIP(a.DB, s) {
		t.Fatal("non-placeholder restored")
	}
	a.DB.Update(s, map[string]any{"ip": "1.2.3.4", "ip_previous": "192.0.2.15"})
	if !RestoreIP(a.DB, s) || a.DB.Find("servers", 0).Str("ip") != "192.0.2.15" {
		t.Fatal("restore")
	}
}

func TestMetadata(t *testing.T) {
	a := apptest.New(t)
	h := a.DB.Find("servers", 0)
	a.DB.Update(h, map[string]any{"server_metadata": map[string]any{"existing": "keep"}})
	a.Remote = &apptest.Remote{Reply: func(string) remote.Result {
		return remote.Result{Stdout: "---ARCH---\nx86_64\n---GPUS---\nbad\n0, gpu-1, 1234, Model, V2\n---NVIDIA_TOOLKIT---\n/usr/bin/nvidia-ctk"}
	}}
	gatherMetadata(t.Context(), a, h, "29.1.1")
	m := a.DB.Find("servers", 0).Map("server_metadata")
	if m["docker_version"] != "29.1.1" || m["existing"] != "keep" || m["nvidia_container_toolkit"] != true || len(list(m["gpus"])) != 1 || object(list(m["gpus"])[0])["name"] != "Model, V2" {
		t.Error(m)
	}
	h.Set("hetzner_server_id", 1).Set("hetzner_server_status", "off")
	if providerReady(h) == nil {
		t.Error("off")
	}
	h.Set("hetzner_server_status", "running")
	if providerReady(h) != nil {
		t.Error("running")
	}
}

func TestReenable(t *testing.T) {
	a := apptest.New(t)
	s := a.DB.Find("servers", 0)
	uptime := ""
	a.Remote = &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Stdout: uptime} }}
	for _, tc := range []struct{ up, transferred, want bool }{{false, false, false}, {true, false, true}, {true, true, false}} {
		if tc.up {
			uptime = "up"
		}
		if tc.transferred {
			a.DB.Update(s, payload{"server_metadata": payload{"transfer": payload{"status": "transferred"}}})
		}
		a.DB.Update(app.SettingsOf(a.DB, s), payload{"force_disabled": true})
		if err := checkConnection(t.Context(), a, s); (err == nil) != tc.want || app.SettingsOf(a.DB, s).Bool("force_disabled") == tc.want {
			t.Error(tc, err)
		}
	}
}

func TestDockerInstallFamilies(t *testing.T) {
	for release, fragment := range map[string]string{
		"ID=rocky\nID_LIKE=\"rhel centos fedora\"": "dnf config-manager",
		"ID=amzn\nVERSION_ID=2023":                 "cli-plugins",
		"ID=ubuntu":                                "apt/keyrings",
		"ID=raspbian":                              "raspbian:trixie",
		"ID=omarchy\nID_LIKE=arch":                 "pacman -Syu",
		"ID=zorin\nID_LIKE='ubuntu debian'":        "UBUNTU_CODENAME",
		"ID=opensuse-leap":                         "zypper",
		"ID=alpine":                                "rc-service docker restart",
	} {
		script := dockerInstall(supportedOS(release))
		if !strings.Contains(script, fragment) {
			t.Error(release, fragment)
		}
		if result, err := exec.Command("sh", "-n", "-c", script).CombinedOutput(); err != nil {
			t.Fatal(release, string(result))
		}
	}
}

func TestEmptyServiceNetwork(t *testing.T) {
	a := apptest.New(t)
	db := a.DB
	h := db.Find("servers", 0)
	p := db.Create("projects", payload{"team_id": 0, "name": "test"})
	e := db.One("environments", "project_id=?", p.ID())
	dest := db.One("standalone_dockers", "server_id=?", h.ID())
	db.Create("services", payload{"server_id": h.ID(), "destination_id": dest.ID(), "environment_id": e.ID(), "docker_compose_raw": "", "docker_compose": "services:\n  app:\n    image: nginx:alpine\n"})
	nets := networks(db, h, false)
	if !nets.Has("coolify") || nets.Has("") || !strings.Contains(DefaultProxy(a, h), "coolify") {
		t.Error(nets.Keys())
	}
}

func TestValidationMarkup(t *testing.T) {
	a := apptest.New(t)
	h := a.DB.Find("servers", 0)
	a.Remote = &apptest.Remote{Reply: func(string) remote.Result {
		return remote.Result{Code: 1, Stderr: `<script>alert(1)</script><img src=x onerror="alert(2)"> postgres://admin:validation-db-secret@db/app`}
	}}
	if Validate(t.Context(), a, h, false, 0) == nil {
		t.Fatal("failed connection accepted")
	}
	log := a.DB.Find("servers", 0).Str("validation_logs")
	if strings.Contains(log, "validation-db-secret") || !strings.Contains(log, "<a ") || !strings.Contains(log, "&lt;script&gt;") || strings.Contains(log, "<img") || strings.Contains(log, "<script") {
		t.Error(log)
	}
}

func TestStaleRestore(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	s := d.Find("servers", 0)
	d.Update(s, payload{"ip": "1.2.3.4", "ip_previous": "192.0.2.21", "port": 22})
	other := d.Create("servers", payload{"team_id": 0, "name": "occupied", "ip": "192.0.2.21", "port": 22, "private_key_id": 0})
	if RestoreIP(d, s) {
		t.Fatal("duplicate SSH address restored")
	}
	d.Update(other, payload{"port": 2222})
	d.Update(d.Find("servers", 0), payload{"ip": "192.0.2.22"})
	if RestoreIP(d, s) || d.Find("servers", 0).Str("ip") != "192.0.2.22" {
		t.Fatal("overwrote concurrent edit")
	}
	d.Update(d.Find("servers", 0), payload{"ip": "1.2.3.4"})
	if !RestoreIP(d, s) {
		t.Fatal("different SSH ports must not conflict")
	}
}

func TestConcurrentIPRestore(t *testing.T) {
	d := apptest.New(t).DB
	const ip = "203.0.113.10"
	start := make(chan struct{})
	results := make(chan bool, 2)
	for _, name := range []string{"first", "second"} {
		h := d.Create("servers", payload{"team_id": 0, "name": name, "ip": "1.2.3.4", "private_key_id": 0, "port": 22})
		d.Update(h, payload{"ip_previous": ip})
		go func() { <-start; results <- RestoreIP(d, h) }()
	}
	close(start)
	if (<-results) == (<-results) || d.Count("servers", "ip=? AND port=22", ip) != 1 {
		t.Fatal("expected one successful restore")
	}
}

func TestValidationAttempts(t *testing.T) {
	a := apptest.New(t)
	h := a.DB.Find("servers", 0)
	f := &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Code: 255, Stderr: "Connection refused"} }}
	a.Remote = f
	for range 12 {
		if Validate(t.Context(), a, h, false, 0) == nil {
			t.Fatal("failed SSH accepted")
		}
		if calls := f.Calls(); len(calls) != 1 || calls[0] != "uptime" {
			t.Fatal(calls)
		}
	}
	a.DB.Update(h, payload{"user": "deploy"})
	f.Reply = func(cmd string) remote.Result {
		if strings.Contains(cmd, "os-release") {
			return remote.Result{Stdout: "ID=ubuntu"}
		}
		return remote.Result{Stdout: "not json"}
	}
	if err := Validate(t.Context(), a, h, false, 0); err == nil || !strings.Contains(err.Error(), `Run "sudo docker version --format json" on the server as the deploy user`) {
		t.Error(err)
	}
}
