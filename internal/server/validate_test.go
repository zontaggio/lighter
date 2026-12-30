package server

import (
	"context"
	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/remote"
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
			out = `{"Server":{"Version":"29.1.1"}}`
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
	if len(updates) != 2 || updates[0].(map[string]any)["current_version"] != "2.31.0-r4" || updates[1].(map[string]any)["package"] != "libcrypto3" {
		t.Error(updates)
	}

	if e := Validate(ctx, a, s, false, 0); e != nil || !app.Functional(a.DB, s) || s.Bool("is_validating") || app.SettingsOf(a.DB, s).Str("compose_version") != "5.8.1" {
		t.Fatal(e)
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
	gatherMetadata(t.Context(), a, h)
	m := a.DB.Find("servers", 0).Map("server_metadata")
	if m["existing"] != "keep" || m["nvidia_container_toolkit"] != true || len(list(m["gpus"])) != 1 || object(list(m["gpus"])[0])["name"] != "Model, V2" {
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

func TestValidationMarkup(t *testing.T) {
	a := apptest.New(t)
	h := a.DB.Find("servers", 0)
	a.Remote = &apptest.Remote{Reply: func(string) remote.Result {
		return remote.Result{Code: 1, Stderr: `<script>alert(1)</script><img src=x onerror="alert(2)">`}
	}}
	if Validate(t.Context(), a, h, false, 0) == nil {
		t.Fatal("failed connection accepted")
	}
	log := a.DB.Find("servers", 0).Str("validation_logs")
	if !strings.Contains(log, "<a ") || !strings.Contains(log, "&lt;script&gt;") || strings.Contains(log, "<img") || strings.Contains(log, "<script") {
		t.Error(log)
	}
}
