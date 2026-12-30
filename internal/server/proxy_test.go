package server

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/remote"
)

func TestBridge(t *testing.T) {
	const name = "net'with spaces"
	command := bridgeCommand(name)
	if got := remote.Sudo([]string{command}, "deploy")[0]; got != "sudo "+command {
		t.Fatal(got)
	}
	for mode, want := range map[string]string{"existing": "inspect", "normal": "inspect ipv6 gateway", "fallback": "inspect ipv6 ipv4", "prefix": "inspect ipv6 gateway rm ipv4"} {
		cmd := exec.Command("sh", "-c", command)
		// Only the fake client is visible to the script.
		dir := t.TempDir()
		if err := os.WriteFile(dir+"/docker", []byte(`#!/bin/sh
for arg do last=$arg; done
[ "$last" = "$expected" ] || { echo bad-name >&2; exit 1; }
case "$2 $3" in
  'inspect --format') echo gateway >>"$log"; [ "$mode" = prefix ] && echo 'fd00::1/64';;
  'inspect '*) echo inspect >>"$log"; [ "$mode" = existing ];;
  'rm '*) echo rm >>"$log";;
  'create '*) if [ "$4" = --ipv6 ]; then echo ipv6 >>"$log"; [ "$mode" != fallback ]; else echo ipv4 >>"$log"; fi;;
esac
`), 0700); err != nil {
			t.Fatal(err)
		}
		cmd.Env = []string{"PATH=" + dir + ":/bin", "log=" + dir + "/calls", "expected=" + name, "mode=" + mode}
		out, err := cmd.CombinedOutput()
		calls, _ := os.ReadFile(dir + "/calls")
		if err != nil || strings.Join(strings.Fields(string(calls)), " ") != want {
			t.Error(mode, err, string(out), string(calls))
		}
	}
}

func TestProxyNetworks(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	s := d.Find("servers", 0)
	project := d.Create("projects", map[string]any{"team_id": 0, "name": "project"})
	e := d.One("environments", "project_id=?", project.ID())
	raw := `services:
  app: {image: example}
networks:
  frontend: {external: true}
  backend: {}
  alias: {external: true, name: overlay-net}
  invalid: {external: true, name: "app'network"}`
	svc := d.Create("services", map[string]any{"docker_compose_raw": raw, "name": "demo", "environment_id": e.ID(), "server_id": 0, "destination_type": app.Class("standalone_dockers"), "destination_id": 0})
	d.Create("service_applications", map[string]any{"service_id": svc.ID(), "name": "app", "image": "example", "status": "running:healthy"})
	for _, name := range []string{"", "app'network", "net;id", "net|id"} {
		if networkName.MatchString(name) {
			t.Error(name)
		}
	}
	for _, swarm := range []bool{false, true} {
		fake := &apptest.Remote{}
		a.Remote = fake
		d.Update(app.SettingsOf(d, s), map[string]any{"is_swarm_manager": swarm})
		SetProxy(d, s, map[string]any{"type": "TRAEFIK"})
		if err := StartProxy(t.Context(), a, s, true); err != nil {
			t.Fatal(err)
		}
		calls := strings.Join(fake.Calls(), "\n")
		for _, n := range []string{"frontend", "overlay-net", svc.UUID()} {
			if !strings.Contains(calls, n) || swarm && !strings.Contains(calls, "docker network connect "+remote.Quote(n)+" coolify-proxy") {
				t.Error(swarm, n)
			}
		}
		if strings.Contains(calls, "backend") || strings.Contains(calls, "app'network") || swarm && !strings.Contains(calls, "docker network create --driver overlay --attachable 'frontend'") {
			t.Error(swarm, "unexpected networks")
		}
	}
}

func TestProxyConfiguration(t *testing.T) {
	a := apptest.New(t)
	s := a.DB.Find("servers", 0)
	const raw = `services:
  traefik:
    image: traefik:v3.6
    ports: !override ["80:80"]
    expose: !reset []
    environment: !reset {}
    dns: !reset null
    command: !override ["--ping=true","--providers.docker=true","--entrypoints.http.forwardedHeaders.trustedIPs=10.0.0.0/8","--metrics.prometheus=true"]`
	const caddy = `services:
  caddy:
    image: caddy
    volumes: !override ["/data:/data"]`
	for _, tc := range []struct {
		kind, config string
		recover      bool
		custom       int
	}{
		{"NONE", raw, false, 0}, {"TRAEFIK", raw, false, 2}, {"CADDY", raw, true, 0}, {"TRAEFIK", caddy, true, 0}, {"CADDY", caddy, false, 0}, {"TRAEFIK", "bad: [", false, 0}, {"TRAEFIK", "", true, 0}, {"TRAEFIK", "services: {traefik: {command: [--ping=true]}}", false, 0},
	} {
		fake := &apptest.Remote{}
		a.Remote = fake
		SetProxy(a.DB, s, map[string]any{"type": tc.kind, "last_saved_proxy_configuration": tc.config})
		if got := customProxyCommands(s); len(got) != tc.custom {
			t.Error(tc.kind, got)
		}
		result, err := GetProxyConfiguration(t.Context(), a, s, false)
		want := tc.config
		if tc.kind == "NONE" {
			want = "OK"
		}
		if err != nil || tc.recover != (len(fake.Calls()) > 0) || !tc.recover && want != result || tc.recover && !strings.Contains(result, strings.ToLower(tc.kind)+":") {
			t.Error(tc.kind, err, result)
		}
	}
	for _, tc := range []struct {
		kind, raw string
		enable    bool
		tags      []string
	}{
		{"TRAEFIK", raw, true, []string{"ports: !override", "expose: !reset []", "dns: !reset null", "environment: !reset {}", "command: !override", "--metrics.prometheus=true", "--accesslog=true"}},
		{"CADDY", caddy, true, []string{"volumes: !override", "/data:/data", ":/traffic"}},
		{"TRAEFIK", "services: {traefik: {command: !reset []}}", false, []string{"command: !reset []"}},
		{"TRAEFIK", "services: {traefik: {command: !reset []}}", true, []string{"--accesslog=true"}},
	} {
		SetProxy(a.DB, s, map[string]any{"type": tc.kind})
		out, _, err := trafficConfig(a, s, tc.raw, tc.enable)
		if err != nil || tc.enable && strings.Contains(out, "command: !reset") {
			t.Error(err, out)
		}
		for _, tag := range tc.tags {
			if !strings.Contains(out, tag) {
				t.Error(tag, out)
			}
		}
	}
}
