package server

import (
	"context"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/remote"
)

func TestProxyPorts(t *testing.T) {
	for _, tc := range []struct {
		input      string
		want       map[int][]string
		configured bool
	}{
		{"null", map[int][]string{}, false}, {"!reset []", map[int][]string{}, false},
		{"!override [80, '0443:443/UDP', '127.0.0.1:8080:80', '127.0.0.1::80', '[::1]::7000', '80-82:80-82']", map[int][]string{80: nil, 443: nil, 8080: {"127.0.0.1"}}, true},
		{"['1:1','65535:65535/sctp','[::]:443:443','127.0.0.1:443:80']", map[int][]string{1: nil, 65535: nil, 443: nil}, true},
		{"['203.0.113.5:443:443','[2001:DB8::1]:443:443','203.0.113.5:443:443/udp']", map[int][]string{443: {"203.0.113.5", "2001:db8::1"}}, true},
		{"['${HTTP_PORT:-80}:80','${HTTPS_PORT-443}:443/udp','${IP:-127.0.0.1}:${P:-9000}:80','53:53/${P:-udp}']", map[int][]string{80: nil, 443: nil, 9000: {"127.0.0.1"}, 53: nil}, true},
		{"['${P}:80','$P:80','${P:?set port}:80','${P:+80}:80','${P:-abc}:80','${IP}:443:443','8080:${P}','${R:-1000-1001}:80']", map[int][]string{}, true},
		{"[{target: 80, published: '${P:-8080}', host_ip: '${BIND:-198.51.100.1}'},{target: 80, published: '8443-8444'},{target: '${P}', published: 81},{target: 82}]", map[int][]string{8080: {"198.51.100.1"}, 82: nil}, true},
	} {
		got, configured, err := proxyPorts("services:\n  traefik:\n    ports: " + tc.input)
		if err != nil || configured != tc.configured || !reflect.DeepEqual(got, tc.want) {
			t.Error(tc.input, got, err)
		}
	}
	for _, bad := range []string{"true", "'80:80'", "{published: 80}", "[null]", "[true]", "[[80]]", "[80.5]", "[{target: [80]}]", "[{published: 80}]", "[{target: 80, published: true}]", "[{target: 80, published: '${P}', protocol: http}]", "[{target: 80, host_ip: bad}]", "[{target: 80, published: '90-80'}]"} {
		if _, err := ProxyPorts("services: {caddy: {ports: " + bad + "}}"); err == nil {
			t.Error(bad)
		}
	}
	for _, bad := range []string{"0", "-1", "+80", "8e1", " 80", "80 ", "80:80/", "80:80/http", "80,443", "10-5:10-5", "65535-65536:1-2", "80-:80", ":80", "--help", "80|id", "${P:-80};id:80", "${P}$(id):80", "${P:-$(id)}:80", "${P}:80|id"} {
		if _, err := ProxyPorts("services: {traefik: {ports: !override ['" + bad + "']}}"); err == nil {
			t.Error(bad)
		}
	}
}

func TestProxyReplacement(t *testing.T) {
	a := apptest.New(t)
	s := a.DB.Find("servers", 0)
	for _, kind := range []string{"TRAEFIK", "CADDY"} {
		set := func(config string) {
			SetProxy(a.DB, s, map[string]any{"type": kind, "last_saved_proxy_configuration": config, "status": "running"})
		}
		config := "services:\n  " + strings.ToLower(kind) + ":\n    container_name: coolify-proxy\n    ports: ['${HTTP_PORT:-80}:80']\n"
		set(config)
		fake := &apptest.Remote{}
		a.Remote = fake
		for _, bad := range []string{strings.Replace(config, "coolify-proxy", "other", 1), strings.Replace(config, "    container_name: coolify-proxy\n", "", 1), strings.Replace(config, "${HTTP_PORT:-80}", "80;id", 1)} {
			if SaveProxy(t.Context(), a, s, bad) == nil || len(fake.Calls()) != 0 || s.Map("proxy")["last_saved_proxy_configuration"] != config {
				t.Error("invalid config persisted")
			}
		}
		for _, failed := range []bool{true, false} {
			fake = &apptest.Remote{Reply: func(cmd string) remote.Result {
				if failed && strings.Contains(cmd, " pull") {
					return remote.Result{Code: 1, Stderr: "pull failed"}
				}
				return remote.Result{}
			}}
			a.Remote = fake
			err := restartProxy(t.Context(), a, s)
			calls := strings.Join(fake.Calls(), "\n")
			pull, stop, up := strings.Index(calls, " pull"), strings.Index(calls, "docker stop"), strings.Index(calls, " up -d")
			if (err != nil) != failed || pull < 0 || failed && (stop >= 0 || s.Map("proxy")["status"] != "running") || !failed && (stop < pull || up < stop || !strings.Contains(calls, "docker rm -f coolify-proxy-logrotate")) {
				t.Error(kind, failed, pull, stop, up, err)
			}
		}
		a.DB.Update(app.SettingsOf(a.DB, s), map[string]any{"is_swarm_manager": true})
		if err := SaveProxy(t.Context(), a, s, strings.Replace(config, "coolify-proxy", "swarm", 1)); err != nil {
			t.Fatal(err)
		}
		a.DB.Update(app.SettingsOf(a.DB, s), map[string]any{"is_swarm_manager": false})
	}
}

func TestProxyPortChecks(t *testing.T) {
	a := apptest.New(t)
	s := a.DB.Find("servers", 0)
	for _, tc := range []struct {
		spec   string
		start  bool
		checks int
	}{
		{"['${P}:80']", true, 0}, {"['${P:-8080}:80','${Q}:90']", true, 1}, {"null", false, 0}, {"[]", false, 0}, {"['8000-8100:80']", true, 0},
	} {
		raw := "services:\n  traefik:\n    image: traefik\n    container_name: coolify-proxy\n    ports: " + tc.spec
		SetProxy(a.DB, s, map[string]any{"type": "TRAEFIK", "last_saved_proxy_configuration": raw})
		fake := &apptest.Remote{}
		a.Remote = fake
		start, err := CheckProxy(t.Context(), a, s, true)
		if err != nil || start != tc.start || strings.Count(strings.Join(fake.Calls(), "\n"), "port_conflict|") != tc.checks {
			t.Error(tc, start, err)
		}
		if err := StartProxy(t.Context(), a, s, true); err != nil {
			t.Error(tc, err)
		}
		if config, _, err := trafficConfig(a, s, raw, true); err != nil || strings.Contains(tc.spec, "$") && !strings.Contains(config, "$") {
			t.Error(tc, err)
		}
	}
}

type portRunner struct {
	remote.Runner
	active, peak, calls atomic.Int32
	t                   *testing.T
}

func (r *portRunner) Do(ctx context.Context, c remote.Call) (remote.Result, error) {
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) > 10*time.Second {
		r.t.Error("missing port timeout")
	}
	n := r.active.Add(1)
	defer r.active.Add(-1)
	for max := r.peak.Load(); n > max; max = r.peak.Load() {
		if r.peak.CompareAndSwap(max, n) {
			break
		}
	}
	count := r.calls.Add(1)
	time.Sleep(time.Millisecond)
	if count == 1 {
		return remote.Result{}, &remote.Lost{Err: context.DeadlineExceeded}
	}
	if strings.Contains(c.Script, "20017") {
		return remote.Result{Stdout: "port_conflict|listener"}, nil
	}
	return remote.Result{}, nil
}

func TestPortSecurity(t *testing.T) {
	a := apptest.New(t)
	s := a.DB.Find("servers", 0)
	fake := &apptest.Remote{}
	a.Remote = fake
	const bad = "services: {traefik: {container_name: coolify-proxy, ports: ['$(id):80']}}"
	SetProxy(a.DB, s, map[string]any{"type": "TRAEFIK", "last_saved_proxy_configuration": "before"})
	if err := SaveProxy(t.Context(), a, s, bad); err == nil || len(fake.Calls()) != 0 || a.DB.Find("servers", 0).Map("proxy")["last_saved_proxy_configuration"] != "before" {
		t.Fatal("saved invalid port")
	}
	SetProxy(a.DB, s, map[string]any{"last_saved_proxy_configuration": bad})
	if start, _ := CheckProxy(t.Context(), a, s, false); start || strings.Contains(strings.Join(fake.Calls(), "\n"), "$(id)") {
		t.Error("invalid configuration reached the host")
	}
	fake.Reply = func(string) remote.Result { return remote.Result{Stdout: "running"} }
	if start, err := CheckProxy(t.Context(), a, s, false); err != nil || start || s.Map("proxy")["status"] != "running" {
		t.Error(start, err)
	}
	ports := map[int][]string{}
	for i := 20000; i < 20025; i++ {
		ports[i] = nil
	}
	r := &portRunner{t: t}
	if p := portConflict(t.Context(), r, s, ports); p != 20017 || r.calls.Load() != 26 || r.peak.Load() > 10 {
		t.Error(p, r.calls.Load(), r.peak.Load())
	}
}

func TestPortScript(t *testing.T) {
	const listener = "tcp 0 4096 0.0.0.0:18080 0.0.0.0:*"
	for _, tc := range []struct {
		tool, output string
		own, busy    bool
	}{
		{"ss", "tcp 0 0 100.64.0.1:18080 0.0.0.0:*", false, true},
		{"netstat", "tcp6 0 0 2001:db8::2:18080 :::* LISTEN", false, true},
		{"lsof", "nginx 1 root 6u IPv4 1 0t0 TCP 100.64.0.1:18080 (LISTEN)", false, true},
		{"ss", listener, false, true}, {"ss", listener, true, false}, {"ss", "", false, false},
		{"netstat", listener + " LISTEN", false, true}, {"netstat", "tcp 0 0 :::22 :::* LISTEN", false, false},
		{"ss", "tcp 0 0 0.0.0.0%eth0:18080 0.0.0.0:*", false, true},
		{"ss", "tcp 0 0 203.0.113.5:180800 0.0.0.0:*", false, false},
		{"ss", "tcp 0 0 [2001:db8::1]:18080 [::]:*", false, true},
		{"ss", "tcp 0 0 [::]:18080 [::]:*", false, true},
		{"netstat", "tcp6 0 0 :::18080 :::* LISTEN", false, true},
		{"netstat", "tcp6 0 0 2001:db8::1:18080 :::* LISTEN", false, true},
		{"lsof", "nginx 1 root 6u IPv4 1 0t0 TCP *:18080 (LISTEN)", false, true},
		{"cat", "  0: 0200007F:46A0 00000000:0000 0A 00", false, true}, {"cat", "", false, false},
	} {
		dir := t.TempDir()
		grep, err := exec.LookPath("grep")
		if err != nil {
			t.Fatal(err)
		}
		if err = os.Symlink(grep, dir+"/grep"); err != nil {
			t.Fatal(err)
		}
		own := `{"18080/tcp":[{"HostPort":"8080"}],"80/udp":[{"HostPort":"18080"}]}`
		if tc.own {
			own = `{"80/tcp":[{"HostPort":"18080"}]}`
		}
		for tool, value := range map[string]string{"docker": own, tc.tool: tc.output} {
			if err = os.WriteFile(dir+"/"+tool, []byte("#!/bin/sh\necho "+remote.Quote(value)), 0700); err != nil {
				t.Fatal(err)
			}
		}
		for _, hosts := range [][]string{nil, {"203.0.113.5", "2001:db8::1"}} {
			cmd := exec.Command("sh", "-c", portScript(18080, hosts))
			cmd.Env = []string{"PATH=" + dir}
			out, err := cmd.CombinedOutput()
			other := strings.Contains(tc.output, "100.64.0.1") || strings.Contains(tc.output, "2001:db8::2")
			if strings.Contains(string(out), "port_conflict|") != (tc.busy && (!other || hosts == nil)) || err != nil && len(out) > 0 {
				t.Error(tc, hosts, err, string(out))
			}
		}
	}
}
