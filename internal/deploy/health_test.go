package deploy

import (
	"strings"
	"testing"
	"time"
)

func TestDockerHealth(t *testing.T) {
	a, r := setup(t)
	for value, want := range map[string]int64{"30s": 30, "30": 30, "2m": 120, "1h2m3s": 3723, "1.5m": 90, ".5m": 30, "0.3m1.2s": 19, "1500ms": 1, "2000000µs": 2, "3000000000ns": 3, "+30s": 30, "0s": 0, "500ms": 1, "-30s": -1, "5x": -1, "5sec": -1, "": -1, "3000000h": -1} {
		if got := dockerSeconds(value); got != want {
			t.Errorf("%s: %d", value, got)
		}
	}
	const stages = "FROM --platform=linux/amd64 node AS base\nHEALTHCHECK CMD discarded\nhealthcheck --retries=2 CMD true\nFROM base AS api\nFROM base AS worker\nHEALTHCHECK --interval=3s NONE"
	for target, want := range map[string]string{"": "", "missing": "", "API": "healthcheck --retries=2 CMD true", "worker": ""} {
		if got := dockerCheck(stages, target); got != want {
			t.Errorf("%s: %s", target, got)
		}
	}
	for file, want := range map[string]string{
		"": "", "FROM scratch\n# HEALTHCHECK CMD ignored": "", "FROM scratch\nHEALTHCHECK CMD a\nFROM other": "",
		"# syntax=docker/dockerfile:1\n# escape=`\nFROM scratch\nHEALTHCHECK --interval=24s `\n --timeout=6s CMD /probe": "HEALTHCHECK --interval=24s --timeout=6s CMD /probe",
		"FROM scratch\r\n# escape=`\r\nHEALTHCHECK --interval=27s \\  \r\n  CMD /probe":                                  "HEALTHCHECK --interval=27s CMD /probe",
	} {
		if got := dockerCheck(file, ""); got != want {
			t.Errorf("%s: %s", file, got)
		}
	}
	for flags, want := range map[string][4]int64{
		"--interval=1m30s --timeout=1.5m --start-period=2m15s --retries=+4": {90, 90, 135, 4},
		"--interval=1x --timeout=3000000h --retries=1.5":                    {5, 5, 5, 10},
		"--interval=\"18s\" --timeout='4s'":                                 {18, 4, 5, 10},
		"--interval=0s --timeout=0 --start-period=0s --retries=0":           {30, 30, 0, 3},
		"--start-interval=46s":                                              {5, 5, 5, 10},
	} {
		DockerHealth(r, "FROM scratch\nHEALTHCHECK "+flags+" CMD probe --timeout=99s --retries=9")
		if !r.Bool("custom_healthcheck_found") {
			t.Error("check missing")
		}
		for i, k := range []string{"interval", "timeout", "start_period", "retries"} {
			if got := r.Int("health_check_" + k); got != want[i] {
				t.Error(flags, k, got)
			}
		}
		DockerHealth(r, "FROM scratch")
		if r.Bool("custom_healthcheck_found") {
			t.Fatal("stale healthcheck")
		}
	}
	e := a.DB.Find("environments", r.Int("environment_id"))
	d := deployment{a: a, r: r, s: a.DB.One("application_settings", "application_id=?", r.ID()), server: a.DB.Find("servers", 0), environment: e, project: a.DB.Find("projects", e.Int("project_id")), uuid: r.UUID(), container: "test", network: "main", port: "3000"}
	if strings.Contains(d.generate(), "stop_grace_period:") {
		t.Error("unexpected grace period")
	}
	d.s.Set("stop_grace_period", 42)
	if !strings.Contains(d.generate(), "stop_grace_period: 42s") {
		t.Error("missing grace period")
	}
	r.Set("custom_healthcheck_found", true)
	for mode, match := range map[string]string{"cmd": "probe", "http": "curl", "off": ""} {
		r.Fill(map[string]any{"health_check_enabled": mode != "off", "health_check_type": mode, "health_check_command": "probe"})
		text := d.generate()
		if strings.Contains(text, "healthcheck:") != (mode != "off") || !strings.Contains(text, match) {
			t.Error(mode, text)
		}
	}
}

func TestHealthWait(t *testing.T) {
	_, r := setup(t)
	r.Fill(map[string]any{"health_check_start_period": 60, "health_check_interval": 5, "health_check_timeout": 5, "health_check_retries": 3})
	for _, tc := range []struct {
		state               string
		after, cost, checks int
	}{
		{"healthy", 2, 0, 2}, {"healthy", 15, 0, 15}, {"unhealthy", 2, 0, 2}, {"starting", 1, 0, 21}, {"starting", 1, 2, 15},
	} {
		var now time.Time
		count := 0
		ok := waitHealthy(r, func() time.Time { return now }, func(d time.Duration) { now = now.Add(d) }, func() string {
			count++
			now = now.Add(time.Duration(tc.cost) * time.Second)
			if count >= tc.after {
				return tc.state
			}
			return "starting"
		})
		if ok != (tc.state == "healthy") || count != tc.checks {
			t.Error(tc, count, ok)
		}
	}
}

func TestRuntimeHealthCheck(t *testing.T) {
	_, r := setup(t)
	r.Fill(map[string]any{"health_check_type": "cmd", "health_check_host": "localhost", "health_check_method": "GET", "health_check_scheme": "http", "health_check_path": "/"})
	var description string
	check := func(port string) string { cmd, info := healthCommand(r, port, false); description = info; return cmd }
	for _, cmd := range []string{"pg_isready -U postgres", "pg_isready\r\n-U postgres"} {
		r.Set("health_check_command", cmd)
		if got := check(""); got != "pg_isready -U postgres" {
			t.Error(got)
		}
	}
	for _, cmd := range []string{"", "probe; false", "probe | cat", "probe $(id)", "probe `id`", strings.Repeat("x", 1001)} {
		r.Set("health_check_command", cmd)
		if got := check("80"); !strings.HasPrefix(got, "curl -s -X 'GET' -f 'http://localhost:80/'") {
			t.Error(got)
		}
	}
	if check("") != "" {
		t.Fatal("missing port")
	}
	r.Fill(map[string]any{"health_check_type": "http", "health_check_method": "GET; id", "health_check_host": "evil.invalid; id", "health_check_scheme": "http; id", "health_check_path": "/$(id)", "health_check_port": "8080; id"})
	if got := check("80"); description != "GET: http://localhost:8080/" || strings.Contains(got, "id") || !strings.Contains(got, "'http://localhost:8080/'") {
		t.Error(got)
	}
	for host, want := range map[string]string{":::1": "localhost", "[::1": "localhost", "[::1];id": "localhost", "2A01:4F8:0::1": "[2a01:4f8::1]", "::1": "[::1]", "[::1]": "[::1]", "127.0.0.1": "127.0.0.1", "my-app.local": "my-app.local"} {
		r.Fill(map[string]any{"health_check_host": host, "health_check_method": "HEAD", "health_check_scheme": "https", "health_check_path": "/probe", "health_check_response_text": "hidden"})
		if got, info := healthCommand(r, "3000", true); info != "HEAD: https://"+want+":80/probe" || !strings.Contains(got, "curl -s -I -k -f 'https://"+want+":80/probe'") || !strings.Contains(got, "--no-check-certificate") || strings.Contains(got, "hidden") {
			t.Error(got)
		}
	}
	r.Set("health_check_method", "GET")
	for _, code := range []int{200, 301, 399, 400, 401, 500, 599, 600} {
		r.Set("health_check_return_code", code)
		for _, text := range []string{"", "unsafe\r\nvalue", strings.Repeat("z", 256), "-it's $ready"} {
			r.Set("health_check_response_text", text)
			got := check("3000")
			if strings.Contains(description, "$ready") || strings.Contains(description, "or HTTP") != (code >= 400 && code < 600) || strings.Contains(description, "expected text") != (text == "-it's $ready") {
				t.Error(description)
			}
			body := strings.HasPrefix(text, "-")
			status := code >= 400 && code <= 599
			if strings.Contains(got, "grep -qF -- '-it'\\''s $$ready'") != body || strings.Contains(got, "--content-on-error") != (status && body) || strings.Contains(got, "%{http_code}") != status || strings.Contains(got, "unsafe") {
				t.Error(got)
			}
		}
	}
}
