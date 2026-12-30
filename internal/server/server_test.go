package server

import (
	"context"
	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/doc"
	"jangada/internal/remote"
	"jangada/internal/store"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestProxyStopTeam(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	fake := &apptest.Remote{}
	a.Remote = fake
	for _, args := range []payload{{"server": 0}, {"server": 0, "team": 1}, {"server": 0, "team": 0}} {
		if err := a.Jobs.RunStep(t.Context(), "stop_proxy", args); err != nil {
			t.Fatal(err)
		}
		if (len(fake.Calls()) > 0) != (args["team"] == 0) {
			t.Error("proxy stop scope", args)
		}
	}
}

func TestProxy(t *testing.T) {
	a := apptest.New(t)
	s := a.DB.Find("servers", 0)
	fake := &apptest.Remote{}
	a.Remote = fake
	ctx := context.Background()
	for _, kind := range []string{"TRAEFIK", "CADDY"} {
		SetProxy(a.DB, s, map[string]any{"type": kind})
		if kind == "TRAEFIK" {
			for _, enabled := range []bool{true, false} {
				a.DB.Update(app.SettingsOf(a.DB, s), map[string]any{"is_traffic_analytics_enabled": enabled})
				cfg := DefaultProxy(a, s)
				for _, flag := range strings.Fields("--accesslog=true --accesslog.filepath=/traefik/access.log --accesslog.format=json Cf-Connecting-Ip Cf-Ipcountry Cf-Cache-Status Cf-Verified-Bot Cf-Ray X-Forwarded-For User-Agent Referer") {
					value := flag
					if !strings.HasPrefix(flag, "--") {
						value = "--accesslog.fields.headers.names." + flag + "=keep"
					}
					if strings.Contains(cfg, value) != enabled {
						t.Error(enabled, value)
					}
				}
			}
		}
		config, e := GetProxyConfiguration(ctx, a, s, true)
		if e != nil {
			t.Fatal(e)
		}
		m, e := doc.ParseMap(config)
		if e != nil || m.Map("services").Map(strings.ToLower(kind)).Str("container_name") != "coolify-proxy" {
			t.Fatal(e, config)
		}
		if e = StartProxy(ctx, a, s, true); e != nil {
			t.Fatal(e)
		}
		calls := strings.Join(fake.Calls(), "\n")
		if !strings.Contains(calls, "--gw-priority -1") || !strings.Contains(calls, "--ipv6") || !strings.Contains(calls, "up -d --wait") {
			t.Fatal(calls)
		}
		if e = StopProxy(ctx, a, s, true, 30); e != nil {
			t.Fatal(e)
		}
		if a.DB.Find("servers", s.ID()).Map("proxy")["status"] != "exited" {
			t.Fatal("proxy still in transition")
		}
		if ok, _ := CheckProxy(ctx, a, s, false); ok {
			t.Fatal("force stop ignored")
		}
		if !strings.Contains(strings.Join(fake.Calls(), " "), "docker rm -f coolify-proxy-logrotate") {
			t.Error("logrotate sidecar not removed")
		}
	}
	fake.Reply = func(string) remote.Result { return remote.Result{Stdout: "port_conflict|listener"} }
	if ok, e := CheckProxy(ctx, a, s, true); ok || e == nil {
		t.Fatal(ok, e)
	}
	a.DB.Update(app.SettingsOf(a.DB, s), map[string]any{"is_swarm_manager": true, "is_traffic_analytics_enabled": true})
	SetProxy(a.DB, s, map[string]any{"type": "TRAEFIK"})
	config := DefaultProxy(a, s)
	if strings.Contains(config, "container_name") || !strings.Contains(config, "coolify-overlay") || !strings.Contains(config, "--accesslog=true") {
		t.Fatal(config)
	}
	for _, bad := range []string{"65536:80", "0:80", "80;echo:80", "80:90000", "host:80:80"} {
		if _, e := ProxyPorts("services: {traefik: {ports: ['" + bad + "']}}"); e == nil {
			t.Error(bad)
		}
	}
}
func TestAggregate(t *testing.T) {
	for want, inputs := range map[string][]string{
		"exited":             {"", "exited", "exited,exited", "unknown"},
		"degraded:unhealthy": {"dead", "removing", "degraded", "running:healthy,exited", "paused,dead,created,exited", "degraded:unhealthy,restarting,running:healthy", "running:healthy,exited,starting,paused"},
		"paused:unknown":     {"paused", "paused,starting,exited"},
		"starting:unknown":   {"created", "starting", "running:unknown,created", "starting,exited", "running:healthy,starting,created"},
		"running:healthy":    {"running:healthy", "running (healthy),running (healthy)"},
		"running:unknown":    {"running:unknown", "running:healthy,running:unknown", "running (healthy),running (unknown)"},
		"running:starting":   {"running:starting", "running:healthy,running:starting", "running:starting,running:unknown"},
		"running:unhealthy":  {"running:unhealthy", "running:starting,running:unhealthy", "running:healthy,running (unhealthy),running:healthy", "running (healthy),running (unknown),running (unhealthy)"},
		"restarting:unknown": {"restarting", "restarting:unknown,exited,running:healthy"},
	} {
		for _, input := range inputs {
			var values []string
			if input != "" {
				values = strings.Split(input, ",")
			}
			if got := aggregate(values, true); got != want {
				t.Error(input, got)
			}
			var cs []Container
			for _, value := range values {
				var c Container
				c.Config.Labels = map[string]string{"com.docker.compose.service": "web"}
				c.State.Status, c.State.Health.Status, _ = strings.Cut(strings.ReplaceAll(strings.TrimSuffix(value, ")"), " (", ":"), ":")
				cs = append(cs, c)
			}
			expected := want
			if want == "restarting:unknown" {
				expected = "degraded:unhealthy"
			}
			if got := composeStatus(cs, "services: {web: {image: nginx}}", true); got != expected {
				t.Error(input, got)
			}
		}
	}
	var c Container
	c.Config.Labels = map[string]string{"com.docker.compose.service": "init"}
	c.State.Status = "running"
	if got := composeStatus([]Container{c}, "services: {init: {restart: 'no'}}", false); got != "running:unknown:excluded" {
		t.Error(got)
	}
	for _, tc := range []struct {
		prev, seen, limit int64
		generation        bool
		count             int64
		hit               bool
	}{{5, 2, 4, false, 5, false}, {11, 0, 2, true, 0, false}, {11, 3, 2, true, 3, true}, {11, 0, 2, false, 11, false}, {11, 3, 20, false, 11, false}, {17, 17, 2, false, 17, true}, {1, 2, 2, false, 2, true}, {4, 4, 0, false, 4, false}} {
		if n, hit := RestartCount(tc.prev, tc.seen, tc.limit, tc.generation); n != tc.count || hit != tc.hit {
			t.Error(tc, n, hit)
		}
	}
}
func TestContainers(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	d := a.DB
	p := d.Create("projects", map[string]any{"team_id": 0, "name": "test"})
	env := d.One("environments", "project_id=?", p.ID())
	r := d.Create("applications", map[string]any{"name": "web", "environment_id": env.ID(), "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "build_pack": "dockerfile", "git_repository": "a/b", "git_branch": "main", "ports_exposes": "3000", "max_restart_count": 3})
	fake := &apptest.Remote{}
	a.Remote = fake
	out := ""
	fake.Reply = func(string) remote.Result { return remote.Result{Stdout: out} }
	s := d.Find("servers", 0)
	check := func(status string) {
		t.Helper()
		if err := GetContainersStatus(context.Background(), a, s); err != nil {
			t.Fatal(err)
		}
		if got := d.Find("applications", r.ID()).Str("status"); got != status {
			t.Fatal(got, status)
		}
	}
	out = `{"Config":{"Labels":{"coolify.applicationUuid":"` + r.UUID() + `","com.docker.compose.service":"web"}},"State":{"Status":"running"},"RestartCount":3}`
	for _, k := range []string{"stop_application", "notify"} {
		a.Jobs.Register(k, app.Kind{Run: func(app.Job) error { return nil }})
	}
	check("running:unknown")
	check("running:unknown")
	if len(d.Rows("SELECT id FROM jobs WHERE kind='notify'")) != 1 || len(d.Rows("SELECT id FROM jobs WHERE kind='stop_application'")) != 2 {
		t.Fatal(d.Rows("SELECT kind FROM jobs"))
	}
	out = ""
	check("running:unknown")
	out = `{"Config":{"Labels":{"coolify.applicationUuid":"foreign","coolify.applicationId":"1"}},"State":{"Status":"running"}}`
	check("degraded:unhealthy")
	out = `{"Config":{"Labels":{"coolify.applicationUuid":"` + r.UUID() + `"}},"State":{"Status":"exited"},"RestartCount":0}`
	check("exited")
	if len(d.Rows("SELECT id FROM jobs WHERE kind='stop_application'")) != 2 {
		t.Fatal("stopped an exited application")
	}
	row := d.Find("applications", r.ID())
	missing(d, row)
	if row.Int("restart_count") != 3 || !row.Bool("restart_limit_reached") {
		t.Error("restart state lost after Docker reset")
	}
	d.Update(row, map[string]any{"restart_limit_reached": false, "restart_count": 0})
	check("exited")
	if d.Find("applications", r.ID()).Bool("restart_limit_reached") {
		t.Error("inferred a restart limit from exit status")
	}
}

func TestCleanup(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	f := &apptest.Remote{}
	a.Remote = f
	a.Jobs.Push("docker_cleanup", map[string]any{"server": 0, "manual": true, "delete_unused_networks": true})
	a.Jobs.Drain()
	commands := strings.Join(f.Calls(), "\n")
	if !strings.Contains(commands, "buildx prune --builder coolify-railpack") || strings.Contains(commands, "docker volume prune") || !strings.Contains(commands, "docker network prune") || !a.DB.Exists("docker_cleanup_executions", "status='success' AND finished_at IS NOT NULL") {
		t.Fatal(commands)
	}
}
func TestRedirect(t *testing.T) {
	for _, kind := range []string{"CADDY", "TRAEFIK"} {
		for _, url := range []string{"", "https://example.test"} {
			for _, overlay := range []bool{true, false} {
				config := redirectConfig(kind, url, "custom", overlay)
				if strings.Contains(config, "coolify-proxy-error-pages") != (url == "" && !overlay) || url != "" && !strings.Contains(config, url) {
					t.Error(config)
				}
				if kind == "TRAEFIK" {
					if _, e := doc.ParseMap(config); e != nil || !strings.Contains(config, "custom") || strings.Contains(config, "catchall-http") == overlay {
						t.Error(config, e)
					}
				}
			}
		}
	}
}

func TestImageRetention(t *testing.T) {
	images := readImages(`site#current#2026-01-01#none#one
site#pr-42#2026-01-02#none#two
site#new#2026-01-03#none#three
site#new-build#2026-01-03#none#four
site#old#2026-01-02#none#five
site#old-build#2026-01-02#none#six
site-web#old#2026-01-01#none#seven
site/other#pr-1#2026-01-01#none#eight
site#<none>#2026-01-01#sha256:test#nine`)
	for _, tc := range []struct {
		n    int
		want string
	}{{1, "site:pr-42 site:old site:old-build"}, {2, "site:pr-42"}, {0, "site:new site:pr-42 site:old site-web:old site:new-build site:old-build"}} {
		got := expiredImages(images, map[string]bool{"site:current": true, "nine": true}, "site", tc.n)
		if strings.Join(got, " ") != tc.want {
			t.Errorf("keep %d: %v", tc.n, got)
		}
	}
}

func TestLegacyDashboard(t *testing.T) {
	const config = `services:
  traefik:
    # keep this
    expose: !reset []
    ports: !override [80:80]
    labels:
      - 'traefik.enable=true'
      - traefik.http.routers.traefik.entrypoints=http
      - traefik.http.routers.traefik.service=api@internal
      - traefik.http.services.traefik.loadbalancer.server.port=8080
      - coolify.managed=true
  other:
    labels:
      - traefik.enable=true
`
	fixed := LegacyDashboard(config)
	if strings.Contains(fixed, "api@internal") || !strings.Contains(fixed, "# keep this") || !strings.Contains(fixed, "!override") || !strings.Contains(fixed, "!reset") || !strings.Contains(fixed, "'traefik.enable=false'") || strings.Count(fixed, "traefik.enable=true") != 1 {
		t.Error(fixed)
	}
	custom := strings.Replace(config, "coolify.managed=true", "traefik.http.routers.custom.rule=Host(example.org)", 1)
	if LegacyDashboard(custom) != custom || LegacyDashboard(fixed) != fixed {
		t.Fatal("rewrote custom dashboard")
	}
}

func TestCaddyImage(t *testing.T) {
	for _, raw := range []string{"services: [", "services: {}", "services: {traefik: {image: 'caddy-docker-proxy:2.8'}}"} {
		if OutdatedCaddy(raw) {
			t.Error(raw)
		}
	}
	for image, want := range map[string]bool{"lucaslorentz/caddy-docker-proxy:2.8-alpine": true, "docker.io/lucaslorentz/caddy-docker-proxy:2.7.1": true, "lucaslorentz/caddy-docker-proxy:2.9": false, "caddy:2.7": false, "example/my-caddy-docker-proxy:2.8": false, "caddy-docker-proxy:latest": false} {
		if OutdatedCaddy("services: {caddy: {image: '"+image+"'}}") != want {
			t.Error(image)
		}
	}
}

func TestNonRootProxy(t *testing.T) {
	a := apptest.New(t)
	h := a.DB.Find("servers", 0)
	f := &apptest.Remote{}
	a.Remote = f
	a.DB.Update(h, payload{"user": "deploy"})
	SetProxy(a.DB, h, payload{"type": "CADDY", "last_saved_proxy_configuration": ""})
	if err := StartProxy(t.Context(), a, h, true); err != nil {
		t.Fatal(err)
	}
	calls := strings.Join(f.Calls(), " ")
	if !strings.Contains(calls, "sudo tee") || !strings.Contains(calls, "sudo docker compose") {
		t.Error("non-root proxy commands")
	}
}

func TestAccessLogRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	run := func() {
		cmd := exec.Command("sh", "-c", `stat() { wc -c < "$TRAEFIK_ACCESS_LOG"; }
sleep() { exit 0; }
`+rotate)
		cmd.Env = append(os.Environ(), "TRAEFIK_ACCESS_LOG="+path, "TRAEFIK_ACCESS_LOG_MAX_BYTES=10")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatal(err, string(out))
		}
	}
	run()
	if err := os.WriteFile(path, []byte("small"), 0600); err != nil {
		t.Fatal(err)
	}
	run()
	info, _ := os.Stat(path)
	if info.Size() != 5 {
		t.Fatal("small log changed")
	}
	for i := range 7 {
		if err := os.WriteFile(path, []byte(strings.Repeat(strconv.Itoa(i), 11)), 0600); err != nil {
			t.Fatal(err)
		}
		run()
		after, err := os.Stat(path)
		if err != nil || !os.SameFile(info, after) || after.Size() != 0 {
			t.Fatal("log was replaced")
		}
	}
	files, _ := filepath.Glob(path + ".*.gz")
	if len(files) != 5 {
		t.Fatal(files)
	}
	for i, f := range files {
		out, err := exec.Command("gzip", "-dc", f).Output()
		if err != nil || string(out) != strings.Repeat(strconv.Itoa(6-i), 11) {
			t.Error(f, err)
		}
	}
}

func TestSentinelResourceOwnership(t *testing.T) {
	a := apptest.New(t)
	a.Remote = &apptest.Remote{}
	for _, name := range []string{"notify", "stop_application"} {
		a.Jobs.Register(name, app.Kind{})
	}
	d := a.DB
	s := d.Find("servers", 0)
	project := d.Create("projects", map[string]any{"team_id": 0, "name": "project"})
	e := d.One("environments", "project_id=?", project.ID())
	type data = map[string]any
	r := d.Create("applications", data{"name": "web", "environment_id": e.ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": 0, "git_repository": "example", "git_branch": "main", "build_pack": "dockerfile", "max_restart_count": 3})
	preview := d.Create("application_previews", data{"application_id": r.ID(), "pull_request_id": 42, "pull_request_html_url": "https://example.org/pull/42", "max_restart_count": 3})
	other := d.Create("servers", data{"name": "other", "team_id": 0, "ip": "other", "private_key_id": 0})
	d.Update(app.SettingsOf(d, other), data{"is_reachable": true, "is_usable": true})
	d.Create("additional_destinations", data{"application_id": r.ID(), "server_id": other.ID(), "standalone_docker_id": d.One("standalone_dockers", "server_id=?", other.ID()).ID()})
	push := func(serverID int64, labels data, state string, count int64) {
		labels["coolify.managed"] = true
		j := app.Job{Context: t.Context(), Args: data{"containers": []any{data{"state": state, "health_status": "healthy", "restart_count": count, "labels": labels}}}}
		if err := pushServerUpdate(a, j, d.Find("servers", serverID)); err != nil {
			t.Fatal(err)
		}
	}
	labels := data{"coolify.applicationUuid": r.UUID()}
	push(other.ID(), labels, "running", 4)
	push(other.ID(), data{"coolify.applicationUuid": r.UUID(), "coolify.pullRequestId": "42"}, "running", 5)
	if d.Find("applications", r.ID()).Int("restart_count") != 0 || d.Find("application_previews", preview.ID()).Bool("restart_limit_reached") {
		t.Fatal("secondary server changed primary")
	}
	push(0, labels, "running", 3)
	push(0, labels, "restarting", 5)
	push(0, labels, "exited", 5)
	if d.Value("SELECT count(*) FROM jobs WHERE kind='notify'") != int64(1) || d.Value("SELECT count(*) FROM jobs WHERE kind='stop_application'") != int64(2) {
		t.Fatal(d.Rows("SELECT kind FROM jobs"))
	}
	svc := d.Create("services", data{"docker_compose_raw": "services: {}", "name": "demo", "environment_id": e.ID(), "server_id": 0, "destination_type": app.Class("standalone_dockers"), "destination_id": 0})
	part := d.Create("service_applications", data{"service_id": svc.ID(), "name": "web"})
	push(0, data{"coolify.serviceId": svc.ID(), "coolify.service.subId": ""}, "running", 0)
	if d.Find("service_applications", part.ID()).Str("status") == "running:healthy" {
		t.Fatal("missing ID")
	}
	for _, l := range []data{{"coolify.serviceUuid": svc.UUID(), "coolify.service.subUuid": part.UUID()}, {"coolify.serviceId": 999, "coolify.service.subId": 999, "com.docker.compose.project": svc.UUID(), "com.docker.compose.service": "web"}} {
		d.Update(part, data{"status": "exited"})
		push(0, l, "running", 0)
		if d.Find("service_applications", part.ID()).Str("status") != "running:healthy" {
			t.Error(l)
		}
	}
	db := d.Create("standalone_postgresqls", data{"name": "database", "postgres_password": "fixture", "environment_id": e.ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": 0, "status": "running:healthy", "last_online_at": "2025-01-01 00:00:00"})
	d.Update(db, data{"last_online_at": "2025-01-01 00:00:00"})
	push(0, data{"com.docker.compose.service": db.UUID()}, "running", 0)
	if d.Find(db.T.Name, db.ID()).Time("last_online_at").Year() != 2025 {
		t.Error("unnecessary heartbeat")
	}
	for _, complete := range []bool{false, true} {
		if err := applyContainers(t.Context(), a, s, nil, complete); err != nil {
			t.Fatal(err)
		}
		if (d.Find(db.T.Name, db.ID()).Str("status") == "exited") != complete {
			t.Error(complete)
		}
	}
}

func TestSentinelThreshold(t *testing.T) {
	a := apptest.New(t)
	a.Jobs.Register("notify", app.Kind{})
	s := a.DB.Find("servers", 0)
	a.DB.Update(app.SettingsOf(a.DB, s), map[string]any{"server_disk_usage_notification_threshold": 80})
	for _, tc := range []struct{ percent, want int64 }{{70, 0}, {81, 1}, {81, 1}, {90, 1}, {74, 1}, {88, 2}} {
		if err := pushServerUpdate(a, app.Job{Context: t.Context(), Args: map[string]any{"percentage": tc.percent}}, s); err != nil {
			t.Fatal(err)
		}
		if n := a.DB.Value("SELECT COUNT(*) FROM jobs WHERE kind='notify' AND json_extract(args,'$.event')='high_disk_usage'"); n != tc.want {
			t.Fatal(tc, n)
		}
	}
}

func TestProxyErrorPage(t *testing.T) {
	a := apptest.New(t)
	s := a.DB.Find("servers", 0)
	a.DB.Update(s, map[string]any{"user": "deploy"})
	for _, kind := range []string{"TRAEFIK", "CADDY"} {
		for _, enabled := range []bool{true, false} {
			SetProxy(a.DB, s, map[string]any{"type": kind, "redirect_enabled": enabled})
			fake := &apptest.Remote{}
			a.Remote = fake
			if err := SetupRedirect(t.Context(), a, s); err != nil {
				t.Fatal(err)
			}
			calls := strings.Join(fake.Calls(), "\n")
			if !enabled {
				if !strings.Contains(calls, "docker rm -f coolify-proxy-error-pages") || !strings.Contains(calls, "default_redirect_503.") {
					t.Error("old catch-all retained")
				}
				continue
			}
			if !strings.Contains(calls, "sudo") || !strings.Contains(calls, "503.html") || strings.Index(calls, "coolify-proxy-error-pages") > strings.LastIndex(calls, "default_redirect_503.") {
				t.Error(kind, "error page setup order")
			}
			if kind == "CADDY" && !strings.Contains(calls, "copy_response 503") {
				t.Error("lost error response")
			}
			if kind == "TRAEFIK" {
				config, err := doc.ParseMap(redirectConfig(kind, "", "custom", false))
				if err != nil || config.Map("http").Map("routers").Map("catchall-http").Has("tls") || !strings.Contains(calls, "error-pages") {
					t.Error("plain HTTP router")
				}
			}
		}
	}
}

func TestInspectionTimeouts(t *testing.T) {
	a := apptest.New(t)
	h := a.DB.Find("servers", 0)
	h.Set("user", "deployer")
	for _, kind := range []string{"container", "service"} {
		a.DB.Update(app.SettingsOf(a.DB, h), payload{"is_swarm_manager": kind == "service"})
		a.Remote = &apptest.Remote{Reply: func(command string) remote.Result {
			if strings.HasPrefix(command, "sudo timeout -k 5s 10s docker service ls --format") {
				return remote.Result{}
			}
			if !strings.Contains(command, "sudo timeout -k 5s 10s docker "+kind+" ls") || !strings.Contains(command, "sudo timeout -k 5s 15s docker "+kind+" inspect") {
				t.Fatal(command)
			}
			return remote.Result{Stdout: "{\"RestartCount\":5}\n{}"}
		}}
		group, err := inspect(t.Context(), a, h)
		if err != nil || len(group) != 2 || group[0].RestartCount != 5 || group[1].RestartCount != 0 {
			t.Fatal(group, err)
		}
	}
}

func TestSwarmProxyCommands(t *testing.T) {
	for _, user := range []string{"root", "deploy"} {
		a := apptest.New(t)
		h := a.DB.Find("servers", 0)
		f := &apptest.Remote{}
		a.Remote = f
		a.DB.Update(h, payload{"user": user})
		a.DB.Update(app.SettingsOf(a.DB, h), payload{"is_swarm_manager": true})
		SetProxy(a.DB, h, payload{"type": "TRAEFIK", "last_saved_settings": proxyHash("previous"), "redirect_enabled": true, "redirect_url": "https://example.org"})
		if err := StartProxy(t.Context(), a, h, true); err != nil {
			t.Fatal(err)
		}
		if err := SetupRedirect(t.Context(), a, h); err != nil {
			t.Fatal(err)
		}
		calls := strings.Join(f.Calls(), "\n")
		prefix := ""
		if user != "root" {
			prefix = "sudo "
		}
		for _, part := range []string{prefix + "docker stack deploy --detach=true -c ", a.BasePath + "/proxy/docker-compose.yml", prefix + "sh -c ", "backups/docker-compose.", "tail -n +11", "default_redirect_503.yaml"} {
			if !strings.Contains(calls, part) {
				t.Error(user, part)
			}
		}
		if strings.Contains(calls, "bash") || user == "root" && strings.Contains(calls, "sudo ") {
			t.Error(user)
		}
		SetProxy(a.DB, h, payload{"last_saved_settings": "not-a-hash"})
		if err := SaveProxy(t.Context(), a, h, DefaultProxy(a, h)); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.Join(f.Calls(), " "), "backups") {
			t.Fatal("invalid settings used for backup")
		}
	}
}

func TestDashboardTLS(t *testing.T) {
	a := apptest.New(t)
	h := a.DB.Find("servers", 0)
	SetProxy(a.DB, h, map[string]any{"type": "TRAEFIK"})
	a.UpdateSettings(map[string]any{"fqdn": "https://example.org", "is_dashboard_force_https_enabled": true})
	st := app.SettingsOf(a.DB, h)
	for _, resolver := range []string{"letsencrypt", "", "custom"} {
		if resolver == "" {
			a.DB.Update(st, map[string]any{"traefik_certificate_resolver": nil})
		} else {
			a.DB.Update(st, map[string]any{"traefik_certificate_resolver": resolver})
		}
		f := &apptest.Remote{}
		a.Remote = f
		if err := SetupRedirect(t.Context(), a, h); err != nil {
			t.Fatal(err)
		}
		calls := strings.Join(f.Calls(), "\n")
		for _, text := range []string{"jangada.yaml", "http://jangada:8080", "jangada-https", "jangada-terminal-wss", "jangada-reverb-wss", "Host(`example.org`) && PathPrefix(`/app/`)", "tls:"} {
			if !strings.Contains(calls, text) {
				t.Error(text, calls)
				break
			}
		}
		if resolver == "" && strings.Contains(calls, "certResolver") || resolver != "" && strings.Count(calls, "certResolver: "+resolver) != 4 {
			t.Error("resolver", resolver, calls)
		}
	}
}

func TestRefreshStarted(t *testing.T) {
	a := apptest.New(t)
	db := a.DB
	p := db.Create("projects", payload{"name": "test", "team_id": 0})
	e := db.One("environments", "project_id=?", p.ID())
	h := db.Find("servers", 0)
	r := db.Create("standalone_postgresqls", payload{"name": "db", "environment_id": e.ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": 0, "postgres_password": "fixture"})
	for _, tc := range []struct {
		state, health, want string
		tries               int
	}{
		{"running", "healthy", "running:healthy", 1}, {"running", "", "running:unknown", 1}, {"restarting", "", "restarting:unknown", 1}, {"exited", "unhealthy", "exited", 1}, {"running", "starting", "running:starting", 8}, {"running", "healthy", "running:healthy", 2}, {"", "", "running:healthy", 1},
	} {
		count := 0
		a.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
			count++
			health := tc.health
			if count < tc.tries {
				health = "starting"
			}
			if tc.state == "" {
				return remote.Result{}
			}
			return remote.Result{Stdout: `{"Name":"/` + r.UUID() + `","State":{"Status":"` + tc.state + `","Health":{"Status":"` + health + `"}}}`}
		}}
		RefreshStarted(t.Context(), a, h, r, nil)
		if got := db.Find(r.T.Name, r.ID()).Str("status"); got != tc.want || count != tc.tries {
			t.Error(tc, got, count)
		}
	}
	svc := db.Create("services", payload{"name": "stack", "environment_id": e.ID(), "server_id": 0, "docker_compose_raw": "services: {}"})
	var parts []*store.Row
	var lines []string
	for _, kind := range []string{"application", "database"} {
		part := db.Create("service_"+kind+"s", payload{"service_id": svc.ID(), "name": kind, "image": "example"})
		parts = append(parts, part)
		health := ""
		if kind == "database" {
			health = "healthy"
		}
		lines = append(lines, `{"State":{"Status":"running","Health":{"Status":"`+health+`"}},"Config":{"Labels":{"coolify.serviceUuid":"`+svc.UUID()+`","coolify.service.subType":"`+kind+`","coolify.service.subUuid":"`+part.UUID()+`","com.docker.compose.service":"`+kind+`"}}}`)
	}
	f := &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Stdout: strings.Join(lines, "\n")} }}
	a.Remote = f
	h.Set("team_id", 999)
	RefreshStarted(t.Context(), a, h, svc, parts)
	if len(f.Calls()) != 0 {
		t.Fatal("foreign host queried")
	}
	h.Set("team_id", 0)
	RefreshStarted(t.Context(), a, h, svc, parts)
	for i, want := range []string{"running:unknown", "running:healthy"} {
		if got := db.Find(parts[i].T.Name, parts[i].ID()).Str("status"); got != want {
			t.Error(i, got)
		}
	}
}

func TestProxyBackfillLimit(t *testing.T) {
	a := apptest.New(t)
	h := a.DB.Find("servers", 0)
	SetProxy(a.DB, h, payload{"type": "TRAEFIK"})
	a.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		if !strings.Contains(cmd, "head -c 5242881") {
			t.Error("unbounded proxy read")
		}
		return remote.Result{Stdout: strings.Repeat("x", 5242881)}
	}}
	if _, err := GetProxyConfiguration(t.Context(), a, h, false); err == nil || !strings.Contains(err.Error(), "5 MiB") || a.DB.Find("servers", 0).Map("proxy")["last_saved_proxy_configuration"] != nil {
		t.Fatal("oversized proxy persisted", err)
	}
}

func TestDashboardRedirect(t *testing.T) {
	a := apptest.New(t)
	h := a.DB.Find("servers", 0)
	if !a.Settings().Bool("is_dashboard_force_https_enabled") {
		t.Fatal("redirect disabled by default")
	}
	for _, kind := range []string{"TRAEFIK", "CADDY"} {
		SetProxy(a.DB, h, map[string]any{"type": kind})
		h = a.DB.Find("servers", 0)
		for _, tc := range []struct {
			url     string
			force   bool
			address string
		}{
			{"https://example.org", true, "https://example.org {"}, {"https://example.org", false, "http://example.org, https://example.org {"}, {"http://example.org", true, "http://example.org {"},
		} {
			f := &apptest.Remote{}
			a.Remote = f
			a.UpdateSettings(map[string]any{"fqdn": tc.url, "is_dashboard_force_https_enabled": tc.force})
			if err := DashboardRoutes(t.Context(), a, h); err != nil {
				t.Fatal(err)
			}
			out := strings.Join(f.Calls(), "\n")
			if kind == "CADDY" {
				if !strings.Contains(out, tc.address) || strings.Contains(out, "http://example.org,") == tc.force {
					t.Error(out)
				}
			} else if strings.Count(out, "- jangada-gzip") != map[bool]int{true: 2, false: 1}[tc.url == "https://example.org" && !tc.force] || !strings.Contains(out, "compress:") || strings.Contains(out, "redirectScheme") != (tc.force && strings.HasPrefix(tc.url, "https:")) || !strings.Contains(out, "jangada-http") {
				t.Error(out)
			}
		}
	}
}

func TestCleanupBuildCache(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	Register(a)
	q := d.Create("application_deployment_queues", payload{"application_id": 1, "deployment_uuid": "busy", "server_id": 0, "status": "queued"})
	for _, tc := range []struct {
		status          string
		target, builder int
		stale, prune    bool
	}{
		{"queued", 0, 1, false, false}, {"in_progress", 1, 0, false, false}, {"in_progress", 0, 1, false, false}, {"in_progress", 0, 1, true, true}, {"finished", 0, 1, false, true}, {"queued", 1, 2, false, true},
	} {
		d.Update(q, payload{"status": tc.status, "server_id": tc.target, "build_server_id": tc.builder})
		if tc.stale {
			d.Exec("UPDATE application_deployment_queues SET updated_at='2000-01-01 00:00:00'")
		}
		f := &apptest.Remote{}
		a.Remote = f
		a.Jobs.Push("docker_cleanup", payload{"server": 0, "manual": true})
		a.Jobs.Drain()
		calls := strings.Join(f.Calls(), "\n")
		if strings.Contains(calls, "docker builder prune") != tc.prune || strings.Contains(calls, "buildx prune") != tc.prune || !strings.Contains(calls, "docker image prune") {
			t.Error(tc, calls)
		}
	}
}
