package server

import (
	"context"
	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/doc"
	"jangada/internal/remote"
	"strings"
	"testing"
)

func TestProxy(t *testing.T) {
	a := apptest.New(t)
	s := a.DB.Find("servers", 0)
	fake := &apptest.Remote{}
	a.Remote = fake
	ctx := context.Background()
	for _, kind := range []string{"TRAEFIK", "CADDY"} {
		SetProxy(a.DB, s, map[string]any{"type": kind})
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
		if ok, _ := CheckProxy(ctx, a, s, false); ok {
			t.Fatal("force stop ignored")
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
	for input, want := range map[string]string{"": "exited", "dead": "degraded:unhealthy", "created": "starting:unknown", "paused": "paused:unknown", "running:healthy running:unknown": "running:unknown", "running:healthy running:starting": "running:starting", "running:starting running:unhealthy": "running:unhealthy", "running:healthy exited": "degraded:unhealthy", "running:unknown created": "starting:unknown", "restarting:unknown": "restarting:unknown", "degraded:unhealthy restarting": "degraded:unhealthy"} {
		if got := aggregate(strings.Fields(input), true); got != want {
			t.Error(input, got, want)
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
	}{{5, 2, 4, false, 5, false}, {5, 0, 4, true, 0, false}, {1, 2, 2, false, 2, true}, {4, 4, 0, false, 4, false}} {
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
}

func TestCleanup(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	f := &apptest.Remote{}
	a.Remote = f
	a.Jobs.Push("docker_cleanup", map[string]any{"server": 0, "manual": true, "delete_unused_networks": true})
	a.Jobs.Drain()
	commands := strings.Join(f.Calls(), "\n")
	if strings.Contains(commands, "docker volume prune") || !strings.Contains(commands, "docker network prune") || !a.DB.Exists("docker_cleanup_executions", "status='success' AND finished_at IS NOT NULL") {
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

func TestMaintenancePages(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	p := d.Create("projects", map[string]any{"team_id": 0, "name": "sea"})
	r := d.Create("applications", map[string]any{"name": "web", "git_repository": "org/demo", "git_branch": "main", "build_pack": "railpack", "destination_id": d.One("standalone_dockers", "server_id=0").ID(), "destination_type": app.Class("standalone_dockers"), "environment_id": d.One("environments", "project_id=?", p.ID()).ID(), "is_maintenance_enabled": true, "fqdn": "https://example.org/test,http://unsafe.example.org/a?b=2"})
	h := d.Find("servers", 0)
	rows := maintenanceResources(d, h)
	for _, caddy := range []bool{true, false} {
		config := maintenanceConfig(d, rows, caddy)
		for _, want := range []string{"example.org", "/test", "maintenance-" + r.UUID() + ".html", "Retry-After", "503"} {
			if !strings.Contains(config, want) || strings.Contains(config, "unsafe.example.org") {
				t.Fatal(config)
			}
		}
		if !caddy {
			if _, err := doc.ParseMap(config); err != nil {
				t.Fatal(err)
			}
		}
	}
	d.Update(r, map[string]any{"is_maintenance_enabled": false})
	if len(maintenanceResources(d, h)) != 0 {
		t.Fatal("disabled resource still routed")
	}
}
