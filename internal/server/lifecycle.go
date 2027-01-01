package server

import (
	"context"
	"fmt"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
	"strings"
	"time"
)

func proxyDisabled(s, settings *store.Row) bool {
	return ProxyType(s) == "" || ProxyType(s) == "NONE" || store.ToBool(s.Map("proxy")["force_stop"]) || app.BuildOnly(settings)
}

func CheckProxy(ctx context.Context, a *app.App, s *store.Row, manual bool) (bool, error) {
	settings := app.SettingsOf(a.DB, s)
	if !app.Functional(a.DB, s) || app.BuildOnly(settings) || !manual && proxyDisabled(s, settings) {
		return false, nil
	}
	if ProxyType(s) == "NONE" || ProxyType(s) == "" {
		return false, fmt.Errorf("Proxy should not run. You selected the Custom Proxy.")
	}
	if swarm(settings) {
		replicas := remote.Try(ctx, a.Remote, s, "docker service ls --filter name=coolify-proxy_traefik --format '{{.Replicas}}'")
		n, total, _ := strings.Cut(replicas, "/")
		return n == "" || n != total, nil
	}
	if remote.Try(ctx, a.Remote, s, "docker inspect --format '{{.State.Status}}' coolify-proxy") == "running" {
		SetProxy(a.DB, s, map[string]any{"status": "running"})
		return false, nil
	}
	if settings.Bool("is_cloudflare_tunnel") {
		return false, nil
	}
	config, e := GetProxyConfiguration(ctx, a, s, false)
	if e != nil {
		return false, e
	}
	ports, configured, e := proxyPorts(config)
	if e != nil {
		return false, e
	}
	if p := portConflict(ctx, a.Remote, s, ports); p != 0 {
		if manual {
			return false, fmt.Errorf("Port %d is in use.", p)
		}
		return false, nil
	}
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	return configured, nil
}

// changeProxy marks the time in which the proxy is missing on purpose. The mark ends by itself after a crash.
func changeProxy(a *app.App, s *store.Row) (done func()) {
	key := "proxy-transition:" + s.UUID()
	if _, nested := a.ServerProgress.LoadOrStore(key, store.Now().Add(5*time.Minute)); nested {
		return func() {}
	}
	return func() { a.ServerProgress.Delete(key) }
}

func proxyChanging(a *app.App, s *store.Row) bool {
	until, _ := a.ServerProgress.Load("proxy-transition:" + s.UUID())
	end, _ := until.(time.Time)
	return store.Now().Before(end)
}

// startMissingProxy brings back a proxy that nobody stopped here.
func startMissingProxy(ctx context.Context, a *app.App, s *store.Row) error {
	if proxyChanging(a, s) {
		return nil
	}
	ok, err := CheckProxy(ctx, a, s, false)
	if !ok || err != nil {
		return err
	}
	if err := StartProxy(ctx, a, s, false); err != nil {
		return err
	}
	if a.Jobs.Has("notify") {
		a.Jobs.Push("notify", payload{"team": s.Int("team_id"), "event": "container_restarted", "server_id": s.ID(), "container_name": "coolify-proxy"})
	}
	return nil
}

func StartProxy(ctx context.Context, a *app.App, s *store.Row, force bool) error {
	defer changeProxy(a, s)()
	settings := app.SettingsOf(a.DB, s)
	if !force && proxyDisabled(s, settings) {
		return nil
	}
	config, e := GetProxyConfiguration(ctx, a, s, false)
	if e != nil {
		return e
	}
	if ProxyType(s) == "TRAEFIK" {
		config = LegacyDashboard(config)
	}
	if e = SaveProxy(ctx, a, s, config); e != nil {
		return e
	}
	SetProxy(a.DB, s, map[string]any{"status": "starting", "last_applied_settings": proxyHash(config), "certificates_restart_required": false})
	path := strings.TrimSuffix(ProxyPath(a, s), "/")
	file := remote.Quote(path + "/docker-compose.yml")
	commands := []string{"mkdir -p " + remote.Quote(path+"/dynamic")}
	overlay := settings.Bool("is_swarm_manager")
	nets := proxyNetworks(a.DB, s, overlay)
	if overlay {
		for _, n := range nets.Keys() {
			safe := remote.Quote(n)
			commands = append(commands, "docker network inspect "+safe+" >/dev/null 2>&1 || docker network create --driver overlay --attachable "+safe+" >/dev/null")
		}
		commands = append(commands, "docker stack deploy --detach=true -c "+file+" coolify-proxy")
		for _, n := range nets.Keys() {
			if store.ToBool(nets.Get(n)) {
				commands = append(commands, "docker network connect "+remote.Quote(n)+" coolify-proxy || true")
			}
		}
	} else {
		commands = append(commands, "grep -qsF 'import /dynamic/*.caddy' "+remote.Quote(path+"/dynamic/Caddyfile")+" || echo 'import /dynamic/*.caddy' | tee "+remote.Quote(path+"/dynamic/Caddyfile")+" > /dev/null", remote.DockerConfig(s)+"docker compose -f "+file+" pull", "docker stop -t 30 coolify-proxy 2>/dev/null || true", "docker rm -f coolify-proxy 2>/dev/null || true")
		if ProxyType(s) != "TRAEFIK" {
			commands = append(commands, "docker rm -f coolify-proxy-logrotate 2>/dev/null || true")
		}
		for _, n := range nets.Keys() {
			commands = append(commands, bridgeCommand(n))
		}
		commands = append(commands, "docker compose -f "+file+" up -d --wait --remove-orphans", "sh -c "+remote.Quote(connect))
	}
	_, e = remote.Run(ctx, a.Remote, s, commands...)
	status := "running"
	if e != nil {
		status = "exited"
	}
	SetProxy(a.DB, s, map[string]any{"status": status})
	if e == nil {
		if ProxyType(s) == "TRAEFIK" && a.Jobs.Has("check_traefik_version_for_server") {
			queueCheck(a, s, "check_traefik_version_for_server")
		}
		return SetupRedirect(ctx, a, s)
	}
	return e
}

// Fetch the replacement before interrupting a working proxy.
func restartProxy(ctx context.Context, a *app.App, s *store.Row) error {
	defer changeProxy(a, s)()
	settings := app.SettingsOf(a.DB, s)
	if ProxyType(s) == "NONE" || ProxyType(s) == "" || app.BuildOnly(settings) {
		return nil
	}
	config, err := GetProxyConfiguration(ctx, a, s, false)
	if err != nil {
		return err
	}
	if err := SaveProxy(ctx, a, s, config); err != nil {
		return err
	}
	file := remote.Quote(strings.TrimRight(ProxyPath(a, s), "/") + "/docker-compose.yml")
	if _, err := remote.Run(ctx, a.Remote, s, remote.DockerConfig(s)+"docker compose -f "+file+" pull"); err != nil {
		return err
	}
	if err := StopProxy(ctx, a, s, false, 30); err != nil {
		return err
	}
	return StartProxy(ctx, a, s, false)
}

func StopProxy(ctx context.Context, a *app.App, s *store.Row, force bool, timeout int64) error {
	defer changeProxy(a, s)()
	SetProxy(a.DB, s, map[string]any{"status": "stopping"})
	name := "coolify-proxy"
	if swarm(app.SettingsOf(a.DB, s)) {
		name += "_traefik"
	}
	commands := []string{fmt.Sprintf("docker stop -t %d %s 2>/dev/null || true", timeout, name), "docker rm -f " + name + " 2>/dev/null || true", "docker rm -f coolify-proxy-logrotate 2>/dev/null || true"}
	if name == "coolify-proxy" {
		commands = append(commands, "docker rm -f coolify-proxy-error-pages 2>/dev/null || true")
	}
	_, e := remote.Run(ctx, a.Remote, s, commands...)
	SetProxy(a.DB, s, map[string]any{"status": "exited", "force_stop": force})
	return e
}

// Service and application networks may need to exist before their containers start.
// Only connect running resources to the swarm proxy.
func proxyNetworks(db *store.DB, s *store.Row, overlay bool) *doc.Map {
	nets := doc.New()
	add := func(name string, running bool) {
		if networkName.MatchString(name) && name != "default" && name != "none" && name != "bridge" && name != "host" {
			nets.Set(name, running || store.ToBool(nets.Get(name)))
		}
	}
	for _, n := range networks(db, s, overlay).Keys() {
		add(n, true)
	}
	for _, r := range db.All("services", "server_id=?", s.ID()) {
		running := !overlay || db.Exists("service_applications", "service_id=? AND status LIKE 'running%'", r.ID()) || db.Exists("service_databases", "service_id=? AND status LIKE 'running%'", r.ID())
		cfg, err := doc.ParseMap(r.Str("docker_compose_raw"))
		if err != nil {
			add(r.UUID(), running)
			continue
		}
		external := cfg.Map("networks")
		needsNetwork := external.Len() > 0
		services := cfg.Map("services")
		for _, key := range services.Keys() {
			mode := services.Map(key).Str("network_mode")
			if mode != "host" && !strings.HasPrefix(mode, "service:") && !strings.HasPrefix(mode, "container:") {
				needsNetwork = true
				break
			}
		}
		if needsNetwork {
			add(r.UUID(), running)
		}
		for _, key := range external.Keys() {
			net := external.Map(key)
			if store.ToBool(net.Get("external")) {
				if net.Has("name") {
					key = net.Str("name")
				}
				add(key, running)
			}
		}
	}
	for _, r := range Resources(db, s, "applications") {
		if r.Str("build_pack") != "dockercompose" {
			continue
		}
		add(r.UUID(), strings.HasPrefix(r.Str("status"), "running"))
		for _, p := range db.All("application_previews", "application_id=? AND status LIKE 'running%'", r.ID()) {
			add(r.UUID()+"-"+p.Str("pull_request_id"), true)
		}
	}
	return nets
}

func bridgeCommand(n string) string {
	return "sh -c " + remote.Quote("net="+remote.Quote(n)+"\n"+ensureBridge)
}

func ConnectNetwork(ctx context.Context, a *app.App, s *store.Row, n string) {
	safe := remote.Quote(n)
	remote.Try(ctx, a.Remote, s, bridgeCommand(n), "docker network connect --gw-priority -1 "+safe+" coolify-proxy >/dev/null 2>&1 || docker network connect "+safe+" coolify-proxy >/dev/null 2>&1 || true")
}
