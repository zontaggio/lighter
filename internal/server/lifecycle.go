package server

import (
	"context"
	"fmt"
	"jangada/internal/app"
	"jangada/internal/remote"
	"jangada/internal/store"
	"regexp"
	"strings"
	"time"
)

func buildOnly(settings *store.Row) bool {
	return settings.Str("server_role") == "build" || settings.Blank("server_role") && settings.Bool("is_build_server")
}
func proxyDisabled(s, settings *store.Row) bool {
	return ProxyType(s) == "" || ProxyType(s) == "NONE" || store.ToBool(s.Map("proxy")["force_stop"]) || buildOnly(settings)
}

func CheckProxy(ctx context.Context, a *app.App, s *store.Row, manual bool) (bool, error) {
	settings := app.SettingsOf(a.DB, s)
	if !app.Functional(a.DB, s) || buildOnly(settings) || !manual && proxyDisabled(s, settings) {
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
	ports, e := ProxyPorts(config)
	if e != nil {
		return false, e
	}
	for p, host := range ports {
		filter := ""
		if host != "" {
			filter = " | grep -E " + remote.Quote(`(^|[[:space:]])(0\.0\.0\.0|\*|\[::\]|::|\[?`+regexp.QuoteMeta(host)+`\]?):`)
		}
		script := fmt.Sprintf(`if docker inspect coolify-proxy --format '{{json .NetworkSettings.Ports}}' 2>/dev/null | grep -q '"%d/tcp"'; then exit 0; fi
if command -v ss >/dev/null; then ss -Htln 2>/dev/null | grep ':%d '%s
elif command -v netstat >/dev/null; then netstat -tln | grep LISTEN | grep ':%d '%s
else cat /proc/net/tcp /proc/net/tcp6 | grep -E '^ *[0-9]+: [0-9A-F]+:%04X [0-9A-F]+:[0-9A-F]+ 0A '; fi && echo 'port_conflict|'`, p, p, filter, p, filter, p)
		check, cancel := context.WithTimeout(ctx, 15*time.Second)
		out := remote.Try(check, a.Remote, s, "sh -c "+remote.Quote(script))
		cancel()
		if strings.Contains(out, "port_conflict|") {
			if manual {
				return false, fmt.Errorf("Port %d is in use.", p)
			}
			return false, nil
		}
	}
	return len(ports) > 0 || strings.Contains(config, "/udp"), nil
}
func StartProxy(ctx context.Context, a *app.App, s *store.Row, force bool) error {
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
	if settings.Bool("is_swarm_manager") {
		commands = append(commands, "docker stack deploy --detach=true -c "+file+" coolify-proxy")
	} else {
		commands = append(commands, "echo 'import /dynamic/*.caddy' | tee "+remote.Quote(path+"/dynamic/Caddyfile")+" > /dev/null", "docker compose -f "+file+" pull", "docker stop -t 30 coolify-proxy 2>/dev/null || true", "docker rm -f coolify-proxy 2>/dev/null || true")
		if ProxyType(s) != "TRAEFIK" {
			commands = append(commands, "docker rm -f coolify-proxy-logrotate 2>/dev/null || true")
		}
		nets := networks(a.DB, s, false)
		for _, service := range a.DB.All("services", "server_id=?", s.ID()) {
			nets.Set(service.UUID(), true)
		}
		for _, r := range Resources(a.DB, s, "applications") {
			if r.Str("build_pack") == "dockercompose" {
				nets.Set(r.UUID(), true)
				for _, p := range a.DB.All("application_previews", "application_id=? AND status LIKE 'running%'", r.ID()) {
					nets.Set(r.UUID()+"-"+p.Str("pull_request_id"), true)
				}
			}
		}
		for _, n := range nets.Keys() {
			commands = append(commands, "sh -c "+remote.Quote("net="+remote.Quote(n)+"\n"+ensureBridge))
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
func StopProxy(ctx context.Context, a *app.App, s *store.Row, force bool, timeout int64) error {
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

func ConnectNetwork(ctx context.Context, a *app.App, s *store.Row, n string) {
	safe := remote.Quote(n)
	remote.Try(ctx, a.Remote, s, "sh -c "+remote.Quote("net="+safe+"\n"+ensureBridge), "docker network connect --gw-priority -1 "+safe+" coolify-proxy >/dev/null 2>&1 || docker network connect "+safe+" coolify-proxy >/dev/null 2>&1 || true")
}
