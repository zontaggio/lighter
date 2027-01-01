// Package server manages Docker hosts and their proxies.
package server

import (
	"context"
	"crypto/md5"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"regexp"
	"strings"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

func swarm(s *store.Row) bool       { return s.Bool("is_swarm_manager") || s.Bool("is_swarm_worker") }
func ProxyType(s *store.Row) string { return store.String(s.Map("proxy")["type"]) }
func ProxyPath(a *app.App, s *store.Row) string {
	path := a.BasePath + "/proxy/"
	if t := ProxyType(s); t == "CADDY" || t == "NGINX" {
		path += strings.ToLower(t)
	}
	return path
}
func SetProxy(db *store.DB, s *store.Row, values map[string]any) {
	merge := func(r *store.Row) map[string]any {
		p := maps.Clone(r.Map("proxy"))
		if p == nil {
			p = map[string]any{}
		}
		maps.Copy(p, values)
		return map[string]any{"proxy": p}
	}
	// A start takes minutes, and a user can change the proxy meanwhile. Only the given values may change.
	if err := db.Tx(func(tx *store.DB) error {
		current := tx.One("servers", "id=? AND (deleted_at IS NULL OR deleted_at IS NOT NULL)", s.ID())
		if current == nil {
			tx.Update(s, merge(s))
			return nil
		}
		tx.Update(current, merge(current))
		s.Take(current, "proxy")
		return nil
	}); err != nil {
		panic(err)
	}
}

var networkName = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.-]*$")

func networks(db *store.DB, s *store.Row, overlay bool) *doc.Map {
	table, def := "standalone_dockers", "coolify"
	if overlay {
		table, def = "swarm_dockers", "coolify-overlay"
	}
	nets := doc.New()
	for _, d := range db.All(table, "server_id=?", s.ID()) {
		n := d.Str("network")
		if n != "default" && n != "host" && networkName.MatchString(n) {
			nets.Set(n, doc.New("external", true))
		}
	}
	if nets.Len() == 0 {
		nets.Set(def, doc.New("external", true))
	}
	return nets
}

func DefaultProxy(a *app.App, s *store.Row) string {
	settings := app.SettingsOf(a.DB, s)
	overlay, logs := swarm(settings), settings.Bool("is_traffic_analytics_enabled")
	nets := networks(a.DB, s, overlay)
	path := ProxyPath(a, s)
	const socket = "/var/run/docker.sock:/var/run/docker.sock:ro"
	ports := []string{"80:80", "443:443", "443:443/udp"}
	labels := []string{"coolify.managed=true", "coolify.proxy=true"}
	services, config := doc.New(), doc.New()
	base := func(image string) *doc.Map {
		return doc.New("container_name", "coolify-proxy", "image", image, "restart", "unless-stopped", "extra_hosts", []string{"host.docker.internal:host-gateway"})
	}
	switch ProxyType(s) {
	case "CADDY":
		volumes := []string{socket, path + "/dynamic:/dynamic", path + "/config:/config", path + "/data:/data"}
		if logs {
			volumes = append(volumes, path+":/traffic")
		}
		services.Set("caddy", base("lucaslorentz/caddy-docker-proxy:2.13-alpine").Set("environment", []string{"CADDY_DOCKER_POLLING_INTERVAL=5s", "CADDY_DOCKER_CADDYFILE_PATH=/dynamic/Caddyfile"}).Set("networks", nets.Keys()).Set("ports", ports).Set("labels", labels).Set("volumes", volumes))
	case "TRAEFIK":
		config.Set("name", "coolify-proxy")
		traefik := base("traefik:v3.8").Set("networks", nets.Keys()).Set("ports", append(ports, "8080:8080"))
		traefik.Set("healthcheck", doc.New("test", "wget -qO- http://localhost:80/ping || exit 1", "interval", "4s", "timeout", "2s", "retries", 5)).Set("volumes", []string{socket, path + ":/traefik"})
		services.Set("traefik", traefik)
		flags := append(traefikFlags, "--api.insecure=false")
		labels = append([]string{"traefik.enable=false"}, labels...)
		if overlay {
			flags = append(flags, "--providers.swarm.endpoint=unix:///var/run/docker.sock", "--providers.swarm.exposedbydefault=false")
		} else {
			flags = append(flags, "--providers.docker=true", "--providers.docker.exposedbydefault=false")
		}
		if logs {
			flags = append(flags, logFlags...)
		}
		for _, flag := range customProxyCommands(s) {
			if !logs || !strings.HasPrefix(strings.ToLower(strings.TrimLeft(flag, "-")), "accesslog") {
				flags = append(flags, flag)
			}
		}
		traefik.Set("command", flags)
		if overlay {
			traefik.Delete("container_name")
			traefik.Delete("restart")
			traefik.Set("deploy", doc.New("labels", labels, "placement", doc.New("constraints", []string{"node.role==manager"})))
		} else {
			traefik.Set("labels", labels)
			if logs {
				services.Set("traefik-logrotate", logRotation(path))
			}
		}
	default:
		return ""
	}
	return doc.Dump(config.Set("networks", nets).Set("services", services), 12, 2)
}

func proxyHash(config string) string {
	return fmt.Sprintf("%x", md5.Sum([]byte(base64.StdEncoding.EncodeToString([]byte(config)))))
}

var oldHash = regexp.MustCompile("^[a-f0-9]{8}")

func SaveProxy(ctx context.Context, a *app.App, s *store.Row, config string) error {
	if _, err := ProxyPorts(config); err != nil {
		return app.Invalid("configuration", err.Error())
	}
	if !swarm(app.SettingsOf(a.DB, s)) {
		m, _ := doc.ParseMap(config)
		for _, n := range []string{"traefik", "caddy"} {
			if svc := m.Map("services").Map(n); svc != nil && svc.Str("container_name") != "coolify-proxy" {
				return app.Invalid("configuration", "The "+n+" container_name must be coolify-proxy. Lighter uses this name to manage the proxy.")
			}
		}
	}
	path := strings.TrimRight(ProxyPath(a, s), "/")
	old := store.String(s.Map("proxy")["last_saved_settings"])
	hash := proxyHash(config)
	SetProxy(a.DB, s, map[string]any{"last_saved_settings": hash, "last_saved_proxy_configuration": config})
	commands := []string{"mkdir -p " + remote.Quote(path)}
	if oldHash.MatchString(old) && old != hash {
		file := "docker-compose." + store.Now().UTC().Format("2006-01-02_15-04-05") + "." + old[:8] + ".yml"
		commands = append(commands, "sh -c "+remote.Quote("cd "+remote.Quote(path)+" && mkdir -p backups && { test -n \"$(find backups -name 'docker-compose.*."+old[:8]+".yml')\" || cp docker-compose.yml backups/"+file+" || true; find backups -name 'docker-compose.*.yml' | sort -r | tail -n +11 | xargs -r rm -f; }"))
	}
	if _, err := remote.Run(ctx, a.Remote, s, commands...); err != nil {
		return err
	}
	return remote.Write(ctx, a.Remote, s, path+"/docker-compose.yml", config)
}
func GetProxyConfiguration(ctx context.Context, a *app.App, s *store.Row, force bool) (string, error) {
	if ProxyType(s) == "NONE" {
		return "OK", nil
	}
	if !force {
		config := store.String(s.Map("proxy")["last_saved_proxy_configuration"])
		if strings.TrimSpace(config) != "" {
			if m, e := doc.ParseMap(config); e != nil || m.Map("services").Has(strings.ToLower(ProxyType(s))) {
				return config, nil
			}
		}
		file := remote.Quote(strings.TrimSuffix(ProxyPath(a, s), "/") + "/docker-compose.yml")
		config = remote.Try(ctx, a.Remote, s, "if [ \"$(wc -c < "+file+")\" -gt 5242880 ]; then echo __COOLIFY_PROXY_CONFIG_TOO_LARGE__; else head -c 5242881 "+file+"; fi")
		if len(config) > 5<<20 || config == "__COOLIFY_PROXY_CONFIG_TOO_LARGE__" {
			return "", errors.New("Proxy configuration exceeds the 5 MiB size limit.")
		}
		if config != "" {
			if _, err := ProxyPorts(config); err != nil {
				return "", err
			}
			SetProxy(a.DB, s, map[string]any{"last_saved_proxy_configuration": config})
			return config, nil
		}
	}
	slog.Warn("Proxy configuration regenerated to defaults", "server_id", s.ID(), "forced", force)
	config := DefaultProxy(a, s)
	if config == "" {
		return "", errors.New("Could not get or generate proxy configuration")
	}
	return strings.TrimSpace(config), SaveProxy(ctx, a, s, config)
}

func logRotation(path string) *doc.Map {
	return doc.New("container_name", "coolify-proxy-logrotate", "image", "alpine:3.24", "restart", "unless-stopped", "network_mode", "none", "volumes", []string{path + ":/traefik"}, "labels", []string{"coolify.managed=true"}, "entrypoint", []string{"/bin/sh", "-c", strings.ReplaceAll(rotate, "$", "$$")})
}

var caddyImage = regexp.MustCompile(`(?:^|/)caddy-docker-proxy:([0-9]+)\.([0-9]+)(?:[.-]|$)`)

func OutdatedCaddy(raw string) bool {
	cfg, err := doc.ParseMap(raw)
	if err != nil {
		return false
	}
	match := caddyImage.FindStringSubmatch(cfg.Map("services").Map("caddy").Str("image"))
	return match != nil && (store.ToInt(match[1]) < 2 || store.ToInt(match[1]) == 2 && store.ToInt(match[2]) < 9)
}

func customProxyCommands(s *store.Row) []string {
	if ProxyType(s) != "TRAEFIK" {
		return nil
	}
	cfg, err := doc.ParseMap(store.String(s.Map("proxy")["last_saved_proxy_configuration"]))
	if err != nil {
		return nil
	}
	defaults := strings.Fields(`--ping= --api. --entrypoints.http.address= --entrypoints.https.address=
 --entrypoints.http.http.encodequerysemicolons= --entryPoints.http.http2.maxConcurrentStreams=
 --entrypoints.https.http.encodequerysemicolons= --entryPoints.https.http2.maxConcurrentStreams=
 --entrypoints.https.http3 --providers.file. --certificatesresolvers. --providers.docker --providers.swarm --log.level=`)
	var custom []string
commands:
	for _, v := range cfg.Map("services").Map("traefik").List("command") {
		flag, ok := v.(string)
		if !ok || flag == "" {
			continue
		}
		for _, p := range defaults {
			if strings.HasPrefix(flag, p) {
				continue commands
			}
		}
		custom = append(custom, flag)
	}
	return custom
}
