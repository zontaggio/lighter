package deploy

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/server"
	"github.com/zontaggio/lighter/internal/store"
)

var maintenanceLocks [32]sync.Mutex
var routeHost = regexp.MustCompile(`(?i)^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)
var routePath = regexp.MustCompile(`^/[a-zA-Z0-9/._~%-]*$`)
var caddyKey = regexp.MustCompile(`^caddy(_\d+)?$`)
var caddyAddress = regexp.MustCompile(`^[A-Za-z0-9.*:/_\[\], -]+$`)
var caddyPath = regexp.MustCompile(`^/[A-Za-z0-9/._~%*-]*$`)
var routerKey = regexp.MustCompile(`(?i)^traefik\.http\.routers\.([^.]+)\.(.+)$`)

type maintenance struct {
	routers, middlewares *doc.Map
	sites                map[string][]string
}

func newMaintenance() *maintenance { return &maintenance{doc.New(), doc.New(), map[string][]string{}} }

func (m *maintenance) router(id, name, rule, entry string, tls *doc.Map, priority int) {
	if rule == "" {
		return
	}
	key := "coolify-maintenance-" + id
	route := doc.New()
	if entry != "" {
		route.Set("entryPoints", strings.Split(entry, ","))
	}
	route.Set("rule", rule).Set("service", "coolify-maintenance-noop").Set("middlewares", []string{"coolify-maintenance-headers", key}).Set("priority", priority+1)
	if tls != nil {
		route.Set("tls", tls)
	}
	m.routers.Set(key+"-"+name, route)
	m.middlewares.Set(key, doc.New("errors", doc.New("status", []string{"503"}, "service", "coolify-maintenance-pages", "query", "/maintenance-"+id+".html")))
}

func (m *maintenance) site(id, address, path string, i int) {
	if !caddyAddress.MatchString(address) || !caddyPath.MatchString(path) {
		return
	}
	block := fmt.Sprintf(`	@coolify-maintenance-%[1]s-%[2]d path %[3]s
	handle @coolify-maintenance-%[1]s-%[2]d {
		reverse_proxy coolify-proxy-error-pages:80 {
			rewrite /maintenance-%[1]s.html
			header_down Retry-After 300
			handle_response {
				copy_response 503
			}
		}
	}`, id, i, path)
	m.sites[address] = append(m.sites[address], block)
}

func parseLabels(labels string) (map[string]string, map[string]map[string]string) {
	tags := map[string]string{}
	routers := map[string]map[string]string{}
	for line := range strings.SplitSeq(labels, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		tags[k] = v
		if match := routerKey.FindStringSubmatch(k); match != nil {
			name := match[1]
			if routers[name] == nil {
				routers[name] = map[string]string{}
			}
			routers[name][strings.ToLower(match[2])] = v
		}
	}
	return tags, routers
}

func (m *maintenance) custom(id, labels string) {
	tags, routers := parseLabels(labels)
	i := 0
	for _, key := range slices.Sorted(maps.Keys(tags)) {
		if caddyKey.MatchString(key) {
			path := tags[key+".handle_path"]
			if path == "" {
				path = tags[key+".handle"]
			}
			if path == "" {
				path = "/*"
			}
			m.site(id, tags[key], path, i)
			i++
		}
	}
	if strings.EqualFold(tags["traefik.enable"], "false") {
		return
	}
	for _, name := range slices.Sorted(maps.Keys(routers)) {
		attrs := routers[name]
		priority, err := strconv.Atoi(attrs["priority"])
		if err != nil {
			priority = len(attrs["rule"])
		}
		var tls *doc.Map
		for k := range attrs {
			if strings.HasPrefix(k, "tls.") || attrs["tls"] == "true" {
				tls = doc.New()
			}
		}
		if v := attrs["tls.certresolver"]; v != "" {
			tls.Set("certResolver", v)
		}
		m.router(id, name, attrs["rule"], attrs["entrypoints"], tls, priority)
	}
}

func (m *maintenance) add(db *store.DB, r *store.Row) {
	id := r.UUID()
	seen := map[string]bool{}
	domains := func(list string, force bool) {
		for raw := range strings.SplitSeq(list, ",") {
			u, err := url.Parse(strings.TrimSpace(raw))
			if err != nil || u.Scheme != "http" && u.Scheme != "https" || !routeHost.MatchString(u.Hostname()) {
				continue
			}
			p := u.EscapedPath()
			if p == "" {
				p = "/"
			}
			addr := u.Scheme + "://" + u.Hostname()
			if !routePath.MatchString(p) || seen[addr+p] {
				continue
			}
			i := len(seen)
			seen[addr+p] = true
			rule := "Host(\x60" + u.Hostname() + "\x60) && PathPrefix(\x60" + p + "\x60)"
			m.router(id, fmt.Sprintf("%d-http", i), rule, "http", nil, len(rule))
			if u.Scheme == "https" {
				m.router(id, fmt.Sprintf("%d-https", i), rule, "https", doc.New("certResolver", "letsencrypt"), len(rule))
				if !force {
					addr = "http://" + u.Hostname() + ", " + addr
				}
			}
			m.site(id, addr, p+"*", i)
		}
	}
	if r.T.Name == "services" {
		for _, v := range db.All("service_applications", "service_id=?", r.ID()) {
			domains(v.Str("fqdn"), v.Bool("is_force_https_enabled"))
		}
		return
	}
	s := db.One("application_settings", "application_id=?", r.ID())
	force := s.Bool("is_force_https_enabled")
	if r.Str("build_pack") == "dockercompose" {
		services, _ := doc.ParseMap(r.Str("docker_compose_domains"))
		for _, name := range services.Keys() {
			domains(services.Map(name).Str("domain"), force)
		}
	} else if !s.Bool("is_container_label_readonly_enabled") && !r.Blank("custom_labels") {
		raw := r.Str("custom_labels")
		if b, ok := app.DecodeLabels(raw); ok {
			raw = b
		}
		m.custom(id, raw)
	} else {
		domains(r.Str("fqdn"), force)
	}
}

func (m *maintenance) traefik() string {
	if m.routers.Len() == 0 {
		return ""
	}
	m.middlewares.Set("coolify-maintenance-headers", doc.New("headers", doc.New("customResponseHeaders", doc.New("Retry-After", "300"))))
	services := doc.New("coolify-maintenance-noop", doc.New("loadBalancer", doc.New("servers", []any{})), "coolify-maintenance-pages", doc.New("loadBalancer", doc.New("servers", []any{doc.New("url", "http://coolify-proxy-error-pages:80")})))
	return "# This file is generated by Lighter, do not edit it manually.\n\n" + doc.Dump(doc.New("http", doc.New("routers", m.routers, "middlewares", m.middlewares, "services", services)), 12, 2)
}
func (m *maintenance) caddy() string {
	out := "import /dynamic/*.caddy"
	for _, addr := range slices.Sorted(maps.Keys(m.sites)) {
		out += "\n\n" + addr + " {\n" + strings.Join(m.sites[addr], "\n") + "\n}"
	}
	return out + "\n"
}

// SyncMaintenance rebuilds the server-wide rules so disabling one resource
// leaves other applications and services in maintenance.
func SyncMaintenance(ctx context.Context, a *app.App, s *store.Row) error {
	lock := &maintenanceLocks[uint64(s.ID())%32]
	lock.Lock()
	defer lock.Unlock()
	db := a.DB
	proxy := store.String(s.Map("proxy")["type"])
	if !app.Functional(db, s) || app.SettingsOf(db, s).Bool("is_swarm_worker") || app.SettingsOf(db, s).Bool("is_swarm_manager") || proxy != "TRAEFIK" && proxy != "CADDY" {
		return nil
	}
	m := newMaintenance()
	pages := a.BasePath + "/proxy/error-pages"
	dynamic := strings.TrimSuffix(server.ProxyPath(a, s), "/") + "/dynamic"
	if _, err := remote.Run(ctx, a.Remote, s, "mkdir -p "+remote.Quote(pages)+" "+remote.Quote(dynamic)); err != nil {
		return err
	}
	resources := db.All("applications", "is_maintenance_enabled=1 AND ((destination_type=? AND destination_id IN (SELECT id FROM standalone_dockers WHERE server_id=?)) OR id IN (SELECT application_id FROM additional_destinations WHERE server_id=?))", app.Class("standalone_dockers"), s.ID(), s.ID())
	resources = append(resources, db.All("services", "is_maintenance_enabled=1 AND server_id=?", s.ID())...)
	clean := "find " + remote.Quote(pages) + " -maxdepth 1 -name 'maintenance-*.html'"
	for _, r := range resources {
		if team, ok := a.TeamOf(db, r); !ok || team != s.Int("team_id") || !safeName.MatchString(r.UUID()) {
			continue
		}
		m.add(db, r)
		file := "maintenance-" + r.UUID() + ".html"
		clean += " ! -name " + remote.Quote(file)
		html := r.Str("maintenance_page")
		if strings.TrimSpace(html) == "" {
			html = "<title>Under maintenance</title><p>503</p><h1>We are doing some maintenance</h1><p>This site is temporarily unavailable for maintenance. Please check back soon.</p>"
		}
		if err := remote.Write(ctx, a.Remote, s, pages+"/"+file, html); err != nil {
			return err
		}
	}
	file, data := dynamic+"/coolify-maintenance.yaml", m.traefik()
	if proxy == "CADDY" {
		file, data = dynamic+"/Caddyfile", m.caddy()
	}
	command := "rm -f " + remote.Quote(file)
	if data != "" {
		if err := remote.Write(ctx, a.Remote, s, file+".tmp", data); err != nil {
			return err
		}
		command = "mv -f " + remote.Quote(file+".tmp") + " " + remote.Quote(file)
	}
	if _, err := remote.Run(ctx, a.Remote, s, command+" && "+clean+" -delete"); err != nil {
		return err
	}
	return server.SetupRedirect(ctx, a, s)
}

// SetMaintenance updates a resource after its caller has authorized update
// access. A nil page preserves the current page and an empty page resets it.
func SetMaintenance(ctx context.Context, a *app.App, r *store.Row, enabled bool, page *string) error {
	if r.T.Name != "applications" && r.T.Name != "services" {
		return fmt.Errorf("unsupported maintenance resource")
	}
	values := map[string]any{"is_maintenance_enabled": enabled}
	if page != nil {
		if len(*page) > 1<<20 {
			return fmt.Errorf("The maintenance page must not be larger than 1024 KB.")
		}
		values["maintenance_page"] = *page
		if strings.TrimSpace(*page) == "" {
			values["maintenance_page"] = nil
		}
	}
	sync := enabled || r.Bool("is_maintenance_enabled")
	a.DB.Update(r, values)
	if !sync {
		return nil
	}
	servers := []*store.Row{app.ServerOf(a.DB, r)}
	if r.T.Name == "applications" {
		servers = append(servers, a.DB.All("servers", "id IN (SELECT server_id FROM additional_destinations WHERE application_id=?)", r.ID())...)
	}
	team, ok := a.TeamOf(a.DB, r)
	var failures []error
	for _, s := range servers {
		if s != nil && ok && s.Int("team_id") == team {
			if err := SyncMaintenance(ctx, a, s); err != nil {
				failures = append(failures, err)
			}
		}
	}
	return errors.Join(failures...)
}

func (d *deployment) functional() bool { return server.FunctionalNow(d.ctx, d.a, d.server) }
