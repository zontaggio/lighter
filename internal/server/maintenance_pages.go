package server

import (
	"cmp"
	"context"
	"fmt"
	"regexp"
	"strings"

	"jangada/internal/app"
	"jangada/internal/doc"
	"jangada/internal/remote"
	"jangada/internal/store"
	"jangada/internal/valid"
)

var maintenanceHost = regexp.MustCompile(`(?i)^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)
var maintenancePath = regexp.MustCompile(`^/[A-Za-z0-9/._~%-]*$`)

func maintenanceResources(db *store.DB, h *store.Row) []*store.Row {
	var out []*store.Row
	for _, table := range []string{"applications", "services"} {
		for _, r := range Resources(db, h, table) {
			if r.Bool("is_maintenance_enabled") {
				out = append(out, r)
			}
		}
	}
	return append(out, db.All("applications", "is_maintenance_enabled=1 AND id IN (SELECT application_id FROM additional_destinations WHERE server_id=?)", h.ID())...)
}

func maintenanceConfig(db *store.DB, resources []*store.Row, caddy bool) string {
	routers, middlewares, sites := doc.New(), doc.New(), doc.New()
	for _, r := range resources {
		domains := app.Domains(r)
		force := true
		if r.T.Name == "services" {
			for _, part := range db.All("service_applications", "service_id=?", r.ID()) {
				domains = append(domains, app.Domains(part)...)
			}
		} else {
			force = db.One("application_settings", "application_id=?", r.ID()).Bool("is_force_https_enabled")
		}
		id := "coolify-maintenance-" + r.UUID()
		file := "/maintenance-" + r.UUID() + ".html"
		for i, raw := range domains {
			u := valid.SplitURL(raw)
			path := cmp.Or(u.Path, "/")
			if !maintenanceHost.MatchString(u.Host) || !maintenancePath.MatchString(path) {
				continue
			}
			name := fmt.Sprintf("%s-%d", id, i)
			if caddy {
				address := u.Scheme + "://" + u.Host
				if u.Scheme == "https" && !force {
					address = "http://" + u.Host + ", " + address
				}
				sites.Set(address, sites.Str(address)+fmt.Sprintf(`
 @%s path %s*
 handle @%s {
  reverse_proxy coolify-proxy-error-pages:80 {
   rewrite %s
   header_down Retry-After 300
   handle_response {
    copy_response 503
   }
  }
 }`, name, path, name, file))
				continue
			}
			rule := "Host(\x60" + u.Host + "\x60) && PathPrefix(\x60" + path + "\x60)"
			router := doc.New("entryPoints", []string{"http"}, "rule", rule, "service", "coolify-maintenance-noop", "middlewares", []string{"coolify-maintenance-headers", id}, "priority", len(rule)+1)
			routers.Set(name+"-http", router)
			if u.Scheme == "https" {
				routers.Set(name+"-https", router.Clone().Set("entryPoints", []string{"https"}).Set("tls", doc.New("certResolver", "letsencrypt")))
			}
			middlewares.Set(id, doc.New("errors", doc.New("status", []string{"503"}, "service", "coolify-maintenance-pages", "query", file)))
		}
	}
	if caddy {
		var config strings.Builder
		config.WriteString("import /dynamic/*.caddy\n")
		for _, site := range sites.Keys() {
			fmt.Fprintf(&config, "\n%s {%s\n}\n", site, sites.Str(site))
		}
		return config.String()
	}
	if routers.Len() == 0 {
		return ""
	}
	middlewares.Set("coolify-maintenance-headers", doc.New("headers", doc.New("customResponseHeaders", doc.New("Retry-After", "300"))))
	services := doc.New("coolify-maintenance-noop", doc.New("loadBalancer", doc.New("servers", []any{})), "coolify-maintenance-pages", doc.New("loadBalancer", doc.New("servers", []any{doc.New("url", "http://coolify-proxy-error-pages:80")})))
	return doc.Dump(doc.New("http", doc.New("routers", routers, "middlewares", middlewares, "services", services)), 12, 2)
}

func syncMaintenance(ctx context.Context, a *app.App, h *store.Row, resources []*store.Row, dir string) error {
	path := a.BasePath + "/proxy/error-pages"
	cleanup := "find " + remote.Quote(path) + " -maxdepth 1 -name 'maintenance-*.html'"
	for _, r := range resources {
		file := "maintenance-" + r.UUID() + ".html"
		cleanup += " ! -name " + remote.Quote(file)
		html := cmp.Or(r.Str("maintenance_page"), "<!doctype html><title>Under maintenance</title><h1>Under maintenance</h1><p>Please try again in a few minutes.</p>")
		if err := remote.Write(ctx, a.Remote, h, path+"/"+file, html); err != nil {
			return err
		}
	}
	if _, err := remote.Run(ctx, a.Remote, h, "mkdir -p "+remote.Quote(path), cleanup+" -delete"); err != nil {
		return err
	}
	caddy := ProxyType(h) == "CADDY"
	config := maintenanceConfig(a.DB, resources, caddy)
	file := dir + "/coolify-maintenance.yaml"
	if caddy {
		file = dir + "/Caddyfile"
	}
	if config == "" {
		_, err := remote.Run(ctx, a.Remote, h, "rm -f "+remote.Quote(file))
		return err
	}
	return remote.Write(ctx, a.Remote, h, file, config)
}
