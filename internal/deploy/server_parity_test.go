package deploy

import (
	"github.com/zontaggio/lighter/internal/app"
	"strings"
	"testing"
)

func TestServerRoutes(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	h := db.Find("servers", 0)
	st := app.SettingsOf(db, h)
	d := deployment{r: r, s: db.One("application_settings", "application_id=?", r.ID()), server: h, name: r.UUID(), network: "coolify", domains: "https://[2001:db8::1]:3000,https://example.org", port: "80"}
	db.Update(st, map[string]any{"generate_exact_labels": true})
	h.Set("proxy", map[string]any{"type": "CADDY"})
	labels := strings.Join(d.proxyLabels(db), "\n")
	if !strings.Contains(labels, "caddy_ingress_network=coolify") || strings.Contains(labels, "traefik.enable=true") {
		t.Error("Caddy labels")
	}
	h.Set("proxy", map[string]any{"type": "TRAEFIK"})
	for _, resolver := range []string{"letsencrypt", "", "cloudflare"} {
		if resolver != "letsencrypt" {
			db.Update(st, map[string]any{"traefik_certificate_resolver": nil})
		}
		if resolver == "cloudflare" {
			d.s.Set("traefik_certificate_resolver", resolver)
		}
		labels = strings.Join(d.proxyLabels(db), "\n")
		if !strings.Contains(labels, "Host(`2001:db8::1`)") || !strings.Contains(labels, ".tls=true") || strings.Contains(labels, ".tls.certresolver="+resolver) != (resolver != "") || strings.Contains(labels, ".retry.") {
			t.Error(resolver, labels)
		}
		count := 0
		for _, line := range strings.Split(labels, "\n") {
			if _, service, ok := strings.Cut(line, ".service="); ok {
				count++
				if !strings.Contains(labels, "traefik.http.services."+service+".loadbalancer.server.port=") {
					t.Error(line)
				}
			}
		}
		if count < 2 {
			t.Error(count)
		}
	}
}

func TestStrictBuildHost(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	team := db.Find("teams", 0)
	if !team.Bool("is_build_server_fallback_enabled") {
		t.Error("default fallback disabled")
	}
	db.Update(team, map[string]any{"is_build_server_fallback_enabled": false})
	db.Update(db.One("application_settings", "application_id=?", r.ID()), map[string]any{"is_build_server_enabled": true})
	a.Jobs.Register("notify", app.Kind{})
	Queue(a, db, r, Options{})
	q := db.One(queues, "1")
	Run(a, q)
	if !strings.Contains(db.Find(queues, q.ID()).Str("logs"), "No build server available") {
		t.Error(db.Find(queues, q.ID()).Str("logs"))
	}
}
