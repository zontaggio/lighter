package deploy

import (
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"strings"
	"testing"
)

func TestMaintenance(t *testing.T) {
	a, r := setup(t)
	s := a.DB.Find("servers", 0)
	a.DB.Update(s, map[string]any{"proxy": map[string]any{"type": "TRAEFIK"}})
	a.DB.Update(app.SettingsOf(a.DB, s), map[string]any{"is_usable": true, "is_reachable": true})
	a.DB.Update(r, map[string]any{"fqdn": "https://example.org/docs,https://example.org/docs"})
	fake := &apptest.Remote{}
	a.Remote = fake
	page := "down"
	if err := SetMaintenance(t.Context(), a, r, true, &page); err != nil {
		t.Fatal(err)
	}
	calls := strings.Join(fake.Calls(), "\n")
	for _, part := range []string{"Retry-After", "maintenance-" + r.UUID() + ".html", "PathPrefix(", "coolify-maintenance-noop", "503"} {
		if !strings.Contains(calls, part) {
			t.Errorf("missing %s", part)
		}
	}
	page = strings.Repeat("x", 1048577)
	if SetMaintenance(t.Context(), a, r, true, &page) == nil {
		t.Fatal("oversized")
	}
	page = ""
	if err := SetMaintenance(t.Context(), a, r, false, &page); err != nil || !r.Null("maintenance_page") {
		t.Fatal(err)
	}
}

// Each proxy reads its own folder.
func TestMaintenanceFolder(t *testing.T) {
	a, r := setup(t)
	s := a.DB.Find("servers", 0)
	a.DB.Update(app.SettingsOf(a.DB, s), map[string]any{"is_usable": true, "is_reachable": true})
	a.DB.Update(r, map[string]any{"fqdn": "https://example.org"})
	for kind, want := range map[string]string{"TRAEFIK": "/data/coolify/proxy/dynamic", "CADDY": "/data/coolify/proxy/caddy/dynamic"} {
		a.DB.Update(s, map[string]any{"proxy": map[string]any{"type": kind}})
		fake := &apptest.Remote{}
		a.Remote = fake
		page := "down"
		if err := SetMaintenance(t.Context(), a, r, true, &page); err != nil {
			t.Fatal(err)
		}
		if calls := strings.Join(fake.Calls(), "\n"); !strings.Contains(calls, want+"/") || kind == "CADDY" && strings.Contains(calls, "/proxy/dynamic") {
			t.Error(kind, calls)
		}
	}
}

func TestCustomMaintenance(t *testing.T) {
	m := newMaintenance()
	m.custom("app", "traefik.http.routers.web.rule=Host(example)\ntraefik.http.routers.web.priority=42\ntraefik.http.routers.web.tls.certResolver=custom\ncaddy_0=example.org\ncaddy_0.handle_path=/docs/*\ncaddy_1=bad {")
	if !strings.Contains(m.traefik(), "priority: 43") || !strings.Contains(m.traefik(), "custom") || !strings.Contains(m.caddy(), "path /docs/*") || strings.Contains(m.caddy(), "bad") {
		t.Fatal(m.traefik(), m.caddy())
	}
}

func TestServiceMaintenance(t *testing.T) {
	a, r := setup(t)
	service := a.DB.Create("services", map[string]any{"environment_id": r.Get("environment_id"), "docker_compose_raw": "services: {}", "name": "Test", "server_id": 0, "destination_type": app.Class("standalone_dockers"), "destination_id": 0})
	a.DB.Create("service_applications", map[string]any{"name": "web", "service_id": service.ID(), "image": "nginx", "fqdn": "https://api.example.org/path"})
	m := newMaintenance()
	m.add(a.DB, service)
	if !strings.Contains(m.traefik(), "api.example.org") || !strings.Contains(m.caddy(), "path /path*") {
		t.Fatal(m.caddy())
	}
}
