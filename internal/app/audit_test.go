package app

import (
	"errors"
	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/store"
	"strings"
	"testing"
	"time"
)

func TestAuditEvents(t *testing.T) {
	a := start(t)
	d := a.DB.As(&By{IP: "192.0.2.8", Agent: strings.Repeat("x", 240), Actor: &access.Actor{DB: a.DB, User: a.DB.Find("users", 0)}})
	before := d.Count("audit_events", "1")
	d.Tx(func(tx *store.DB) error { a.Audit(tx, "ui.project.updated", nil); return errors.New("rollback") })
	if d.Count("audit_events", "1") != before {
		t.Fatal("audit survived rollback")
	}
	if err := d.Tx(func(tx *store.DB) error {
		for _, action := range []string{"created", "updated", "deleted"} {
			a.Audit(tx, "webhook.example."+action, map[string]any{"provider": "example", "secret": "synthetic-private-value"}, "warning")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	events := d.All("audit_events", "event LIKE 'webhook.example.%' ORDER BY id")
	if len(events) != 3 {
		t.Fatal("audit event count", len(events))
	}
	for i, action := range []string{"created", "updated", "deleted"} {
		event := events[i]
		if event.Str("action") != action || event.Str("level") != "warning" || event.Map("metadata")["provider"] != "example" || event.Map("metadata")["secret"] == "synthetic-private-value" {
			t.Fatal("invalid audit record", action)
		}
	}
	p := d.Create("projects", map[string]any{"team_id": 0, "name": "one"})
	d.Update(p, map[string]any{"name": "one"})
	d.Update(p, map[string]any{"name": "two"})
	if d.Count("audit_events", "event='ui.project.updated'") != 1 {
		t.Fatal("unchanged fields")
	}
	r := d.One("audit_events", "event='ui.project.updated'")
	if len(r.Str("user_agent")) != 200 || r.Str("ip_address") != "192.0.2.8" || r.Int("team_id") != 0 || !strings.Contains(string(store.AppendJSON(nil, r.Map("changes"))), "one") {
		t.Fatal("missing audit details")
	}
	e := d.One("environments", "project_id=?", p.ID())
	x := d.Create("applications", map[string]any{"name": "demo", "git_repository": "https://example.test/org/demo", "git_branch": "main", "environment_id": e.ID(), "build_pack": "static"})
	d.Update(x, map[string]any{"status": "running", "restart_count": 1})
	if d.Exists("audit_events", "event='ui.application.updated'") {
		t.Fatal("heartbeat audited")
	}
	d.Update(x, map[string]any{"git_repository": "https://name:private@example.test/org/demo", "start_command": "private"})
	r = d.One("audit_events", "event='ui.application.updated'")
	raw := string(store.AppendJSON(nil, r.Map("changes")))
	if strings.Contains(raw, "private") || strings.Count(raw, "https://example.test/org/demo") != 2 {
		t.Fatal(raw)
	}
	d.Exec("CREATE TRIGGER reject_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'unavailable'); END")
	d.Update(p, map[string]any{"name": "saved"})
	if d.Find("projects", p.ID()).Str("name") != "saved" {
		t.Fatal("audit failure rolled back project")
	}
}
func TestAuditFailureWindows(t *testing.T) {
	a := start(t)
	for _, x := range []struct {
		event, reason string
		window        time.Duration
	}{
		{"auth.user.login_failed", "invalid", time.Minute}, {"webhook.sentinel.signature_failed", "server_not_found", time.Hour}, {"api.auth.unauthenticated", "invalid", 5 * time.Minute}, {"mcp.auth.ability_denied", "ability", 5 * time.Minute},
	} {
		data := map[string]any{"reason": x.reason, "nested": map[string]any{"token": "private"}}
		if repeatWindow(x.event, data) != x.window {
			t.Fatal(x.event)
		}
		for _, ip := range []string{"192.0.2.1", "192.0.2.1", "192.0.2.2"} {
			a.Audit(a.DB.As(&By{IP: ip}), x.event, data, "warning")
		}
		if a.DB.Count("audit_events", "event=?", x.event) != 2 || a.DB.Exists("audit_events", "metadata LIKE '%private%'") {
			t.Fatal(x.event)
		}
	}
}
