package access_test

import (
	"strings"
	"testing"

	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/apptest"
)

func TestCredentialPolicies(t *testing.T) {
	d := apptest.New(t).DB
	team := d.Create("teams", map[string]any{"name": "resources"}).ID()
	for _, role := range []string{"owner", "admin", "member", "outsider"} {
		u := d.Create("users", map[string]any{"name": role, "email": role + "@example.test", "password": "x"})
		if role != "outsider" {
			d.Create("team_user", map[string]any{"team_id": team, "user_id": u.ID(), "role": role})
		}
		a := &access.Actor{DB: d, User: u}
		admin := role == "owner" || role == "admin"
		for _, table := range strings.Fields("github_apps gitlab_apps gitea_apps cloud_provider_tokens cloud_init_scripts integration_tokens private_keys email_notification_settings discord_notification_settings") {
			r := d.New(table, map[string]any{"team_id": team})
			if (a.DenyCreate(table, team, nil) == "") != admin {
				t.Errorf("%s create %s", role, table)
			}
			if strings.HasSuffix(table, "_apps") {
				if !a.Allow("viewAny", r) || a.Allow("restore", r) || a.Allow("forceDelete", r) {
					t.Errorf("%s source list and deletion policy %s", role, table)
				}
			}
			abilities := "view update manage delete"
			if strings.HasSuffix(table, "_notification_settings") {
				abilities += " sendTest"
			}
			for _, ability := range strings.Fields(abilities) {
				if a.Allow(ability, d.New(table, map[string]any{"team_id": nil})) {
					t.Errorf("%s %s without team %s", role, ability, table)
				}
				want := admin || ability == "view" && role == "member" && !strings.HasPrefix(table, "cloud_") && table != "integration_tokens"
				if a.Allow(ability, r) != want {
					t.Errorf("%s %s %s", role, ability, table)
				}
				if strings.HasSuffix(table, "_apps") {
					r.Set("is_system_wide", true)
					root := &access.Actor{DB: d, User: d.Find("users", 0)}
					if a.Allow(ability, r) != (ability == "view") || !root.Allow(ability, r) {
						t.Errorf("%s system-wide %s %s", role, ability, table)
					}
					r.Set("is_system_wide", false)
				}
			}
		}
	}
}
