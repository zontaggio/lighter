package web

import (
	"jangada/internal/notify"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNotificationPages(t *testing.T) {
	x := start(t)
	b := x.root()
	b.redirects("/notifications", "/notifications/email")
	for _, ch := range notify.Channels {
		path := "/notifications/" + ch
		b.sees(path, "Events", "Deployment failure", "Send test")
		k := "deployment_failure_" + ch + "_notifications"
		b.must("PATCH", path, body{k: false})
		if x.app.DB.One(ch+"_notification_settings", "team_id=0").Bool(k) {
			t.Fatal(ch)
		}
		b.must("POST", "/ui"+path+"/test", body{})
		b.refused(429, "Too many", "POST", "/ui"+path+"/test", body{})
	}
	b.must("PATCH", "/notifications/email", body{"use_instance_email_settings": true})
	b.must("PATCH", "/settings/email", body{"smtp_port": 587, "smtp_password": "hidden-value"})
	_, page := b.open("/settings/email")
	if strings.Contains(page, "hidden-value") {
		t.Fatal("password exposed")
	}
	sent := ""
	x.web.Mail = func(_, event string, _ map[string]string) error { sent = event; return nil }
	b.must("POST", "/ui/settings/email/test", body{})
	if sent != "test" {
		t.Fatal(sent)
	}
}
func TestUpdatePage(t *testing.T) {
	x := start(t)
	b := x.root()
	b.sees("/settings/updates", "Release channel", "Changelog")
	path := "/ui/settings/updates"
	b.refused(422, "No release server", "POST", path+"/check", body{})
	b.refused(422, "Invalid schedule", "PATCH", path, body{"update_check_frequency": "no"})
	b.refused(422, "valid image tag", "PATCH", path, body{"update_channel": "custom"})
	b.must("PATCH", path, body{"update_channel": "preview", "update_check_frequency": "*/30 * * * *"})
	if !x.app.Settings().Null("previous_update_channel") || x.app.Settings().Str("update_channel") != "preview" {
		t.Fatal("channel switch", x.app.Settings().Str("previous_update_channel"), x.app.Settings().Str("update_channel"))
	}
	x.app.VersionsURL = "https://example.com/releases"
	b.must("POST", path+"/check", body{})
}

func TestReleaseNotes(t *testing.T) {
	x := start(t)
	b := x.root()
	dir := filepath.Join(x.app.DataDir, "changelogs")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "2025-03.json"), []byte(`{"entries":[{"tag_name":"v2","title":"Second","content":"Two"},{"tag_name":"v1","title":"First","content":"One"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	b.sees("/changelog", "2 unread", "Second", "Mark all as read")
	b.refused(404, "Release not found", "POST", "/ui/changelog/read", body{"tag": "other"})
	b.must("POST", "/ui/changelog/read", body{"tag": "v1"})
	b.sees("/settings/updates", "1 unread")
	b.must("POST", "/ui/changelog/read", body{"all": true})
	b.must("POST", "/ui/changelog/read", body{"all": true})
	if x.app.DB.Count("user_changelog_reads", "user_id=0 AND release_tag IN ('v1','v2')") != 2 {
		t.Fatal("read markers")
	}
	other := x.login(x.user("other@example.com").Str("email"), rootPassword)
	other.sees("/changelog", "2 unread")
}
