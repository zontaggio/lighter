package web

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/zontaggio/jangada/internal/api"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/notify"
	"github.com/zontaggio/jangada/internal/store"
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
		if ch == "telegram" {
			x.app.DB.Exec("UPDATE telegram_notification_settings SET telegram_chat_id='123' WHERE team_id=0")
			x.app.DB.Update(x.app.DB.One("telegram_notification_settings", "team_id=0"), body{"telegram_token": "test"})
			x.app.HTTP = apptest.HTTP(func(*http.Request) (int, string) { return 200, `{"ok":true}` })
		}
		b.must("POST", "/ui"+path+"/test", body{})
		b.refused(429, "Too many", "POST", "/ui"+path+"/test", body{})
	}
	b.must("PATCH", "/notifications/email", body{"use_instance_email_settings": true})
	b.sees("/settings/email", "Transactional emails are not active")
	b.refused(422, "not active", "POST", "/ui/settings/email/test", nil)
	b.must("PATCH", "/notifications/email", body{"smtp_ehlo_domain": "team.example.org"})
	if x.app.DB.One("email_notification_settings", "team_id=0").Str("smtp_ehlo_domain") != "team.example.org" {
		t.Fatal("team EHLO")
	}
	b.must("PATCH", "/settings/email", body{"resend_enabled": false})
	b.refused(422, "required", "PATCH", "/settings/email", body{"resend_enabled": true})
	b.must("PATCH", "/settings/email", body{"smtp_host": "1.1.1.1", "smtp_encryption": "starttls", "smtp_from_address": "mail@example.org", "smtp_port": 587, "smtp_from_name": "Example Sender", "smtp_password": "hidden-value", "smtp_ehlo_domain": "instance.example.org", "smtp_enabled": true})
	b.must("PATCH", "/settings/email", body{"resend_enabled": true, "resend_api_key": "hidden-value"})
	if x.app.Settings().Bool("smtp_enabled") || !x.app.Settings().Bool("resend_enabled") {
		t.Fatal("Resend not exclusive")
	}
	b.must("PATCH", "/settings/email", body{"smtp_enabled": true, "smtp_password": ""})
	if r := x.app.Settings(); !r.Bool("smtp_enabled") || r.Bool("resend_enabled") || r.Str("smtp_password") != "hidden-value" || r.Str("smtp_ehlo_domain") != "instance.example.org" {
		t.Fatal("SMTP settings")
	}
	other := x.login(x.user("other@test.com").Str("email"), rootPassword)
	other.refused(403, "", "PATCH", "/settings/email", body{"resend_enabled": true})
	if status, html := other.open("/settings/email"); status != 403 || strings.Contains(html, "hidden-value") {
		t.Error("email settings visible")
	}
	_, page := b.open("/settings/email")
	if strings.Contains(page, "hidden-value") {
		t.Fatal("password exposed")
	}
	sent := ""
	x.web.Mail = func(_, event string, _ map[string]string) error { sent = event; return nil }
	b.must("POST", "/ui/settings/email/test", body{})
	if sent != "test" || x.app.Settings().Str("smtp_from_name") != "Example Sender" {
		t.Fatal(sent)
	}
}

func TestResendTestNotification(t *testing.T) {
	x := start(t)
	b := x.root()
	b.must("PATCH", "/notifications/email", body{"resend_enabled": true, "resend_api_key": "example", "resend_from_address": "sender@example.org"})
	calls := 0
	x.app.HTTP = apptest.HTTP(func(*http.Request) (int, string) { calls++; return 401, `{"message":"API key is invalid"}` })
	b.refused(422, "Invalid Resend API key", "POST", "/ui/notifications/email/test", nil)
	b.refused(429, "Too many", "POST", "/ui/notifications/email/test", nil)
	if calls != 1 || x.app.DB.One("email_notification_settings", "team_id=0").Int("failure_count") != 0 {
		t.Fatal(calls)
	}
}

func TestUpdatePage(t *testing.T) {
	x := start(t)
	b := x.root()
	b.sees("/settings/updates", "Release channel", "Changelog")
	path := "/ui/settings/updates"
	other := x.login(x.user("member@example.com").Str("email"), rootPassword)
	other.redirects("/settings/updates", "/")
	other.refused(403, "", "PATCH", "/ui/settings/backup", body{"is_backup_before_update_enabled": false})
	if !x.app.Settings().Bool("is_backup_before_update_enabled") {
		t.Fatal("backup disabled")
	}
	b.sees("/settings/backup", "Backup before update")
	b.must("PATCH", "/ui/settings/backup", body{"is_backup_before_update_enabled": false})
	if x.app.Settings().Bool("is_backup_before_update_enabled") {
		t.Fatal("backup toggle")
	}
	b.refused(422, "", "PATCH", path, body{"docker_registry_url": "docker.io; echo test"})
	b.refused(422, "No release server", "POST", path+"/check", body{})
	b.refused(422, "Invalid schedule", "PATCH", path, body{"update_check_frequency": "no"})
	b.refused(422, "valid image tag", "PATCH", path, body{"update_channel": "custom"})
	b.must("PATCH", path, body{"update_channel": "preview", "update_check_frequency": "*/30 * * * *"})
	if !x.app.Settings().Null("previous_update_channel") || x.app.Settings().Str("update_channel") != "preview" {
		t.Fatal("channel switch", x.app.Settings().Str("previous_update_channel"), x.app.Settings().Str("update_channel"))
	}
	x.app.VersionsURL = "https://example.com/releases"
	x.app.HTTP = apptest.HTTP(func(*http.Request) (int, string) { return 503, "" })
	b.refused(422, "Could not check for updates", "POST", path+"/check", body{})
	x.app.HTTP = apptest.HTTP(func(*http.Request) (int, string) { return 200, `{"preview":{"coolify":{"version":"4.7.99"}}}` })
	if b.must("POST", path+"/check", body{})["toast"] != "New version available!" || !x.app.Settings().Bool("new_version_available") {
		t.Fatal("missing update")
	}
	b.sees("/", `href="/settings/updates" aria-label="Update available"`)
	if _, page := other.open("/"); strings.Contains(page, `aria-label="Update available"`) {
		t.Fatal("update badge visible to non-admin")
	}
	x.app.UpdateURL = "https://example.com/upgrade"
	other.refused(403, "", "POST", path+"/upgrade", nil)
	if x.app.DB.Exists("audit_events", "event='ui.instance.upgrade_started'") {
		t.Fatal("unauthorized upgrade logged as started")
	}
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	b.must("POST", path+"/upgrade", nil)
	if !x.app.DB.Exists("audit_events", "event='ui.instance.upgrade_started' AND metadata LIKE ? AND metadata LIKE '%4.7.99%'", "%"+app.Version+"%") {
		t.Fatal("missing version in upgrade event")
	}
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
	b.sees("/profile", `<a href="/changelog" aria-haspopup="dialog">`)
	if _, page := b.open("/profile"); strings.Contains(page, "Second</") {
		t.Error("eager changelog")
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

func TestTelegramResponse(t *testing.T) {
	for _, tc := range []struct {
		code              int
		description, want string
		calls             int
	}{
		{400, "Bad Request: BUTTON_URL_INVALID", "", 2}, {400, "Bad Request: chat not found", "chat not found", 1}, {404, "Not Found", "@BotFather", 1}, {200, "", "", 1},
	} {
		x := start(t)
		b := x.root()
		x.app.URL = "http://localhost"
		r := x.app.DB.One("telegram_notification_settings", "team_id=0")
		x.app.DB.Update(r, body{"telegram_token": " test-token \n", "telegram_chat_id": " 123 "})
		calls := 0
		x.app.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
			calls++
			var m body
			if err := json.NewDecoder(req.Body).Decode(&m); err != nil || req.URL.Path != "/bottest-token/sendMessage" || m["chat_id"] != "123" {
				t.Fatal("telegram payload")
			}
			if (m["reply_markup"] != nil) != (calls == 1) {
				t.Fatal("keyboard")
			}
			if calls == 1 && tc.code != 200 {
				return tc.code, `{"ok":false,"description":"` + tc.description + `"}`
			}
			if calls == 2 && !strings.HasSuffix(m["text"].(string), "Go to your dashboard: http://localhost") {
				t.Fatal(m)
			}
			return 200, `{"ok":true}`
		})
		const path = "/ui/notifications/telegram/test"
		if tc.want == "" {
			if b.must("POST", path, body{})["toast"] != "Test notification sent." {
				t.Fatal(tc)
			}
		} else {
			b.refused(422, tc.want, "POST", path, body{})
		}
		if calls != tc.calls || x.app.DB.Value("SELECT 1 FROM jobs WHERE kind='notify'") != nil {
			t.Error(tc, calls)
		}
	}
}

func TestNotificationAccess(t *testing.T) {
	x := start(t)
	root := x.root()
	u := x.user("member@example.test")
	d := x.app.DB
	d.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", u.ID())
	member := x.login(u.Str("email"), rootPassword)
	member.must("POST", "/ui/team/switch", body{"team": 0})
	key := "deployment_commit_details_email_notifications"
	root.must("PATCH", "/notifications/email", body{key: true})
	member.refused(403, "", "PATCH", "/notifications/email", body{key: false})
	other := x.login(x.user("other@example.org").Str("email"), rootPassword)
	other.must("PATCH", "/notifications/email", body{key: false})
	if !d.One("email_notification_settings", "team_id=0").Bool(key) {
		t.Fatal("changed another team's commit details")
	}
	for _, ch := range notify.Channels {
		path := "/notifications/" + ch
		member.sees(path, "Events")
		member.refused(403, "", "POST", "/ui"+path+"/test", body{})
		member.refused(403, "", "PATCH", path, body{"deployment_failure_" + ch + "_notifications": false})
	}
	const topic = "telegram_notifications_restart_limit_reached_thread_id"
	value := strings.Repeat("a", 255)
	root.must("PATCH", "/notifications/telegram", body{topic: value})
	root.refused(422, topic, "PATCH", "/notifications/telegram", body{topic: value + "b"})
	root.sees("/notifications/telegram", value)
	if _, html := member.open("/notifications/telegram"); strings.Contains(html, value) {
		t.Error("member saw Telegram thread id")
	}
	if status, _ := member.open("/team/audit"); status != 403 {
		t.Fatal(status)
	}
	x.app.Audit(d, "ui.project.updated", body{"team_id": 0, "audit_description": "Visible record"})
	x.app.Audit(d, "ui.project.updated", body{"team_id": u.ID() + 100, "audit_description": "Other record"})
	status, html := root.open("/team/audit?action=updated")
	if status != 200 || !strings.Contains(html, "Visible record") || strings.Contains(html, "Other record") {
		t.Fatal("audit scope", status)
	}
}

func TestEmailProviderSelection(t *testing.T) {
	x := start(t)
	b := x.root()
	if _, html := b.open("/settings/email"); !strings.Contains(html, "Transactional emails are not active") {
		t.Fatal("test button without a provider")
	}
	for _, path := range []string{"/settings/email", "/notifications/email"} {
		settings := func() body {
			r := x.app.Settings()
			if path != "/settings/email" {
				r = x.app.DB.One("email_notification_settings", "team_id=0")
			}
			return body{"smtp": r.Bool("smtp_enabled"), "resend": r.Bool("resend_enabled"), "password": r.Str("smtp_password")}
		}
		b.must("PATCH", path, body{"smtp_enabled": true, "smtp_host": "1.1.1.1", "smtp_port": 587, "smtp_encryption": "starttls", "smtp_from_address": "mail@example.org", "smtp_password": "sample", "smtp_from_name": "Example"})
		b.sees(path, "Send test", "Example")
		b.must("PATCH", path, body{"resend_enabled": true, "resend_api_key": "sample", "smtp_password": ""})
		if v := settings(); v["smtp"] != false || v["resend"] != true || v["password"] != "sample" {
			t.Fatal(v)
		}
		b.must("PATCH", path, body{"smtp_enabled": true})
		if v := settings(); v["smtp"] != true || v["resend"] != false {
			t.Fatal(v)
		}
	}
	b.refused(422, "SMTP host", "PATCH", "/notifications/email", body{"smtp_enabled": true, "smtp_host": "169.254.169.254", "smtp_from_name": "Blocked", "smtp_port": 587})
	b.must("PATCH", "/notifications/email", body{"resend_enabled": false, "resend_from_address": ""})
	b.must("PATCH", "/notifications/email", body{"deployment_failure_email_notifications": true})
	b.must("PATCH", "/notifications/email", body{"use_instance_email_settings": true})
	if r := x.app.DB.One("email_notification_settings", "team_id=0"); r.Str("smtp_from_name") == "Blocked" || r.Bool("resend_enabled") || !r.Bool("use_instance_email_settings") {
		t.Error("unsaved provider settings persisted")
	}
}

func TestLoginAudit(t *testing.T) {
	x := start(t)
	b := x.browser()
	for _, id := range []string{"not-an-address", "user@example.test"} {
		b.refused(422, wrongLogin, "POST", "/ui/login", body{"email": id, "password": "wrong"})
	}
	d := x.app.DB
	if d.Exists("audit_events", "metadata LIKE '%not-an-address%'") || !d.Exists("audit_events", "event='auth.user.login_failed' AND metadata LIKE '%user@example.test%'") {
		t.Fatal("login audit")
	}
}

func TestNotificationRecipients(t *testing.T) {
	x := start(t)
	x.resources()
	a := x.app
	d := a.DB
	for _, name := range []string{"restricted", "member"} {
		u := x.user(name + "@example.test")
		d.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", u.ID())
		if name == "restricted" {
			d.Exec("UPDATE team_user SET access='[]' WHERE team_id=0 AND user_id=?", u.ID())
		}
	}
	d.Update(d.One("email_notification_settings", "team_id=0"), body{"resend_enabled": true, "resend_from_address": "alerts@example.test", "deployment_failure_email_notifications": true, "server_unreachable_email_notifications": true})
	testSent := false
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		testSent = true
		var payload struct{ To []string }
		json.NewDecoder(r.Body).Decode(&payload)
		if len(payload.To) != 3 || !slices.Contains(payload.To, "restricted@example.test") {
			t.Error(payload.To)
		}
		return 200, `{"id":"sent"}`
	})
	if err := a.Jobs.Kind("notify").Run(app.Job{Context: t.Context(), Args: body{"event": "test", "team": 0, "channel": "email"}}); err != nil || !testSent {
		t.Fatal("test email", err)
	}
	for _, args := range []body{{"event": "deployment_failed", "application": d.One("applications", "name='web'").ID(), "team": 0}, {"event": "unreachable", "server": 0, "team": 0}} {
		sent := false
		a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
			var payload struct{ To []string }
			json.NewDecoder(r.Body).Decode(&payload)
			if !slices.Contains(payload.To, "root@example.com") || !slices.Contains(payload.To, "member@example.test") || slices.Contains(payload.To, "restricted@example.test") {
				t.Fatal(payload)
			}
			sent = true
			return 200, `{"id":"sent"}`
		})
		if err := a.Jobs.Kind("notify").Run(app.Job{Context: t.Context(), Args: args}); err != nil || !sent {
			t.Fatal(args, err)
		}
	}
}

func TestSMTPServers(t *testing.T) {
	x := start(t)
	b := x.root()
	for _, path := range []string{"/settings/email", "/notifications/email"} {
		row := func() *store.Row {
			if path == "/settings/email" {
				return x.app.Settings()
			}
			return x.app.DB.One("email_notification_settings", "team_id=0")
		}
		in := func(name, host, password string, others int) {
			t.Helper()
			if r := row(); api.SMTPName(r) != name || r.Str("smtp_host") != host || r.Str("smtp_password") != password || len(r.List("smtp_servers")) != others {
				t.Fatal(api.SMTPName(r), r.Str("smtp_host"), len(r.List("smtp_servers")))
			}
		}
		smtp := "/ui" + path + "/smtp/"
		b.sees(path, "Default", "Add server", "Rename server")
		b.refused(422, "only SMTP server", "POST", smtp+"delete", nil)
		b.refused(422, "SMTP password", "PATCH", path, body{"smtp_host": "1.1.1.1", "smtp_username": "me"})
		b.refused(422, "SMTP username", "PATCH", path, body{"smtp_host": "smtp.gmail.com"})
		b.must("PATCH", path, body{"smtp_enabled": true, "smtp_from_name": "Example", "smtp_from_address": "mail@example.org", "smtp_encryption": "starttls", "smtp_port": 587, "smtp_host": "1.1.1.1", "smtp_username": "me", "smtp_password": "first"})
		b.must("PATCH", path, body{"smtp_username": "you"}) // the password is saved already
		b.must("POST", smtp+"rename", body{"name": "Main"})
		b.refused(422, "name", "POST", smtp+"new", body{"name": ""})
		page := b.must("POST", smtp+"new", body{"name": "Spare one", "template": "Resend"})["redirect"].(string)
		b.sees(page, "New SMTP server: Spare one", "Main stays", "smtp.resend.com", "465")
		if _, html := b.open(page); strings.Contains(html, "1.1.1.1") {
			t.Fatal("the new server starts with the values of the old one")
		}
		in("Main", "1.1.1.1", "first", 0)
		b.refused(422, "SMTP password", "PATCH", path, body{"new_smtp_server": "Spare one", "smtp_host": "smtp.resend.com", "smtp_username": "resend", "smtp_password": ""})
		in("Main", "1.1.1.1", "first", 0)
		b.must("PATCH", path, body{"new_smtp_server": "Spare one", "smtp_host": "1.0.0.1", "smtp_username": "resend", "smtp_password": "pass-two"})
		in("Spare one", "1.0.0.1", "pass-two", 1)
		id := row().List("smtp_servers")[0].(map[string]any)["id"]
		b.must("POST", smtp+"switch", body{"id": id})
		in("Main", "1.1.1.1", "first", 1)
		b.refused(422, "does not exist", "POST", smtp+"switch", body{"id": id})
		b.must("POST", smtp+"delete", nil)
		in("Spare one", "1.0.0.1", "pass-two", 0)
		if _, html := b.open(path); !strings.Contains(html, "Spare one") || strings.Contains(html, "pass-two") {
			t.Fatal("the page shows a password")
		}
	}
}

func TestInstanceAudit(t *testing.T) {
	x := start(t)
	b := x.root()
	db := x.app.DB
	const event = "event='ui.instance.settings.updated'"
	const key = "fixture-private-key"
	for _, tc := range []struct {
		path, section, field string
		values               body
	}{
		{"/ui/settings", "general", "instance_name", body{"instance_name": "Example"}},
		{"/ui/settings/updates", "updates", "update_check_frequency", body{"update_check_frequency": "0 */2 * * *"}},
		{"/ui/settings/advanced", "advanced", "domain_connect_private_key", body{"domain_connect_private_key": key}},
		{"/ui/settings/advanced", "advanced", "domain_connect_private_key", body{"domain_connect_private_key": nil}},
		{"/settings/email", "email", "smtp_password", body{"smtp_host": "smtp.example.com", "smtp_from_name": "Example", "smtp_from_address": "mail@example.org", "smtp_encryption": "starttls", "smtp_port": 587, "smtp_password": key, "smtp_enabled": true}},
		{"/settings/email", "email", "resend_api_key", body{"resend_api_key": key, "resend_enabled": true}},
	} {
		before := db.Count("audit_events", event)
		b.must("PATCH", tc.path, tc.values)
		if tc.section != "email" {
			b.must("PATCH", tc.path, tc.values)
		}
		row := db.One("audit_events", event+" ORDER BY id DESC")
		if row == nil || db.Count("audit_events", event) != before+1 || row.Map("metadata")["section"] != tc.section || !strings.Contains(row.Str("metadata"), tc.field) || strings.Contains(row.Str("metadata"), key) {
			t.Fatal(tc.section, tc.field, row)
		}
		if tc.section == "advanced" {
			if _, page := b.open("/settings/advanced"); strings.Contains(page, key) {
				t.Fatal("key displayed")
			}
		}
	}
}

func TestNotificationActivation(t *testing.T) {
	x := start(t)
	b := x.root()
	for _, path := range []string{"/settings/email", "/notifications/email"} {
		b.refused(422, "required", "PATCH", path, body{"smtp_enabled": true})
	}
	for ch, field := range map[string]string{"slack": "slack_webhook_url", "discord": "discord_webhook_url", "telegram": "telegram_token", "pushover": "pushover_api_token", "webhook": "webhook_url"} {
		path := "/notifications/" + ch
		key := ch + "_enabled"
		b.refused(422, "required", "PATCH", path, body{key: true})
		row := func() *store.Row { return x.app.DB.One(ch+"_notification_settings", "team_id=0") }
		if row().Bool(key) {
			t.Fatal(ch)
		}
		values := body{key: true, field: "https://1.1.1.1/example"}
		if ch == "telegram" {
			values["telegram_chat_id"] = "42"
		}
		if ch == "pushover" {
			values["pushover_user_key"] = "sample"
		}
		b.must("PATCH", path, values)
		b.refused(422, "required", "PATCH", path, body{field: nil})
		if row().Blank(field) || !row().Bool(key) {
			t.Fatal(ch)
		}
		b.must("PATCH", path, body{key: false, field: nil})
		if !row().Blank(field) || row().Bool(key) {
			t.Fatal(ch)
		}
	}
}

func TestImageNotificationSettings(t *testing.T) {
	x := start(t)
	b := x.root()
	for _, ch := range notify.Channels {
		key := "image_vulnerabilities_" + ch + "_notifications"
		row := func() bool { return x.app.DB.One(ch+"_notification_settings", "team_id=0").Bool(key) }
		if row() != (ch == "email") {
			t.Fatal(ch, "unexpected default")
		}
		for _, enabled := range []bool{true, false} {
			b.must("PATCH", "/notifications/"+ch, body{key: enabled})
			if row() != enabled {
				t.Fatal(ch, "notification preference not saved")
			}
		}
	}
}

func TestSMTPHostGuidance(t *testing.T) {
	x := start(t)
	root := x.root()
	owner := x.login(x.user("owner@example.org").Str("email"), rootPassword)
	settings := body{"smtp_host": "127.0.0.1"}
	root.refused(422, "/settings/advanced#endpoint-section", "PATCH", "/notifications/email", settings)
	owner.refused(422, "Ask your Jangada administrator", "PATCH", "/notifications/email", settings)
}
