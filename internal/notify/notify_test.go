package notify

import (
	"encoding/json"
	"jangada/internal/app"
	"jangada/internal/apptest"
	"net/http"
	"strings"
	"testing"
)

func TestTargets(t *testing.T) {
	a := apptest.New(t)
	for _, host := range []string{"127.0.0.1", "localhost", "[::1]", "[::ffff:127.0.0.1]", "10.0.0.1", "172.16.0.1", "192.168.0.1", "100.64.0.1", "0.0.0.0", "[2001:db8::1]", "foo.local", "foo.internal", "224.0.0.2", "198.18.0.1"} {
		if Validate(a, "webhook_url", "http://"+host) == "" {
			t.Error(host)
		}
	}
	a.UpdateSettings(data{"webhook_allowed_internal_hosts": []string{"10.0.0.0/8", "127.0.0.1", "0.0.0.0/0", "::/0"}})
	for _, host := range []string{"127.0.0.1", "169.254.169.254", "[fe80::1234]", "168.63.129.16", "100.100.100.200", "[fd00:ec2::254]"} {
		if Validate(a, "webhook_url", "http://"+host) == "" {
			t.Error(host)
		}
	}
	for _, host := range []string{"10.1.2.3", "1.1.1.1"} {
		if msg := Validate(a, "webhook_url", "https://"+host); msg != "" {
			t.Error(msg)
		}
	}
}

func TestChannels(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	configs := map[string]data{"email": {"resend_enabled": true, "resend_from_address": "sender@example.com"}, "telegram": {"telegram_token": "test", "telegram_chat_id": "123"}, "discord": {"discord_webhook_url": "https://discord.example.com"}, "slack": {"slack_webhook_url": "https://hooks.slack.com/test"}, "webhook": {"webhook_url": "https://hook.example.com"}, "pushover": {"pushover_user_key": "test"}}
	for ch, values := range configs {
		if ch != "email" {
			values[ch+"_enabled"] = true
		}
		a.DB.Update(a.DB.One(ch+"_notification_settings", "team_id = 0"), values)
	}
	seen := map[string]bool{}
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		var body data
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		key := map[string]string{"api.resend.com": "subject", "hooks.slack.com": "attachments", "discord.example.com": "embeds", "api.telegram.org": "text", "api.pushover.net": "title", "hook.example.com": "event"}[r.URL.Host]
		if key == "" || body[key] == nil {
			t.Error(r.URL.Host, body)
		}
		if key == "event" && (body[key] != "server_unreachable" || body["server_name"] != "localhost") {
			t.Error(body)
		}
		seen[key] = true
		return 200, "{}"
	})
	j := app.Job{Context: t.Context(), Args: data{"event": "reachable", "server": 0, "team": 0}}
	if err := send(a, j); err != nil || len(seen) != 0 {
		t.Fatal(err, seen)
	}
	j.Args["event"] = "unreachable"
	if err := send(a, j); err != nil || len(seen) != 6 {
		t.Fatal(err, seen)
	}
	j.Args["team"] = 1
	if send(a, j) == nil {
		t.Error("wrong team")
	}
}

func TestFailures(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	get := func() int64 { return a.DB.One("webhook_notification_settings", "team_id = 0").Int("failure_count") }
	r := a.DB.One("webhook_notification_settings", "team_id = 0")
	a.DB.Update(r, data{"webhook_enabled": true})
	for i, code := range []error{status(429), status(500), status(403), nil, status(401), status(410), status(404)} {
		track(a, r, "webhook", code)
		if got := get(); got != []int64{0, 0, 1, 0, 1, 2, 0}[i] {
			t.Fatal(i, got)
		}
	}
	if a.DB.Find(r.T.Name, r.ID()).Bool("webhook_enabled") || !a.DB.Exists("audit_events", "event = 'notifications.webhook.auto_disabled'") {
		t.Fatal("still enabled or no audit")
	}
}

func TestTransactional(t *testing.T) {
	a := apptest.New(t)
	a.UpdateSettings(data{"resend_enabled": true, "smtp_from_address": "sender@example.com"})
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		if !strings.HasPrefix(body["subject"].(string), "Coolify: ") || strings.Contains(body["html"].(string), "<script>") || body["text"] == nil {
			t.Error(body)
		}
		return 200, "{}"
	})
	for _, event := range []string{"invitation_link", "magic_link", "email_verification", "reset_password", "email_change_verification", "test"} {
		if err := Mail(a, "user@example.com", event, map[string]string{"url": "https://example.com/verify", "team": "<script>"}); err != nil {
			t.Error(err)
		}
	}
}
