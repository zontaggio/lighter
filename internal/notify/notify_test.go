package notify

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"jangada/internal/app"
	"jangada/internal/apptest"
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

func TestResourceMessages(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	project := d.Create("projects", data{"name": "example", "team_id": 0})
	e := d.One("environments", "project_id = ?", project.ID())
	r := d.Create("applications", data{"name": "demo", "environment_id": e.ID(), "git_repository": "a/b", "git_branch": "main", "build_pack": "nixpacks", "ports_exposes": "80", "fqdn": "https://example.com,https://two.example.com"})
	task := d.Create("scheduled_tasks", data{"name": "run", "application_id": r.ID(), "team_id": 0, "frequency": "daily", "command": "echo done", "consecutive_failures": 10})
	volume := d.Create("local_persistent_volumes", data{"resource_type": app.Class("applications"), "resource_id": r.ID(), "mount_path": "/data", "name": "data"})
	b := d.Create("scheduled_volume_backups", data{"team_id": 0, "backupable_id": volume.ID(), "backupable_type": app.Class(volume.T.Name), "frequency": "daily"})
	check := func(args data) notice {
		t.Helper()
		args["team"] = 0
		n, err := render(a, app.Job{Args: args})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, event := range []string{"task_failed", "task_success"} {
		n := check(data{"event": event, "task": task.ID(), "output": "private-output", "disabled": true})
		if n.ability != "update" || strings.Contains(n.withoutOutput.text, "private-output") || !strings.Contains(n.mail.text, "private-output") || len(n.buttons) != 1 || n.webhook["application_uuid"] != r.UUID() {
			t.Fatal(n)
		}
		if event == "task_failed" && n.webhook["event"] != "task_disabled" {
			t.Fatal(n.webhook)
		}
	}
	d.Update(r, data{"restart_count": 5, "max_restart_count": 5})
	restart := check(data{"event": "application_restart_limit_reached", "application": r.ID()})
	if restart.webhook["restart_count"] != int64(5) || restart.webhook["resource_uuid"] != r.UUID() || !restart.critical {
		t.Fatal(restart)
	}
	disk := check(data{"event": "high_disk_usage", "server": 0, "disk_usage": 93, "server_disk_usage_notification_threshold": 90})
	if disk.webhook["threshold"] != 90 || len(disk.fields) != 4 || !strings.Contains(disk.slack, "Threshold: 90%") {
		t.Fatal(disk)
	}
	n := check(data{"event": "deployment_success", "application": r.ID(), "deployment_uuid": "test"})
	if n.webhook["fqdn"] != "https://example.com" || !strings.Contains(n.slack, "*Project:* example") || len(n.buttons) != 2 {
		t.Fatal(n)
	}
	n = check(data{"event": "volume_backup_failed", "backup_id": b.ID(), "output": "private-output"})
	if n.webhook["resource_name"] != "demo" || n.webhook["storage"] != "Volume data" || n.ability != "viewSensitive" || strings.Contains(n.withoutOutput.text, "private-output") {
		t.Fatal(n)
	}
	for _, event := range []string{"backup_failed", "backup_missing", "backup_success_with_s3_warning", "volume_backup_missing", "volume_backup_success", "recovery_failed"} {
		args := data{"event": event, "database_name": "store", "frequency": "daily", "output": "private-output"}
		if strings.HasPrefix(event, "volume_") || event == "recovery_failed" {
			args["backup_id"] = b.ID()
		}
		if event == "backup_missing" {
			db := d.Create("standalone_postgresqls", data{"name": "pg", "environment_id": e.ID(), "postgres_password": "example", "destination_type": app.Class("standalone_dockers"), "destination_id": 0})
			args["backup_id"] = d.Create("scheduled_database_backups", data{"team_id": 0, "database_type": app.Class(db.T.Name), "database_id": db.ID(), "frequency": "daily"}).ID()
		}
		if event == "recovery_failed" {
			args["execution_id"] = d.Create("scheduled_volume_backup_executions", data{"scheduled_volume_backup_id": b.ID(), "status": "failed", "recovery_error": "test"}).ID()
		}
		got := check(args)
		if got.slack == "" || len(got.webhook) == 0 {
			t.Error(event)
		}
	}
	n = check(data{"event": "backup_success", "database_name": "store", "database_type": "users", "frequency": "daily"})
	if n.slack != "Database backup for store (db:users) was successful.\n\n*Frequency:* daily\n\n*Trigger:* Scheduled" || n.webhook["trigger"] != "scheduled" {
		t.Fatal(n)
	}
	if _, err := render(a, app.Job{Args: data{"team": 9, "event": "volume_backup_failed", "backup_id": b.ID()}}); err == nil {
		t.Fatal("accepted another team's backup")
	}
}

func TestBlockedDeploy(t *testing.T) {
	for _, gate := range []data{{"blocked": true, "headline": "Deploy blocked: 3 security problems."}, {"blocked": true, "headline": "Deploy blocked: 3 security problems.", "headline_plain": "Deploy blocked: needs an update."}} {
		n := notice{webhook: data{"deployment_url": "https://example.com/deployment"}}
		n.deployment("demo", false, gate)
		if n.webhook["blocked"] != true || strings.Contains(n.title, "3 security problems") || !strings.Contains(n.mail.subject, "3 security problems") {
			t.Fatal(n)
		}
	}
}

func TestServiceStopMessage(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	p := d.Create("projects", data{"name": "test", "team_id": 0})
	e := d.One("environments", "project_id=?", p.ID())
	r := d.Create("services", data{"name": "stack", "docker_compose_raw": "services: {}", "environment_id": e.ID(), "server_id": 0})
	for _, k := range []string{"service_application", "service_database"} {
		part := d.Create(k+"s", data{"service_id": r.ID(), "name": "example", "image": "example"})
		args := data{"team": 0, "event": "status_changed", k: part.ID()}
		n, err := render(a, app.Job{Args: args})
		if err != nil || n.webhook["resource_uuid"] != part.UUID() || n.resource.UUID() != r.UUID() {
			t.Fatal(k, err)
		}
		args["team"] = 2
		if _, err := render(a, app.Job{Args: args}); err == nil {
			t.Fatal("wrong team")
		}
	}
}

func TestTokenNotices(t *testing.T) {
	a := apptest.New(t)
	for _, event := range []string{"api_token_expiring", "api_token_failing"} {
		n, err := render(a, app.Job{Args: data{"team": 0, "event": event + "_notification", "token_name": "reports", "expires_at": "2027-01-02", "failed_requests": 30, "last_request": "GET /projects"}})
		if err != nil || n.webhook["event"] != event || n.webhook["token_name"] != "reports" || !strings.Contains(n.webhook["message"].(string), "reports") {
			t.Fatal(n.webhook, err)
		}
	}
}

func TestProviderRetry(t *testing.T) {
	a := apptest.New(t)
	for _, x := range []struct {
		code, attempts int
		reply          string
		bad            bool
	}{{429, 3, "", false}, {503, 3, "", false}, {403, 1, "", false}, {400, 1, `{"token":"invalid"}`, true}, {400, 1, `{"message":"too long"}`, false}, {200, 1, "", false}} {
		synctest.Test(t, func(t *testing.T) {
			count := 0
			a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) { count++; return x.code, x.reply })
			start := time.Now()
			err := (notice{}).request(a, app.Job{Context: t.Context()}, "pushover", "https://api.pushover.net/1/messages.json", data{})
			_, bad := err.(badSettings)
			if (err == nil) != (x.code == 200) || bad != x.bad || count != x.attempts || time.Since(start) != time.Duration(count-1)*10*time.Second {
				t.Fatal(x, count, err)
			}
		})
	}
}
func TestTelegramFallback(t *testing.T) {
	a := apptest.New(t)
	r := a.DB.One("telegram_notification_settings", "team_id=0")
	a.DB.Update(r, data{"telegram_token": " test ", "telegram_chat_id": " 123 "})
	calls := 0
	a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
		calls++
		var b data
		if json.NewDecoder(req.Body).Decode(&b) != nil || b["chat_id"] != "123" || req.URL.Path != "/bottest/sendMessage" {
			t.Fatal(b)
		}
		if calls == 1 && b["reply_markup"] != nil {
			return 400, `{"description":"Bad Request: BUTTON_URL_INVALID"}`
		}
		if b["reply_markup"] != nil || b["text"] != "Hello\n\nView: https://example.test" {
			t.Fatal(b)
		}
		return 200, "{}"
	})
	n := notice{telegram: "Hello", buttons: []data{{"text": "View", "url": "https://example.test"}}}
	if err := n.post(a, app.Job{Context: t.Context()}, r, "telegram"); err != nil || calls != 2 {
		t.Fatal(err, calls)
	}
}

func TestCommitDetails(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	p := d.Create("projects", data{"team_id": 0, "name": "demo"})
	e := d.One("environments", "project_id=?", p.ID())
	r := d.Create("applications", data{"name": "demo", "environment_id": e.ID(), "git_repository": "https://github.com/example/demo.git", "git_branch": "main", "build_pack": "static"})
	q := d.Create("application_deployment_queues", data{"application_id": r.ID(), "deployment_uuid": "build", "commit": "abcdef12345", "commit_message": "Fix <script>\n[Verify](https://example.test)"})
	j := app.Job{Args: data{"team": 0, "application": r.ID(), "deployment": q.ID(), "event": "deployment_success"}}
	check := func(enabled, preview bool) {
		t.Helper()
		n, err := render(a, j)
		if err != nil || strings.Contains(n.mail.html, "https://github.com/example/demo/commit/abcdef12345") != enabled || strings.Contains(n.mail.html, "&lt;script&gt;") != enabled || strings.Contains(n.mail.html, " on main") != (enabled && !preview) || strings.Contains(n.mail.html, `href="https://example.test"`) || strings.Contains(n.slack, "abcdef1") {
			t.Fatal(err, n.mail.html)
		}
	}
	check(false, false)
	d.Exec("UPDATE email_notification_settings SET deployment_commit_details_email_notifications=1 WHERE team_id=0")
	check(true, false)
	j.Args["event"] = "deployment_failed"
	d.Update(q, data{"pull_request_id": 7})
	check(true, true)
	d.Update(q, data{"commit": "HEAD", "commit_message": nil})
	check(false, true)
}

func TestMailIdentity(t *testing.T) {
	a := apptest.New(t)
	a.UpdateSettings(data{"resend_enabled": true, "resend_from_address": "account@example.test", "resend_from_name": "Account", "notification_from_name": "Alerts", "notification_from_address": "alerts@example.test"})
	for _, alert := range []bool{false, true} {
		a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
			var payload data
			json.NewDecoder(r.Body).Decode(&payload)
			want := `"Account" <account@example.test>`
			if alert {
				want = `"Alerts" <alerts@example.test>`
			}
			if payload["from"] != want {
				t.Fatal(payload["from"])
			}
			return 200, "{}"
		})
		if err := sendMail(t.Context(), a, a.Settings(), []string{"receiver@example.test"}, email("Subject", "body"), alert); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTelegramTopics(t *testing.T) {
	a := apptest.New(t)
	r := a.DB.One("telegram_notification_settings", "team_id=0")
	for _, event := range []string{"server_patch", "traefik_outdated", "status_change", "deployment_failure"} {
		key := "telegram_notifications_" + event + "_thread_id"
		a.DB.Update(r, data{key: "123"})
		a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
			var b data
			json.NewDecoder(req.Body).Decode(&b)
			if b["message_thread_id"] != "123" {
				t.Fatal(event, b)
			}
			return 200, "{}"
		})
		if err := (notice{event: event}).post(a, app.Job{Context: t.Context()}, r, "telegram"); err != nil {
			t.Fatal(err)
		}
		a.DB.Update(r, data{key: nil})
	}
}

func TestNotificationChannelsEnabled(t *testing.T) {
	a := apptest.New(t)
	for _, ch := range Channels {
		r := a.DB.One(ch+"_notification_settings", "team_id=0")
		key := ch + "_enabled"
		if ch == "email" {
			key = "use_instance_email_settings"
		}
		if Enabled(a.DB, 0, "deployment_failure") {
			t.Fatal(ch)
		}
		a.DB.Update(r, data{key: true, "deployment_failure_" + ch + "_notifications": true})
		if !Enabled(a.DB, 0, "deployment_failure") {
			t.Fatal(ch)
		}
		a.DB.Update(r, data{key: false})
	}
}

func TestBlockedSMTP(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	r := a.DB.One("email_notification_settings", "team_id=0")
	a.DB.Update(r, data{"smtp_enabled": true, "smtp_from_address": "sender@example.test", "smtp_host": "169.254.169.254"})
	err := sendMail(t.Context(), a, r, []string{"recipient@example.test"}, email("Example", "text"), true)
	if err != blockedSMTP {
		t.Fatal(err)
	}
	track(a, r, "email", err)
	if a.DB.Find(r.T.Name, r.ID()).Int("failure_count") != 1 {
		t.Fatal("missing failure")
	}
}
func TestInvitationMarkdown(t *testing.T) {
	a := apptest.New(t)
	a.UpdateSettings(data{"resend_enabled": true, "smtp_from_address": "sender@example.test"})
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		var payload data
		json.NewDecoder(r.Body).Decode(&payload)
		body := payload["html"].(string)
		if strings.Count(body, "<a href=") != 2 || !strings.Contains(body, "[test](https://example.test)") || strings.Contains(body, "<img") {
			t.Fatal(body)
		}
		return 200, "{}"
	})
	if err := Mail(a, "member@example.test", "invitation_link", map[string]string{"team": "[test](https://example.test)<img>", "url": "https://example.test/join"}); err != nil {
		t.Fatal(err)
	}
}
