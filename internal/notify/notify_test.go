package notify

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/smtp"
	"net/textproto"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/store"
)

func TestTargets(t *testing.T) {
	label := strings.Repeat("a", 63)
	for _, host := range []string{"", "  My-Server.EXAMPLE.com ", "123", "1abc", strings.Repeat(label+".", 3) + label[:61]} {
		if err := Validate(nil, "smtp_ehlo_domain", host); err != "" {
			t.Error(host, err)
		}
	}
	for _, host := range []string{".test", "test.", "a..b", "-test", "test-", "a_b", "a;b", "a b", "a@b", "a\nb", "a\r.b", "a\t.b", "evil.com {\n} http://x", label + "b", strings.Repeat("b", 254)} {
		if Validate(nil, "smtp_ehlo_domain", host) == "" {
			t.Error(host)
		}
	}
	a := apptest.New(t)
	for raw, want := range map[string]string{"SMTP.Example.COM.": "smtp.example.com", "[2001:db8::1]": "2001:db8::1", "mail_server": "mail_server"} {
		if smtpHost(raw) != want {
			t.Error(raw)
		}
	}
	for _, host := range []string{"[::1]", "[invalid]", "smtp:25", "smtps://mail.org", "bad host", "a..b", "foo@example.org"} {
		if Validate(a, "smtp_host", host) == "" {
			t.Error(host)
		}
	}
	if Validate(a, "smtp_host", "10.0.1.2") != "" {
		t.Fatal("private SMTP host refused")
	}
	for _, host := range []string{"127.0.0.1", "localhost", "[::1]", "[::ffff:127.0.0.1]", "10.0.0.1", "172.16.0.1", "192.168.0.1", "100.64.0.1", "0.0.0.0", "[2001:db8::1]", "foo.local", "foo.internal", "224.0.0.2", "198.18.0.1"} {
		if Validate(a, "webhook_url", "http://"+host) == "" {
			t.Error(host)
		}
	}
	for _, raw := range []string{"ftp://1.1.1.1", "https://name@1.1.1.1", "https://1.1.1.1.", "//1.1.1.1", "https://bad..example", "http://[::1]"} {
		if Validate(a, "endpoint", raw) == "" {
			t.Error(raw)
		}
	}
	a.HTTP = apptest.HTTP(func(*http.Request) (int, string) { t.Fatal("blocked address reached transport"); return 500, "" })
	for _, host := range []string{"[::ffff:169.254.169.254]", "[64:ff9b:1::7f00:1]"} {
		for _, ch := range []string{"webhook", "slack", "discord"} {
			settings := a.DB.One(ch+"_notification_settings", "team_id=0")
			key := "webhook_url"
			if ch != "webhook" {
				key = ch + "_" + key
			}
			settings.Set(key, "http://"+host+"/")
			if (notice{level: "info"}).post(a, app.Job{Context: t.Context()}, settings, ch) == nil {
				t.Error(ch, host)
			}
		}
	}
	a.UpdateSettings(data{"webhook_allowed_internal_hosts": []string{"10.0.0.0/8", "127.0.0.1", "0.0.0.0/0", "::/0"}})
	for _, host := range []string{"127.0.0.1", "169.254.169.254", "[::ffff:169.254.169.254]", "[fd20:ce::254]", "[fd00:42::42]", "[fe80::1234]", "168.63.129.16", "100.100.100.200", "[fd00:ec2::254]"} {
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

func TestTargetLimit(t *testing.T) {
	a := apptest.New(t)
	const size = 10 << 20
	a.HTTP = apptest.HTTP(func(*http.Request) (int, string) { return 200, strings.Repeat("x", size+1) })
	for range 2 {
		req, _ := http.NewRequest("GET", "https://93.184.216.34", nil)
		res, err := Do(a, req)
		if err != nil {
			t.Fatal(err)
		}
		n, err := io.Copy(io.Discard, res.Body)
		res.Body.Close()
		var limit *http.MaxBytesError
		if n != size || !errors.As(err, &limit) {
			t.Fatal(n, err)
		}
	}
}

func TestChannels(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	configs := map[string]data{"email": {"resend_enabled": true, "resend_from_address": "sender@example.com"}, "telegram": {"telegram_token": "test", "telegram_chat_id": "123"}, "discord": {"discord_webhook_url": "https://discord.example.com"}, "slack": {"slack_webhook_url": "https://hooks.slack.com/test"}, "webhook": {"webhook_url": "https://hook.example.com"}, "pushover": {"pushover_user_key": "test", "pushover_api_token": "app-token"}}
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
		if key == "title" && (body["token"] != "app-token" || body["user"] != "test") {
			t.Error("missing Pushover credentials")
		}
		if key == "event" && (body[key] != "server_unreachable" || body["server_name"] != "localhost") {
			t.Error(body)
		}
		seen[key] = true
		return 200, `{"id":"sent"}`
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

func TestResendDelivery(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	d := a.DB
	r := d.One("email_notification_settings", "team_id=0")
	d.Update(r, data{"resend_enabled": true, "resend_from_address": "alerts@example.test", "resend_api_key": "sample-key", "use_instance_email_settings": false})
	for _, tc := range []struct {
		code       int
		body, want string
	}{
		{200, "{}", "missing email ID"},
		{401, `{"error":{"message":"key restricted"}}`, "restricted permissions"},
		{401, `{"name":"validation_error","message":"API key is invalid"}`, "Invalid Resend"},
		{403, `{"name":"validation_error","message":"unknown domain"}`, "Email validation failed"},
		{422, "{}", "Email validation failed"},
		{429, "{}", "rate limit"},
		{500, "{}", "Failed to send"},
		{200, `{"id":"sent"}`, ""},
	} {
		a.HTTP = apptest.HTTP(func(*http.Request) (int, string) { return tc.code, tc.body })
		err := sendMail(t.Context(), a, r, []string{"member@example.test"}, email("Test", "Body"), false)
		if (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Fatal(tc, err)
		}
	}
	calls := 0
	a.HTTP = apptest.HTTP(func(*http.Request) (int, string) { calls++; return 403, `{"message":"sample-key"}` })
	j := app.Job{Context: t.Context(), Args: data{"team": 0, "channel": "email", "event": "test"}}
	if err := send(a, j); err == nil || !strings.Contains(err.Error(), "Invalid Resend") || d.Find(r.T.Name, r.ID()).Int("failure_count") != 0 {
		t.Fatal(err)
	}
	for range 3 {
		track(a, r, "email", sendMail(t.Context(), a, r, []string{"member@example.test"}, email("Test", "Body"), true))
	}
	current := d.Find(r.T.Name, r.ID())
	if calls != 4 || current.Bool("resend_enabled") || current.Int("failure_count") != 0 || current.Str("resend_api_key") != "sample-key" || d.Exists("audit_events", "metadata LIKE '%sample-key%'") {
		t.Fatal(calls, current.Bool("resend_enabled"))
	}
}

func TestFailures(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	for _, tc := range []struct {
		ch   string
		code int
		body string
	}{
		{"discord", 404, "{}"}, {"slack", 410, "channel_is_archived"}, {"telegram", 401, "{}"}, {"telegram", 404, "{}"}, {"telegram", 400, `{"description":"Bad Request: chat not found"}`}, {"pushover", 400, `{"token":"invalid"}`}, {"pushover", 400, `{"user":"invalid"}`}, {"webhook", 404, "{}"},
	} {
		ch := tc.ch
		r := a.DB.One(ch+"_notification_settings", "team_id=0")
		key := ch + "_enabled"
		a.DB.Update(r, data{key: true})
		get := func() int64 { return a.DB.Find(r.T.Name, r.ID()).Int("failure_count") }
		respond := func(code int, body string) {
			a.HTTP = apptest.HTTP(func(*http.Request) (int, string) { return code, body })
			var err error
			synctest.Test(t, func(t *testing.T) {
				err = notice{}.request(a, app.Job{Context: t.Context()}, ch, "https://example.com", data{})
			})
			track(a, r, ch, err)
		}
		for _, code := range []int{429, 500, 400} {
			respond(code, `{"description":"can't parse entities","message":"too long"}`)
		}
		if get() != 0 {
			t.Error(ch, "counted temporary error")
		}
		respond(tc.code, tc.body)
		respond(200, "")
		if get() != 0 {
			t.Error(ch, "successful delivery")
		}
		for i := range 3 {
			respond(tc.code, tc.body)
			if got := get(); got != int64((i+1)%3) {
				t.Fatal(ch, i, got)
			}
		}
		if a.DB.Find(r.T.Name, r.ID()).Bool(key) || !a.DB.Exists("audit_events", "event=?", "notifications."+ch+".auto_disabled") {
			t.Fatal(ch, "still enabled or no audit")
		}
	}
	if a.DB.Value("SELECT count(*) FROM jobs WHERE kind='notify'") != int64(8) {
		t.Error("missing channel disabled notices")
	}
}

func TestTransactional(t *testing.T) {
	a := apptest.New(t)
	a.UpdateSettings(data{"resend_enabled": true, "smtp_from_address": "sender@example.com"})
	from := ""
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		from = body["from"].(string)
		if !strings.HasPrefix(body["subject"].(string), "Lighter: ") || strings.Contains(body["html"].(string), "<script>") || body["text"] == nil {
			t.Error(body)
		}
		return 200, `{"id":"sent"}`
	})
	for _, event := range []string{"invitation_link", "magic_link", "email_verification", "reset_password", "email_change_verification", "test"} {
		if err := Mail(a, "user@example.com", event, map[string]string{"url": "https://example.com/verify", "team": "<script>"}); err != nil {
			t.Error(err)
		}
	}
	for _, tc := range []struct {
		values data
		want   string
	}{
		{data{"smtp_from_name": "   "}, `"Lighter" <sender@example.com>`},
		{data{"smtp_from_name": "Demo"}, `"Demo" <sender@example.com>`},
		{data{"resend_from_name": "Test", "resend_from_address": "other@example.org"}, `"Test" <other@example.org>`},
		{data{"smtp_from_address": "", "resend_from_address": ""}, ""},
	} {
		a.UpdateSettings(tc.values)
		from = ""
		if err := Mail(a, "user@example.com", "test", nil); (err != nil) != (tc.want == "") || from != tc.want {
			t.Error(from, err)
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

func TestRecipientScope(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	d := a.DB
	p := d.Create("projects", data{"name": "project", "team_id": 0})
	e := d.One("environments", "project_id=?", p.ID())
	r := d.Create("applications", data{"name": "app", "build_pack": "dockerimage", "environment_id": e.ID(), "git_repository": "", "git_branch": ""})
	task := d.Create("scheduled_tasks", data{"team_id": 0, "application_id": r.ID(), "name": "task", "frequency": "daily", "command": "true"})
	for name, uuid := range map[string]string{"reader": r.UUID(), "outside": "different"} {
		u := d.Create("users", data{"email": name + "@example.org", "name": name, "password": "x"})
		d.Create("team_user", data{"user_id": u.ID(), "team_id": 0, "role": "member", "access": []data{{"scope": "resource", "uuid": uuid, "levels": []string{"read"}}}})
	}
	d.Update(d.One("email_notification_settings", "team_id=0"), data{"resend_enabled": true, "smtp_from_address": "from@example.org", "use_instance_email_settings": false, "scheduled_task_failure_email_notifications": true})
	full, limited := 0, 0
	a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
		var m struct {
			To   []string
			Text string
		}
		json.NewDecoder(req.Body).Decode(&m)
		if len(m.To) != 1 || m.To[0] == "outside@example.org" {
			t.Error(m.To)
			return 400, ""
		}
		if m.To[0] == "reader@example.org" {
			if strings.Contains(m.Text, "private-output") {
				t.Error("output disclosed")
			}
			limited++
			if limited == 1 {
				return 503, ""
			}
		} else {
			full++
		}
		return 200, `{"id":"sent"}`
	})
	j := app.Job{Context: t.Context(), Args: data{"event": "task_failed", "task": task.ID(), "team": 0, "output": "private-output"}}
	synctest.Test(t, func(t *testing.T) {
		j.Context = t.Context()
		if err := send(a, j); err != nil || full != 1 || limited != 2 {
			t.Fatal(err, full, limited)
		}
	})
}

func TestServerClaims(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	d := a.DB
	h := d.Create("servers", data{"team_id": 0, "private_key_id": 0, "name": "test", "ip": "192.0.2.12"})
	d.Update(d.One("webhook_notification_settings", "team_id=0"), data{"webhook_enabled": true, "webhook_url": "https://hook.example.com", "server_disk_usage_webhook_notifications": true, "server_unreachable_webhook_notifications": true})
	calls := 0
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		calls++
		if calls%2 == 1 {
			return 400, ""
		}
		return 200, "{}"
	})
	for i, event := range []string{"high_disk_usage", "unreachable"} {
		j := app.Job{Context: t.Context(), Args: data{"team": 0, "server": h.ID(), "event": event, "disk_usage": 92, "threshold": 90}}
		if send(a, j) == nil || send(a, j) != nil || send(a, j) != nil || calls != (i+1)*2 {
			t.Fatal(event, calls)
		}
	}
	d.Delete(h)
	for _, name := range []string{app.Class("servers"), app.Class("scheduled_database_backups"), "missing"} {
		d.Create("notification_throttles", data{"notifiable_type": name, "notifiable_id": 99999, "notification": "test", "sent_at": store.Now()})
	}
	a.Jobs.Push("cleanup_instance_stuffs", nil)
	a.Jobs.Drain()
	if d.Count("notification_throttles", "1") != 2 {
		t.Fatal("orphan cleanup removed live claims")
	}
	d.Purge(h)
	if d.Count("notification_throttles", "1") != 0 {
		t.Fatal("claims after purge")
	}
}

func TestWebhookEvents(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	d := a.DB
	d.Update(d.One("webhook_notification_settings", "team_id=0"), data{"webhook_enabled": true, "webhook_url": "https://hook.example.com"})
	p := d.Create("projects", data{"name": "project", "team_id": 0})
	e := d.One("environments", "project_id=?", p.ID())
	db := d.Create("standalone_postgresqls", data{"environment_id": e.ID(), "name": "demo", "postgres_password": "fixture", "destination_id": 0, "destination_type": app.Class("standalone_dockers")})
	var got data
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Fatal(err)
		}
		return 200, "{}"
	})
	for _, tc := range []struct {
		args       data
		event, key string
		want       any
	}{
		{data{"event": "ssl_expiration_notification", "resources": []any{data{"table": db.T.Name, "id": db.ID()}}}, "ssl_certificate_renewal", "resources", []any{"demo"}},
		{data{"event": "api_token_expiring_notification", "token_name": "ci-token"}, "api_token_expiring", "token_name", "ci-token"},
		{data{"event": "general_notification", "message": "Something happened"}, "general", "message", "Something happened"},
	} {
		got = nil
		tc.args["team"] = 0
		if err := send(a, app.Job{Context: t.Context(), Args: tc.args}); err != nil || got["event"] != tc.event || !reflect.DeepEqual(got[tc.key], tc.want) || tc.args["server"] != nil && got["server_uuid"] != d.Find("servers", 0).UUID() {
			t.Error(tc.event, err, got)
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
		if calls == 1 {
			markup, ok := b["reply_markup"].(data)
			if !ok || !reflect.DeepEqual(markup["inline_keyboard"], []any{[]any{data{"text": "View", "url": "https://example.test"}}}) {
				t.Fatal("expected a nested keyboard object", b)
			}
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
	const name = `"Advanced Digital Marketing LTDA"`
	const address = " <contact@advanceddigitalmarketingltda.com>"
	for host, want := range map[string]string{"smtp.protonmail.ch": name + address, "smtp.example.com": name + "\r\n" + address} {
		if got := smtpSender(host, name+address); got != want {
			t.Errorf("%s: %q", host, got)
		}
	}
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
			return 200, `{"id":"sent"}`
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
	if err != errBlockedSMTP {
		t.Fatal(err)
	}
	track(a, r, "email", err)
	if a.DB.Find(r.T.Name, r.ID()).Int("failure_count") != 1 {
		t.Fatal("missing failure")
	}
	a.UpdateSettings(data{"webhook_allow_localhost": true, "webhook_allowed_internal_hosts": []string{"127.0.0.1"}})
	for _, host := range []string{"mail_server", "smtp.example.com.", "SMTP.Example.COM", "missing.example.com"} {
		ips, why := resolveHost(t.Context(), a, strings.TrimSuffix(host, "."), true, "", func(_ context.Context, _, name string) ([]netip.Addr, error) {
			if name == "mail_server" || name == "smtp.example.com" {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			}
			return nil, nil
		})
		if host == "missing.example.com" {
			if why != "could not be resolved." {
				t.Fatal(why)
			}
		} else if why != "" || len(ips) != 1 || !ips[0].IsLoopback() {
			t.Error(host, ips, why)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r = a.DB.Find(r.T.Name, r.ID())
	a.DB.Update(r, data{"smtp_host": "missing.invalid", "failure_count": 0})
	err = sendMail(ctx, a, r, []string{"recipient@example.test"}, email("Example", "text"), true)
	if err == nil || err == errBlockedSMTP {
		t.Fatal("unresolved host treated as a permanent failure")
	}
	track(a, r, "email", err)
	if a.DB.Find(r.T.Name, r.ID()).Int("failure_count") != 0 {
		t.Fatal("DNS failure counted")
	}
}
func TestInvitationMarkdown(t *testing.T) {
	a := apptest.New(t)
	a.UpdateSettings(data{"resend_enabled": true, "smtp_from_address": "sender@example.test"})
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		var payload data
		json.NewDecoder(r.Body).Decode(&payload)
		body := payload["html"].(string)
		if strings.Count(body, "<a href=") != 1 || !strings.Contains(body, "[test](https://example.test)") || strings.Contains(body, "<img") {
			t.Fatal(body)
		}
		return 200, `{"id":"sent"}`
	})
	if err := Mail(a, "member@example.test", "invitation_link", map[string]string{"team": "[test](https://example.test)<img>", "url": "https://example.test/join"}); err != nil {
		t.Fatal(err)
	}
}

func TestInvitationText(t *testing.T) {
	a := apptest.New(t)
	a.UpdateSettings(data{"resend_enabled": true, "smtp_from_address": "sender@example.test", "smtp_from_name": "Example Sender"})
	for _, name := range []string{"[Alert](https://invalid.test)", "![Image](https://invalid.test)", "Ops\n\n# Fake", "**Ops**", "Zoë O'Brien", "[click here](https://example.test/invite)"} {
		a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
			var m data
			if err := json.NewDecoder(req.Body).Decode(&m); err != nil {
				t.Fatal(err)
			}
			html := m["html"].(string)
			if !strings.Contains(m["from"].(string), "Example Sender") || !strings.Contains(html, "&quot;"+strings.ReplaceAll(strings.Join(strings.Fields(name), " "), "'", "&#39;")+"&quot;") || strings.Count(html, "<a href=") != 1 {
				t.Error(name, html)
			}
			return 200, `{"id":"sent"}`
		})
		if err := Mail(a, "guest@example.test", "invitation_link", map[string]string{"team": name, "url": "https://example.test/invite"}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTeamChannels(t *testing.T) {
	a := apptest.New(t)
	for _, ch := range Channels {
		r := a.DB.One(ch+"_notification_settings", "team_id=0")
		key := ch + "_enabled"
		if ch == "email" {
			key = "smtp_enabled"
		}
		if Enabled(a.DB, 0, "test") {
			t.Fatal("enabled by default")
		}
		a.DB.Update(r, data{key: true})
		if !Enabled(a.DB, 0, "test") {
			t.Error(ch)
		}
		a.DB.Update(r, data{key: false})
	}
}

func TestSMTPModes(t *testing.T) {
	for _, tc := range []struct {
		mode, port      string
		implicit, start bool
	}{
		{"none", "25", false, false}, {"none", "465", false, false}, {"tls", "25", true, false}, {"tls", "587", true, false}, {"", "465", true, false}, {"starttls", "587", false, true}, {"", "25", false, true},
	} {
		i, s := smtpModes(tc.mode, tc.port)
		if i != tc.implicit || s != tc.start {
			t.Error(tc)
		}
	}
}

func TestSMTPAddress(t *testing.T) {
	for _, tc := range []struct{ host, target, address, want string }{
		{"Mail.Example.org.", "192.0.2.1", "192.0.2.1:25", "mail.example.org"},
		{"mail.example.org", "2001:db8::1", "[2001:db8::1]:25", "mail.example.org"},
		{"[2001:db8::1]", "2001:db8::1", "[2001:db8::1]:25", "2001:db8::1"},
		{"2001:db8::1", "2001:db8::1", "[2001:db8::1]:25", "2001:db8::1"},
	} {
		address, cfg := smtpAddress(smtpHost(tc.host), tc.target, "25")
		if address != tc.address || cfg.ServerName != tc.want || cfg.InsecureSkipVerify {
			t.Error(tc)
		}
	}
}

func TestMailRetries(t *testing.T) {
	for _, tc := range []struct {
		failure  error
		attempts int
		want     error
	}{
		{errSMTPTemporary, 5, errSMTPTemporary}, {status(429), 5, status(429)}, {status(422), 1, status(422)}, {errBlockedSMTP, 1, errBlockedSMTP}, {&textproto.Error{Code: 535}, 1, errSMTPAuth}, {&textproto.Error{Code: 530}, 1, errSMTPAuth},
	} {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			attempts := 0
			err := retryMail(t.Context(), func() error { attempts++; return tc.failure })
			if attempts != tc.attempts || err != tc.want || time.Since(start) != time.Duration(attempts*(attempts-1)*5)*time.Second {
				t.Fatal(tc, err, attempts)
			}
		})
	}
}

func TestWebhookDNS(t *testing.T) {
	a := apptest.New(t)
	for _, trusted := range []bool{false, true} {
		if trusted {
			a.UpdateSettings(data{"webhook_allowed_internal_hosts": []string{"minio"}})
		}
		for _, address := range []string{"1.1.1.1", "10.0.0.5", "::ffff:10.0.0.5", "169.254.169.254"} {
			_, reason := resolveHost(t.Context(), a, "minio", false, "", func(context.Context, string, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr(address)}, nil
			})
			if (reason == "") != (address == "1.1.1.1" || trusted && address != "169.254.169.254") {
				t.Error(trusted, address, reason)
			}
		}
	}
	for _, custom := range []bool{true, false} {
		var calls []string
		ips := webhookIPs(t.Context(), "host.example", "[2001:db8::1], 1.1.1.1", func(ctx context.Context, network, host, ns string) []netip.Addr {
			calls = append(calls, ns)
			if ns == "" {
				return []netip.Addr{netip.MustParseAddr("10.0.0.1")}
			}
			if custom {
				return []netip.Addr{netip.MustParseAddr("8.8.8.8")}
			}
			return nil
		})
		if calls[0] != "2001:db8::1" || calls[1] != "1.1.1.1" || (len(calls) == 2) != custom || ips[0].IsPrivate() == custom {
			t.Fatal(calls, ips)
		}
	}
}

func TestSMTPGreeting(t *testing.T) {
	a := apptest.New(t)
	a.UpdateSettings(data{"smtp_ehlo_domain": "instance.example.org", "webhook_allow_localhost": true, "webhook_allowed_internal_hosts": []string{"127.0.0.1"}})
	for _, domain := range []string{"team.example.org", ""} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		s := a.DB.One("email_notification_settings", "team_id=0")
		s.Set("smtp_enabled", true).Set("smtp_from_address", "from@example.org").Set("smtp_host", "127.0.0.1").Set("smtp_port", ln.Addr().(*net.TCPAddr).Port).Set("smtp_encryption", "none").Set("smtp_ehlo_domain", domain).Set("smtp_timeout", 1)
		done := make(chan error, 1)
		go func() {
			done <- sendOnce(t.Context(), a, s, []string{"recipient@example.org"}, email("Hello", "body"), false)
		}()
		ln.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second))
		conn, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		c := textproto.NewConn(conn)
		c.PrintfLine("220 Ready")
		if domain == "" {
			domain = "instance.example.org"
		}
		if line, err := c.ReadLine(); err != nil || line != "EHLO "+domain {
			t.Fatal(line, err)
		}
		c.PrintfLine("250-localhost")
		c.PrintfLine("250 STARTTLS")
		if line, err := c.ReadLine(); err != nil || !strings.HasPrefix(line, "MAIL FROM:") {
			t.Fatal(line, err)
		}
		select {
		case err := <-done:
			var e net.Error
			if !errors.As(err, &e) || !e.Timeout() {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("SMTP timeout ignored")
		}
	}
}

func TestCommitMessageText(t *testing.T) {
	a := apptest.New(t)
	n := notice{mail: email("Deployment", "Deployment logs: test")}
	n.mail.html = "<hr />"
	row := a.DB.New("application_deployment_queues", data{"commit_message": "<img>\xff[link](https://example.test)" + strings.Repeat("é", 1100) + "end-marker"})
	n.commitDetails(a.DB, row)
	if !strings.Contains(n.mail.html, "&lt;img&gt;�[link]") || strings.Contains(n.mail.html, "<a ") || strings.Contains(n.mail.text, "end-marker") || !strings.Contains(n.mail.text, "é...") {
		t.Fatal("unsafe or unbounded commit text")
	}
}

func TestBucketHost(t *testing.T) {
	a := apptest.New(t)
	lookup := func(_ context.Context, _, host string) ([]netip.Addr, error) {
		if host != "backups.minio.lan" {
			t.Fatal(host)
		}
		return []netip.Addr{netip.MustParseAddr("10.0.1.1")}, nil
	}
	for _, tc := range []struct {
		allowed, endpoint string
		want              bool
	}{{"", "minio.lan", false}, {"other.lan", "minio.lan", false}, {"minio.lan", "", false}, {"minio.lan", "minio.lan", true}} {
		a.UpdateSettings(data{"webhook_allowed_internal_hosts": []string{tc.allowed}})
		ips, why := resolveHost(t.Context(), a, "backups.minio.lan", false, tc.endpoint, lookup)
		if (why == "") != tc.want || tc.want && (len(ips) != 1 || ips[0].String() != "10.0.1.1") {
			t.Error(tc, ips, why)
		}
	}
	a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) { return 200, "" })
	req, _ := http.NewRequest("GET", "https://backups.minio.lan/", nil)
	if _, err := DoBucket(a, req, "https://user@minio.lan", "backups"); err == nil {
		t.Fatal("credentials accepted")
	}
}

type offlineProvider struct{}

func (offlineProvider) RoundTrip(r *http.Request) (*http.Response, error) {
	return nil, errors.New("unreachable " + r.URL.String())
}

func TestProviderErrorRedaction(t *testing.T) {
	a := apptest.New(t)
	a.HTTP = &http.Client{Transport: offlineProvider{}}
	for _, ch := range []string{"telegram", "webhook"} {
		synctest.Test(t, func(t *testing.T) {
			err := notice{}.request(a, app.Job{Context: t.Context()}, ch, "https://example.test/secret-path", data{})
			if err == nil || strings.Contains(err.Error(), "secret-path") {
				t.Error(ch, err)
			}
		})
	}
	Register(a)
	r := a.DB.One("telegram_notification_settings", "team_id=0")
	a.DB.Update(r, data{"telegram_enabled": true})
	a.HTTP = apptest.HTTP(func(*http.Request) (int, string) { return 401, `{"description":"provider-secret"}` })
	for range 3 {
		track(a, r, "telegram", notice{}.request(a, app.Job{Context: t.Context()}, "telegram", "https://example.test/secret-path", data{}))
	}
	if a.DB.Find(r.T.Name, r.ID()).Bool("telegram_enabled") || a.DB.Value("SELECT 1 FROM jobs WHERE args LIKE '%provider-secret%'") != nil || a.DB.Exists("audit_events", "metadata LIKE '%provider-secret%'") {
		t.Fatal("provider failure disclosure")
	}
}

func TestRestartLinks(t *testing.T) {
	a := apptest.New(t)
	a.URL = "https://example.com"
	d := a.DB
	project := d.Create("projects", data{"name": "shop", "team_id": 0})
	e := d.One("environments", "project_id=?", project.ID())
	r := d.Create("applications", data{"name": "web", "environment_id": e.ID(), "git_repository": "a/b", "git_branch": "main", "build_pack": "railpack"})
	preview := d.Create("application_previews", data{"application_id": r.ID(), "pull_request_id": 4, "pull_request_html_url": "https://example.com/4"})
	svc := d.Create("services", data{"name": "stack", "docker_compose_raw": "services: {}", "environment_id": e.ID(), "server_id": 0})
	part := d.Create("service_applications", data{"name": "worker", "service_id": svc.ID(), "image": "busybox"})
	db := d.Create("standalone_postgresqls", data{"name": "pg", "environment_id": e.ID(), "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "postgres_password": "test"})
	base := a.URL + "/project/" + project.UUID() + "/environment/" + e.UUID() + "/"
	for _, tc := range []struct {
		args data
		path string
	}{
		{data{"application": r.ID()}, "application/" + r.UUID()},
		{data{"preview": preview.ID()}, "application/" + r.UUID()},
		{data{"service_application": part.ID()}, "service/" + svc.UUID()},
		{data{"database_id": db.ID(), "database_table": db.T.Name}, "database/" + db.UUID()},
	} {
		tc.args["team"], tc.args["event"] = 0, "restart_limit_reached"
		n, err := render(a, app.Job{Args: tc.args})
		if err != nil || n.webhook["url"] != base+tc.path || !strings.Contains(n.slack, "*Project:* shop") {
			t.Error(tc.path, n.webhook, err)
		}
	}
}

func TestSMTPLogin(t *testing.T) {
	for name, tc := range map[string]struct {
		server smtp.ServerInfo
		clear  bool
		want   string // the method, or empty when the password stays here
	}{
		"plain":                {smtp.ServerInfo{Name: "mail", TLS: true, Auth: []string{"LOGIN", "PLAIN"}}, false, "PLAIN"},
		"only login":           {smtp.ServerInfo{Name: "mail", TLS: true, Auth: []string{"LOGIN", "XOAUTH2"}}, false, "LOGIN"},
		"encryption went away": {smtp.ServerInfo{Name: "mail", Auth: []string{"PLAIN"}}, false, ""},
		"no encryption chosen": {smtp.ServerInfo{Name: "mail", Auth: []string{"PLAIN"}}, true, "PLAIN"},
		"other server":         {smtp.ServerInfo{Name: "other", TLS: true, Auth: []string{"PLAIN"}}, true, ""},
	} {
		l := &smtpLogin{user: "me", password: "sample", host: "mail", clear: tc.clear}
		method, first, err := l.Start(&tc.server)
		if method != tc.want || (err != nil) != (tc.want == "") || (string(first) == "\x00me\x00sample") != (tc.want == "PLAIN") {
			t.Error(name, method, string(first), err)
		}
	}
	l := &smtpLogin{user: "me", password: "sample"}
	for question, want := range map[string]string{"Username:": "me", "Password:": "sample", "Pin:": ""} {
		if got, err := l.Next([]byte(question), true); string(got) != want || (err != nil) != (want == "") {
			t.Error(question, string(got), err)
		}
	}
}

// Discord and Pushover refuse a message with a long output, and then nobody hears of the failure.
func TestBrief(t *testing.T) {
	long := "step 1 " + strings.Repeat("é", 5000) + " disk full"
	got := brief(long)
	if n := len([]rune(got)); n > 800 || !strings.HasPrefix(got, "step 1") || !strings.HasSuffix(got, "disk full") {
		t.Error(n, got)
	}
	if brief("short") != "short" {
		t.Error("cuts a short output")
	}
}
