package notify

import (
	"bufio"
	"bytes"
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/store"
)

// ours puts the name of the fork in a recording of the official messages. The fork has no support address.
func ours(line []byte) []byte {
	line = bytes.ReplaceAll(line, []byte(`<p><a href=\"https://coolify.io/docs/contact\">Contact Support</a></p>\n\n`), nil)
	return bytes.ReplaceAll(line, []byte("Coolify"), []byte("Jangada"))
}

func TestServerNotifications(t *testing.T) {
	a := apptest.New(t)
	a.URL = "https://example.com"
	a.DB.Update(a.DB.Find("servers", 0), data{"name": "example", "uuid": "server-id"})
	d := a.DB
	instance := d.Create("scheduled_database_backups", data{"team_id": 0, "database_type": "instance", "database_id": 0, "frequency": "daily"})
	for _, event := range []string{"backup_success", "backup_failed"} {
		n, err := render(a, app.Job{Args: data{"team": 0, "event": event, "backup_id": instance.ID()}})
		if err != nil || n.webhook["url"] != "https://example.com/settings/backup" {
			t.Fatal(event, err, n.webhook)
		}
	}
	project := d.Create("projects", data{"name": "example", "team_id": 0, "uuid": "project-id"})
	e := d.One("environments", "project_id=?", project.ID())
	d.Update(e, data{"uuid": "env-id"})
	r := d.Create("applications", data{"name": "demo", "uuid": "app-id", "environment_id": e.ID(), "git_repository": "a/b", "git_branch": "main", "build_pack": "nixpacks", "ports_exposes": "80", "fqdn": "https://demo.example.com"})
	task := d.Create("scheduled_tasks", data{"name": "run", "uuid": "task-id", "application_id": r.ID(), "team_id": 0, "frequency": "daily", "command": "echo done", "consecutive_failures": 1})
	db := d.Create("standalone_postgresqls", data{"name": "store", "uuid": "db-id", "environment_id": e.ID(), "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "postgres_password": "fixture"})
	backup := d.Create("scheduled_database_backups", data{"team_id": 0, "uuid": "backup-id", "database_id": db.ID(), "database_type": app.Class(db.T.Name), "frequency": "daily", "missing_backup_notification_days": 3})
	volume := d.Create("local_persistent_volumes", data{"resource_type": app.Class("applications"), "resource_id": r.ID(), "mount_path": "/data", "name": "data"})
	storage := d.Create("scheduled_volume_backups", data{"team_id": 0, "uuid": "volume-id", "backupable_id": volume.ID(), "backupable_type": app.Class(volume.T.Name), "frequency": "daily", "missing_backup_notification_days": 3})
	for _, warning := range []bool{false, true} {
		n, err := render(a, app.Job{Args: data{"event": "volume_backup_success", "team": 0, "backup_id": storage.ID(), "output": "private warning", "upload_failed": warning}})
		if err != nil || n.event != "backup_failure" || !strings.Contains(n.mail.html, "private warning") || strings.Contains(n.withoutOutput.text+n.withoutOutput.html, "private warning") {
			t.Fatal("storage warning redaction", err)
		}
	}
	file, err := os.Open("testdata/server.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	lines := bufio.NewScanner(file)
	count := 0
	for lines.Scan() {
		count++
		var row struct {
			Name    string
			Discord struct {
				Title, Description string
				IsCritical         bool
				Color              int
				Fields             []data
			}
			Slack    struct{ Title, Description, Color string }
			Pushover struct{ Title, Message, Level string }
			Telegram struct {
				Message string
				Buttons []data
			}
			Webhook data
			Mail    struct{ Subject, HTML string }
		}
		if err := json.Unmarshal(ours(lines.Bytes()), &row); err != nil {
			t.Fatal(err)
		}
		t.Run(row.Name, func(t *testing.T) {
			args := data{"team": 0, "event": row.Name}
			if row.Name != "test" {
				args["server"] = 0
			}
			switch row.Name {
			case "restart_limit_reached", "status_changed":
				args = data{"team": 0, "event": row.Name, "application": r.ID()}
				d.Update(r, data{"restart_count": 3, "max_restart_count": 3})
			case "ssl_expiration_notification":
				args = data{"event": row.Name, "team": 0, "resources": []any{data{"table": db.T.Name, "id": db.ID()}}}
			case "traefik_version_outdated":
				d.Update(d.Find("servers", 0), data{"traefik_outdated_info": data{"current": "3.1.1", "latest": "3.1.2", "type": "patch_update"}})
			case "server_patch_check":
				args["patch_data"] = data{"total_updates": 2, "security_updates": 1, "osId": "ubuntu", "package_manager": "apt"}
			case "vulnerability_digest":
				args = data{"team": 0, "event": row.Name, "resources": []any{data{"resource_type": app.Class("applications"), "resource_id": r.ID(), "status": "check_needed"}}}
			case "exploited_problem_found":
				args = data{"team": 0, "event": row.Name, "resource_type": app.Class("applications"), "resource_id": r.ID(), "count": 1, "exploited": true, "why": []any{data{"package": "test", "version": "1", "severity": "high", "displayId": "CVE-2025-0001", "kev": true}}}
			case "backup_success", "backup_failed", "backup_success_with_s3_warning", "backup_missing":
				delete(args, "server")
				args["backup_id"], args["database_type"] = backup.ID(), "users"
				if row.Name == "backup_failed" || row.Name == "backup_success_with_s3_warning" {
					args["output"] = "Result"
				}
			case "volume_backup_success", "volume_backup_failed", "volume_backup_missing", "recovery_failed":
				delete(args, "server")
				args["backup_id"] = storage.ID()
				if row.Name == "volume_backup_failed" {
					args["output"] = "Result"
				}
				if row.Name == "recovery_failed" {
					args["execution_id"] = d.Create("scheduled_volume_backup_executions", data{"uuid": "exec-id", "scheduled_volume_backup_id": storage.ID(), "recovery_error": "unknown"}).ID()
				}
			case "scheduled_job_recovered":
				args = data{"team": 0, "event": row.Name, "title": "Scheduled task (run)", "webhook_event": "task_recovered"}
			case "general_notification":
				args = data{"team": 0, "event": row.Name, "message": "Result", "success": true}
			case "task_success", "task_failed":
				delete(args, "server")
				args["task"], args["output"] = task.ID(), "Result"
			case "deployment_success", "deployment_failed":
				delete(args, "server")
				args["application"], args["deployment_uuid"] = r.ID(), "deploy-id"
			case "api_token_expiring_notification", "api_token_failing_notification":
				delete(args, "server")
				args["token_name"], args["expires_at"], args["failed_requests"], args["last_request"] = "demo", "2030-05-01 12:00:00", 12, "GET /resources"
			case "container_restarted":
				args["container_name"] = "web"
			case "hetzner_deletion_failed":
				delete(args, "server")
				args["hetzner_server_id"], args["error"] = 42, "Result"
			case "high_disk_usage":
				args["disk_usage"], args["threshold"] = 93, 90
			case "docker_cleanup_failed", "docker_cleanup_success":
				args["message"] = "Result"
			}
			n, err := render(a, app.Job{Args: args})
			if err != nil {
				t.Fatal(err)
			}
			check := func(channel, got, want string) {
				if got != want {
					t.Errorf("%s: got %q, want %q", channel, got, want)
				}
			}
			if discordColors[n.severity("discord")] != row.Discord.Color || slackColors[n.severity("slack")] != row.Slack.Color || n.severity("pushover") != row.Pushover.Level {
				t.Error("colors", n.level, n.webhook["event"])
			}
			check("discord fields", string(store.AppendJSON(nil, append([]data{}, n.fields...))), string(store.AppendJSON(nil, row.Discord.Fields)))
			check("buttons", string(store.AppendJSON(nil, append([]data{}, n.telegramButtons()...))), string(store.AppendJSON(nil, append([]data{}, row.Telegram.Buttons...))))
			check("discord", n.discordTitle+n.discord, row.Discord.Title+row.Discord.Description)
			if n.critical != row.Discord.IsCritical {
				t.Error("critical flag")
			}
			check("pushover", n.pushTitle+n.push, row.Pushover.Title+row.Pushover.Message)
			check("slack", n.title+n.slack, row.Slack.Title+row.Slack.Description)
			check("telegram", n.telegram, row.Telegram.Message)
			check("webhook", string(store.AppendJSON(nil, n.webhook)), string(store.AppendJSON(nil, row.Webhook)))
			check("subject", n.mail.subject, row.Mail.Subject)
			check("html", n.mail.html, row.Mail.HTML)
		})
	}
	d.Update(r, data{"name": "*bold* & [link](https://evil.example)"})
	n, err := render(a, app.Job{Args: data{"team": 0, "event": "vulnerability_digest", "resources": []any{data{"resource_type": app.Class("applications"), "resource_id": r.ID(), "status": "check_needed"}},
		"ignores": []any{data{"id": "CVE-2026-0300", "package": "curl", "resource": nil, "expires_at": "2027-01-02"}}, "servers": []any{0, 999}}})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string][2]string{
		"discord":  {n.discord, "\\*bold\\* & \\[link\\]\\(https://evil.example\\)](https://example.com/"},
		"slack":    {n.slack, "|*bold* &amp; [link](https://evil.example)>: Check needed.\nAn ignore ends within 7 days.\nImage scans failed for 2 days on example.\n\n<"},
		"pushover": {n.push, ">*bold* &amp; [link](https://evil.example)</a>"},
		"telegram": {n.telegram, "\nAn ignore ends within 7 days.\nImage scans failed for 2 days on example."},
		"ignore":   {n.mail.html, "<li>CVE-2026-0300 in curl on all resources, ends on 2027-01-02</li>"},
		"server":   {n.mail.html, "<h2>Servers whose scans failed for 2 days</h2>\n<ul>\n<li><a href=\"https://example.com/server/server-id\">example</a></li>"},
		"webhook":  {string(store.AppendJSON(nil, n.webhook)), `"servers_failing":[{"name":"example","url":"https://example.com/server/server-id"}]`},
	} {
		if !strings.Contains(tc[0], tc[1]) {
			t.Errorf("%s: %s", name, tc[0])
		}
	}
	if n.webhook["ignores_ending"] != true || strings.Contains(n.slack+n.telegram, "CVE-") {
		t.Error("chats name no problems", n.slack)
	}
	if lines.Err() != nil || count != 32 {
		t.Fatal(count, lines.Err())
	}
}

func TestNotificationCooldown(t *testing.T) {
	d := apptest.New(t).DB
	n := notice{resource: d.Find("servers", 0)}
	now := store.Now()
	for event, period := range map[string]time.Duration{"status_changed": 15 * time.Minute, "container_restarted": time.Hour, "docker_cleanup_failed": 24 * time.Hour} {
		j := app.Job{Args: data{"event": event, "container_name": "demo"}}
		if !n.claim(d, j, now) || n.claim(d, j, now.Add(period-time.Second)) || !n.claim(d, j, now.Add(period)) {
			t.Error(event)
		}
	}
}

func TestTransactionalTemplates(t *testing.T) {
	a := apptest.New(t)
	a.UpdateSettings(data{"resend_enabled": true, "smtp_from_address": "sender@example.com"})
	f, err := os.Open("testdata/mail.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows := bufio.NewScanner(f)
	count := 0
	for rows.Scan() {
		var row struct{ Name, HTML string }
		if err := json.Unmarshal(ours(rows.Bytes()), &row); err != nil {
			t.Fatal(err)
		}
		a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
			var mail struct{ HTML string }
			if err := json.NewDecoder(r.Body).Decode(&mail); err != nil || mail.HTML != row.HTML {
				t.Errorf("%s: %v %q", row.Name, err, mail.HTML)
			}
			count++
			return 200, `{"id":"sent"}`
		})
		if err := Mail(a, "user@example.com", row.Name, map[string]string{"url": "https://example.com/verify", "team": "Example", "code": "123456"}); err != nil {
			t.Fatal(err)
		}
	}
	if rows.Err() != nil || count != 5 {
		t.Fatal(count, rows.Err())
	}
}

func TestPatchLinks(t *testing.T) {
	a := apptest.New(t)
	a.URL = "https://unused.example"
	a.UpdateSettings(data{"public_ipv4": "192.0.2.1"})
	h := a.DB.Find("servers", 0)
	for _, reason := range []string{"", "package manager failed"} {
		want := "http://192.0.2.1:8000/server/" + h.UUID() + "/security/patches"
		event := "server_patch_check"
		if reason != "" {
			event += "_error"
		}
		j := app.Job{Context: t.Context(), Args: data{"team": 0, "event": "server_patch_check", "server": 0, "patch_data": data{"error": reason}}}
		n, err := render(a, j)
		if err != nil || n.webhook["url"] != want || n.webhook["event"] != event || !strings.Contains(n.slack, want) || n.buttons[0]["url"] != want {
			t.Fatal(err, n.webhook)
		}
		a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
			var v struct {
				Embeds []struct{ Description string }
			}
			if json.NewDecoder(req.Body).Decode(&v) != nil || !strings.Contains(v.Embeds[0].Description, want) {
				t.Fatal(v)
			}
			return 204, ""
		})
		settings := a.DB.One("discord_notification_settings", "team_id=0")
		settings.Set("discord_webhook_url", "https://example.com")
		if err := n.post(a, j, settings, "discord"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPatchReport(t *testing.T) {
	a := apptest.New(t)
	a.UpdateSettings(data{"fqdn": "https://instance.example"})
	h := a.DB.Find("servers", 0)
	a.DB.Update(app.SettingsOf(a.DB, h), data{"is_auto_security_updates_enabled": true, "auto_security_updates_time": "04:30"})
	updates := []any{data{"package": "linux-image-6.8.0-45-generic", "current_version": "1", "new_version": "2", "architecture": "amd64", "repository": "noble-security", "security": true, "risk": "kernel"}}
	for _, name := range []string{"curl", "nano", "jq", "git", "vim"} {
		updates = append(updates, data{"package": name, "current_version": "1", "new_version": "2", "security": false, "risk": nil})
	}
	report := data{"osId": "ubuntu", "package_manager": "apt", "total_updates": 6, "security_updates": 1, "reboot_required": true, "updates": updates}
	show := func(report data) notice {
		t.Helper()
		n, err := render(a, app.Job{Args: data{"team": 0, "event": "server_patch_check", "server": 0, "patch_data": report}})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	n := show(report)
	kernel := "linux-image-6.8.0-45-generic"
	for channel, tc := range map[string][]string{
		n.discord:   {"**Sample Updates:**\n• " + kernel + ": 1 → 2\n• curl", "• git: 1 → 2\n• ... and 1 more packages\n\n **Critical packages detected** (1 packages may require restarts)", "every day at 04:30 (server time)"},
		n.slack:     {"• `curl`: 1 → 2", "1 packages may require restarts\n• `" + kernel + "`: 1 → 2\n\n:link:"},
		n.telegram:  {"📦 Sample Updates:", "⚠️ Critical packages detected: 1 packages may require restarts\n• " + kernel},
		n.push:      {"• ... and 3 more packages", "Critical packages detected: 1 may require restarts"},
		n.mail.html: {"Package: " + kernel + " [security] (amd64), from version 1 to 2 at repository noble-security", "Package: curl (unknown)", "<li>" + kernel + ": 1 → 2</li>", "A reboot is required to apply installed updates."},
	} {
		for _, want := range tc {
			if !strings.Contains(channel, want) {
				t.Errorf("no %q in %s", want, channel)
			}
		}
	}
	if w := n.webhook; w["critical_packages_count"] != 1 || store.ToInt(w["security_updates"]) != 1 || w["reboot_required"] != true || w["automatic_security_updates"] != true || len(w["updates"].([]any)) != 6 || !strings.HasSuffix(n.mail.subject, "(1 security)") {
		t.Error(w, n.mail.subject)
	}
	n = show(data{"osId": "arch", "package_manager": "pacman", "total_updates": 1, "security_updates": nil, "updates": updates[1:2]})
	if n.webhook["security_updates"] != nil || n.webhook["automatic_security_updates"] != false || strings.Contains(n.discord+n.mail.html, "Security Updates") || strings.Contains(n.mail.subject, "security") {
		t.Error("claims a number of security updates", n.webhook)
	}
	n = show(data{"osId": "ubuntu", "package_manager": "apt", "error": "apt is locked"})
	if n.webhook["os_id"] != "ubuntu" || n.webhook["message"] != "Failed to check patches" || !strings.Contains(n.discord, "• Package Manager: apt\n• Error: apt is locked") {
		t.Error(n.webhook, n.discord)
	}
}

func TestTraefikLinks(t *testing.T) {
	a := apptest.New(t)
	a.URL = "http://localhost"
	a.UpdateSettings(data{"fqdn": "https://instance.example"})
	d := a.DB
	h := d.Find("servers", 0)
	d.Update(h, data{"traefik_outdated_info": data{"current": "3.5.0", "latest": "3.5.6"}})
	second := d.Create("servers", data{"name": "second", "ip": "192.0.2.12", "team_id": 0, "private_key_id": 0, "traefik_outdated_info": data{"current": "3.4.0", "type": "minor_upgrade", "upgrade_target": "v3.6"}})
	n, err := render(a, app.Job{Args: data{"team": 0, "group": true, "event": "traefik_version_outdated"}})
	if err != nil || n.webhook["affected_servers_count"] != 2 {
		t.Fatal(err, n.webhook)
	}
	for _, id := range []string{h.UUID(), second.UUID()} {
		if !strings.Contains(n.mail.html, "https://instance.example/server/"+id+"/proxy") {
			t.Fatal(n.mail.html)
		}
	}
}

func TestSecurityMessages(t *testing.T) {
	a := apptest.New(t)
	a.URL = "https://example.com"
	d := a.DB
	p := d.Create("projects", data{"team_id": 0, "name": "test"})
	r := d.Create("applications", data{"environment_id": d.One("environments", "project_id=?", p.ID()).ID(), "name": strings.Repeat("&", 100), "build_pack": "dockerimage", "git_branch": "", "git_repository": ""})
	args := data{"team": 0, "event": "exploited_problem_found", "resource_type": app.Class("applications"), "resource_id": r.ID(), "check_needed": true, "count": 1, "why": []any{data{"displayId": "CVE-2026-1234", "package": "<b>x</b>"}}}
	n, err := render(a, app.Job{Args: args})
	if err != nil || n.title != "Check needed" || n.webhook["status"] != "check_needed" || !strings.Contains(n.telegram, "could not check") || strings.Contains(n.telegram, "no fixed version") {
		t.Fatal(err, n.telegram)
	}
	settings := d.One("telegram_notification_settings", "team_id=0")
	d.Update(settings, data{"telegram_notifications_image_vulnerabilities_thread_id": "321"})
	if n.telegramBody(settings)["message_thread_id"] != "321" {
		t.Fatal("wrong vulnerability thread")
	}
	args["fixable"] = true
	args["action"] = "Update to 1.28."
	n, err = render(a, app.Job{Args: args})
	if err != nil || n.webhook["action"] != args["action"] || !strings.Contains(n.mail.html, "CVE-2026-1234") || strings.Contains(n.mail.html, "<b>x</b>") {
		t.Fatal(err, n.mail.html)
	}
	var rows []any
	for range 60 {
		rows = append(rows, data{"resource_type": app.Class("applications"), "resource_id": r.ID(), "status": "update_available", "why": []any{data{"displayId": "CVE-2026-1234", "title": "<b>x</b>"}}})
	}
	n, err = render(a, app.Job{Args: data{"team": 0, "event": "vulnerability_digest", "resources": rows}})
	if err != nil || len(n.webhook["resources"].([]data)) != 60 || strings.Contains(n.mail.html, "<b>x</b>") || strings.Count(n.mail.html, "nvd.nist.gov/vuln/detail") != 10 {
		t.Fatal("digest details", err)
	}
	for text, limit := range map[string]int{n.push: 1024, n.telegram: 4096, n.discord: 4096, n.slack: 3000} {
		if len([]rune(text)) > limit || !strings.Contains(text, " more.") || strings.Contains(text, "CVE-") {
			t.Fatal(limit, len([]rune(text)))
		}
	}
}

func TestRecoveredJobs(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	d := a.DB
	settings := d.One("webhook_notification_settings", "team_id=0")
	d.Update(settings, data{"webhook_enabled": true, "webhook_url": "https://hook.example.com"})
	var got []data
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		var w data
		if err := json.NewDecoder(r.Body).Decode(&w); err != nil {
			t.Error(err)
		}
		got = append(got, w)
		return 200, "{}"
	})
	p := d.Create("projects", data{"name": "project", "team_id": 0})
	e := d.One("environments", "project_id=?", p.ID())
	db := d.Create("standalone_postgresqls", data{"environment_id": e.ID(), "name": "demo", "postgres_password": "fixture", "destination_id": 0, "destination_type": app.Class("standalone_dockers")})
	backup := d.Create("scheduled_database_backups", data{"team_id": 0, "database_id": db.ID(), "database_type": app.Class(db.T.Name), "frequency": "daily"})
	volume := d.Create("local_persistent_volumes", data{"name": "files", "mount_path": "/data", "resource_id": db.ID(), "resource_type": app.Class(db.T.Name)})
	storage := d.Create("scheduled_volume_backups", data{"team_id": 0, "backupable_id": volume.ID(), "backupable_type": app.Class(volume.T.Name), "frequency": "daily"})
	host := d.Find("servers", 0)
	for _, tc := range []struct {
		args          data
		failed, works string
		event, title  string
		key, value    string
	}{
		{data{"server": 0}, "docker_cleanup_failed", "docker_cleanup_success", "docker_cleanup_recovered", "Docker cleanup job works again on " + host.Str("name") + ".", "server_uuid", host.UUID()},
		{data{"backup_id": backup.ID()}, "backup_failed", "backup_success", "backup_recovered", "Database backup for demo works again.", "database_uuid", db.UUID()},
		{data{"backup_id": backup.ID()}, "backup_success_with_s3_warning", "backup_success", "backup_recovered", "Database backup for demo works again.", "backup_uuid", backup.UUID()},
		{data{"backup_id": storage.ID()}, "volume_backup_failed", "volume_backup_success", "volume_backup_recovered", "Storage backup of Volume files works again.", "backup_uuid", storage.UUID()},
	} {
		tc.args["team"] = 0
		run := func(event string) {
			got = nil
			args := maps.Clone(tc.args)
			args["event"] = event
			a.Jobs.Push("notify", args)
			a.Jobs.Drain()
		}
		run(tc.works)
		if len(got) > 1 {
			t.Error("recovered without a failure", got)
		}
		run(tc.failed)
		if len(got) != 1 {
			t.Fatal(tc.failed, got)
		}
		run(tc.works)
		if w := got[len(got)-1]; w["event"] != tc.event || w["message"] != tc.title || w[tc.key] != tc.value || w["success"] != true || !strings.HasPrefix(store.String(w["url"]), a.URL) {
			t.Error(tc.works, got)
		}
		run(tc.works)
		if len(got) > 1 {
			t.Error("recovered twice", got)
		}
	}
	// The choice for failures decides about recoveries too.
	d.Update(settings, data{"backup_failure_webhook_notifications": false, "backup_success_webhook_notifications": false})
	d.Create("notification_throttles", data{"notifiable_type": app.Class(backup.T.Name), "notifiable_id": backup.ID(), "notification": "backup_failed", "sent_at": store.Now()})
	got = nil
	a.Jobs.Push("notify", data{"event": "backup_success", "team": 0, "backup_id": backup.ID()})
	a.Jobs.Drain()
	if len(got) != 0 {
		t.Error(got)
	}
}
