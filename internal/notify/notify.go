package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/store"
	"html"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

var Channels = []string{"email", "discord", "telegram", "slack", "pushover", "webhook"}

type data = map[string]any

func Register(a *app.App) {
	a.Jobs.Register("cleanup_instance_stuffs", app.Kind{Run: func(app.Job) error {
		for _, row := range a.DB.Rows("SELECT DISTINCT notifiable_type FROM notification_throttles") {
			kind := store.String(row[0])
			table := app.TableOf(kind)
			if kind == "scheduled_database_backups" || kind == "scheduled_volume_backups" {
				table = kind
			}
			if table == "" {
				a.DB.Exec("DELETE FROM notification_throttles WHERE notifiable_type=?", kind)
				continue
			}
			a.DB.Exec("DELETE FROM notification_throttles WHERE notifiable_type=? AND notifiable_id NOT IN (SELECT id FROM "+table+")", kind)
		}
		return nil
	}})
	for _, ch := range Channels {
		a.DB.On(ch+"_notification_settings", func(_ *store.DB, e store.Event, r *store.Row) {
			if e == store.Saving && r.Stored {
				for _, c := range r.T.Cols {
					if c.Name != "failure_count" && r.Dirty(c.Name) {
						r.Set("failure_count", 0)
						break
					}
				}
			}
		})
	}
	a.TokenFailing = func(t *store.Row, last string) {
		a.Jobs.Push("notify", data{"event": "api_token_failing_notification", "team": t.Int("team_id"), "token_name": t.Str("name"), "failed_requests": a.FailedLimit, "last_request": last})
	}
	a.Jobs.Register("notify", app.Kind{Run: func(j app.Job) error {
		err := send(a, j)
		if j.Str("event") == "vulnerability_digest" {
			if err != nil && j.Attempt < 3 {
				delay := time.Minute
				if j.Attempt == 2 {
					delay *= 5
				}
				return app.Later{After: delay, Args: j.Args}
			}
			if err == nil {
				// Commit only the digest fields. A new immediate alert can arrive during delivery.
				return a.DB.Tx(func(d *store.DB) error {
					rows, _ := j.Args["resources"].([]any)
					for _, raw := range rows {
						item, _ := raw.(data)
						patch, _ := item["state_patch"].(data)
						if len(patch) == 0 {
							continue
						}
						state := d.One("image_scan_notification_states", "id=? AND team_id=? AND resource_type=? AND resource_id=?", item["state_id"], j.Int("team"), item["resource_type"], item["resource_id"])
						if state == nil || state.Bool("is_baseline") {
							continue
						}
						r := app.Morph(d, state, "resource")
						if team, ok := a.TeamOf(d, r); !ok || team != j.Int("team") || r.UUID() != item["uuid"] {
							continue
						}
						d.Update(state, patch)
					}
					return nil
				})
			}
		}
		if err != nil && j.Str("claimed_at") != "" {
			if table := map[string]string{"backup_missing": "scheduled_database_backups", "volume_backup_missing": "scheduled_volume_backups"}[j.Str("event")]; table != "" {
				a.DB.Exec("DELETE FROM notification_throttles WHERE notifiable_type=? AND notifiable_id=? AND notification=? AND sent_at=?", table, j.Int("backup_id"), j.Str("event"), store.ParseTime(j.Str("claimed_at")))
			}
		}
		return err
	}, Timeout: 10 * time.Minute})
}

func enabled(r *store.Row, ch, event string) bool {
	if ch == "email" {
		if event == "general" || !(r.Bool("smtp_enabled") || r.Bool("resend_enabled") || r.Bool("use_instance_email_settings")) {
			return false
		}
	} else if !r.Bool(ch + "_enabled") {
		return false
	}
	switch event {
	case "general", "test", "ssl_certificate_renewal", "hetzner_deletion_failure", "api_token_expiring", "api_token_failing":
		return true
	}
	k := event + "_" + ch + "_notifications"
	return r.Has(k) && r.Bool(k)
}

func send(a *app.App, j app.Job) error {
	if j.Args["team"] == nil {
		return errors.New("missing team")
	}
	team := j.Int("team")
	n, err := render(a, j)
	if err != nil {
		return err
	}
	n.recover(a, j)
	var failures []error
	checked := false
	var delivered data
	if j.Str("event") == "vulnerability_digest" {
		delivered, _ = j.Args["delivered"].(data)
		if delivered == nil {
			delivered = data{}
			j.Args["delivered"] = delivered
		}
	}
	claimedAt := store.Now()
	for _, ch := range Channels {
		if delivered[ch] == true {
			continue
		}
		r := a.DB.One(ch+"_notification_settings", "team_id = ?", team)
		if r == nil {
			continue
		}
		if n.event == "test" && j.Str("channel") != "" {
			if ch != j.Str("channel") {
				continue
			}
		} else if !enabled(r, ch, n.event) {
			continue
		}
		if !checked {
			if !n.claim(a.DB, j, claimedAt) {
				return nil
			}
			checked = true
		}
		if ch == "email" {
			settings := r
			if r.Bool("use_instance_email_settings") {
				settings = a.Settings()
			}
			var to, limited []string
			for _, u := range a.DB.All("users", "id IN (SELECT user_id FROM team_user WHERE team_id = ?)", team) {
				actor := access.Actor{DB: a.DB, User: u}
				if n.event == "server_patch" && !actor.Admin(team) {
					continue
				}
				if n.resource == nil || n.resource.T.Name == "servers" {
					if n.event != "test" && !actor.WholeTeam(team) {
						continue
					}
				} else if !actor.Allow("view", n.resource) {
					continue
				}
				if n.ability != "" && (n.resource == nil || !actor.Allow(n.ability, n.resource)) {
					if n.withoutOutput.subject != "" {
						limited = append(limited, u.Str("email"))
					}
					continue
				}
				to = append(to, u.Str("email"))
			}
			if n.event == "test" && j.Str("emails") != "" {
				to = []string{j.Str("emails")}
			}
			if len(to)+len(limited) == 0 {
				continue
			}
			err = nil
			if len(to) > 0 {
				err = sendMail(j.Context, a, settings, to, n.mail, true)
			}
			if len(limited) > 0 {
				if second := sendMail(j.Context, a, settings, limited, n.withoutOutput, true); second != nil {
					if err == nil {
						err = second
					}
				}
			}
		} else {
			err = n.post(a, j, r, ch)
		}
		if n.event != "test" {
			track(a, r, ch, err)
		}
		if err != nil {
			if _, ok := err.(resendError); ok && n.event == "test" {
				return err
			}
			failures = append(failures, fmt.Errorf("%s delivery failed", ch))
		} else if delivered != nil {
			delivered[ch] = true
		}
	}
	if len(failures) > 0 && checked && n.resource != nil {
		switch j.Str("event") {
		case "unreachable", "high_disk_usage":
			a.DB.Exec("DELETE FROM notification_throttles WHERE notifiable_type=? AND notifiable_id=? AND notification=? AND sent_at=?", app.Class("servers"), n.resource.ID(), serverNotice(j), claimedAt)
			if j.Str("event") == "high_disk_usage" {
				a.Limits.Clear("storage-high:" + n.resource.UUID())
			}
		}
	}
	return errors.Join(failures...)
}

type status int

func (s status) Error() string { return fmt.Sprintf("provider returned HTTP %d", s) }

type resendError struct {
	code    status
	message string
}

func (e resendError) Error() string { return e.message }
func (e resendError) Unwrap() error { return e.code }

func deliver(a *app.App, r *http.Request) error {
	res, err := Do(a, r)
	if err != nil {
		return resendError{503, "Unable to connect to Resend API. Please check your internet connection and try again."}
	}
	defer res.Body.Close()
	var reply struct {
		ID, Name, Message string
		Error             struct{ Message string }
	}
	err = json.NewDecoder(io.LimitReader(res.Body, 65536)).Decode(&reply)
	if res.StatusCode >= 200 && res.StatusCode < 300 {
		if err == nil && strings.TrimSpace(reply.ID) != "" {
			return nil
		}
		return resendError{0, "Failed to send email via Resend: missing email ID."}
	}
	if reply.Message == "" {
		reply.Message = reply.Error.Message
	}
	code := status(res.StatusCode)
	message := "Failed to send email via Resend."
	switch {
	case code == 429:
		message = "Resend rate limit exceeded. Please try again in a few minutes."
	case code == 401 && strings.Contains(strings.ToLower(reply.Message), "restricted"):
		message = "Your Resend API key has restricted permissions. Please use an API key with Full Access permissions."
	case code == 401 || code == 403 && (reply.Name != "validation_error" || strings.Contains(strings.ToLower(reply.Message), "api key")):
		message = "Invalid Resend API key. Please verify your API key in the Resend dashboard and update it in settings."
	case code == 400 || code == 422 || reply.Name == "validation_error":
		message = "Email validation failed. Check your sending domain and recipient addresses."
		code = 422
	}
	return resendError{code, message}
}
func track(a *app.App, r *store.Row, ch string, err error) {
	if err == nil {
		a.DB.Exec("UPDATE "+r.T.Name+" SET failure_count = 0 WHERE id = ? AND failure_count > 0", r.ID())
		return
	}
	var code status
	ok := errors.As(err, &code)
	if config, yes := err.(badSettings); yes {
		code, ok = status(config), true
	}
	if errors.Is(err, errBlockedSMTP) || errors.Is(err, errSMTPAuth) {
		ok = true
		code = 403
	}
	if !ok {
		return
	}
	permanent := code == 401 || code == 403 || code == 404
	switch ch {
	case "webhook":
		permanent = permanent || code == 410
	case "slack":
		permanent = code == 403 || code == 404 || code == 410
	case "pushover":
		_, permanent = err.(badSettings)
	case "telegram":
		_, chat := err.(badSettings)
		permanent = permanent || chat
	}
	if !permanent {
		return
	}
	a.DB.Tx(func(d *store.DB) error {
		current := d.Find(r.T.Name, r.ID())
		if current == nil || !enabled(current, ch, "test") {
			return nil
		}
		n := current.Int("failure_count") + 1
		if n < 3 {
			d.Update(current, data{"failure_count": n})
			return nil
		}
		updates := data{ch + "_enabled": false}
		if ch == "email" {
			updates = data{"smtp_enabled": false, "resend_enabled": false, "use_instance_email_settings": false}
		}
		d.Update(current, updates)
		team := r.Int("team_id")
		a.Audit(d, "notifications."+ch+".auto_disabled", data{"team_id": team, "reason": err.Error()}, "warning")
		d.AfterCommit(func() {
			for _, id := range slices.Compact([]int64{team, 0}) {
				a.Jobs.Push("notify", data{"team": id, "event": "general_notification", "message": fmt.Sprintf("%s notifications disabled for team %d after 3 failed deliveries.\nReason: %s", ch, team, err)})
			}
		})
		return nil
	})
}

func (n notice) severity(channel string) string {
	switch n.webhook["event"] {
	case "container_restarted":
		if channel == "discord" {
			return "info"
		}
	case "backup_missing", "volume_backup_missing":
		return "error"
	}
	if n.event == "test" && channel != "discord" {
		return "info"
	}
	if n.event == "server_disk_usage" && channel == "pushover" {
		return "warning"
	}
	return n.level
}

func (n notice) telegramButtons() []data {
	if n.event == "scheduled_task_success" || n.event == "scheduled_task_failure" {
		return nil
	}
	return n.buttons
}

var discordColors = map[string]int{"success": 0xa1ffa5, "error": 0xff705f, "info": 0x4f545c, "warning": 0xffa743}
var slackColors = map[string]string{"success": "#00ff00", "error": "#ff0000", "warning": "#ffa500", "info": "#0099ff"}

func (n notice) post(a *app.App, j app.Job, r *store.Row, ch string) error {
	var endpoint string
	var body data
	switch ch {
	case "webhook":
		endpoint = r.Str("webhook_url")
		body = n.webhook
	case "discord":
		endpoint = r.Str("discord_webhook_url")
		fields := append(n.fields, data{"name": "Time", "value": fmt.Sprintf("<t:%d:R>", store.Now().Unix()), "inline": true})
		description := n.discord
		if n.webhook["event"] == "server_patch_check" {
			description += store.String(n.webhook["url"])
		}
		body = data{"embeds": []data{{"title": n.discordTitle, "description": description, "fields": fields, "footer": data{"text": "Lighter v" + app.Version}, "color": discordColors[n.severity(ch)]}}}
		if r.Bool("discord_ping_enabled") && (j.Bool("ping") || n.critical) {
			body["content"] = "@here"
		}
	case "telegram":
		endpoint = "https://api.telegram.org/bot" + strings.TrimSpace(r.Str("telegram_token")) + "/sendMessage"
		body = n.telegramBody(r)
	case "pushover":
		endpoint = "https://api.pushover.net/1/messages.json"
		icon := map[string]string{"success": "✅ ", "error": "❌", "warning": "⚠️", "info": "ℹ️"}[n.severity(ch)]
		for _, b := range n.buttons {
			n.push += "&nbsp;<a href='" + html.EscapeString(store.String(b["url"])) + "'>" + html.EscapeString(store.String(b["text"])) + "</a>"
		}
		body = data{"token": r.Str("pushover_api_token"), "user": r.Str("pushover_user_key"), "title": icon + " " + n.pushTitle, "message": n.push, "html": 1}
	case "slack":
		endpoint = r.Str("slack_webhook_url")
		color := slackColors[n.severity(ch)]
		block := func(kind, format, text string) data {
			return data{"type": kind, "text": data{"type": format, "text": text}}
		}
		if strings.HasPrefix(endpoint, "https://hooks.slack.com/") {
			body = data{"text": n.title, "blocks": []data{block("section", "plain_text", "Lighter Notification")}, "attachments": []data{{"color": color, "blocks": []data{block("header", "plain_text", n.title), block("section", "mrkdwn", n.slack)}}}}
		} else {
			body = data{"username": "Lighter", "attachments": []data{{"title": n.title, "color": color, "text": n.slack, "footer": "Lighter"}}}
		}
	}
	return n.request(a, j, ch, endpoint, body)
}

// Only the failing channel is retried. A second pass through send would
// duplicate other deliveries or be suppressed by the notification throttle.
type badSettings status

func (s badSettings) Error() string { return status(s).Error() }

func (n notice) request(a *app.App, j app.Job, ch, endpoint string, body data) error {
	for attempt := 1; ; attempt++ {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(j.Context, "POST", endpoint, bytes.NewReader(raw))
		if err != nil {
			return errors.New("invalid notification URL")
		}
		req.Header.Set("Content-Type", "application/json")
		res, err := Do(a, req)
		if err == nil {
			code := res.StatusCode
			var reply struct{ Description, Token, User string }
			if code >= 400 && code < 500 && (ch == "telegram" || ch == "pushover") {
				json.NewDecoder(io.LimitReader(res.Body, 65536)).Decode(&reply)
			}
			res.Body.Close()
			if code >= 200 && code < 300 {
				return nil
			}
			if code != 429 && code < 500 {
				if ch == "pushover" && (reply.Token == "invalid" || reply.User == "invalid") {
					return badSettings(code)
				}
				if ch == "telegram" && code == 400 {
					desc := strings.ToLower(reply.Description)
					if strings.Contains(desc, "chat not found") {
						return badSettings(code)
					}
					if buttons := n.telegramButtons(); len(buttons) > 0 && body["reply_markup"] != nil && (strings.Contains(desc, "button url") || strings.Contains(desc, "button_url")) {
						links := []string{}
						for _, b := range buttons {
							links = append(links, store.String(b["text"])+": "+store.String(b["url"]))
						}
						delete(body, "reply_markup")
						body["text"] = n.telegram + "\n\n" + strings.Join(links, "\n")
						attempt--
						continue
					}
				}
				return status(code)
			}
			err = status(code)
		} else {
			var invalid invalidTarget
			if errors.As(err, &invalid) {
				return invalid
			}
			err = errors.New("provider request failed")
		}
		if attempt >= 3 {
			return err
		}
		select {
		case <-j.Context.Done():
			return j.Context.Err()
		case <-time.After(10 * time.Second):
		}
	}
}

func Enabled(db *store.DB, team int64, event string) bool {
	for _, ch := range Channels {
		if r := db.One(ch+"_notification_settings", "team_id = ?", team); r != nil && enabled(r, ch, event) {
			return true
		}
	}
	return false
}

func serverNotice(j app.Job) string {
	if j.Str("event") == "unreachable" {
		return `App\Notifications\Server\Unreachable`
	}
	return `App\Notifications\Server\HighDiskUsage`
}

// recover tells the team once that a backup or cleanup which failed before works again.
func (n notice) recover(a *app.App, j app.Job) {
	args := data{"event": "scheduled_job_recovered", "team": j.Int("team")}
	subject, failures := n.schedule, []any{"backup_failed", "backup_success_with_s3_warning"}
	fail := "backup_failure"
	switch j.Str("event") {
	case "docker_cleanup_success":
		fail, subject, failures = "docker_cleanup_failure", n.resource, []any{"docker_cleanup_failed", ""}
		args["server"], args["webhook_event"], args["title"] = subject.ID(), "docker_cleanup_recovered", "Docker cleanup job works again on "+subject.Str("name")+"."
	case "backup_success":
		args["webhook_event"], args["title"] = "backup_recovered", "Database backup for "+store.String(n.webhook["database_name"])+" works again."
	case "volume_backup_success":
		if n.webhook["warning"] != nil {
			return
		}
		failures = []any{"volume_backup_failed", "volume_backup_success"}
		args["webhook_event"], args["title"] = "volume_backup_recovered", "Storage backup of "+store.String(n.webhook["storage"])+" works again."
	default:
		return
	}
	if subject == nil || a.DB.Exec("DELETE FROM notification_throttles WHERE notifiable_type=? AND notifiable_id=? AND notification IN (?,?)", app.Class(subject.T.Name), subject.ID(), failures[0], failures[1]) == 0 {
		return
	}
	args["failure"], args["url"] = fail, n.webhook["url"]
	if n.schedule != nil {
		args["details"] = data{"backup_uuid": subject.UUID()}
		if w := n.webhook; w["database_uuid"] != nil {
			args["details"] = data{"backup_uuid": subject.UUID(), "database_name": w["database_name"], "database_uuid": w["database_uuid"]}
		}
		if n.resource != nil {
			args["resource_table"], args["resource_id"] = n.resource.T.Name, n.resource.ID()
		}
	}
	a.Jobs.Push("notify", args)
}

func (n notice) claim(d *store.DB, j app.Job, now time.Time) bool {
	subject := n.resource
	key := j.Str("event")
	interval := 24 * time.Hour
	if subject == nil && (key == "unreachable" || key == "high_disk_usage") {
		return false
	}
	switch key {
	case "unreachable":
		if j.Bool("from_probe") && subject.Int("unreachable_count") < 2 {
			return false
		}
		return d.Exec("INSERT OR IGNORE INTO notification_throttles(notifiable_type,notifiable_id,notification,sent_at) VALUES(?,?,?,?)", app.Class("servers"), subject.ID(), serverNotice(j), now) > 0
	case "high_disk_usage":
		key = serverNotice(j)
		interval = time.Duration(max(1, app.SettingsOf(d, subject).Int("server_disk_usage_notification_interval_hours"))) * time.Hour
	case "status_changed":
		interval = 15 * time.Minute
	case "container_restarted":
		interval = time.Hour
		if subject != nil && subject.T.Name == "servers" {
			if j.Str("container_name") == "" {
				return true
			}
			key += ":" + j.Str("container_name")
		}
	case "docker_cleanup_failed":
	case "backup_failed", "backup_success_with_s3_warning", "volume_backup_failed":
		subject = n.schedule
	case "volume_backup_success":
		if n.webhook["warning"] == nil {
			return true
		}
		subject = n.schedule
	default:
		return true
	}
	if subject == nil {
		return true
	}
	return d.Exec(`INSERT INTO notification_throttles(notifiable_type,notifiable_id,notification,sent_at)
 VALUES(?,?,?,?) ON CONFLICT(notifiable_type,notifiable_id,notification)
 DO UPDATE SET sent_at=excluded.sent_at WHERE sent_at<=?`, app.Class(subject.T.Name), subject.ID(), key, now, now.Add(-interval)) > 0
}

func TryResend(ctx context.Context, a *app.App, r *store.Row, to string) error {
	return sendOnce(ctx, a, r, []string{to}, email("Test Success", "This is a test email notification from Lighter."), true)
}

func TryTelegram(ctx context.Context, a *app.App, r *store.Row) error {
	n, err := render(a, app.Job{Context: ctx, Args: data{"event": "test", "team": r.Int("team_id")}})
	if err != nil {
		return err
	}
	return n.telegramPost(ctx, a, r)
}

func (n notice) telegramBody(r *store.Row) data {
	body := data{"chat_id": strings.TrimSpace(r.Str("telegram_chat_id")), "text": n.telegram}
	if buttons := n.telegramButtons(); len(buttons) > 0 {
		body["reply_markup"] = data{"inline_keyboard": [][]data{buttons}}
	}
	if k := "telegram_notifications_" + n.event + "_thread_id"; r.Has(k) && !r.Blank(k) {
		body["message_thread_id"] = r.Str(k)
	}
	return body
}

func (n notice) telegramPost(ctx context.Context, a *app.App, r *store.Row) error {
	token := strings.TrimSpace(r.Str("telegram_token"))
	if token == "" || strings.ContainsAny(token, "/?#\\") {
		return errors.New("The Bot API token is not valid. Copy it again from @BotFather.")
	}
	body := n.telegramBody(r)
	for {
		raw, _ := json.Marshal(body)
		req, err := http.NewRequestWithContext(ctx, "POST", "https://api.telegram.org/bot"+token+"/sendMessage", bytes.NewReader(raw))
		if err != nil {
			return errors.New("Invalid Telegram bot token.")
		}
		req.Header.Set("Content-Type", "application/json")

		res, err := Do(a, req)
		if err != nil {
			return errors.New("Could not reach Telegram.")
		}
		var reply struct {
			OK          bool
			Description string
		}
		_ = json.NewDecoder(io.LimitReader(res.Body, 8192)).Decode(&reply)
		res.Body.Close()
		if res.StatusCode == 200 && reply.OK {
			return nil
		}
		if res.StatusCode == 404 || res.StatusCode == 401 {
			return errors.New("The Bot API token is not valid. Copy it again from @BotFather.")
		}
		if res.StatusCode == 400 && body["reply_markup"] != nil && strings.Contains(reply.Description, "BUTTON_URL_INVALID") {
			delete(body, "reply_markup")
			body["text"] = n.telegram + "\n\nGo to your dashboard: " + store.String(n.buttons[0]["url"])
			continue
		}
		if reply.Description == "" {
			return status(res.StatusCode)
		}
		return errors.New(strings.ReplaceAll(reply.Description, token, "[hidden]"))
	}
}
