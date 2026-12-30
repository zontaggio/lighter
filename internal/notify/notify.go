package notify

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"jangada/internal/access"
	"jangada/internal/app"
	"jangada/internal/store"
	"net/http"
	"slices"
	"strings"
	"time"
)

var Channels = []string{"email", "discord", "telegram", "slack", "pushover", "webhook"}

type data = map[string]any

func Register(a *app.App) {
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
	a.Jobs.Register("notify", app.Kind{Run: func(j app.Job) error { return send(a, j) }, Timeout: 3 * time.Minute})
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
	case "server_force_enabled", "server_force_disabled", "general", "test", "ssl_certificate_renewal", "hetzner_deletion_failure", "api_token_expiring", "api_token_failing":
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
	var failures []error
	for _, ch := range Channels {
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
		if ch == "email" {
			settings := r
			if r.Bool("use_instance_email_settings") {
				settings = a.Settings()
			}
			var to, limited []string
			for _, u := range a.DB.All("users", "id IN (SELECT user_id FROM team_user WHERE team_id = ?)", team) {
				actor := access.Actor{DB: a.DB, User: u}
				if n.resource == nil || n.resource.T.Name == "servers" {
					if !actor.WholeTeam(team) {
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
				if second := sendMail(j.Context, a, settings, limited, n.withoutOutput, true); err == nil {
					err = second
				}
			}
		} else {
			err = n.post(a, j, r, ch)
		}
		if n.event != "test" {
			track(a, r, ch, err)
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("%s delivery failed", ch))
		}
	}
	return errors.Join(failures...)
}

type status int

func (s status) Error() string { return fmt.Sprintf("provider returned HTTP %d", s) }
func deliver(a *app.App, r *http.Request) error {
	res, err := Do(a, r)
	if err != nil {
		return errors.New("provider request failed")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return status(res.StatusCode)
	}
	return nil
}
func track(a *app.App, r *store.Row, ch string, err error) {
	if err == nil {
		a.DB.Exec("UPDATE "+r.T.Name+" SET failure_count = 0 WHERE id = ? AND failure_count > 0", r.ID())
		return
	}
	code, ok := err.(status)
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
		permanent = permanent || code == 400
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
		body = data{"embeds": []data{{"title": n.discordTitle, "description": n.discord, "fields": fields, "footer": data{"text": "Coolify v" + app.Version}, "color": map[string]int{"success": 0xa1ffa5, "error": 0xff705f, "info": 0x4f545c, "warning": 0xffa743}[n.level]}}}
		if r.Bool("discord_ping_enabled") && (j.Bool("ping") || n.critical) {
			body["content"] = "@here"
		}
	case "telegram":
		endpoint = "https://api.telegram.org/bot" + strings.TrimSpace(r.Str("telegram_token")) + "/sendMessage"
		keyboard, _ := json.Marshal(data{"inline_keyboard": [][]data{n.buttons}})
		body = data{"chat_id": strings.TrimSpace(r.Str("telegram_chat_id")), "text": n.telegram, "reply_markup": string(keyboard)}
		if k := "telegram_notifications_" + n.event + "_thread_id"; r.Has(k) && !r.Blank(k) {
			body["message_thread_id"] = r.Str(k)
		}
	case "pushover":
		endpoint = "https://api.pushover.net/1/messages.json"
		icon := map[string]string{"success": "✅ ", "error": "❌", "warning": "⚠️", "info": "ℹ️"}[n.level]
		if n.event == "test" {
			icon = "ℹ️"
		}
		for _, b := range n.buttons {
			n.push += "&nbsp;<a href='" + html.EscapeString(store.String(b["url"])) + "'>" + store.String(b["text"]) + "</a>"
		}
		body = data{"token": r.Str("pushover_api_token"), "user": r.Str("pushover_user_key"), "title": icon + " " + n.pushTitle, "message": n.push, "html": 1}
	case "slack":
		endpoint = r.Str("slack_webhook_url")
		color := map[string]string{"success": "#00ff00", "error": "#ff0000", "warning": "#ffa500", "info": "#0099ff"}[n.level]
		if n.event == "test" {
			color = "#0099ff"
		}
		block := func(kind, format, text string) data {
			return data{"type": kind, "text": data{"type": format, "text": text}}
		}
		if strings.HasPrefix(endpoint, "https://hooks.slack.com/") {
			body = data{"text": n.title, "blocks": []data{block("section", "plain_text", "Coolify Notification")}, "attachments": []data{{"color": color, "blocks": []data{block("header", "plain_text", n.title), block("section", "mrkdwn", n.slack)}}}}
		} else {
			body = data{"username": "Coolify", "attachments": []data{{"title": n.title, "color": color, "text": n.slack, "footer": "Coolify"}}}
		}
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(j.Context, "POST", endpoint, bytes.NewReader(raw))
	if err != nil {
		return errors.New("invalid notification URL")
	}
	req.Header.Set("Content-Type", "application/json")
	return deliver(a, req)
}

func Enabled(db *store.DB, team int64, event string) bool {
	for _, ch := range Channels {
		if r := db.One(ch+"_notification_settings", "team_id = ?", team); r != nil && enabled(r, ch, event) {
			return true
		}
	}
	return false
}
