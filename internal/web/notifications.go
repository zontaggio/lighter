package web

import (
	"fmt"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/account"
	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/notify"
	"github.com/zontaggio/lighter/internal/store"
)

func (s *Server) notificationPages() {
	s.page("/notifications", func(c *api.Ctx) *Page { return goTo("/notifications/email") })
	for _, channel := range notify.Channels {
		path := "/notifications/" + channel
		s.page(path, func(c *api.Ctx) *Page { return s.notificationPage(c, channel) })
		s.api.UI("POST "+path+"/test", api.Ready, func(c *api.Ctx) (int, any) {
			r := notificationRow(c, channel)
			c.Authorize("update", r)
			throttleTest(c, channel)
			if channel == "email" && r.Bool("resend_enabled") && !r.Bool("use_instance_email_settings") {
				if err := notify.TryResend(c.R.Context(), s.App, r, c.Actor.User.Str("email")); err != nil {
					c.Fail(422, err.Error())
				}
				return 200, body{"toast": "Test email sent."}
			}
			if channel == "telegram" {
				if err := notify.TryTelegram(c.R.Context(), s.App, r); err != nil {
					c.Fail(422, "Telegram rejected the test notification. "+err.Error())
				}
				return 200, body{"toast": "Test notification sent."}
			}
			s.Jobs.Push("notify", body{"event": "test", "team": c.Team, "channel": channel})
			return 200, body{"toast": "Test notification queued."}
		})
	}
	s.api.UI("POST /notifications/email/smtp/{op}", api.Ready, func(c *api.Ctx) (int, any) {
		return smtpAction(c, notificationRow(c, "email"), "/notifications/email")
	})
	s.api.UI("POST /settings/email/smtp/{op}", api.Ready, func(c *api.Ctx) (int, any) {
		needInstanceAdmin(c)
		return smtpAction(c, c.DB.Find("instance_settings", 0), "/settings/email")
	})
	s.page("/settings/email", func(c *api.Ctx) *Page { return s.notificationPage(c, "") })
	s.api.UI("POST /settings/email/test", api.Ready, func(c *api.Ctx) (int, any) {
		needInstanceAdmin(c)
		if !account.MailOn(s.App) {
			c.Fail(422, "Transactional emails are not active")
		}
		throttleTest(c, "instance")
		if s.Mail == nil || s.Mail(c.Actor.User.Str("email"), "test", map[string]string{}) != nil {
			c.Fail(422, "Could not send the test email. Check the instance email settings.")
		}
		return 200, body{"toast": "Test email sent."}
	})
}

func throttleTest(c *api.Ctx, channel string) {
	if !c.App.Limits.Once(fmt.Sprintf("test-notification:%s:%d", channel, c.Team), 10*time.Second) {
		c.Fail(429, "Too many test notifications. Wait a few seconds and try again.")
	}
}

func notificationRow(c *api.Ctx, ch string) *store.Row {
	if !whole(c) {
		c.Fail(403, "Team-wide access required.")
	}
	table := ch + "_notification_settings"
	r := c.DB.One(table, "team_id = ?", c.Team)
	if r == nil {
		r = c.DB.Create(table, body{"team_id": c.Team})
	}
	c.Authorize("view", r)
	return r
}

func settingLabel(k string) string {
	label, _ := wordsFor(k)
	return label
}

func (s *Server) notificationPage(c *api.Ctx, ch string) *Page {
	p := &Page{Title: "Notifications"}
	var r *store.Row
	var keys []string
	if ch == "" {
		p.Title = "Instance email"
		s.settingsTabs(c, p)
		r = s.Settings()
		keys = strings.Fields("smtp_enabled smtp_from_address smtp_from_name smtp_host smtp_port smtp_encryption smtp_username smtp_password smtp_timeout smtp_ehlo_domain resend_enabled resend_api_key resend_from_address resend_from_name notification_from_address notification_from_name")
	} else {
		r = notificationRow(c, ch)
		for _, name := range notify.Channels {
			p.Tabs = append(p.Tabs, Link{settingLabel(name), "/notifications/" + name, ch == name})
		}
		sensitive := c.Actor.Allow("viewSensitive", r)
		for _, col := range r.T.Cols {
			if col.Hidden && !sensitive {
				continue
			}
			switch col.Name {
			case "id", "team_id", "failure_count", "smtp_servers", "smtp_server_name":
				continue
			}
			keys = append(keys, col.Name)
		}
		if r.Int("failure_count") > 0 {
			p.Body = append(p.Body, Alert{Kind: "warn", Text: "Delivery failures: " + r.Str("failure_count") + ". Saving changes resets this count."})
		}
	}
	path := c.R.URL.Path
	edit := c.Actor.Allow("update", r)
	form := Form{Action: "PATCH " + path, Done: "Settings saved.", Locked: !edit}
	events := Form{Title: "Events", Action: form.Action, Auto: true, Done: "Settings saved.", Locked: !edit}
	var fresh body
	if edit && (ch == "" || ch == "email") {
		var servers any
		if servers, fresh = smtpServers(c, r, path); fresh != nil {
			keys = api.SMTPColumns
			form.Extra, form.All, form.Then = body{"new_smtp_server": fresh["new_smtp_server"]}, true, path
		}
		p.Body = append(p.Body, servers)
	}
	for _, k := range keys {
		f := Field{Name: k, Value: r.Get(k)}
		if fresh != nil {
			f.Value = fresh[k]
		}
		switch {
		case strings.HasSuffix(k, "_notifications"):
			f.Type = "check"
			f.Label = settingLabel(strings.TrimSuffix(k, "_"+ch+"_notifications"))
			events.Fields = append(events.Fields, f)
			continue
		case strings.HasSuffix(k, "_enabled") || k == "use_instance_email_settings":
			f.Type = "check"
		case k == "smtp_port" || k == "smtp_timeout":
			f.Type = "number"
		case k == "smtp_encryption":
			f.Type = "select"
			f.Options = []Option{{Value: "starttls", Label: "STARTTLS"}, {Value: "tls", Label: "TLS"}, {Value: "none", Label: "None"}}
		case strings.HasSuffix(k, "_address"):
			f.Type = "email"
		case strings.HasSuffix(k, "_key") || strings.HasSuffix(k, "_token") || strings.HasSuffix(k, "webhook_url") || k == "smtp_password":
			f.Type = "password"
			f.Complete = "new-password"
			f.Value = nil
			if fresh == nil && r.Str(k) != "" {
				f.Placeholder = "Saved. Leave blank to keep."
			}
		}
		form.Fields = append(form.Fields, f)
	}
	if edit {
		test := Button{Label: "Send test", Action: "POST /ui" + path + "/test"}
		if ch == "" && !account.MailOn(s.App) {
			test.Off = "Transactional emails are not active"
		}
		p.Actions = []any{test}
	}
	p.Body = append(p.Body, form)
	if len(events.Fields) > 0 {
		p.Body = append(p.Body, events)
	}
	return p
}
