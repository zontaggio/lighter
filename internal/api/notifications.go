package api

import (
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/notify"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
	"slices"
	"strings"
)

func (s *Server) notificationRoutes() {
	for _, channel := range notify.Channels {
		h := notificationSettings(channel)
		s.on("GET /notifications/"+channel, "read", h)
		s.on("PATCH /notifications/"+channel, "write", h)
	}
	s.on("GET /settings/email", "read", notificationSettings(""))
	s.on("PATCH /settings/email", "write:sensitive", notificationSettings(""))
}

func notificationSettings(channel string) Handler {
	return func(c *Ctx) (int, any) {
		instance := channel == ""
		var r *store.Row
		var fields []string
		if instance {
			if c.Team != 0 {
				c.Fail(403, "Instance email settings require a root-team API token.")
			}
			r = c.DB.Find("instance_settings", 0)
			c.Authorize("view", r)
			fields = strings.Fields("smtp_enabled smtp_from_address smtp_from_name notification_from_address notification_from_name smtp_host smtp_port smtp_encryption smtp_username smtp_password smtp_timeout smtp_ehlo_domain resend_enabled resend_api_key resend_from_address resend_from_name")
		} else {
			table := channel + "_notification_settings"
			r = c.DB.One(table, "team_id = ?", c.Team)
			if r == nil {
				r = c.DB.Create(table, map[string]any{"team_id": c.Team})
			}
			for _, col := range r.T.Cols {
				if !slices.Contains([]string{"id", "team_id", "failure_count", "smtp_servers", "smtp_server_name"}, col.Name) {
					fields = append(fields, col.Name)
				}
			}
		}
		if c.R.Method == "PATCH" {
			allowed := fields
			if instance {
				c.Authorize("update", r)
				allowed = nil
			} else {
				c.NeedJSON()
			}
			rules := valid.Rules{}
			for _, k := range fields {
				rule := []any{"nullable", "string", "max:255"}
				switch {
				case strings.HasSuffix(k, "_enabled") || strings.HasSuffix(k, "_notifications") || k == "use_instance_email_settings":
					rule = []any{"boolean"}
				case strings.HasSuffix(k, "_address"):
					rule = []any{"nullable", "email"}
				case k == "smtp_recipients":
					rule = []any{"nullable", "string", "max:1000"}
				case k == "smtp_port":
					rule = []any{"nullable", "integer", "min:1", "max:65535"}
				case k == "smtp_timeout":
					rule = []any{"nullable", "integer", "min:0"}
				case k == "smtp_encryption":
					rule = []any{"nullable", "string", "in:starttls,tls,none"}
				case strings.HasSuffix(k, "webhook_url"):
					rule = []any{"nullable", "string"}
				}
				if strings.HasSuffix(k, "webhook_url") || k == "smtp_ehlo_domain" || k == "smtp_host" && !instance {
					rule = append(rule, valid.Func(func(v any) []string {
						if s, ok := v.(string); ok {
							if m := notify.Validate(c.App, k, s); m != "" {
								if prefix, _, blocked := strings.Cut(m, " Configure allowed internal targets:"); blocked && k == "smtp_host" && !c.Actor.InstanceAdmin() {
									m = prefix + " Ask your Jangada administrator to allow this host."
								}
								return []string{m}
							}
						}
						return nil
					}))
				}
				rules[k] = rule
			}
			mail := c.Session != nil && (instance || channel == "email")
			if mail {
				rules["new_smtp_server"] = []any{"string", "max:255"}
				if allowed != nil {
					allowed = append(slices.Clone(allowed), "new_smtp_server")
				}
			}
			c.Check(allowed, rules)
			c.Authorize("update", r)
			values := c.Only(fields...)
			if mail {
				if name := c.Str("new_smtp_server"); name != "" {
					needSMTPLogin(c, r, true)
					KeepSMTP(r)
					values["smtp_server_name"] = name
				} else if c.Has("smtp_host") || c.Has("smtp_username") || c.Has("smtp_password") {
					needSMTPLogin(c, r, false)
				}
				if c.Bool("resend_enabled", false) && !c.Filled("resend_api_key") && r.Blank("resend_api_key") {
					panic(app.Invalid("resend_api_key", "The Resend API key field is required."))
				}
				for _, key := range []string{"smtp_password", "resend_api_key"} {
					if c.Has(key) && c.Str(key) == "" {
						delete(values, key)
					}
				}
				for _, key := range []string{"smtp_enabled", "resend_enabled", "use_instance_email_settings"} {
					if !c.Bool(key, false) {
						continue
					}
					for _, other := range []string{"smtp_enabled", "resend_enabled", "use_instance_email_settings"} {
						if key != other && r.Has(other) {
							if c.Bool(other, false) {
								c.Fail(422, "Choose one email provider.")
							}
							values[other] = false
						}
					}
				}
			}
			r.Fill(values)
			if c.Session != nil {
				enabled, required := channel+"_enabled", map[string]string{"discord": "discord_webhook_url", "slack": "slack_webhook_url", "telegram": "telegram_token telegram_chat_id", "pushover": "pushover_user_key pushover_api_token", "webhook": "webhook_url"}[channel]
				if mail {
					enabled, required = "smtp_enabled", "smtp_from_address smtp_from_name smtp_host smtp_port smtp_encryption"
				}
				if required != "" && r.Bool(enabled) {
					for _, key := range strings.Fields(required) {
						if r.Blank(key) {
							panic(app.Invalid(key, "The "+strings.ReplaceAll(key, "_", " ")+" field is required."))
						}
					}
				}
			}
			changed := auditFields(r)
			c.DB.Save(r)
			event := "api.notifications." + channel + ".updated"
			if instance {
				event = "api.settings.email.updated"
			}
			if len(changed) > 0 {
				meta := map[string]any{"team_id": c.Team, "changed_fields": changed}
				if instance {
					meta["team_id"] = nil
					if mail {
						event = "ui.instance.settings.updated"
						meta["resource"] = "instance"
						meta["section"] = "email"
					}
				}
				c.Audit(event, meta)
			}
		}
		out := c.Show(r)
		if instance {
			out.Only = map[string]bool{}
			for _, k := range fields {
				out.Only[k] = true
			}
		}
		return 200, out
	}
}
