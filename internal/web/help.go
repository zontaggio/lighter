package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"jangada/internal/account"
	"jangada/internal/api"
	"jangada/internal/notify"
	"jangada/internal/store"
	"jangada/internal/valid"
)

func (s *Server) helpPage(c *api.Ctx) *Page {
	return &Page{Title: "Help", Body: []any{Form{Note: "Send your account email, subject and description to Coolify support. Do not include passwords or tokens.", Action: "POST /ui/help", Submit: "Send feedback", Done: "Feedback sent.", Fields: []any{Field{Name: "subject", Label: "Subject", Required: true, Max: 600}, Field{Name: "description", Label: "Description", Type: "area", Required: true, Max: 1000}}}}}
}

func (s *Server) feedback(c *api.Ctx) (int, any) {
	c.Check(nil, valid.Rules{"subject": {"required", "string", "min:3", "max:600"}, "description": {"required", "string", "min:10", "max:1000"}})
	s.tooMany("help:"+c.Actor.User.Str("id"), 3, 30*time.Second, "Too many requests.")
	from := c.Actor.User.Str("email")
	subject := strings.Join(strings.Fields(c.Str("subject")), " ")
	text := c.Str("description")
	sent := false
	if account.MailOn(s.App) {
		sent = s.Mail != nil && s.Mail("feedback@coollabs.io", "help", map[string]string{"subject": subject, "description": text, "from": from}) == nil
	} else {
		data, _ := json.Marshal(body{"content": "User: " + from + " with subject: " + subject + " has the following problem: " + text})
		client := *s.HTTP
		client.Timeout = 10 * time.Second
		res, err := client.Post("https://app.coolify.io/api/feedback", "application/json", bytes.NewReader(data))
		if err == nil {
			res.Body.Close()
			sent = res.StatusCode/100 == 2
		}
	}
	if !sent {
		c.Fail(502, "Feedback could not be sent. Please try again later or contact us on Discord.")
	}
	return 200, body{}
}

const releaseNotice = "announcement:4.7.13"

func (s *Server) reminders(c *api.Ctx) []any {
	var out []any
	add := func(key, title, note string, link Link) {
		if _, err := c.R.Cookie("dismiss-" + key); err == nil && key != "release" {
			return
		}
		section := Section{Title: title, Note: Text(note)}
		if link.URL != "" {
			section.Body = append(section.Body, link)
		}
		section.Body = append(section.Body, Button{Label: "Dismiss", Name: "Dismiss " + title, Action: "POST /ui/reminders/" + key})
		out = append(out, section)
	}
	if !s.DB.Exists("user_changelog_reads", "user_id=? AND release_tag=?", c.Actor.User.ID(), releaseNotice) {
		add("release", "Safer database imports", "For a 5 GiB backup, allow 11 GiB of free space in both /tmp and the Docker data directory.", Link{})
	}
	if s.Settings().Bool("is_sponsorship_popup_enabled") {
		add("sponsor", "Support Coolify", "Help fund development of the upstream project.", Link{Label: "Sponsor", URL: "https://github.com/sponsors/coollabsio"})
	}
	if c.Actor.WholeTeam(c.Team) && !notify.Enabled(s.DB, c.Team, "api_token_expiring") {
		add("notifications", "Set up notifications", "Choose where to receive alerts for this team.", Link{Label: "Notifications", URL: "/notifications"})
	}
	return out
}

func dismissReminder(c *api.Ctx) (int, any) {
	switch key := c.Param("key"); key {
	case "release":
		c.DB.Exec("INSERT OR IGNORE INTO user_changelog_reads(user_id,release_tag,read_at) VALUES(?,?,?)", c.Actor.User.ID(), releaseNotice, store.Now())
	case "sponsor", "notifications":
		http.SetCookie(c.W, &http.Cookie{Name: "dismiss-" + key, Value: "1", Path: "/", MaxAge: 30 * 86400, SameSite: http.SameSiteLaxMode})
	default:
		c.Fail(404, "Unknown reminder.")
	}
	return 200, body{}
}
