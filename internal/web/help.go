package web

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zontaggio/jangada/internal/account"
	"github.com/zontaggio/jangada/internal/api"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/notify"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

func (s *Server) helpPage(c *api.Ctx) *Page {
	return &Page{Title: "Help", Body: []any{Form{Note: "Your message goes to the owner of this instance by mail, with your address. Do not include passwords or tokens.", Action: "POST /ui/help", Submit: "Send message", Done: "Message sent.", Fields: []any{Field{Name: "subject", Label: "Subject", Required: true, Max: 600}, Field{Name: "description", Label: "Description", Type: "area", Required: true, Max: 1000}}}}}
}

func (s *Server) feedback(c *api.Ctx) (int, any) {
	c.Check(nil, valid.Rules{"subject": {"required", "string", "min:3", "max:600"}, "description": {"required", "string", "min:10", "max:1000"}})
	s.tooMany("help:"+c.Actor.User.Str("id"), 3, 30*time.Second, "Too many requests.")
	// Coolify sends this to its own support, which can not help with a fork.
	owner := s.DB.Find("users", 0)
	if owner == nil || !account.MailOn(s.App) {
		c.Fail(400, "Transactional emails are not active.")
	}
	if s.Mail(owner.Str("email"), "help", map[string]string{
		"subject":     strings.Join(strings.Fields(c.Str("subject")), " "),
		"description": c.Str("description"),
		"from":        c.Actor.User.Str("email"),
	}) != nil {
		c.Fail(502, "The mail could not be sent. Please try again later.")
	}
	return 200, body{}
}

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
	if notice, ok := app.Announcements[app.Version]; ok && !s.DB.Exists("user_changelog_reads", "user_id=? AND release_tag=?", c.Actor.User.ID(), "announcement:"+app.Version) {
		const action = "POST /ui/reminders/release"
		out = append(out, Section{Title: notice.Title, Note: Text(notice.Body), Body: []any{Button{Label: "View full changelog", Action: action, Then: "/changelog"}, Button{Label: "Got it", Action: action}}})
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
		app.DismissAnnouncement(c.DB, c.Actor.User.ID())
	case "sponsor", "notifications":
		now := store.Now()
		next := time.Date(now.Year(), now.Month()+1, 1, 0, 0, 0, 0, now.Location())
		http.SetCookie(c.W, &http.Cookie{Name: "dismiss-" + key, Value: "1", Path: "/", Expires: next, SameSite: http.SameSiteLaxMode})
	case "security":
		names := updateNow(c)
		for _, old := range strings.Split(dismissed(c, key), ".") {
			if old != "" && !slices.Contains(names, old) {
				names = append(names, old)
			}
		}
		dismiss(c, key, strings.Join(names, "."))
	case "scanning":
		dismiss(c, key, strconv.Itoa(notScanningServers(c)))
	default:
		c.Fail(404, "Unknown reminder.")
	}
	return 200, body{}
}
