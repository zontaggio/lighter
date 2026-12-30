package web

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"jangada/internal/account"
	"jangada/internal/api"
	"jangada/internal/notify"
	"jangada/internal/store"
	"jangada/internal/valid"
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
		add("release", "Safer database imports", "For a 5 GiB backup, allow 11 GiB of free space in both /tmp and the Docker data directory.", Link{Label: "What’s new", URL: "/changelog"})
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
