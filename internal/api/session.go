package api

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/store"
)

// SignIn sets the user and the team of the browser session.
func (s *Server) SignIn(c *Ctx) {
	x := s.Sessions.Get(c.R)
	if x == nil {
		return
	}
	c.Session = x
	if x.User < 0 {
		return
	}
	user := s.Sessions.User(x)
	if user == nil {
		c.Session = nil
		return
	}
	c.Actor.User = user
	if x.Team < 0 || !c.Actor.Member(x.Team) {
		if x.Team = StoredTeam(c.DB, user); x.Team < 0 {
			c.Team = -1
			return
		}
		s.Sessions.Save(x)
	}
	c.setTeam(x.Team)
	// A refresh belongs to the open tab. Recheck membership without changing the session.
	if raw := c.R.Header.Get("X-Page-Team"); raw != "" && c.R.Method == "GET" && (strings.HasPrefix(c.R.URL.Path, "/shared-variables/") || strings.HasPrefix(c.R.URL.Path, "/servers/new/") || strings.HasPrefix(c.R.URL.Path, "/security/") || strings.HasSuffix(c.R.URL.Path, "/analytics") || strings.HasSuffix(c.R.URL.Path, "/connections") || strings.HasPrefix(c.R.URL.Path, "/api/v1/cloud-init-scripts") || strings.HasPrefix(c.R.URL.Path, "/api/v1/cloud-tokens")) {
		team, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || !c.Actor.Member(team) {
			c.Fail(403, "You no longer have access to this team.")
		}
		c.setTeam(team)
	}
}

func (c *Ctx) setTeam(team int64) {
	c.Team = team
	whole := c.Actor.WholeTeam(c.Team)
	c.MaybeSensitive = true
	c.Sensitive = c.Actor.Admin(c.Team)
	c.ServerSensitive = c.Sensitive && whole
}

// StoredTeam returns the team that the user had last, or the only team. It returns -1 when the user must choose, and
// makes a personal team for a user without a team.
func StoredTeam(db *store.DB, user *store.Row) int64 {
	teams := db.Ints("SELECT team_id FROM team_user WHERE user_id = ? ORDER BY team_id", user.ID())
	last := user.Get("current_team_id")
	for _, t := range teams {
		if last != nil && t == user.Int("current_team_id") {
			return t
		}
	}
	switch len(teams) {
	case 0:
		return app.PersonalTeam(db, user)
	case 1:
		return teams[0]
	}
	return -1
}

// SwitchTeam makes the team the current one of the session and of the next login.
func (c *Ctx) SwitchTeam(team int64) {
	if !c.Actor.Member(team) {
		c.Fail(404, "Team not found.")
	}
	c.setTeam(team)
	c.Session.Team = team
	c.API.Sessions.Save(c.Session)
	c.DB.Exec("UPDATE users SET current_team_id = ? WHERE id = ?", team, c.Actor.User.ID())
}

const needsTwoFactor = "Your team requires two-factor authentication. Configure it to continue."

// NeedsTwoFactor tells whether the team lets the user in only with two-factor authentication.
func (c *Ctx) NeedsTwoFactor() bool {
	u := c.Actor.User
	return c.Team >= 0 && u.Null("two_factor_confirmed_at") && !u.Bool("force_password_reset") && c.DB.Exists("teams", "id = ? AND is_two_factor_required = 1", c.Team)
}

// Blocked returns why the session can only finish its setup, or "".
func (c *Ctx) Blocked() string {
	switch {
	case c.Actor.User.Bool("force_password_reset"):
		return "Set a new password to continue."
	case c.Team < 0:
		return "Select a team to continue."
	case c.NeedsTwoFactor():
		return needsTwoFactor
	}
	return ""
}

// SkipsPassword tells whether a dangerous action goes on without the password: the instance turned the question off,
// another service signs the user in, or the user gave it a short time ago.
func (c *Ctx) SkipsPassword() bool {
	return c.Session == nil || c.Session.PasswordConfirmed() || c.Settings().Bool("disable_two_step_confirmation") || c.noPassword()
}

func (c *Ctx) noPassword() bool {
	return c.Actor.User.Blank("password") || c.DB.Exists("oauth_identities", "user_id = ?", c.Actor.User.ID())
}

// NeedPassword refuses an action of the web interface until the user confirms the password. API tokens go on.
func (c *Ctx) NeedPassword() {
	if !c.SkipsPassword() {
		c.Fail(423, "Confirm your password first.")
	}
}

// SecurityConfirmed ignores the instance preference for destructive actions.
func (c *Ctx) SecurityConfirmed() bool {
	return c.Session == nil || c.Session.PasswordConfirmed() || c.noPassword()
}

// NeedPasswordAlways is NeedPassword for the security of the account: the setting of the instance does not matter.
func (c *Ctx) NeedPasswordAlways() {
	if !c.SecurityConfirmed() {
		c.Fail(423, "Confirm your password first.")
	}
}

// ConfirmPassword checks the password of the user. After five wrong ones in a minute, every password is refused.
func (c *Ctx) ConfirmPassword(password string) {
	key := "current-password:" + c.Actor.User.Str("id")
	n, left := c.Limits.Hit(key, time.Minute)
	if n > 5 {
		panic(&app.Problem{Status: 429, Body: msg(fmt.Sprintf("Too many attempts. Try again in %d seconds.", int(left/time.Second)+1))})
	}
	if !app.CheckPassword(c.Actor.User.Str("password"), password) {
		panic(app.Invalid("password", "The provided password is incorrect."))
	}
	c.Limits.Clear(key)
}
