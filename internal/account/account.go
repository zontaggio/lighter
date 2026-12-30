// Package account holds what users do with their accounts and teams: registration, invitations, two-factor
// authentication, tokens, and deletion. Changes run through the *store.DB of the caller, so the audit log knows the user.
package account

import (
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

// MailOn tells whether the instance can send mail.
func MailOn(a *app.App) bool {
	s := a.Settings()
	return s.Bool("smtp_enabled") || s.Bool("resend_enabled")
}

// BaseURL is the address of the instance for links in mails.
func BaseURL(a *app.App) string {
	if u := app.SentinelURL(a.Settings()); u != nil {
		return strings.TrimRight(store.String(u), "/")
	}
	if a.URL != "" {
		return strings.TrimRight(a.URL, "/")
	}
	return "http://localhost:8000"
}

// NewPassword checks the fields password and password_confirmation.
func NewPassword(a *app.App, in map[string]any, field string) valid.Errors {
	errs := valid.Check(in, valid.Rules{field: {"required", "string", valid.Func(app.StrongPassword)}})
	text := store.String(in[field])
	if len(errs) == 0 && text != store.String(in[field+"_confirmation"]) {
		errs = valid.Errors{field: {"The password field confirmation does not match."}}
	}
	if len(errs) == 0 && leaked(a, text) {
		errs = valid.Errors{field: {"The given password has appeared in a data leak. Please choose a different password."}}
	}
	return errs
}

// leaked asks haveibeenpwned.com, which only gets the first letters of the hash. Without an answer the password is fine.
func leaked(a *app.App, password string) bool {
	hash := strings.ToUpper(sha1Hex(password))
	client := *a.HTTP
	client.Timeout = 3 * time.Second
	r, _ := http.NewRequest("GET", "https://api.pwnedpasswords.com/range/"+hash[:5], nil)
	r.Header.Set("Add-Padding", "true")
	res, err := app.Do(&client, r)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	body := make([]byte, 1<<18)
	n := 0
	for n < len(body) {
		m, err := res.Body.Read(body[n:])
		n += m
		if err != nil {
			break
		}
	}
	for _, line := range strings.Split(string(body[:n]), "\n") {
		suffix, count, _ := strings.Cut(strings.TrimSpace(line), ":")
		if suffix == hash[5:] && count != "0" {
			return res.StatusCode == 200
		}
	}
	return false
}

// Identity is the mailbox behind an address, for limits. Gmail ignores dots and what follows a plus sign.
func Identity(email string) string {
	local, domain, ok := strings.Cut(strings.ToLower(strings.TrimSpace(email)), "@")
	if domain == "gmail.com" || domain == "googlemail.com" {
		local, _, _ = strings.Cut(local, "+")
		local = strings.ReplaceAll(local, ".", "")
	}
	if !ok || local == "" || domain == "" {
		return ""
	}
	return local + "@" + domain
}

func ValidEmail(s string) bool {
	a, err := mail.ParseAddress(s)
	return err == nil && a.Address == s
}

// SetupWindow is how long after the start the first visitor can become the root user, so that nobody takes over a new
// instance that its owner forgot. A restart opens it again.
const SetupWindow = 10 * time.Minute

// Create makes a user. The first one is the root user, and closes the registration.
func Create(a *app.App, db *store.DB, name, email, password string) *store.Row {
	values := map[string]any{"name": name, "email": email, "password": app.HashPassword(password)}
	var user *store.Row
	err := db.Tx(func(d *store.DB) error {
		first := d.Count("users", "1") == 0
		if first {
			values["id"] = 0
		}
		user = d.Create("users", values)
		if first {
			d.Update(d.Find("instance_settings", 0), map[string]any{"is_registration_enabled": false})
		}
		return nil
	})
	if err != nil {
		panic(err)
	}
	return user
}

// ---- membership

func Role(db *store.DB, team, user int64) string {
	return store.String(db.Value("SELECT role FROM team_user WHERE team_id = ? AND user_id = ?", team, user))
}

var ranks = map[string]int{"member": 1, "admin": 2, "owner": 3}

// Outranks tells whether the role is higher than the other one.
func Outranks(role, other string) bool { return ranks[role] > ranks[other] }

func addMember(db *store.DB, team, user int64, role string, grants any) {
	if role != "member" {
		grants = nil
	}
	db.Exec("INSERT INTO team_user (team_id, user_id, role, access, created_at, updated_at) VALUES (?,?,?,?,?,?)", team, user, role, jsonText(grants), store.Now(), store.Now())
}

// SetRole changes the role. A member starts with access to the whole team.
func SetRole(a *app.App, db *store.DB, team, user int64, role string) {
	must(db.Tx(func(db *store.DB) error {
		before := Role(db, team, user)
		db.Exec("UPDATE team_user SET role = ?, access = CASE WHEN ? = 'member' THEN NULL ELSE access END, updated_at = ? WHERE team_id = ? AND user_id = ?", role, role, store.Now(), team, user)
		if Outranks(before, role) {
			RevokeTokens(a, db, user, team, "role_lowered")
		}
		return nil
	}))
}

func Leave(a *app.App, db *store.DB, team, user int64, reason string) {
	must(db.Tx(func(db *store.DB) error {
		db.Exec("DELETE FROM team_user WHERE team_id = ? AND user_id = ?", team, user)
		RevokeTokens(a, db, user, team, reason)
		db.Exec("UPDATE users SET current_team_id = NULL WHERE id = ? AND current_team_id = ?", user, team)
		return nil
	}))
}

// RevokeTokens deletes the API tokens of a user in a team, or in every team when team is -1, and tells each team why.
func RevokeTokens(a *app.App, db *store.DB, user, team int64, reason string) {
	for _, t := range db.All("personal_access_tokens", "tokenable_type = ? AND tokenable_id = ? AND (? = -1 OR team_id = ?)", app.Class("users"), user, team, team) {
		db.Exec("DELETE FROM personal_access_tokens WHERE id = ?", t.ID())
		a.Audit(db, "system.api_token.revoked", map[string]any{"team_id": t.Get("team_id"), "api_token_name": t.Str("name"), "token_owner_id": user, "reason": reason})
	}
}

// ---- deletion

func members(db *store.DB, team int64) int64 { return db.Count("team_user", "team_id = ?", team) }

func hasResources(db *store.DB, team int64) bool {
	return db.Exists("projects", "team_id = ?", team) || db.Exists("servers", "team_id = ?", team) || hasSources(db, team)
}

func hasSources(db *store.DB, team int64) bool {
	for _, t := range []string{"github_apps", "gitlab_apps", "gitea_apps"} {
		if db.Exists(t, "team_id = ? AND is_system_wide = 0", team) {
			return true
		}
	}
	return false
}

// TeamBlockers lists what keeps the team from being deleted.
func TeamBlockers(db *store.DB, team int64) []string {
	var out []string
	if db.Exists("applications", "status LIKE 'running%' AND environment_id IN (SELECT e.id FROM environments e JOIN projects p ON p.id = e.project_id WHERE p.team_id = ?)", team) {
		out = append(out, "Stop all running applications before deleting this team.")
	}
	for _, item := range []struct{ table, label string }{
		{"servers", "server"}, {"projects", "project"}, {"github_apps", "GitHub source"}, {"gitlab_apps", "GitLab source"}, {"gitea_apps", "Gitea source"},
	} {
		where := "team_id = ?"
		if strings.HasSuffix(item.table, "_apps") {
			where += " AND is_system_wide = 0"
		}
		if n := db.Count(item.table, where, team); n > 0 {
			label := item.label
			if n != 1 {
				label += "s"
			}
			out = append(out, fmt.Sprintf("Delete %d %s before deleting this team.", n, label))
		}
	}
	return out
}

// DeleteTeam deletes an empty team and signs its other members out.
func DeleteTeam(a *app.App, db *store.DB, team *store.Row, user int64) {
	must(db.Tx(func(d *store.DB) error {
		if team.ID() == 0 {
			return app.Fail(400, "The root team (id 0) is never deleted or purged.")
		}
		if Role(d, team.ID(), user) != "owner" {
			return app.Fail(403, "Only team owners can delete a team.")
		}
		if why := TeamBlockers(d, team.ID()); len(why) > 0 {
			return app.Fail(400, why[0])
		}
		for _, id := range d.Ints("SELECT user_id FROM team_user WHERE team_id = ?", team.ID()) {
			Leave(a, d, team.ID(), id, "team_deleted")
			if id != user {
				a.EndSessions(d, id)
			}
		}
		d.Delete(team)
		return nil
	}))
}

// AccountBlockers lists what the user must do before the account can be deleted.
func AccountBlockers(db *store.DB, user *store.Row) []string {
	if user.ID() == 0 {
		return []string{"The root user cannot be deleted."}
	}
	var out []string
	for _, r := range db.Rows("SELECT t.id, t.name, u.role FROM teams t JOIN team_user u ON u.team_id = t.id WHERE u.user_id = ? ORDER BY t.id", user.ID()) {
		team, name := store.ToInt(r[0]), store.String(r[1])
		alone := members(db, team) == 1
		switch {
		case team == 0:
			if alone {
				out = append(out, "You are the only member of the root team.")
			}
		case store.String(r[2]) != "owner":
		case alone:
			if hasResources(db, team) {
				out = append(out, fmt.Sprintf("Delete all projects, servers, and Git sources of the team \"%s\".", name))
			}
		case !db.Exists("team_user", "team_id = ? AND user_id != ? AND role IN ('owner','admin')", team, user.ID()):
			out = append(out, fmt.Sprintf("Make another member of the team \"%s\" an admin or owner.", name))
		}
	}
	return out
}

// DeleteUser deletes the user. Teams without another member go too, others get a new owner when they need one.
func DeleteUser(a *app.App, db *store.DB, user *store.Row) {
	must(db.Tx(func(d *store.DB) error {
		if why := AccountBlockers(d, user); len(why) > 0 {
			return app.Fail(400, why[0])
		}
		for _, team := range d.Ints("SELECT team_id FROM team_user WHERE user_id = ?", user.ID()) {
			if members(d, team) == 1 {
				if team == 0 {
					return app.Fail(400, "User is alone in the root team, cannot delete")
				}
				if d.Exists("servers", "team_id = ?", team) || !emptyProjects(d, team) {
					return app.Fail(400, fmt.Sprintf("Delete all projects and servers of the team \"%s\" first.", d.Find("teams", team).Str("name")))
				}
				Leave(a, d, team, user.ID(), "user_deleted")
				if err := DeleteTeamData(d, d.Find("teams", team)); err != nil {
					return err
				}
				continue
			}
			if Role(d, team, user.ID()) == "owner" && !d.Exists("team_user", "team_id = ? AND user_id != ? AND role = 'owner'", team, user.ID()) {
				next := d.Ints("SELECT user_id FROM team_user WHERE team_id = ? AND user_id != ? ORDER BY role = 'admin' DESC, id LIMIT 1", team, user.ID())
				SetRole(a, d, team, next[0], "owner")
			}
			Leave(a, d, team, user.ID(), "user_deleted")
		}
		RevokeTokens(a, d, user.ID(), -1, "user_deleted")
		d.Exec("DELETE FROM team_invitations WHERE email = ?", user.Str("email"))
		for _, t := range []string{"oauth_identities", "user_changelog_reads", "passkeys"} {
			d.Exec("DELETE FROM "+t+" WHERE user_id = ?", user.ID())
		}
		d.Exec("DELETE FROM password_reset_tokens WHERE email = ?", user.Str("email"))
		d.Exec("DELETE FROM sessions WHERE user_id = ?", user.ID())
		d.Delete(user)
		anonymize(d, user)
		return nil
	}))
}

// anonymize removes the name and the address of a deleted user from the audit log.
func anonymize(db *store.DB, user *store.Row) {
	const gone = "[deleted user]"
	words := []string{}
	for _, w := range []string{user.Str("email"), user.Str("name")} {
		if w != "" {
			words = append(words, regexp.QuoteMeta(jsonText(w).(string)))
		}
	}
	values := regexp.MustCompile("(?i)(?:" + strings.Join(words, "|") + `)([,}\]])`) // values of the JSON, not its keys
	id := user.ID()
	for _, r := range db.Rows(`SELECT id, resource_name, description, metadata FROM audit_events WHERE actor_type = 'user' AND actor_id = ?1
		OR json_extract(metadata, '$.member_id') = ?1 OR json_extract(metadata, '$.target_user_id') = ?1 OR json_extract(metadata, '$.deleted_user_id') = ?1`, id) {
		name, text := store.String(r[1]), store.String(r[2])
		if name != "" && (strings.EqualFold(name, user.Str("email")) || strings.EqualFold(name, user.Str("name"))) {
			r[1], r[2] = gone, gone+text[min(len(name), len(text)):]
		}
		if r[3] != nil {
			r[3] = values.ReplaceAllString(store.String(r[3]), jsonText(gone).(string)+"$1")
		}
		db.Exec("UPDATE audit_events SET resource_name = ?, description = ?, metadata = ? WHERE id = ?", r[1], r[2], r[3], r[0])
	}
	db.Exec("UPDATE audit_events SET actor_name = ?, actor_email = NULL, ip_address = NULL, user_agent = NULL WHERE actor_type = 'user' AND actor_id = ?", gone, id)
}

// OwnedAlone returns the teams that go away with this user, their servers, and the applications, databases, and services
// in them. Deleted rows are included while their jobs run.
func OwnedAlone(db *store.DB, user int64) (teams []int64, servers, resources []*store.Row) {
	for _, team := range db.Ints("SELECT team_id FROM team_user WHERE user_id = ? AND role = 'owner' AND team_id != 0 ORDER BY team_id", user) {
		if members(db, team) > 1 {
			continue
		}
		teams = append(teams, team)
		servers = append(servers, db.All("servers", "(deleted_at IS NULL OR deleted_at IS NOT NULL) AND team_id = ? ORDER BY id", team)...)
		for _, t := range access.ResourceTables {
			resources = append(resources, db.All(t, "(deleted_at IS NULL OR deleted_at IS NOT NULL) AND environment_id IN (SELECT e.id FROM environments e JOIN projects p ON p.id = e.project_id WHERE p.team_id = ?) ORDER BY id", team)...)
		}
	}
	return teams, servers, resources
}

func emptyProjects(db *store.DB, team int64) bool {
	for _, t := range access.ResourceTables {
		if db.Exists(t, "environment_id IN (SELECT e.id FROM environments e JOIN projects p ON p.id = e.project_id WHERE p.team_id = ?)", team) {
			return false
		}
	}
	return true
}

// ---- invitations

const invitationDays = 3

func Expired(invitation *store.Row) bool {
	return store.Now().Sub(invitation.Time("created_at")) > invitationDays*24*time.Hour
}

// SSO tells whether another service signs the user in.
func SSO(db *store.DB, user *store.Row) bool {
	return db.Exists("oauth_identities", "user_id = ?", user.ID())
}

// unused is an account that an invitation made and that nobody ever used.
func unused(db *store.DB, user *store.Row) bool {
	return user.Bool("force_password_reset") && user.Null("email_verified_at") && user.Bool("created_by_invitation") &&
		!db.Exists("team_user", "user_id = ? AND team_id NOT IN (SELECT id FROM teams WHERE personal_team = 1)", user.ID())
}

// Withdraw deletes an invitation, and the account that it made if nobody used it.
func Withdraw(a *app.App, db *store.DB, invitation *store.Row) {
	must(db.Tx(func(db *store.DB) error {
		if db.Find("team_invitations", invitation.ID()) == nil {
			return nil
		}

		db.Delete(invitation)
		user := db.One("users", "email = ?", invitation.Str("email"))
		if user != nil && unused(db, user) && !db.Exists("team_invitations", "email = ?", user.Str("email")) {
			DeleteUser(a, db, user)
		}
		return nil
	}))
}

// NeedsLink tells whether only the link of the invitation proves that the user owns the address.
func NeedsLink(user *store.Row) bool {
	return user.Bool("created_by_invitation") || user.Null("email_verified_at")
}

// Invite makes an invitation and returns it with its link.
func Invite(a *app.App, db *store.DB, team *store.Row, email, role, via string, grants any) *store.Row {
	email = strings.ToLower(email)
	var out *store.Row
	must(db.Tx(func(d *store.DB) error {
		if d.Exists("team_user", "team_id = ? AND user_id IN (SELECT id FROM users WHERE email = ?)", team.ID(), email) {
			return app.Fail(400, email+" is already a member of "+team.Str("name")+".")
		}
		if old := d.One("team_invitations", "team_id = ? AND email = ?", team.ID(), email); old != nil {
			if !Expired(old) {
				return app.Fail(400, "Pending invitation already exists for "+email+".")
			}
			Withdraw(a, d, old)
		}
		uuid := store.NewID() + app.Secret(8)
		link := BaseURL(a) + "/invitations/" + uuid
		user := d.One("users", "email = ?", email)
		switch {
		case user == nil || unused(d, user) && !pendingElsewhere(d, email, team.ID()):
			password := app.Secret(32)
			if user == nil {
				name, _, _ := strings.Cut(email, "@")
				d.Create("users", map[string]any{"name": name, "email": email, "password": app.HashPassword(password), "force_password_reset": true, "created_by_invitation": true})
			} else {
				d.Update(user, map[string]any{"password": app.HashPassword(password)})
			}
			link = BaseURL(a) + "/auth/link?token=" + url.QueryEscape(d.Crypt().Encrypt(email+"@@@"+uuid+"@@@"+password))
		case NeedsLink(user):
			link += "?token=" + app.Secret(64)
		}
		out = d.Create("team_invitations", map[string]any{"team_id": team.ID(), "uuid": uuid, "email": email, "role": role, "link": link, "via": via, "access": grants})
		return nil
	}))
	a.Audit(db, "ui.team_invitation.created", map[string]any{"team_id": team.ID(), "invitation_uuid": out.Str("uuid"), "invitation_email": email, "role": role, "via": via, "access": grants})
	return out
}

func pendingElsewhere(db *store.DB, email string, team int64) bool {
	for _, i := range db.All("team_invitations", "email = ? AND team_id != ?", email, team) {
		if !Expired(i) {
			return true
		}
	}
	return false
}

// LinkMatches compares the token in the link of the invitation.
func LinkMatches(invitation *store.Row, token string) bool {
	u, err := url.Parse(invitation.Str("link"))
	return err == nil && token != "" && same(u.Query().Get("token"), token)
}

// FromLink returns the user and the invitation of a magic link, or nil.
func FromLink(db *store.DB, token string) (user, invitation *store.Row) {
	text, err := db.Crypt().Decrypt(token)
	parts := strings.SplitN(text, "@@@", 3)
	if err != nil || len(parts) < 2 {
		return nil, nil
	}
	email := strings.ToLower(parts[0])
	user = db.One("users", "email=?", email)
	if len(parts) == 3 {
		invitation = db.One("team_invitations", "email=? AND uuid=?", email, parts[1])
	} else {
		// Legacy links have no UUID. Only the invitation storing this exact token is eligible.
		for _, i := range db.All("team_invitations", "email=?", email) {
			if LinkMatches(i, token) {
				invitation = i
				break
			}
		}
	}
	if user == nil || invitation == nil || Expired(invitation) || !LinkMatches(invitation, token) || !app.CheckPassword(user.Str("password"), parts[len(parts)-1]) {
		return nil, nil
	}
	return user, invitation
}

// Join puts the user in the team of the invitation.
func Join(a *app.App, db *store.DB, user, invitation *store.Row) {
	team := invitation.Int("team_id")
	var already bool
	must(db.Tx(func(d *store.DB) error {
		if d.Exec("DELETE FROM team_invitations WHERE id=? AND uuid=?", invitation.ID(), invitation.UUID()) != 1 {
			return app.Fail(404, "This invitation does not exist.")
		}
		already = Role(d, team, user.ID()) != ""
		if !already {
			addMember(d, team, user.ID(), invitation.Str("role"), invitation.Get("access"))
		}
		return nil
	}))
	a.Audit(db, "ui.team_invitation.accepted", map[string]any{"team_id": team, "invitation_uuid": invitation.Str("uuid"), "invitation_email": invitation.Str("email"), "role": invitation.Str("role"),
		"via": invitation.Str("via"), "already_member": already, "member_id": user.ID(), "member_name": user.Str("name"), "actor_id": user.ID(), "actor_name": user.Str("name"), "actor_email": user.Str("email")})
}

// ---- password reset

const ResetMinutes = 10

// ResetToken makes a token for the link in the mail. Only its hash is stored.
func ResetToken(db *store.DB, email string) string {
	token := app.Secret(64)
	db.Exec("INSERT INTO password_reset_tokens (email, token, created_at) VALUES (?,?,?) ON CONFLICT (email) DO UPDATE SET token = excluded.token, created_at = excluded.created_at", email, sha256Hex(token), store.Now())
	return token
}

// Reset sets a new password with the token of the mail. The mail went to the owner of the address, so an account that an
// invitation made is handed over without anything that an earlier holder prepared.
func Reset(a *app.App, db *store.DB, email, token, password string) bool {
	user := db.One("users", "email = ?", strings.ToLower(email))
	rows := db.Rows("SELECT token, created_at FROM password_reset_tokens WHERE email = ?", strings.ToLower(email))
	if user == nil || len(rows) == 0 || !same(store.String(rows[0][0]), sha256Hex(token)) || store.Now().Sub(store.ParseTime(store.String(rows[0][1]))) > ResetMinutes*time.Minute {
		return false
	}
	used := false
	must(db.Tx(func(d *store.DB) error {
		if d.Exec("DELETE FROM password_reset_tokens WHERE email = ? AND token = ?", user.Str("email"), sha256Hex(token)) != 1 {
			return nil
		}
		used = true
		invited := user.Bool("created_by_invitation")
		d.Update(user, map[string]any{"password": app.HashPassword(password), "force_password_reset": false, "created_by_invitation": false})
		if invited {
			if user.Null("email_verified_at") {
				d.Update(user, map[string]any{"email_verified_at": store.Now()})
			}
			HandOver(a, d, user, "invitation_account_password_reset")
		}
		return nil
	}))
	return used
}

// HandOver removes every way into the account that an earlier holder could have set up.
func HandOver(a *app.App, db *store.DB, user *store.Row, reason string) {
	db.Exec("DELETE FROM passkeys WHERE user_id = ?", user.ID())
	StopTwoFactor(db, user)
	RevokeTokens(a, db, user.ID(), -1, reason)
	for _, team := range db.Ints("SELECT t.id FROM teams t JOIN team_user u ON u.team_id = t.id WHERE u.user_id = ? AND u.role = 'owner' AND t.personal_team = 1 AND t.id != 0", user.ID()) {
		db.Exec("DELETE FROM team_invitations WHERE team_id = ?", team)
		for _, other := range db.Ints("SELECT user_id FROM team_user WHERE team_id = ? AND user_id != ?", team, user.ID()) {
			Leave(a, db, team, other, reason)
		}
	}
	a.EndSessions(db, user.ID())
}

// Cleanup removes expired invitations, pending addresses and orphaned throttles.
func Cleanup(a *app.App) error {
	return a.DB.Tx(func(d *store.DB) error {
		for _, i := range d.All("team_invitations", "created_at < ?", store.Now().AddDate(0, 0, -invitationDays)) {
			if Expired(i) {
				Withdraw(a, d, i)
			}
		}
		d.Exec("UPDATE users SET pending_email=NULL,email_change_code=NULL,email_change_code_expires_at=NULL WHERE email_change_code_expires_at < ?", store.Now())
		for _, row := range d.Rows("SELECT DISTINCT notifiable_type FROM notification_throttles") {
			class := store.String(row[0])
			if table := app.TableOf(class); table != "" {
				d.Exec("DELETE FROM notification_throttles WHERE notifiable_type=? AND notifiable_id NOT IN (SELECT id FROM "+table+")", class)
			}
		}
		return nil
	})
}
