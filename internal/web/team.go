package web

import (
	"fmt"
	"html/template"
	"strconv"
	"strings"

	"github.com/zontaggio/jangada/internal/account"
	"github.com/zontaggio/jangada/internal/api"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

func (s *Server) teamPages() {
	s.page("/team", s.teamPage)
	s.page("/team/members", s.membersPage)
	s.page("/team/members/{id}/access", s.accessPage)
	s.api.UI("PATCH /team/members/{id}/access", api.Ready, s.saveAccess)
	s.page("/team/admin", s.usersPage)
	s.page("/team/audit", s.auditPage)
	s.page("/team/danger", s.teamDangerPage)

	ui := s.api.UI
	ui("POST /team", api.InSetup, s.createTeam)
	ui("PATCH /team", api.Ready, s.updateTeam)
	ui("DELETE /team", api.Ready, func(c *api.Ctx) (int, any) {
		c.NeedPassword()
		account.DeleteTeam(s.App, c.DB, s.DB.Find("teams", c.Team), c.Actor.User.ID())
		c.Session.Team = -1
		s.api.Sessions.Save(c.Session)
		return 200, body{}
	})
	ui("POST /team/invitations", api.Ready, s.invite)
	ui("DELETE /team/invitations/{uuid}", api.Ready, func(c *api.Ctx) (int, any) {
		c.Authorize("manageInvitations", s.DB.Find("teams", c.Team))
		i := s.DB.One("team_invitations", "team_id = ? AND uuid = ?", c.Team, c.Param("uuid"))
		if i == nil {
			c.Fail(404, "Invitation not found.")
		}
		account.Withdraw(s.App, c.DB, i)
		c.Audit("ui.team_invitation.revoked", body{"team_id": c.Team, "invitation_uuid": i.Str("uuid"), "invitation_email": i.Str("email")})
		return 200, body{}
	})
	ui("PATCH /team/members/{id}", api.Ready, s.setRole)
	ui("DELETE /team/members/{id}", api.Ready, s.removeMember)
	ui("DELETE /users/{id}", api.Ready, s.deleteUser)
}

// wholeTeam refuses pages about the team to members whose access is limited to some projects.
func wholeTeam(c *api.Ctx) {
	if !c.Actor.WholeTeam(c.Team) {
		c.Fail(403, "Your access in this team is limited to some projects.")
	}
}

func (s *Server) teamTabs(c *api.Ctx, p *Page) *Page {
	at := c.R.URL.Path
	tab := func(label, url string) { p.Tabs = append(p.Tabs, Link{label, url, at == url}) }
	tab("General", "/team")
	tab("Members", "/team/members")
	if whole(c) {
		tab("Image scanning", "/team/image-scanning")
	}
	if c.Actor.Admin(c.Team) {
		tab("Audit log", "/team/audit")
	}
	if c.Actor.InstanceAdmin() {
		tab("All users", "/team/admin")
	}
	if c.Actor.Role(c.Team) == "owner" && c.Team != 0 {
		tab("Danger zone", "/team/danger")
	}
	p.Heading, p.Title = "Team", "Team"
	return p
}

func (s *Server) teamPage(c *api.Ctx) *Page {
	t := s.DB.Find("teams", c.Team)
	form := Form{Action: "PATCH /ui/team", Submit: "Save changes", Done: "Team updated.", Locked: !c.Actor.Allow("update", t), Fields: []any{
		Field{Name: "name", Label: "Name", Value: t.Str("name"), Required: true},
		Field{Name: "description", Label: "Description", Value: t.Str("description")},
		Field{Name: "is_two_factor_required", Label: "Require two-factor authentication", Type: "check", Value: t.Bool("is_two_factor_required"), Help: "Members without it can only open their profile."},
		Field{Name: "is_mcp_server_enabled", Label: "MCP server", Type: "check", Value: t.Bool("is_mcp_server_enabled"), Help: "Lets AI tools use the API tokens of this team through /mcp."},
		Field{Name: "is_build_server_fallback_enabled", Label: "Build on the target server when no build server is available", Type: "check", Value: t.Bool("is_build_server_fallback_enabled")},
	}}
	p := &Page{Body: []any{form}}
	if !form.Locked {
		p.Body = append(p.Body, pictureEditor(c, t, "/team/avatar"))
	}
	return s.teamTabs(c, p)
}

var teamRules = valid.Rules{"name": valid.Name, "description": valid.Description, "is_two_factor_required": {"boolean"}, "is_mcp_server_enabled": {"boolean"}, "is_build_server_fallback_enabled": {"boolean"}}

func (s *Server) createTeam(c *api.Ctx) (int, any) {
	c.Check([]string{"name", "description"}, valid.Rules{"name": valid.Name, "description": valid.Description}, valid.NameMessages)
	t := c.DB.Create("teams", body{"name": c.In["name"], "description": c.In["description"], "personal_team": false, "is_mcp_server_enabled": true})
	c.DB.Exec("INSERT INTO team_user (team_id, user_id, role, created_at, updated_at) VALUES (?,?,'owner',?,?)", t.ID(), c.Actor.User.ID(), store.Now(), store.Now())
	c.Session.Team = t.ID()
	s.api.Sessions.Save(c.Session)
	c.DB.Exec("UPDATE users SET current_team_id = ? WHERE id = ?", t.ID(), c.Actor.User.ID())
	return 201, body{}
}

func (s *Server) updateTeam(c *api.Ctx) (int, any) {
	t := s.DB.Find("teams", c.Team)
	c.Authorize("update", t)
	rules := valid.Rules{}
	fields := []string{}
	for k, r := range teamRules {
		fields = append(fields, k)
		if c.Has(k) {
			rules[k] = r
		}
	}
	c.Check(fields, rules, valid.NameMessages)
	if c.Bool("is_two_factor_required", false) && !t.Bool("is_two_factor_required") && c.Actor.User.Null("two_factor_confirmed_at") {
		c.Fail(400, "Enable two-factor authentication on your profile before you require it for the team.")
	}
	c.DB.Update(t, c.Only(fields...))
	return 200, body{}
}

// ---- members

var roles = []Option{{Value: "member", Label: "Member"}, {Value: "admin", Label: "Admin"}, {Value: "owner", Label: "Owner"}}

func (s *Server) membersPage(c *api.Ctx) *Page {
	manage, mine := c.Actor.Admin(c.Team), c.Actor.Role(c.Team)
	members := Table{Head: []string{"Name", "Email", "Role", "2FA", ""}, Search: "Search members", Empty: "No members found"}
	missing := 0
	if !manage {
		members.Head = members.Head[:3]
	}
	for _, r := range s.DB.Rows("SELECT u.id, u.name, u.email, m.role, u.two_factor_confirmed_at,u.avatar_path FROM users u JOIN team_user m ON m.user_id = u.id WHERE m.team_id = ? ORDER BY CASE m.role WHEN 'owner' THEN 1 WHEN 'admin' THEN 2 ELSE 3 END,u.name", c.Team) {
		id, name, role := store.String(r[0]), store.String(r[1]), store.String(r[3])
		second := any("")
		if manage {
			second = Badge{"Two-factor authentication is disabled", ""}
			missing++
			if r[4] != nil {
				second = Badge{"Two-factor authentication is enabled", "ok"}
				missing--
			}
		}
		actions := Menu{Label: "Actions", Name: "Actions for " + name}
		if manage && store.ToInt(r[0]) != c.Actor.User.ID() && !account.Outranks(role, mine) {
			for _, o := range roles {
				if o.Value != role && !account.Outranks(o.Value, mine) {
					actions.Items = append(actions.Items, Button{Label: "Make " + strings.ToLower(o.Label), Action: "PATCH /ui/team/members/" + id, Body: body{"role": o.Value}})
				}
			}
			if role == "member" {
				actions.Items = append(actions.Items, Button{Label: "Access", URL: "/team/members/" + id + "/access"})
			}
			actions.Items = append(actions.Items, Button{Label: "Remove from team", Kind: "danger", Action: "DELETE /ui/team/members/" + id, Confirm: &Confirm{Title: "Remove member?", Text: name + " loses access to this team, and the API tokens of the member in this team stop working."}})
		}
		if store.ToInt(r[0]) == c.Actor.User.ID() {
			name += " (You)"
		}
		cells := []any{name, r[2], headline(role)}
		if manage {
			cells = append(cells, second, "")
		}
		if r[5] != nil {
			cells[0] = []any{Picture(pictureURL(c, s.DB.Find("users", id))), name}
		}
		if len(actions.Items) > 0 {
			cells[4] = actions
		}
		members.Rows = append(members.Rows, Row{Cells: cells})
	}
	p := &Page{Body: []any{members}}
	if !manage {
		return s.teamTabs(c, p)
	}
	p.Note = Text("All members have two-factor authentication enabled")
	if missing > 0 {
		verb := "do"
		if missing == 1 {
			verb = "does"
		}
		p.Note = Text(fmt.Sprintf("%d of %d members %s not have two-factor authentication enabled", missing, len(members.Rows), verb))
	}
	pending := Table{Head: []string{"Email", "Role", "Via", "Link", ""}, Empty: "No pending invitations."}
	order := "id"
	selected := c.R.URL.Query().Get("sort")
	choices := []Option{{Label: "Invitation order"}}
	for _, column := range []string{"email", "role", "via"} {
		for _, direction := range []string{"asc", "desc"} {
			key := column + "-" + direction
			choices = append(choices, Option{Value: key, Label: headline(column) + " " + direction})
			if selected == key {
				order = column + " COLLATE NOCASE"
				if column == "role" {
					order = "CASE role WHEN 'owner' THEN 3 WHEN 'admin' THEN 2 WHEN 'member' THEN 1 ELSE 0 END"
				}
				order += " " + direction + ", email COLLATE NOCASE"
			}
		}
	}
	sortInvites := Query{Fields: []any{Field{Name: "sort", Label: "Sort invitations by", Type: "select", Value: selected, Options: choices}}}
	for _, i := range s.DB.All("team_invitations", "team_id = ? ORDER BY "+order, c.Team) {
		state := any(HTML(`<input readonly aria-label="Invitation link" value="` + template.HTMLEscapeString(i.Str("link")) + `"><button type="button" data-copy>Copy</button>`))
		if account.Expired(i) {
			state = Badge{"Expired", "warn"}
		}
		pending.Rows = append(pending.Rows, Row{Cells: []any{i.Str("email"), headline(i.Str("role")), i.Str("via"), state,
			Button{Label: "Revoke", Name: "Revoke the invitation for " + i.Str("email"), Kind: "danger", Action: "DELETE /ui/team/invitations/" + i.Str("uuid"), Done: "Invitation revoked.", Confirm: &Confirm{Title: "Revoke invitation?", Text: "The link stops working."}}}})
	}
	allowed := roles[:2]
	if mine == "owner" {
		allowed = roles
	}
	via := []Option{{Value: "link", Label: "Copy a link"}}
	if account.MailOn(s.App) {
		via = append(via, Option{Value: "email", Label: "Send an email"})
	}
	p.Actions = []any{Button{Label: "Invite member", Kind: "primary", Opens: "invite"}}
	p.Body = append(p.Body, Section{Title: "Pending invitations", Body: []any{sortInvites, pending}},
		Dialog{ID: "invite", Title: "Invite member", Body: []any{Form{Action: "POST /ui/team/invitations", Submit: "Invite", Fields: append([]any{
			Field{Name: "email", Label: "Email", Type: "email", Required: true},
			Field{Name: "role", Label: "Role", Type: "select", Value: "member", Options: allowed},
			Field{Name: "via", Label: "How", Type: "select", Value: "link", Options: via},
		}, s.accessFields(c, nil)...)}}})
	return s.teamTabs(c, p)
}

func (s *Server) invite(c *api.Ctx) (int, any) {
	t := s.DB.Find("teams", c.Team)
	c.Authorize("manageInvitations", t)
	c.Check(nil, valid.Rules{"email": {"required", "email"}, "role": {"required", "in:member,admin,owner"}})
	role, mine := c.Str("role"), c.Actor.Role(c.Team)
	if account.Outranks(role, mine) {
		c.Fail(400, headline(mine)+"s cannot invite "+role+"s.")
	}
	via := "link"
	if c.Str("via") == "email" {
		if !account.MailOn(s.App) {
			c.Fail(400, "Transactional emails are not active")
		}
		via = "email"
	}
	var grants any
	if role == "member" {
		grants = s.memberGrants(c)
	}
	i := account.Invite(s.App, c.DB, t, c.Str("email"), role, via, grants)
	if via == "email" {
		data := map[string]string{"url": i.Str("link"), "team": t.Str("name")}
		app.Go("invitation mail", func() { s.mail(i.Str("email"), "invitation_link", data) })
		return 201, body{"toast": "Invitation sent via email."}
	}
	return 201, body{"toast": "Invitation link generated.", "show": body{"title": "Invitation link", "label": "Link", "text": "Send this link to " + i.Str("email") + ". It works for 3 days.", "value": i.Str("link")}}
}

// member returns the id and role of the member of the URL, whom the user may change.
func (s *Server) member(c *api.Ctx) (int64, string) {
	c.Authorize("manageMembers", s.DB.Find("teams", c.Team))
	id := store.ToInt(c.Param("id"))
	role := account.Role(s.DB, c.Team, id)
	if role == "" {
		c.Fail(404, "Member not found.")
	}
	if account.Outranks(role, c.Actor.Role(c.Team)) {
		c.Fail(403, "You are not authorized to perform this action.")
	}
	return id, role
}

func (s *Server) setRole(c *api.Ctx) (int, any) {
	id, _ := s.member(c)
	c.Check(nil, valid.Rules{"role": {"required", "in:member,admin,owner"}})
	role := c.Str("role")
	if account.Outranks(role, c.Actor.Role(c.Team)) {
		c.Fail(403, "You are not authorized to perform this action.")
	}
	if role != "owner" && id == 0 && c.Team == 0 {
		c.Fail(400, "The root user must stay an owner of the root team.")
	}
	account.SetRole(s.App, c.DB, c.Team, id, role)
	c.Audit("ui.team_member.role_updated", body{"team_id": c.Team, "member_id": id, "member_name": s.DB.Find("users", id).Str("name"), "role": role})
	return 200, body{}
}

func (s *Server) removeMember(c *api.Ctx) (int, any) {
	id, _ := s.member(c)
	if id == 0 && c.Team == 0 {
		c.Fail(400, "The root user cannot be removed from the root team.")
	}
	account.Leave(s.App, c.DB, c.Team, id, "removed_from_team")
	c.Audit("ui.team_member.removed", body{"team_id": c.Team, "member_id": id, "member_name": s.DB.Find("users", id).Str("name")})
	return 200, body{}
}

// ---- users of the instance

func (s *Server) usersPage(c *api.Ctx) *Page {
	if !c.Actor.InstanceAdmin() {
		goTo("/")
	}
	t := Table{Head: []string{"Name", "Email", "Teams", ""}, Search: "Search users", Keep: true, Empty: "No users found"}
	for _, r := range s.DB.Rows("SELECT u.id, u.name, u.email, (SELECT group_concat(t.name, ', ') FROM teams t JOIN team_user m ON m.team_id = t.id WHERE m.user_id = u.id) FROM users u WHERE u.id != ? ORDER BY u.name, u.id", c.Actor.User.ID()) {
		name := store.String(r[1])
		t.Rows = append(t.Rows, Row{Cells: []any{name, r[2], r[3], Button{Label: "Delete", Name: "Delete " + name, Kind: "danger", Action: "DELETE /ui/users/" + store.String(r[0]),
			Confirm: &Confirm{Title: "Confirm User Deletion?", Text: "The user loses access to every team. Teams without another member are deleted.", Label: "User name", Value: name, Password: true}}}})
	}
	return s.teamTabs(c, &Page{Body: []any{t}})
}

func (s *Server) deleteUser(c *api.Ctx) (int, any) {
	if !c.Actor.InstanceAdmin() {
		c.Fail(403, "You are not authorized to delete users")
	}
	c.NeedPassword()
	u := s.DB.Find("users", c.Param("id"))
	switch {
	case u == nil:
		c.Fail(404, "User not found")
	case u.ID() == 0:
		c.Fail(400, "The root user cannot be deleted.")
	case u.ID() == c.Actor.User.ID():
		c.Fail(400, "Delete your own account from your profile.")
	case account.Outranks(account.Role(s.DB, 0, u.ID()), c.Actor.Role(0)):
		c.Fail(403, "You cannot delete a user with a higher role in the root team.")
	}
	account.DeleteUser(s.App, c.DB, u)
	c.Audit("ui.user.deleted", body{"team_id": c.Team, "resource": "user", "deleted_user_id": u.ID()})
	return 200, body{}
}

// ---- audit log

const auditPageSize = 50

func (s *Server) auditPage(c *api.Ctx) *Page {
	if !c.Actor.Admin(c.Team) {
		c.Fail(403, "Only admins and owners can read the audit log.")
	}
	q := c.R.URL.Query()
	where, args := "team_id = ?", []any{c.Team}
	if c.Team == 0 && c.Actor.InstanceAdmin() {
		where = "(team_id = ? OR team_id IS NULL)"
	}
	actions := []Option{{Value: "", Label: "All actions"}}
	for _, r := range s.DB.Rows("SELECT DISTINCT action FROM audit_events WHERE "+where+" ORDER BY action", args...) {
		actions = append(actions, Option{Value: store.String(r[0]), Label: headline(store.String(r[0]))})
	}
	for _, f := range []string{"action", "source"} {
		if v := q.Get(f); v != "" {
			where += " AND " + f + " = ?"
			args = append(args, v)
		}
	}
	if v := q.Get("search"); v != "" {
		where += " AND (description LIKE ? OR actor_name LIKE ? OR actor_email LIKE ? OR resource_name LIKE ? OR event LIKE ? OR ip_address LIKE ?)"
		for range 6 {
			args = append(args, "%"+v+"%")
		}
	}
	page := max(1, int(store.ToInt(q.Get("page"))))
	t := Table{Head: []string{"Time", "Who", "What", "Source", "Address"}, Empty: "No events found."}
	rows := s.DB.All("audit_events", where+" ORDER BY id DESC LIMIT ? OFFSET ?", append(args, auditPageSize+1, (page-1)*auditPageSize)...)
	for _, r := range rows[:min(len(rows), auditPageSize)] {
		who := r.Str("actor_name")
		if who == "" {
			who = headline(r.Str("actor_type"))
		}
		if v := r.Str("actor_token_name"); v != "" {
			who += " (token " + v + ")"
		}
		t.Rows = append(t.Rows, Row{Cells: []any{moment(r.Time("created_at")), who, r.Str("description"), r.Str("source"), r.Str("ip_address")}})
	}
	return s.teamTabs(c, &Page{Body: []any{
		Query{Fields: []any{Field{Name: "search", Label: "Search events", Value: q.Get("search")},
			Field{Name: "action", Label: "Action", Type: "select", Value: q.Get("action"), Options: actions},
			Field{Name: "source", Label: "Source", Type: "select", Value: q.Get("source"), Options: []Option{{Value: "", Label: "All sources"}, {Value: "ui", Label: "UI"}, {Value: "api", Label: "API"}, {Value: "system", Label: "System"}}}}},
		t, pager(c, page, len(rows) > auditPageSize)}})
}

// pager links to the pages before and after.
func pager(c *api.Ctx, page int, more bool) any {
	link := func(label string, n int) any {
		q := c.R.URL.Query()
		q.Set("page", strconv.Itoa(n))
		return Button{Label: label, URL: c.R.URL.Path + "?" + q.Encode()}
	}
	var out []any
	if page > 1 {
		out = append(out, link("Newer", page-1))
	}
	if more {
		out = append(out, link("Older", page+1))
	}
	return out
}

func (s *Server) teamDangerPage(c *api.Ctx) *Page {
	t := s.DB.Find("teams", c.Team)
	c.Authorize("delete", t)
	if c.Team == 0 {
		goTo("/team")
	}
	section := Section{Title: "Delete team", Kind: "danger"}
	if why := account.TeamBlockers(s.DB, c.Team); len(why) > 0 {
		section.Note = Text(strings.Join(why, " "))
		section.Body = []any{Button{Label: "Refresh", URL: "/team/danger"}}
	} else {
		section.Body = []any{Button{Label: "Delete team", Kind: "danger", Action: "DELETE /ui/team", Then: "/", Confirm: &Confirm{Title: "Confirm Team Deletion?", Text: "This cannot be undone.",
			Points: []string{"The team with its keys, sources, storages, and variables will be deleted.", "The other members lose access."}, Label: "Team Name", Value: t.Str("name"), Password: true, Button: "Permanently Delete", PasswordOK: "Permanently Delete"}}}
	}
	return s.teamTabs(c, &Page{Body: []any{section}})
}
