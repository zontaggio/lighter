package web

import (
	"slices"
	"strings"

	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/store"
)

var memberLevels = []Option{{Value: "read", Label: "Read"}, {Value: "read:sensitive", Label: "Read secrets"}, {Value: "deploy", Label: "Deploy"}, {Value: "write", Label: "Write"}, {Value: "delete", Label: "Delete"}, {Value: "root", Label: "Full access"}}

func memberTarget(g body) string {
	if g["scope"] == "team" {
		return "team"
	}
	return store.String(g["scope"]) + ":" + store.String(g["uuid"])
}

func (s *Server) accessFields(c *api.Ctx, grants []any) []any {
	var projects []Option
	targets := []Option{{Value: "team", Label: "Entire team"}}
	for _, o := range s.scopes(c) {
		targets = append(targets, o.Option)
		if strings.HasPrefix(o.Value, "project:") {
			projects = append(projects, o.Option)
		}
	}
	fields := []any{Field{Name: "preset", Label: "Access preset", Type: "select", Value: "custom", Options: []Option{{Value: "custom", Label: "Custom"}, {Value: "viewer", Label: "Viewer"}, {Value: "developer", Label: "Developer"}, {Value: "operator", Label: "Operator"}, {Value: "full", Label: "Full access"}}}, Field{Name: "project", Label: "Project", Type: "select", Options: projects, When: "preset=developer"}, Text("Custom access applies each level to the selected scopes. Leave all levels empty for no access.")}
	for _, level := range memberLevels {
		var selected []string
		if grants == nil && level.Value == "read" {
			selected = []string{"team"}
		}
		for _, v := range grants {
			g, _ := v.(body)
			if contains(g["levels"], level.Value) {
				selected = append(selected, memberTarget(g))
			}
		}
		fields = append(fields, Field{Name: "grant_" + level.Value, Label: level.Label, Type: "list", Options: targets, Value: selected, When: "preset=custom"})
	}
	return []any{Fold{Label: "Member access", Fields: fields}}
}

// Both the invitation and the member editor use the same targets and validation.
func (s *Server) memberGrants(c *api.Ctx) []any {
	invalid := func(message string) {
		if c.Param("id") == "" {
			message = "Choose valid member access."
		}
		panic(app.Invalid("access", message))
	}
	const badScope = "Choose at least one scope in this team."
	const badLevel = "Choose at least one level."
	valid := map[string]bool{"team": true}
	for _, o := range s.scopes(c) {
		if !o.Header {
			valid[o.Value] = true
		}
	}
	out := []any{}
	add := func(target string, levels []any) {
		if !valid[target] {
			invalid(badScope)
		}
		if len(levels) == 0 {
			invalid(badLevel)
		}
		scope, uuid, _ := strings.Cut(target, ":")
		var id any
		if scope != "team" {
			id = uuid
		}
		out = append(out, body{"scope": scope, "uuid": id, "levels": levels})
	}
	switch c.Str("preset") {
	case "viewer":
		add("team", []any{"read"})
		return out
	case "operator":
		add("team", []any{"write", "deploy", "delete"})
		return out
	case "full":
		add("team", []any{"root"})
		return out
	case "developer":
		if !strings.HasPrefix(c.Str("project"), "project:") {
			invalid(badScope)
		}
		add(c.Str("project"), []any{"write", "deploy"})
		return out
	case "", "custom":
	default:
		invalid(badScope)
	}
	if c.Has("access") {
		rows, ok := c.In["access"].([]any)
		if !ok {
			invalid(badScope)
		}
		for _, item := range rows {
			g, _ := item.(body)
			levels, _ := g["levels"].([]any)
			for _, v := range levels {
				if !slices.ContainsFunc(memberLevels, func(o Option) bool { return o.Value == v }) {
					invalid(badLevel)
				}
			}
			add(memberTarget(g), levels)
		}
		return out
	}
	selected := map[string][]any{}
	var order []string
	sent := false
	for _, level := range memberLevels {
		field := "grant_" + level.Value
		if !c.Has(field) {
			continue
		}
		sent = true
		targets, ok := c.In[field].([]any)
		if !ok {
			invalid(badScope)
		}
		for _, v := range targets {
			target, _ := v.(string)
			if !valid[target] {
				invalid(badScope)
			}
			if selected[target] == nil {
				order = append(order, target)
			}
			if !slices.Contains(selected[target], any(level.Value)) {
				selected[target] = append(selected[target], level.Value)
			}
		}
	}
	if !sent {
		if c.Param("id") != "" {
			invalid(badScope)
		}
		add("team", []any{"read"})
	}
	for _, target := range order {
		add(target, selected[target])
	}
	return out
}

func (s *Server) accessMember(c *api.Ctx) *store.Row {
	c.Authorize("manageMembers", c.DB.Find("teams", c.Team))
	m := c.DB.One("team_user", "team_id=? AND user_id=? AND role='member'", c.Team, c.Param("id"))
	if m == nil {
		c.Fail(404, "Member not found.")
	}
	return m
}
func (s *Server) accessPage(c *api.Ctx) *Page {
	m := s.accessMember(c)
	grants := m.List("access")
	if !m.Null("access") && grants == nil {
		grants = []any{}
	}
	return &Page{Title: "Member access", Note: Text(c.DB.Find("users", m.Int("user_id")).Str("name")), Crumbs: []Link{{Label: "Members", URL: "/team/members"}}, Body: []any{Form{Action: "PATCH /ui/team/members/" + m.Str("user_id") + "/access", Submit: "Save", Done: "Access saved.", All: true, Fields: s.accessFields(c, grants)}}}
}
func (s *Server) saveAccess(c *api.Ctx) (int, any) {
	m := s.accessMember(c)
	grants := s.memberGrants(c)
	id := m.Int("user_id")
	if c.DB.Exec("UPDATE team_user SET access=?,updated_at=? WHERE team_id=? AND user_id=? AND role='member'", string(store.AppendJSON(nil, grants)), store.Now(), c.Team, id) != 1 {
		c.Fail(404, "Member not found.")
	}
	c.Audit("ui.team_member.access_updated", body{"team_id": c.Team, "member_id": id, "member_name": c.DB.Find("users", id).Str("name"), "access": grants})
	return 200, body{}
}
