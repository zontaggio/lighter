package api

import (
	"strconv"

	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

func (s *Server) teamRoutes() {
	s.on("GET /teams", "read", func(c *Ctx) (int, any) { return 200, []any{c.team()} })
	current := func(c *Ctx) (int, any) { return 200, c.team() }
	members := func(c *Ctx) (int, any) { return 200, c.members() }
	s.on("GET /team", "read", current)
	s.on("PATCH /team", "write", updateTeam)
	s.on("GET /team/members", "read", members)
	s.on("GET /teams/current", "read", current)
	s.on("GET /teams/current/members", "read", members)
	byID := func(h Handler) Handler {
		return func(c *Ctx) (int, any) {
			if c.Param("id") != strconv.FormatInt(c.Team, 10) {
				c.Fail(404, "Team not found.")
			}
			return h(c)
		}
	}
	s.on("GET /teams/{id}", "read", byID(current))
	s.on("GET /teams/{id}/members", "read", byID(members))
}

func (c *Ctx) team() store.Show { return c.Show(c.DB.Find("teams", c.Team), "custom_server_limit") }

func (c *Ctx) members() []store.Show {
	columns := []string{"id", "name", "email", "email_verified_at", "created_at", "updated_at", "marketing_emails"}
	if c.Actor.Admin(c.Team) {
		columns = append(columns, "two_factor_confirmed_at", "force_password_reset")
	}
	return pick(c.DB.All("users", "id IN (SELECT user_id FROM team_user WHERE team_id = ?)", c.Team), columns...)
}

func updateTeam(c *Ctx) (int, any) {
	team := c.DB.Find("teams", c.Team)
	c.Authorize("update", team)
	c.Check([]string{"is_build_server_fallback_enabled", "scan_images_on_new_servers"}, valid.Rules{
		"is_build_server_fallback_enabled": {"required_without:scan_images_on_new_servers", "boolean"},
		"scan_images_on_new_servers":       {"required_without:is_build_server_fallback_enabled", "boolean"},
	})
	c.DB.Update(team, c.In)
	return 200, c.Show(team, "custom_server_limit")
}
