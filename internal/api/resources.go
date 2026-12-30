package api

import (
	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/store"
)

// find returns the resource of the team that the actor can see, from the first table that has it, or nil.
func (c *Ctx) find(uuid string, tables ...string) *store.Row {
	for _, table := range tables {
		where, args := c.Actor.Visible(table, c.Team)
		where = "uuid = ? AND environment_id IN (SELECT e.id FROM environments e JOIN projects p ON p.id = e.project_id WHERE p.team_id = ?) AND " + where
		if r := c.DB.One(table, where, append([]any{uuid, c.Team}, args...)...); r != nil {
			return r
		}
	}
	return nil
}

// Application, Service, Database, and Server return the row of the team, or end the request.

func (c *Ctx) Application(uuid string) *store.Row {
	return c.need(c.find(uuid, "applications"), "Application not found.")
}

func (c *Ctx) Service(uuid string) *store.Row {
	return c.need(c.find(uuid, "services"), "Service not found.")
}

func (c *Ctx) Database(uuid string) *store.Row {
	return c.need(c.find(uuid, access.DatabaseTables...), "Database not found.")
}

func (c *Ctx) Server(uuid string) *store.Row {
	return c.need(c.DB.One("servers", "team_id = ? AND uuid = ?", c.Team, uuid), "Server not found.")
}

func (c *Ctx) need(r *store.Row, message string) *store.Row {
	if r == nil {
		c.Fail(404, message)
	}
	return r
}
