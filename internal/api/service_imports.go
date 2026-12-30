package api

import "github.com/zontaggio/jangada/internal/store"

func serviceImport(c *Ctx) (int, any) {
	return DatabaseImport(c, c.serviceDatabase())
}
func (c *Ctx) serviceDatabase() *store.Row {
	r := c.find(c.Param("uuid"), "services")
	var part *store.Row
	if r != nil {
		part = c.DB.One("service_databases", "service_id = ? AND uuid = ?", r.ID(), c.Param("part"))
	}
	if part == nil {
		c.Fail(404, "Service database not found.")
	}
	return part
}
