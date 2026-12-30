package web

import (
	"strings"

	"github.com/zontaggio/jangada/internal/api"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/database"
	"github.com/zontaggio/jangada/internal/resource"
	"github.com/zontaggio/jangada/internal/valid"
)

func (s *Server) sqliteConnections(x *place) []any {
	var options []Option
	v := x.DB.One(resource.Volumes, resource.Scope+" AND host_path IS NULL ORDER BY id", app.Class(x.Row.T.Name), x.Row.ID())
	volume := ""
	if v != nil {
		volume = v.Str("name")
	}
	linked := Table{Head: []string{"Application", "Mount path", ""}, Empty: "No linked applications."}
	for _, a := range s.visible(x.Ctx, "applications", "1=1 ORDER BY name") {
		server := app.ServerOf(x.DB, a)
		if team, ok := x.TeamOf(x.DB, a); !ok || team != x.Team {
			continue
		}
		if server == nil || server.ID() != app.ServerOf(x.DB, x.Row).ID() || !x.Actor.Allow("update", a) {
			continue
		}
		if resource.ComposeVolume(a, volume) {
			linked.Rows = append(linked.Rows, Row{Cells: []any{a.Str("name"), "Docker Compose", "Edit the Compose file to unlink."}})
			continue
		}
		if v := x.DB.One("local_persistent_volumes", "resource_type=? AND resource_id=? AND standalone_sqlite_id=?", app.Class(a.T.Name), a.ID(), x.Row.ID()); v != nil {
			linked.Rows = append(linked.Rows, Row{Cells: []any{a.Str("name"), v.Str("mount_path"), Button{Label: "Unlink", Action: "DELETE /ui" + x.API + "/connections/" + a.UUID(), Confirm: &Confirm{Title: "Unlink application?"}}}})
		} else {
			label := a.Str("name")
			if a.Str("build_pack") == "dockercompose" {
				label += " · Docker Compose"
			}
			options = append(options, Option{Value: a.UUID(), Label: label})
		}
	}
	for _, v := range x.DB.All(resource.Volumes, "standalone_sqlite_id=? AND resource_type=? AND NOT EXISTS (SELECT 1 FROM applications WHERE applications.id=local_persistent_volumes.resource_id AND applications.deleted_at IS NULL)", x.Row.ID(), app.Class("applications")) {
		linked.Rows = append(linked.Rows, Row{Cells: []any{"Deleted application", v.Str("mount_path"), Button{Label: "Unlink", Action: "DELETE /ui" + x.API + "/connections/orphan-" + v.Str("id")}}})
	}
	return []any{linked, Form{Title: "Connect Application", Action: "POST /ui" + x.API + "/connections", Fields: []any{Field{Name: "application_uuid", Label: "Application", Type: "select", Options: options, Required: true}, Field{Name: "mount_path", Label: "Mount path", Value: "/var/lib/sqlite", Required: true}}, Submit: "Connect"}}
}
func sqliteConnection(c *api.Ctx) (int, any) {
	db := c.Database(c.Param("uuid"))
	c.Authorize("update", db)
	if database.Type(db) != "sqlite" {
		c.Fail(404, "SQLite database not found.")
	}
	id := c.Param("application")
	if c.R.Method == "POST" {
		if c.Has("volume_name") || c.Has("volume") {
			c.Fail(422, "The volume is chosen by the database.")
		}
		id = c.Str("application_uuid")
	}
	if orphan, ok := strings.CutPrefix(id, "orphan-"); ok && c.R.Method == "DELETE" {
		v := c.DB.One(resource.Volumes, "id=? AND standalone_sqlite_id=? AND resource_type=?", orphan, db.ID(), app.Class("applications"))
		if v == nil || c.DB.Find("applications", v.Int("resource_id")) != nil {
			c.Fail(404, "Connection not found.")
		}
		c.DB.Delete(v)
		c.Audit("ui.application.storage_deleted", body{"storage_id": v.ID(), "standalone_sqlite_uuid": db.UUID()})
		return 200, body{"toast": "Connection removed."}
	}
	a := c.Application(id)
	c.Authorize("update", a)
	server := app.ServerOf(c.DB, a)
	if server == nil || app.ServerOf(c.DB, db) == nil || server.ID() != app.ServerOf(c.DB, db).ID() {
		c.Fail(422, "Choose an application on the same server.")
	}
	var volumeID int64
	action := "created"
	if c.R.Method == "DELETE" {
		v := c.DB.One("local_persistent_volumes", "resource_type=? AND resource_id=? AND standalone_sqlite_id=?", app.Class(a.T.Name), a.ID(), db.ID())
		if v == nil {
			c.Fail(404, "Connection not found.")
		}
		volumeID, action = v.ID(), "deleted"
		c.DB.Delete(v)
	} else {
		mount, err := resource.Mount(c.Str("mount_path"), "mount path", false)
		if err != nil || !valid.DirectoryPattern.MatchString(mount) {
			c.Fail(422, "Invalid mount path.")
		}
		v := c.DB.One("local_persistent_volumes", "resource_type=? AND resource_id=? AND host_path IS NULL ORDER BY id", app.Class(db.T.Name), db.ID())
		if v == nil || !valid.VolumeNamePattern.MatchString(v.Str("name")) {
			c.Fail(422, "Database volume unavailable.")
		}
		name := v.Str("name")
		if resource.ComposeVolume(a, name) {
			c.Fail(422, "This volume is already declared in Docker Compose.")
		}
		if a.Str("build_pack") == "dockercompose" {
			return 200, body{"show": body{"title": "Docker Compose", "label": "Compose snippet", "text": "Merge the volume into the application service.", "value": "services:\n  app:\n    volumes:\n      - " + name + ":" + mount + "\nvolumes:\n  " + name + ":\n    external: true"}}
		}
		if c.DB.Exists("local_persistent_volumes", "resource_type=? AND resource_id=? AND (standalone_sqlite_id=? OR name=? OR mount_path=?)", app.Class(a.T.Name), a.ID(), db.ID(), name, mount) {
			c.Fail(422, "This volume or mount path is already in use.")
		}
		volumeID = c.DB.Create("local_persistent_volumes", body{"resource_id": a.ID(), "resource_type": app.Class(a.T.Name), "name": name, "mount_path": mount, "standalone_sqlite_id": db.ID()}).ID()
	}
	c.Audit("ui.application.storage_"+action, body{"team_id": c.Team, "application_uuid": a.UUID(), "standalone_sqlite_uuid": db.UUID(), "storage_id": volumeID, "mount_path": c.Str("mount_path")})
	c.Audit("ui.sqlite.connection", body{"application_uuid": a.UUID(), "database_uuid": db.UUID(), "method": c.R.Method})
	out := body{"toast": "Redeploy the application to apply the change."}
	if c.R.Method == "POST" {
		e := c.DB.Find("environments", a.Int("environment_id"))
		out["redirect"] = resourceURL(c.DB.Find("projects", e.Int("project_id")), e, a) + "/persistent-storage"
	}
	return 200, out
}
