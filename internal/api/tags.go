package api

import (
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

var tagColumns = []string{"uuid", "name", "created_at", "updated_at"}

func tagName(s string) string { return strings.ToLower(strings.TrimSpace(app.StripTags(s))) }

func (c *Ctx) tag(uuid string) *store.Row {
	return c.need(c.DB.One("tags", "team_id = ? AND uuid = ?", c.Team, uuid), "Tag not found.")
}

func teamTags(c *Ctx) (int, any) {
	var tag *store.Row
	audit := func(action string) {
		data := map[string]any{"team_id": c.Team, "tag_uuid": tag.UUID(), "tag_name": tag.Str("name")}
		if action == "updated" {
			data["changed_fields"] = []string{"name"}
		}
		c.Audit("api.tag."+action, data)
	}
	switch c.R.Method {
	case "GET":
		return 200, pick(c.DB.All("tags", "team_id = ? ORDER BY name", c.Team), tagColumns...)
	case "DELETE":
		tag = c.tag(c.Param("uuid"))
		c.Authorize("delete", tag)
		c.DB.Exec("DELETE FROM taggables WHERE tag_id = ?", tag.ID())
		c.DB.Delete(tag)
		audit("deleted")
		return 200, msg("Tag deleted.")
	case "POST":
		c.AuthorizeCreate("tags", nil)
	}
	c.NeedJSON()
	c.Check([]string{"name"}, valid.Rules{"name": {"required|string|min:2|max:255"}})
	name := tagName(c.Str("name"))
	if utf8.RuneCountInString(name) < 2 {
		panic(app.Invalid("name", "The tag name must be at least 2 characters after sanitization."))
	}
	if c.R.Method == "PATCH" {
		tag = c.tag(c.Param("uuid"))
		c.Authorize("update", tag)
	}
	status := 200
	c.DB.Tx(func(d *store.DB) error {
		if (tag == nil || tag.Str("name") != name) && d.Exists("tags", "team_id = ? AND name = ?", c.Team, name) {
			c.Fail(409, "Tag with this name already exists.")
		}
		if tag == nil {
			tag = d.Create("tags", map[string]any{"name": name, "team_id": c.Team})
			status = 201
		} else {
			d.Update(tag, map[string]any{"name": name})
		}
		return nil
	})
	if status == 201 {
		audit("created")
	} else {
		audit("updated")
	}
	return status, pick([]*store.Row{tag}, tagColumns...)[0]
}

func resourceTags(c *Ctx, r *store.Row) (int, any) {
	const relation = "taggable_type = ? AND taggable_id = ?"
	class := app.Class(r.T.Name)
	status := 200
	switch c.R.Method {
	case "GET":
		c.Authorize("view", r)
	case "DELETE":
		c.Authorize("update", r)
		t := c.tag(c.Param("tag"))
		if !c.DB.Exists("taggables", relation+" AND tag_id = ?", class, r.ID(), t.ID()) {
			c.Fail(404, "Tag not found on resource.")
		}
		c.DB.Exec("DELETE FROM taggables WHERE "+relation+" AND tag_id = ?", class, r.ID(), t.ID())
		return 200, msg("Tag removed.")
	case "POST":
		c.NeedJSON()
		c.Authorize("update", r)
		if c.Has("tag_name") && c.Has("tag_names") {
			panic(app.Invalid("tag_name", "Provide either tag_name or tag_names, not both."))
		}
		c.Check([]string{"tag_name", "tag_names"}, valid.Rules{"tag_name": {"required_without:tag_names|string"}, "tag_names": {"required_without:tag_name|array|min:1"}, "tag_names.*": {"string"}})
		names, ok := c.In["tag_names"].([]any)
		if !ok {
			names = []any{c.In["tag_name"]}
		}
		c.AttachTags(r, names, "tag_name")
		status = 201
	}
	return status, pick(c.DB.All("tags", "team_id = ? AND id IN (SELECT tag_id FROM taggables WHERE "+relation+")", c.Team, class, r.ID()), tagColumns...)
}

// Attach creation tags in the same transaction as their resource. A denied
// team tag must leave neither a new resource nor a partial set of tags.
func (c *Ctx) creationTags(db *store.DB, r *store.Row) {
	if names, ok := c.In["tags"].([]any); ok {
		tx := *c
		tx.DB = db
		tx.AttachTags(r, names, "tags")
	}
}

func (c *Ctx) AttachTags(r *store.Row, names []any, field string) {
	denial := c.Actor.DenyCreate("tags", c.Team, nil)
	// Auditing a denial needs the SQLite writer. Roll back the batch before reporting it.
	err := c.DB.Tx(func(d *store.DB) error {
		for _, value := range names {
			name := tagName(store.String(value))
			if utf8.RuneCountInString(name) < 2 {
				panic(app.Invalid(field, "Each tag name must be at least 2 characters after sanitization."))
			}
			t := d.One("tags", "team_id = ? AND name = ?", c.Team, name)
			if t == nil {
				if denial != "" {
					return errors.New(denial)
				}
				t = d.Create("tags", map[string]any{"name": name, "team_id": c.Team})
			}
			d.Exec("INSERT OR IGNORE INTO taggables (tag_id,taggable_type,taggable_id) VALUES (?,?,?)", t.ID(), app.Class(r.T.Name), r.ID())
		}
		return nil
	})
	if err != nil {
		c.deny(err.Error())
	}
}
