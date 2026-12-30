package web

import (
	"jangada/internal/api"
	"jangada/internal/app"
	"jangada/internal/compose"
	"jangada/internal/resource"
	"jangada/internal/service"
	"jangada/internal/store"
	"maps"
	"slices"
)

func storageOwners(d *store.DB, r *store.Row) []*store.Row {
	if r.T.Name == "services" {
		return service.Parts(d, r)
	}
	return []*store.Row{r}
}

func storageTab(x *place) []any {
	var out []any
	for _, owner := range storageOwners(x.DB, x.Row) {
		s := Section{Title: owner.Str("name")}
		external := compose.ExternalMounts(x.DB, x.Row, owner)
		for _, mount := range slices.Sorted(maps.Keys(external)) {
			s.Body = append(s.Body, Section{Title: mount, Note: "External Docker volume: " + external[mount]})
		}
		for _, table := range []string{resource.Volumes, resource.Files} {
			for _, v := range x.DB.All(table, resource.Scope+" ORDER BY id", app.Class(owner.T.Name), owner.ID()) {
				s.Body = append(s.Body, mountPanel(x, owner, v))
			}
		}
		if x.can("update") {
			for _, kind := range []string{"Volume", "File", "Directory", "Host File"} {
				id := slug(kind, owner.UUID())
				f := Form{Action: "POST " + x.API + "/storages", Submit: "Add", Extra: body{"type": "file"}}
				if x.Kind == "service" {
					f.Extra["resource_uuid"] = owner.UUID()
				}
				f.Fields = []any{Field{Name: "mount_path", Label: "Mount path", Required: true}}
				switch kind {
				case "Volume":
					f.Extra["type"] = "persistent"
					prefix := slug(owner.Str("name"))
					if prefix == "" {
						prefix = "volume"
					}
					f.Fields = append(f.Fields, Field{Name: "name", Label: "Volume name", Value: prefix + "-" + store.NewID()[:8], Required: true})
				case "File":
					f.Fields = append(f.Fields, Field{Name: "content", Label: "Content", Type: "code"})
				default:
					f.Extra["is_directory"] = kind == "Directory"
					f.Extra["is_host_file"] = kind == "Host File"
					f.Fields = append(f.Fields, Field{Name: "fs_path", Label: "Source path", Required: true})
				}
				s.Body = append(s.Body, Button{Label: "Add " + kind, Opens: id}, Dialog{ID: id, Title: "New " + kind, Body: []any{f}})
			}
		}
		if len(s.Body) == 0 {
			s.Note = "No storage mounts."
		}
		out = append(out, s)
	}
	return out
}

func mountPanel(x *place, owner, v *store.Row) Section {
	file := v.T.Name == resource.Files
	write := x.can("update")
	readonly := resource.ReadOnly(x.DB, x.BasePath, x.Row, owner, v)
	sqlite := !file && !v.Null("standalone_sqlite_id")
	edit := write && !readonly && !sqlite
	s := Section{Title: v.Str("mount_path")}
	if readonly {
		s.Note = "Read-only mount managed by Docker Compose."
	}
	if sqlite {
		s.Note = "Linked SQLite volume. Unlink it on the SQLite database page."
	}
	f := Form{Action: "PATCH " + x.API + "/storages", Extra: body{"uuid": v.UUID(), "type": "persistent"}, Locked: !edit}
	field := func(k, label string) {
		f.Fields = append(f.Fields, Field{Name: k, Label: label, Value: v.Str(k)})
	}
	if !file {
		field("name", "Volume")
	} else {
		f.Extra["type"] = "file"
		s.Body = append(s.Body, Text(v.Str("fs_path")))
		if !v.Bool("is_host_file") {
			path := "POST /ui/storage/" + x.Kind + "/" + x.Row.UUID() + "/" + v.UUID()
			if !v.Bool("is_directory") && x.can("viewSensitive") {
				if x.R.URL.Query().Get("file") == v.UUID() {
					content := v.Str("content")
					f.Fields = append(f.Fields, Field{Name: "content", Label: "Content", Type: "code", Value: content, Disabled: content == resource.Large || content == resource.Binary})
				} else {
					s.Body = append(s.Body, Link{Label: "View file content", URL: x.R.URL.Path + "?file=" + v.UUID()})
				}
				if write {
					s.Body = append(s.Body, Button{Label: "Load from server", Action: path + "/load", Then: x.R.URL.Path + "?file=" + v.UUID()})
				}
			}
			if edit {
				label := "Convert to directory"
				if v.Bool("is_directory") {
					label = "Convert to file"
				}
				button := removeButton(label, path+"/convert")
				button.Confirm.Title = label + " and delete existing contents?"
				s.Body = append(s.Body, button)
			}
		}
	}
	field("mount_path", "Mount path")
	if x.Kind == "application" {
		f.Fields = append(f.Fields, Field{Name: "is_preview_suffix_enabled", Label: "Add preview suffix", Type: "check", Value: v.Bool("is_preview_suffix_enabled"), Disabled: !write || sqlite})
	}
	if edit || write && x.Kind == "application" && !sqlite {
		s.Body = append(s.Body, f)
	} else {
		s.Body = append(s.Body, f.Fields...)
	}
	if !readonly && !sqlite && x.can("delete") {
		s.Body = append(s.Body, removeButton("Delete", "DELETE "+x.API+"/storages/"+v.UUID()))
	}
	return s
}

func fileAction(c *api.Ctx) (int, any) {
	r := commonResource(c, c.Param("kind"))
	c.Authorize("update", r)
	for _, owner := range storageOwners(c.DB, r) {
		v := c.DB.One(resource.Files, resource.Scope+" AND uuid = ?", app.Class(owner.T.Name), owner.ID(), c.Param("file"))
		if v == nil {
			continue
		}
		if v.Bool("is_host_file") {
			c.Fail(422, "Host files are bind-only.")
		}
		run := func(action string) {
			if err := resource.FileOperation(c.R.Context(), c.App, v, nil, action); err != nil {
				c.Fail(422, err.Error())
			}
		}
		switch c.Param("action") {
		case "load":
			c.Authorize("viewSensitive", r)
			run("load")
		case "convert":
			if resource.ReadOnly(c.DB, c.BasePath, r, owner, v) {
				c.Fail(422, "Read-only storage.")
			}
			resource.CheckBackup(c.DB, v)
			if !resource.Inside(resource.Directory(c.BasePath, c.DB, owner), v.Str("fs_path")) {
				c.Fail(422, "Cannot convert an external mount.")
			}
			run("delete")
			v.Set("is_directory", !v.Bool("is_directory"))
			v.Set("content", nil)
			v.Set("is_based_on_git", !v.Bool("is_directory") && r.T.Name == "applications" && c.DB.Exists("application_settings", "application_id = ? AND is_preserve_repository_enabled = 1", r.ID()))
			run("save")
			c.DB.Save(v)
		default:
			c.Fail(404, "Unknown storage action.")
		}
		c.Audit("ui.storage."+c.Param("action"), body{"storage_uuid": v.UUID(), "resource_uuid": r.UUID()})
		return 200, body{"toast": "Storage updated."}
	}
	return 404, body{"message": "Storage not found."}
}

func commonResource(c *api.Ctx, kind string) *store.Row {
	id := c.Param("uuid")
	switch kind {
	case "application":
		return c.Application(id)
	case "database":
		return c.Database(id)
	case "service":
		return c.Service(id)
	}
	c.Fail(404, "Resource not found.")
	return nil
}
