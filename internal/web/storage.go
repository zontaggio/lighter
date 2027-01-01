package web

import (
	"cmp"
	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/compose"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/resource"
	"github.com/zontaggio/lighter/internal/service"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
	"maps"
	"slices"
	"strings"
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
					f.Fields = append(f.Fields, Field{Name: "fs_preview", Label: "Host file path", Value: resource.Directory(x.App.BasePath, x.DB, owner), Disabled: true}, Field{Name: "content", Label: "Content", Type: "code"})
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
	managed := !file && !sqlite && owner != nil && x.Row.Has("docker_compose_raw") && !x.Row.Blank("docker_compose_raw")
	edit := write && !readonly && !sqlite && !managed
	s := Section{Title: v.Str("mount_path")}
	if !file || v.Bool("is_directory") && !v.Bool("is_host_file") {
		label := "Configure backup"
		if x.DB.Exists("scheduled_volume_backups", "backupable_type=? AND backupable_id=? AND team_id=? AND enabled=1", app.Class(v.T.Name), v.ID(), x.Team) {
			label = "Backup enabled"
		}
		if write || label == "Backup enabled" {
			s.Body = append(s.Body, Link{Label: label, URL: x.URL + "/volume-backups?storage=" + v.UUID()})
		}
	}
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
			if write && !v.Blank("variable_fs_path") {
				s.Body = append(s.Body, Text("Variable path: "+v.Str("variable_fs_path")), Button{Label: "Use the variable path", Action: path + "/variable", Confirm: &Confirm{Title: "Use the variable path?", Text: "The next deployment will mount this path. Existing files stay where they are."}})
			}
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
			} else if !v.Bool("is_directory") {
				s.Body = append(s.Body, Text("File content is hidden."))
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
	if managed {
		used, replaces := compose.VolumeUsage(x.DB, x.Row, owner, v)
		label := "Delete unused volume"
		if replaces != "" {
			s.Note = "Replaces the external volume " + replaces + ". Copy the data there before deleting this entry, then redeploy."
			label = "Delete storage entry"
		}
		if x.can("delete") && !used {
			button := removeButton(label, "POST /ui/storage/"+x.Kind+"/"+x.Row.UUID()+"/"+v.UUID()+"/unused")
			button.Confirm.Password = true
			if ownedVolume(x.Row, v) {
				button.Confirm.Checks = []Field{{Name: "delete_volume", Label: "Also delete the Docker volume and its data"}}
			}
			s.Body = append(s.Body, button)
		}
	} else if !readonly && !sqlite && x.can("delete") {
		button := removeButton("Delete", "DELETE "+x.API+"/storages/"+v.UUID())
		button.Confirm.Password = true
		if file && !v.Bool("is_host_file") {
			what := "file"
			if v.Bool("is_directory") {
				what = "directory"
			}
			if base := resource.Directory(x.BasePath, x.DB, cmp.Or(owner, x.Row)); resource.Inside(base, v.Str("fs_path")) {
				button.Confirm.Checks = []Field{{Name: "delete_on_server", Label: "Also delete the " + what + " on the server", Value: true}}
			} else {
				button.Confirm.Text = "The " + what + " is not deleted on the server, because it is outside the directory of this resource."
			}
		}
		s.Body = append(s.Body, button)
	}
	return s
}

func ownedVolume(r, v *store.Row) bool {
	name := v.Str("name")
	return valid.VolumeNamePattern.MatchString(name) && (strings.HasPrefix(name, r.UUID()+"_") || strings.HasPrefix(name, r.UUID()+"-"))
}

func fileAction(c *api.Ctx) (int, any) {
	r := commonResource(c, c.Param("kind"))
	c.Authorize("update", r)
	for _, owner := range storageOwners(c.DB, r) {
		if c.Param("action") == "unused" {
			c.Authorize("delete", r)
			c.NeedPassword()
			v := c.DB.One(resource.Volumes, resource.Scope+" AND uuid=?", app.Class(owner.T.Name), owner.ID(), c.Param("file"))
			if v == nil {
				continue
			}
			if !r.Has("docker_compose_raw") || r.Blank("docker_compose_raw") || !v.Null("standalone_sqlite_id") || compose.DeclaredVolume(c.DB, r, owner, v) {
				c.Fail(422, "This volume is still in use.")
			}
			resource.CheckBackup(c.DB, v)
			if c.Bool("delete_volume", false) {
				if !ownedVolume(r, v) {
					c.Fail(422, "This Docker volume is not owned by this resource.")
				}
				host := app.ServerOf(c.DB, r)
				if host == nil || !app.Functional(c.DB, host) {
					c.Fail(422, "Server is unavailable.")
				}
				if _, err := remote.Run(c.R.Context(), c.Remote, host, "docker volume rm -f "+remote.Quote(v.Str("name"))); err != nil {
					c.Fail(422, "Could not remove the Docker volume.")
				}
			}
			c.DB.Delete(v)
			c.Audit("ui.storage.unused", body{"storage_uuid": v.UUID(), "resource_uuid": r.UUID(), "delete_volume": c.Bool("delete_volume", false)})
			return 200, body{"toast": "Storage removed."}
		}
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
		case "variable":
			if v.Blank("variable_fs_path") {
				c.Fail(422, "This storage already uses the path of its variable.")
			}
			path, err := resource.Resolve(resource.Directory(c.BasePath, c.DB, owner), v.Str("variable_fs_path"), "storage path")
			if err != nil {
				c.Fail(422, err.Error())
			}
			c.DB.Update(v, body{"variable_fs_path": nil, "fs_path": path})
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
