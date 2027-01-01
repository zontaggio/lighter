package api

import (
	"maps"
	"path"
	"regexp"
	"slices"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/resource"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

const writeFileReason = "Lighter writes the file content on the server immediately, so it needs a token with the deploy permission."

func storages(c *Ctx, r *store.Row) (int, any) {
	method := c.R.Method
	service := r.T.Name == "services"
	c.Authorize(map[string]string{"GET": "view", "POST": "update", "PATCH": "update", "DELETE": "delete"}[method], r)
	owners := []*store.Row{r}
	if service {
		owners = append(c.DB.All("service_applications", "service_id = ?", r.ID()), c.DB.All("service_databases", "service_id = ?", r.ID())...)
	}
	show := func(v *store.Row) map[string]any {
		s := c.Show(v)
		s.Secrets = c.CanReadSecrets(r)
		out := s.ToMap()
		delete(out, "service_mount")
		if v.T.Name == resource.Files {
			out["is_binary"] = v.Str("content") == resource.Binary
			out["is_too_large"] = v.Str("content") == resource.Large
		}
		return out
	}
	tables := []string{resource.Volumes, resource.Files}
	if method == "GET" {
		out := map[string]any{}
		for i, table := range tables {
			items := []map[string]any{}
			for _, owner := range owners {
				for _, v := range c.DB.All(table, resource.Scope, app.Class(owner.T.Name), owner.ID()) {
					m := show(v)
					if service {
						m["resource_uuid"] = owner.UUID()
						m["resource_type"] = map[string]string{"service_applications": "application", "service_databases": "database"}[owner.T.Name]
					}
					items = append(items, m)
				}
			}
			slices.SortFunc(items, func(a, b map[string]any) int { return int(store.ToInt(a["id"]) - store.ToInt(b["id"])) })
			out[[]string{"persistent_storages", "file_storages"}[i]] = items
		}
		return 200, out
	}
	persistent := c.Str("type") == "persistent"
	field, key := "uuid", any(c.Param("storage"))
	if method != "DELETE" {
		c.NeedJSON()
		rules := valid.Rules{"type": {"required|string|in:persistent,file"}, "name": {"string", valid.VolumeNamePattern}, "mount_path": {"string"}, "content": {"nullable|string"}}
		if persistent {
			rules["mount_path"] = []any{"string|max:255", valid.DirectoryPattern, valid.Not(regexp.MustCompile(`(^|/)\.\.(/|$)`))}
		}
		if method == "POST" {
			rules["mount_path"] = valid.Require(rules["mount_path"])
			rules["fs_path"], rules["is_host_file"], rules["is_directory"] = []any{"string"}, []any{"boolean"}, []any{"boolean"}
			if service {
				rules["resource_uuid"] = []any{"required|string"}
			}
		} else {
			rules["id"], rules["uuid"], rules["is_preview_suffix_enabled"] = []any{"integer"}, []any{"string"}, []any{"boolean"}
		}
		c.Check(slices.Collect(maps.Keys(rules)), rules, commonRequired, valid.Messages{"mount_path.regex": "The mount path must be an absolute path (start with /) and contain only letters, numbers, and . _ - / ~ @ +.", "mount_path.not_regex": "The mount path must not contain '..' segments."})
		if method == "POST" {
			for _, owner := range owners {
				if !service || owner.UUID() == c.Str("resource_uuid") {
					return createStorage(c, r, owner, show)
				}
			}
			c.Fail(404, "Service resource not found.")
		}
		key = c.In["uuid"]
		if !c.Filled("uuid") {
			field, key = "id", c.In["id"]
			if !c.Filled("id") {
				panic(app.Invalid("uuid", "Either uuid or id is required."))
			}
		}
		if persistent {
			tables = tables[:1]
		} else {
			tables = tables[1:]
		}
	}
	for _, owner := range owners {
		for _, table := range tables {
			v := c.DB.One(table, resource.Scope+" AND "+field+" = ?", app.Class(owner.T.Name), owner.ID(), key)
			if v == nil {
				continue
			}
			readonly := resource.ReadOnly(c.DB, c.BasePath, r, owner, v)
			if method == "DELETE" {
				if readonly {
					c.Fail(422, "This storage is read-only (managed by docker-compose or service definition) and cannot be deleted.")
				}
				if table == resource.Volumes {
					checkSQLiteUsers(c, r)
				}
				resource.CheckBackup(c.DB, v)
				c.NeedPassword()
				if table == resource.Files && (c.Session == nil || c.Bool("delete_on_server", true)) {
					if err := resource.FileOperation(c.R.Context(), c.App, v, nil, "delete"); err != nil {
						c.Fail(422, err.Error())
					}
				}
				c.DB.Delete(v)
				c.StorageAudit(r, v, "deleted", nil)
				return 200, msg("Storage deleted.")
			}
			if readonly {
				var fields []string
				for _, k := range []string{"name", "mount_path", "content"} {
					if c.Has(k) {
						fields = append(fields, k)
					}
				}
				if len(fields) > 0 {
					return 422, map[string]any{"message": "This storage is read-only (managed by docker-compose or service definition). Only is_preview_suffix_enabled can be updated.", "read_only_fields": fields}
				}
			}
			checkStorageFields(c)
			if !persistent && c.Has("mount_path") {
				mount, err := resource.Mount(c.Str("mount_path"), "file storage path", false)
				if err != nil {
					panic(app.Invalid("mount_path", err.Error()))
				}
				c.In["mount_path"] = mount
			}
			changed := !persistent && c.Has("content") && v.Get("content") != c.In["content"]
			if changed && !v.Bool("is_host_file") {
				c.requireDeploy(writeFileReason)
			}
			if persistent && c.Has("name") {
				checkVolumeName(c, owner, c.Str("name"), v.ID())
			}
			fields := c.Only("is_preview_suffix_enabled", "mount_path", "content", "name")
			var keys []string
			for _, k := range slices.Sorted(maps.Keys(fields)) {
				if store.String(v.Get(k)) != store.String(fields[k]) {
					keys = append(keys, k)
				}
			}
			// Browser edits report a failed write immediately. Stage the candidate
			// value in memory so the stored content stays opaque and unchanged on error.
			if changed && c.Session != nil {
				if v.Bool("is_host_file") || v.Bool("is_directory") {
					c.Fail(422, "This mount cannot store file content.")
				}
				v.Set("content", c.In["content"])
				if err := resource.FileOperation(c.R.Context(), c.App, v, nil, "save"); err != nil {
					c.Fail(422, "Could not save file on server.")
				}
			}
			c.DB.Update(v, fields)
			if len(keys) > 0 {
				c.StorageAudit(r, v, "updated", keys)
			}
			if changed && c.Session == nil {
				c.Jobs.Push("server_storage_save", map[string]any{"id": v.ID()})
			}
			return 200, show(v)
		}
	}
	return 404, msg("Storage not found.")
}

func checkStorageFields(c *Ctx) {
	bad := []string{"name"}
	if c.Str("type") == "persistent" {
		bad = []string{"content", "is_directory", "is_host_file", "fs_path"}
	}
	errs := map[string]string{}
	for _, field := range bad {
		if c.Has(field) {
			errs[field] = "Field '" + field + "' is not valid for type '" + c.Str("type") + "'."
		}
	}
	if len(errs) > 0 {
		panic(&app.Problem{Status: 422, Body: map[string]any{"message": "Validation failed.", "errors": errs}})
	}
}

func checkVolumeName(c *Ctx, owner *store.Row, name string, id int64) {
	if c.DB.Exists(resource.Volumes, resource.Scope+" AND name = ? AND id != ?", app.Class(owner.T.Name), owner.ID(), name, id) {
		panic(app.Invalid("name", "The name is in use by another storage of this resource."))
	}
}

func createStorage(c *Ctx, r, owner *store.Row, show func(*store.Row) map[string]any) (int, any) {
	data := map[string]any{"service_mount": r.T.Name == "services", "resource_type": app.Class(owner.T.Name), "resource_id": owner.ID(), "mount_path": c.Str("mount_path")}
	if c.Str("type") == "persistent" {
		if !c.Filled("name") {
			panic(app.Invalid("name", "The name field is required for persistent storages."))
		}
		checkStorageFields(c)
		if r.T.Name == "applications" && c.DB.Exists("additional_destinations", "application_id = ?", r.ID()) {
			c.Fail(422, "Applications that use multiple servers cannot have persistent storage because volumes are not shared between servers.")
		}
		name := owner.UUID() + "-" + c.Str("name")
		checkVolumeName(c, owner, name, 0)
		data["name"] = name
		v := c.DB.Create(resource.Volumes, data)
		c.StorageAudit(r, v, "created", nil)
		return 201, pick([]*store.Row{v}, "name", "mount_path", "id", "uuid", "created_at", "updated_at", "resource_id", "resource_type")[0]
	}
	checkStorageFields(c)
	dir, host := c.Bool("is_directory", false), c.Bool("is_host_file", false)
	if dir && host {
		panic(app.Invalid("is_host_file", "Host file mounts cannot also be directory mounts."))
	}
	if dir && !c.Filled("fs_path") {
		panic(app.Invalid("fs_path", "The fs_path field is required for directory mounts."))
	}
	if host && !c.Filled("fs_path") {
		panic(app.Invalid("fs_path", "The fs_path field is required for host file mounts."))
	}
	if host && c.Filled("content") {
		panic(app.Invalid("content", "Content is not valid for host file mounts."))
	}
	base := resource.Directory(c.BasePath, c.DB, owner)
	label, field := "file storage path", "mount_path"
	if host {
		label = "host file destination path"
	} else if dir {
		label, field = "storage destination path", "fs_path"
	}
	mount, err := resource.Mount(c.Str("mount_path"), label, false)
	if err != nil {
		panic(app.Invalid(field, err.Error()))
	}
	source := path.Join(base, mount)
	if host {
		source, err = resource.Mount(c.Str("fs_path"), "host file source path", true)
		if err != nil {
			panic(app.Invalid("mount_path", err.Error()))
		}
		data["is_host_file"] = true
	} else if c.Filled("fs_path") {
		label = "file storage source path"
		if dir {
			label = "storage source path"
		}
		source, err = resource.Resolve(base, c.Str("fs_path"), label)
		if err != nil {
			panic(app.Invalid("fs_path", err.Error()))
		}
		if !resource.Inside(base, source) {
			c.requireDeploy("A mount outside the resource directory needs a token with the deploy permission.")
		}
		if err = resource.CheckPath(c.R.Context(), c.App, app.ServerOf(c.DB, r), base, source, dir); err != nil {
			panic(app.Invalid("fs_path", err.Error()))
		}
	}
	if !dir {
		if c.Filled("content") {
			c.requireDeploy(writeFileReason)
		}
		data["content"] = c.In["content"]
	}
	data["mount_path"], data["fs_path"], data["is_directory"] = mount, source, dir
	v := c.DB.Create(resource.Files, data)
	c.StorageAudit(r, v, "created", nil)
	out := show(v)
	for _, k := range []string{"is_host_file", "content", "is_preview_suffix_enabled", "chmod", "chown", "variable_fs_path", "is_based_on_git"} {
		if _, ok := data[k]; !ok {
			delete(out, k)
		}
	}
	return 201, out
}

func (c *Ctx) StorageAudit(r, v *store.Row, action string, fields []string) {
	kind := resourceKind(r)
	c.Audit("api."+kind+".storage_"+action, map[string]any{"team_id": c.Team, kind + "_uuid": r.UUID(), "storage_uuid": v.UUID(), "storage_type": v.T.Name, "changed_fields": fields})
}
