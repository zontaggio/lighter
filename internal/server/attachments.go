package server

import (
	"fmt"
	"slices"
	"strings"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/store"
)

const previewFields = "pull_request_id pull_request_html_url pull_request_issue_comment_id fqdn status git_type docker_compose_domains docker_registry_image_tag domain_port_overrides max_restart_count keeps_production_values is_same_repository"
const taskFields = "name command frequency container timeout use_shell enabled disabled_reason"

func (e *exporter) attachments(r *store.Row, m payload) error {
	table := r.T.Name
	for _, tag := range e.db.All("tags", "team_id=? AND id IN (SELECT tag_id FROM taggables WHERE taggable_type=? AND taggable_id=?)", e.team, app.Class(table), r.ID()) {
		addItem(m, "tags", selected(tag, "uuid name"))
	}
	if table == "applications" || table == "services" {
		for _, task := range e.db.All("scheduled_tasks", "team_id=? AND "+app.Snake(table)+"_id=?", e.team, r.ID()) {
			addItem(m, "scheduled_tasks", selected(task, "uuid "+taskFields))
		}
	}
	if table == "applications" {
		for _, preview := range e.db.All("application_previews", "application_id=?", r.ID()) {
			item := selected(preview, "uuid "+previewFields)
			e.refs[fmt.Sprint(app.Class("application_previews"), ":", preview.ID())] = payload{"kind": "preview", "uuid": preview.UUID()}
			for _, vol := range e.db.All("local_persistent_volumes", "resource_type=? AND resource_id=?", app.Class("application_previews"), preview.ID()) {
				attrs := attributes(vol)
				attrs["uuid"] = vol.UUID()
				addItem(item, "persistent_storages", attrs)
				if err := e.backups(vol, m, true); err != nil {
					return err
				}
			}
			addItem(m, "previews", item)
		}
		for _, id := range e.db.Ints("SELECT id FROM application_previews WHERE application_id=? AND deleted_at IS NOT NULL", r.ID()) {
			e.refs[fmt.Sprint(app.Class("application_previews"), ":", id)] = nil
		}
		if e.db.Exists("application_deployment_queues", "application_id=? AND pull_request_id<>0 AND github_deployment_id IS NOT NULL AND coalesce(github_deployment_state,'')<>'inactive'", r.ID()) {
			e.warn("Deployment history is not transferred, so the target instance cannot mark the GitHub Deployments of current preview deployments as inactive when their pull requests close. Mark them as inactive on GitHub, or redeploy the previews on the target instance.")
		}
	}
	if slices.Contains(access.DatabaseTables, table) || table == "service_databases" {
		return e.backups(r, m, false)
	}
	return nil
}

func (i *importer) attachments(r *store.Row, m payload) error {
	db, team, table := i.db, i.host.Int("team_id"), r.T.Name
	for _, v := range list(m["tags"]) {
		data := object(v)
		name := strings.ToLower(strings.TrimSpace(store.String(data["name"])))
		if name == "" {
			continue
		}
		tag := db.One("tags", "team_id=? AND name=?", team, name)
		if tag == nil {
			tag = db.New("tags", payload{"name": name, "team_id": team})
			if err := i.save(tag, data); err != nil {
				return err
			}
		}
		db.Exec("INSERT OR IGNORE INTO taggables(tag_id,taggable_type,taggable_id) VALUES(?,?,?)", tag.ID(), app.Class(table), r.ID())
	}
	if table == "applications" || table == "services" {
		for _, v := range list(m["scheduled_tasks"]) {
			data := object(v)
			task := db.New("scheduled_tasks", payload{"team_id": team, app.Snake(table) + "_id": r.ID()})
			copyFields(task, data, taskFields)
			if err := i.save(task, data); err != nil {
				return err
			}
		}
	}
	if table == "applications" {
		for _, v := range list(m["previews"]) {
			data := object(v)
			preview, err := i.preview(r, data)
			if err != nil {
				return err
			}
			if db.Exists("local_persistent_volumes", "resource_type=? AND resource_id=?", app.Class("application_previews"), preview.ID()) {
				continue
			}
			for _, v := range list(data["persistent_storages"]) {
				vol := db.New("local_persistent_volumes")
				fillPortable(vol, object(v))
				vol.Fill(payload{"resource_type": app.Class("application_previews"), "resource_id": preview.ID()})
				if err := i.save(vol, object(v)); err != nil {
					return err
				}
			}
		}
	}
	if slices.Contains(access.DatabaseTables, table) || table == "service_databases" {
		for _, v := range list(m["scheduled_backups"]) {
			if err := i.backup(r, object(v), false); err != nil {
				return err
			}
		}
	}
	return nil
}
func copyFields(r *store.Row, data payload, fields string) {
	for _, k := range strings.Fields(fields) {
		if v, ok := data[k]; ok && r.Has(k) {
			r.Set(k, v)
		}
	}
}

func backupTables(volume bool) (string, string) {
	if volume {
		return "scheduled_volume_backup", "backupable"
	}
	return "scheduled_database_backup", "database"
}

func (e *exporter) backups(r *store.Row, m payload, volume bool) error {
	base, link := backupTables(volume)
	for _, b := range e.db.All(base+"s", "team_id=? AND "+link+"_type=? AND "+link+"_id=?", e.team, app.Class(r.T.Name), r.ID()) {
		data := attributes(b)
		data["uuid"] = b.UUID()
		var ids []int64
		if !b.Null("s3_storage_id") {
			ids = append(ids, b.Int("s3_storage_id"))
		}
		for _, p := range e.db.All(base+"_s3_storage", base+"_id=? ORDER BY id", b.ID()) {
			if id := p.Int("s3_storage_id"); !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
		for n, id := range ids {
			uuid, err := e.dependency("s3_storages", id)
			if err != nil {
				return err
			}
			if n == 0 {
				data["s3_storage_uuid"] = uuid
			}
			data["s3_storage_uuids"] = append(list(data["s3_storage_uuids"]), uuid)
		}
		data["had_s3_storage"] = len(ids) > 0
		if volume {
			kind := "persistent_volume"
			if r.T.Name == "local_file_volumes" {
				kind = "file_volume"
			}
			data["backupable_kind"] = kind
			data["backupable_uuid"] = r.UUID()
			addItem(e.bundle, "volume_backups", data)
		} else {
			addItem(m, "scheduled_backups", data)
		}
	}
	return nil
}

func (i *importer) backup(r *store.Row, data payload, volume bool) error {
	base, link := backupTables(volume)
	b := i.db.New(base + "s")
	fillPortable(b, data)
	b.Fill(payload{"team_id": i.host.Int("team_id"), link + "_type": app.Class(r.T.Name), link + "_id": r.ID()})
	var ids []int64
	uuids := list(data["s3_storage_uuids"])
	if uuid := store.String(data["s3_storage_uuid"]); uuid != "" {
		uuids = append([]any{uuid}, uuids...)
	}
	for _, v := range uuids {
		if storage := i.records["s3_storages:"+store.String(v)]; storage != nil && !slices.Contains(ids, storage.ID()) {
			ids = append(ids, storage.ID())
		}
	}
	if len(ids) > 0 {
		b.Set("s3_storage_id", ids[0])
	} else {
		if store.ToBool(data["had_s3_storage"]) || len(uuids) > 0 {
			what, name := "database", "name"
			if volume {
				what = "volume"
				if !r.Has(name) {
					name = "mount_path"
				}
			}
			if b.Bool("save_s3") {
				i.warn("Backup of %s %s: S3 upload was turned off because its S3 storage was not found.", what, r.Str(name))
			} else {
				i.warn("Backup of %s %s: its S3 storage was not found; select it again.", what, r.Str(name))
			}
		}
		b.Set("save_s3", false)
	}
	if err := i.save(b, data); err != nil {
		return err
	}
	for _, id := range ids {
		i.db.Exec("INSERT OR IGNORE INTO "+base+"_s3_storage ("+base+"_id,s3_storage_id) VALUES (?,?)", b.ID(), id)
	}
	return nil
}

// A preview may have moved with its pull request. Resolve ownership before
// releasing any globally unique domain, including those held by archived rows.
func (i *importer) preview(r *store.Row, data payload) (*store.Row, error) {
	db := i.db
	const all = "(deleted_at IS NULL OR deleted_at IS NOT NULL) AND "
	owned := func(row *store.Row) bool {
		return db.Value("SELECT 1 FROM applications a JOIN environments e ON e.id=a.environment_id JOIN projects p ON p.id=e.project_id WHERE a.id=? AND p.team_id=?", row.Int("application_id"), i.host.Int("team_id")) != nil
	}
	var preview *store.Row
	if i.preserve && store.String(data["uuid"]) != "" {
		preview = db.One("application_previews", all+"uuid=?", data["uuid"])
		if preview != nil && !owned(preview) {
			return nil, app.Invalid("previews", "An imported preview UUID cannot be used on this instance.")
		}
	}
	if preview == nil && data["pull_request_id"] != nil {
		preview = db.One("application_previews", all+"application_id=? AND pull_request_id=?", r.ID(), data["pull_request_id"])
	}
	if preview == nil {
		preview = db.New("application_previews")
	}
	if fqdn := store.String(data["fqdn"]); fqdn != "" {
		for _, conflict := range db.All("application_previews", all+"fqdn=? AND id<>?", fqdn, preview.ID()) {
			if !owned(conflict) {
				return nil, app.Invalid("previews", "An imported preview domain conflicts with a preview outside the target team.")
			}
			db.Update(conflict, payload{"fqdn": nil})
		}
	}
	copyFields(preview, data, previewFields)
	if !i.adopt {
		preview.Set("status", "exited")
	}
	preview.Fill(payload{"application_id": r.ID(), "deleted_at": nil})
	if preview.Blank("status") {
		preview.Set("status", "exited")
	}
	return preview, i.save(preview, data)
}
