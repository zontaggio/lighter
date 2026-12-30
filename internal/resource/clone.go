package resource

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/compose"
	"github.com/zontaggio/jangada/internal/deploy"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

func init() { deploy.EnsureComposeFiles = EnsureContentFilesOnServer }

func CanHost(d *store.DB, s *store.Row) bool {
	if s == nil {
		return false
	}
	settings := app.SettingsOf(d, s)
	return settings != nil && settings.Str("server_role") != "build" && (!settings.Blank("server_role") || !settings.Bool("is_build_server"))
}

func copyFields(r *store.Row) map[string]any {
	data := map[string]any{}
	for _, col := range r.T.Cols {
		switch col.Name {
		case "id", "uuid", "created_at", "updated_at", "deleted_at", "docker_compose", "started_at", "last_execution_at":
			continue
		}
		if !strings.HasPrefix(col.Name, "manual_webhook_secret_") {
			data[col.Name] = r.Get(col.Name)
		}
	}
	return data
}

var cloneSuffix = regexp.MustCompile(`(?i)(-clone-[a-z0-9]{7,})+$`)

// Load missing service configuration before opening the clone transaction.
// Host mounts and paths outside this service are never read into a clone.
func LoadCloneFiles(ctx context.Context, a *app.App, r *store.Row) error {
	if r.T.Name != "services" {
		return nil
	}
	base := Directory(a.BasePath, a.DB, r)
	for _, part := range children(a.DB, r) {
		for _, v := range a.DB.All(Files, Scope+" AND content IS NULL AND is_directory=0 AND is_host_file=0 AND is_based_on_git=0", app.Class(part.T.Name), part.ID()) {
			p, err := Resolve(base, v.Str("fs_path"), "storage path")
			if err != nil || !Inside(base, p) {
				continue
			}
			if err := FileOperation(ctx, a, v, nil, "load"); err != nil {
				return err
			}
		}
	}
	return nil
}

func Clone(a *app.App, db *store.DB, r, dest *store.Row, environment int64, name string, volumes bool) *store.Row {
	team, ok := a.TeamOf(db, r)
	if !ok || dest == nil || dest.T.Name != "standalone_dockers" && dest.T.Name != "swarm_dockers" {
		panic(app.Fail(404, "Destination not found."))
	}
	data := copyFields(r)
	data["environment_id"] = environment
	id := store.NewID()
	if name == "" {
		base := []rune(cloneSuffix.ReplaceAllString(r.Str("name"), ""))
		name = string(base[:min(len(base), 224)]) + "-clone-" + id
		if r.T.Name == "applications" {
			name = "clone-of-" + string(base[:min(len(base), 20)]) + "-" + id
		}
	}
	data["uuid"], data["name"], data["destination_type"], data["destination_id"] = id, name, app.Class(dest.T.Name), dest.ID()
	if r.T.Name == "services" {
		data["server_id"] = dest.Int("server_id")
	} else {
		data["status"] = "exited"
	}
	automaticLabels := false
	if r.T.Name == "applications" {
		server := db.Find("servers", dest.Int("server_id"))
		settings := db.One("application_settings", "application_id = ?", r.ID())
		if server == nil || server.Int("team_id") != team {
			panic(app.Fail(404, "Destination not found."))
		}
		if server.Map("proxy")["type"] != "NONE" && settings.Bool("is_container_label_readonly_enabled") {
			automaticLabels = true
			data["custom_labels"] = ""
			if r.Str("build_pack") != "dockercompose" {
				wildcard := app.SettingsOf(db, server).Str("wildcard_domain")
				if wildcard == "" {
					wildcard = app.SSLip(server.Str("ip"), db.Find("instance_settings", 0).Str("public_ipv4"))
				}
				u := valid.SplitURL(wildcard)
				u.Host = id + "." + u.Host
				data["fqdn"] = u.String()
			}
		}
	}
	var result *store.Row
	var copies []map[string]any
	db.Tx(func(d *store.DB) error {
		for _, ref := range []*store.Row{d.Find(r.T.Name, r.ID()), d.Find("environments", environment), d.Find(dest.T.Name, dest.ID())} {
			if owner, found := a.TeamOf(d, ref); !found || owner != team {
				panic(app.Fail(404, "Resource, destination or target environment not found."))
			}
		}
		if !d.Exists(dest.T.Name, "id=? AND server_id=?", dest.ID(), dest.Int("server_id")) {
			panic(app.Fail(404, "Destination not found."))
		}
		result = d.Create(r.T.Name, data)
		class := app.Class(r.T.Name)
		d.Exec("INSERT INTO taggables (tag_id,taggable_type,taggable_id) SELECT tag_id,taggable_type,? FROM taggables WHERE taggable_type = ? AND taggable_id = ?", result.ID(), class, r.ID())
		if r.T.Name == "applications" {
			settings := copyFields(d.One("application_settings", "application_id = ?", r.ID()))
			settings["application_id"] = result.ID()
			for _, field := range []string{"custom_internal_name", "custom_container_name_prefix"} {
				if value := store.String(settings[field]); value != "" {
					for _, used := range d.All("application_settings", "(custom_internal_name = ? OR custom_container_name_prefix = ?) AND application_id != ?", value, value, result.ID()) {
						if other := d.Find("applications", used.Int("application_id")); other != nil {
							if server := app.ServerOf(d, other); server != nil && server.ID() == dest.Int("server_id") {
								settings[field] = nil
								break
							}
						}
					}
				}
			}
			d.Update(d.One("application_settings", "application_id = ?", result.ID()), settings)
			if automaticLabels {
				d.Update(result, map[string]any{"custom_labels": deploy.ApplicationLabels(d, result, dest)})
			}
		}
		if r.T.Name == "applications" || r.T.Name == "services" {
			key := app.Snake(r.T.Name) + "_id"
			for _, t := range d.All("scheduled_tasks", key+" = ?", r.ID()) {
				fields := copyFields(t)
				fields[key] = result.ID()
				d.Create("scheduled_tasks", fields)
			}
		}
		for _, table := range []string{"environment_variables", "secret_manager_links"} {
			const where = "resourceable_type = ? AND resourceable_id = ?"
			d.Exec("DELETE FROM "+table+" WHERE "+where, class, result.ID())
			// Save previews first to avoid generating a second copy from production.
			order := " ORDER BY id"
			if table == "environment_variables" {
				order = " ORDER BY is_preview DESC,updated_at,id"
			}
			for _, v := range d.All(table, where+order, class, r.ID()) {
				if table == "secret_manager_links" {
					team, ok := a.TeamOf(d, result)
					if !ok || !d.Exists("integration_tokens", "id=? AND team_id=?", v.Get("integration_token_id"), team) {
						continue
					}
				}
				fields := copyFields(v)
				fields["resourceable_id"] = result.ID()
				if table == "environment_variables" {
					d.Exec("DELETE FROM environment_variables WHERE "+where+" AND key = ? AND is_preview = ?", class, result.ID(), v.Str("key"), v.Bool("is_preview"))
				}
				d.Create(table, fields)
			}
		}
		from, to := Directory(a.BasePath, d, r), Directory(a.BasePath, d, result)
		copyStorage := func(source, target *store.Row) {
			typ := app.Class(source.T.Name)
			part := source.T.Name == "service_applications" || source.T.Name == "service_databases"
			if !part {
				d.Exec("DELETE FROM local_persistent_volumes WHERE "+Scope, typ, target.ID())
			}
			for _, table := range []string{Files, Volumes} {
				for _, v := range d.All(table, Scope, typ, source.ID()) {
					if part && !v.Bool("service_mount") {
						next := d.One(table, Scope+" AND mount_path = ?", typ, target.ID(), v.Str("mount_path"))
						if next == nil {
							continue
						}
						if table == Files {
							d.Update(next, map[string]any{"content": v.Get("content"), "is_directory": v.Get("is_directory"), "chown": v.Get("chown"), "chmod": v.Get("chmod")})
						} else if volumes {
							copies = append(copies, map[string]any{"source_volume": v.Str("name"), "target_volume": next.Str("name"), "source_server_id": app.ServerOf(d, r).ID(), "target_server_id": dest.Int("server_id"), "volume_id": next.ID()})
						}
						continue
					}
					fields := copyFields(v)
					fields["resource_id"] = target.ID()
					if table == Files {
						if p := v.Str("fs_path"); Inside(from, p) {
							fields["fs_path"] = to + strings.TrimPrefix(p, from)
						}
					} else {
						fields["ignores_compose_driver_options"] = false
						name := strings.ReplaceAll(v.Str("name"), r.UUID(), result.UUID())
						if part {
							name = target.UUID() + "-" + strings.TrimPrefix(v.Str("name"), source.UUID()+"-")
						} else if name == v.Str("name") {
							if r.T.Name == "applications" && v.Null("standalone_sqlite_id") {
								name = name[strings.LastIndex(name, "-")+1:]
							}
							name = result.UUID() + "-" + name
						}
						fields["name"] = name
						if r.T.Name == "applications" {
							fields["standalone_sqlite_id"] = nil
						}
					}
					next := d.Create(table, fields)
					if volumes && table == Volumes {
						copies = append(copies, map[string]any{"source_volume": v.Str("name"), "target_volume": next.Str("name"), "source_server_id": app.ServerOf(d, r).ID(), "target_server_id": dest.Int("server_id"), "volume_id": next.ID()})
					}
				}
			}
			for _, b := range d.All("scheduled_database_backups", "database_type = ? AND database_id = ? AND team_id = ?", typ, source.ID(), team) {
				fields := copyFields(b)
				fields["database_id"] = target.ID()
				if !b.Null("s3_storage_id") && !d.Exists("s3_storages", "id=? AND team_id=?", b.Int("s3_storage_id"), team) {
					fields["s3_storage_id"] = nil
				}
				next := d.Create("scheduled_database_backups", fields)
				d.Exec("INSERT INTO scheduled_database_backup_s3_storage (scheduled_database_backup_id,s3_storage_id) SELECT ?,s3_storage_id FROM scheduled_database_backup_s3_storage WHERE scheduled_database_backup_id = ? AND s3_storage_id IN (SELECT id FROM s3_storages WHERE team_id=?)", next.ID(), b.ID(), team)
			}
		}
		copyStorage(r, result)
		if r.T.Name == "services" {
			if _, err := compose.Parse(d, result, 0); err != nil {
				panic(app.Fail(422, err.Error()))
			}
			for _, table := range []string{"service_applications", "service_databases"} {
				for _, target := range d.All(table, "service_id = ?", result.ID()) {
					d.Update(target, map[string]any{"status": "exited"})
					if source := d.One(table, "service_id = ? AND name = ?", r.ID(), target.Str("name")); source != nil {
						copyStorage(source, target)
					}
				}
			}
		}
		if len(copies) > 0 {
			a.Jobs.Enqueue(d, time.Now(), "", "clone_volume_data_with_source_stopped", map[string]any{"table": r.T.Name, "id": r.ID(), "was_running": running(d, r), "copies": copies})
		}
		return nil
	})
	return result
}
