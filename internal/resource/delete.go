package resource

import (
	"fmt"
	"slices"
	"time"

	"jangada/internal/access"
	"jangada/internal/app"
	"jangada/internal/store"
)

// Purge only removes local records. Team deletion must leave remote containers and files alone.
func Purge(d *store.DB, r *store.Row) {
	d.Tx(func(tx *store.DB) error {
		table, id, typ := r.T.Name, r.ID(), app.Class(r.T.Name)
		switch table {
		case "applications":
			for _, p := range tx.All("application_previews", "application_id = ? AND (deleted_at IS NULL OR deleted_at IS NOT NULL)", id) {
				Purge(tx, p)
			}
			tx.Exec("DELETE FROM additional_destinations WHERE application_id = ?", id)
		case "services":
			for _, t := range []string{"service_applications", "service_databases"} {
				for _, child := range tx.All(t, "service_id = ? AND (deleted_at IS NULL OR deleted_at IS NOT NULL)", id) {
					Purge(tx, child)
				}
			}
		}
		if table == "applications" || table == "services" {
			tx.Exec("DELETE FROM scheduled_task_executions WHERE scheduled_task_id IN (SELECT id FROM scheduled_tasks WHERE "+app.Snake(table)+"_id = ?)", id)
		}
		tx.Exec("DELETE FROM scheduled_database_backup_executions WHERE scheduled_database_backup_id IN (SELECT id FROM scheduled_database_backups WHERE database_type = ? AND database_id = ?)", typ, id)
		for _, t := range []string{Files, Volumes} {
			for _, v := range tx.All(t, Scope, typ, id) {
				for _, b := range tx.All("scheduled_volume_backups", "backupable_type = ? AND backupable_id = ?", app.Class(t), v.ID()) {
					tx.Exec("DELETE FROM scheduled_volume_backup_executions WHERE scheduled_volume_backup_id = ?", b.ID())
					tx.Delete(b)
				}
			}
		}
		tx.Exec("DELETE FROM ssl_certificates WHERE "+Scope, typ, id)
		tx.Exec("DELETE FROM secret_manager_links WHERE resourceable_type = ? AND resourceable_id = ?", typ, id)
		app.DeleteBelongings(tx, r)
		tx.Purge(r)
		return nil
	})
}

func WithDeleted(d *store.DB, table string, id int64) *store.Row {
	if table != "application_previews" && !slices.Contains(access.ResourceTables, table) {
		return nil
	}
	return d.One(table, "id = ? AND (deleted_at IS NULL OR deleted_at IS NOT NULL)", id)
}

func CleanupStuckedResources(a *app.App) {
	d := a.DB
	if a.Jobs.Has("cleanup_helper_containers") {
		for _, server := range d.All("servers", "") {
			if app.Functional(d, server) {
				a.Jobs.Push("cleanup_helper_containers", map[string]any{"server": server.ID()})
			}
		}
	}
	if a.Jobs.Has("delete_server") {
		for _, server := range d.All("servers", "id != 0 AND deleted_at IS NOT NULL AND deleted_at < ?", store.Now().Add(-24*time.Hour)) {
			a.Jobs.Push("delete_server", map[string]any{"server": server.ID(), "local_only": true})
		}
	}
	for _, task := range d.All("scheduled_tasks", "(application_id IS NULL AND service_id IS NULL) OR (application_id IS NOT NULL AND application_id NOT IN (SELECT id FROM applications WHERE deleted_at IS NULL)) OR (service_id IS NOT NULL AND service_id NOT IN (SELECT id FROM services WHERE deleted_at IS NULL))") {
		d.Exec("DELETE FROM scheduled_task_executions WHERE scheduled_task_id = ?", task.ID())
		d.Delete(task)
	}
	for _, backup := range d.All("scheduled_database_backups", "") {
		db := app.Morph(d, backup, "database")
		if db == nil || app.ServerOf(d, db) == nil {
			d.Exec("DELETE FROM scheduled_database_backup_executions WHERE scheduled_database_backup_id = ?", backup.ID())
			d.Delete(backup)
		}
	}
	for _, team := range d.All("teams", "id != 0 AND NOT EXISTS (SELECT 1 FROM team_user WHERE team_id = teams.id) AND NOT EXISTS (SELECT 1 FROM servers WHERE team_id = teams.id) AND NOT EXISTS (SELECT 1 FROM projects WHERE team_id = teams.id)") {
		d.Delete(team)
	}
	d.Exec("DELETE FROM application_deployment_queues WHERE NOT EXISTS (SELECT 1 FROM applications WHERE id = application_deployment_queues.application_id)")
	for _, table := range append([]string{"application_previews"}, access.ResourceTables...) {
		for _, r := range d.All(table, "deleted_at IS NOT NULL OR deleted_at IS NULL") {
			if r.ID() == 0 {
				continue
			}
			orphan := !r.Null("deleted_at")
			if table == "application_previews" {
				orphan = orphan || d.Find("applications", r.Get("application_id")) == nil
			} else {
				orphan = orphan || d.Find("environments", r.Get("environment_id")) == nil || app.ServerOf(d, r) == nil
			}
			if orphan {
				if d.Value("SELECT 1 FROM jobs WHERE kind = 'delete_resource' AND json_extract(args,'$.table') = ? AND json_extract(args,'$.id') = ?", table, r.ID()) != nil {
					continue
				}
				a.Jobs.PushOnce(fmt.Sprintf("cleanup:%s:%d", table, r.ID()), "delete_resource", map[string]any{"table": table, "id": r.ID()})
			}
		}
	}
	for _, table := range []string{"service_applications", "service_databases"} {
		for _, child := range d.All(table, "deleted_at IS NOT NULL OR NOT EXISTS (SELECT 1 FROM services WHERE id = "+table+".service_id)") {
			Purge(d, child)
		}
	}
}
