package resource

import (
	"fmt"
	"slices"
	"time"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/store"
)

func Purge(d *store.DB, r *store.Row) { app.PurgeResource(d, r) }

func WithDeleted(d *store.DB, table string, id int64) *store.Row {
	if table != "application_previews" && !slices.Contains(access.ResourceTables, table) {
		return nil
	}
	return d.One(table, "id = ? AND (deleted_at IS NULL OR deleted_at IS NOT NULL)", id)
}

// leaving reports whether the server of a resource is being deleted. That job also deletes the resource.
func leaving(d *store.DB, r *store.Row) bool {
	id := r.Int("server_id")
	if dest := app.Morph(d, r, "destination"); dest != nil {
		id = dest.Int("server_id")
	}
	return d.Value("SELECT 1 FROM servers WHERE id=? AND deleted_at IS NOT NULL", id) != nil
}

func CleanupStuckedResources(a *app.App) {
	d := a.DB
	if a.Jobs.Has("cleanup_helper_containers") {
		for _, server := range d.All("servers", "") {
			if app.Functional(d, server) {
				a.Jobs.PushOnce("cleanup-helpers:"+server.Str("id"), "cleanup_helper_containers", map[string]any{"server": server.ID()})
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
		// DeleteResource still needs the archives of soft-deleted databases and services.
		table := app.TableOf(backup.Str("database_type"))
		if backup.Str("database_type") == "instance" {
			continue
		}
		if table == "" || d.Value("SELECT 1 FROM "+table+" WHERE id=?", backup.Int("database_id")) == nil {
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
				orphan = orphan || d.Find("environments", r.Get("environment_id")) == nil || app.ServerOf(d, r) == nil && !leaving(d, r)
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
