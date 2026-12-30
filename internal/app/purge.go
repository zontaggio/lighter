package app

import "github.com/zontaggio/jangada/internal/store"

// PurgeResource only removes local records. Team deletion must leave remote containers and files alone.
func PurgeResource(d *store.DB, r *store.Row) {
	const scope = "resource_type = ? AND resource_id = ?"
	d.Tx(func(tx *store.DB) error {
		table, id, typ := r.T.Name, r.ID(), Class(r.T.Name)
		switch table {
		case "applications":
			for _, p := range tx.All("application_previews", "application_id = ? AND (deleted_at IS NULL OR deleted_at IS NOT NULL)", id) {
				PurgeResource(tx, p)
			}
			tx.Exec("DELETE FROM additional_destinations WHERE application_id = ?", id)
		case "services":
			for _, t := range []string{"service_applications", "service_databases"} {
				for _, child := range tx.All(t, "service_id = ? AND (deleted_at IS NULL OR deleted_at IS NOT NULL)", id) {
					PurgeResource(tx, child)
				}
			}
		}
		if table == "applications" || table == "services" {
			tx.Exec("DELETE FROM scheduled_task_executions WHERE scheduled_task_id IN (SELECT id FROM scheduled_tasks WHERE "+Snake(table)+"_id = ?)", id)
		}
		tx.Exec("DELETE FROM scheduled_database_backup_executions WHERE scheduled_database_backup_id IN (SELECT id FROM scheduled_database_backups WHERE database_type = ? AND database_id = ?)", typ, id)
		for _, t := range []string{"local_file_volumes", "local_persistent_volumes"} {
			for _, v := range tx.All(t, scope, typ, id) {
				for _, b := range tx.All("scheduled_volume_backups", "backupable_type = ? AND backupable_id = ?", Class(t), v.ID()) {
					tx.Exec("DELETE FROM scheduled_volume_backup_executions WHERE scheduled_volume_backup_id = ?", b.ID())
					tx.Delete(b)
				}
			}
		}
		tx.Exec("DELETE FROM ssl_certificates WHERE "+scope, typ, id)
		tx.Exec("DELETE FROM secret_manager_links WHERE resourceable_type = ? AND resourceable_id = ?", typ, id)
		DeleteBelongings(tx, r)
		tx.Purge(r)
		return nil
	})
}
