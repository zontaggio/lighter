// Package account implements account and team removal for self-hosted installations.
package account

import (
	"strings"

	"jangada/internal/access"
	"jangada/internal/app"
	"jangada/internal/resource"
	"jangada/internal/store"
)

// DeleteTeamData removes even soft-deleted resources without issuing remote commands.
func DeleteTeamData(d *store.DB, team *store.Row) error {
	return d.Tx(func(tx *store.DB) error { return removeTeam(tx, team, true) })
}

func removeTeam(d *store.DB, team *store.Row, deleteTeam bool) error {
	id := team.ID()
	if id == 0 {
		return app.Fail(422, "The root team (id 0) is never deleted or purged.")
	}
	d.Exec("DELETE FROM managed_dns_records WHERE team_id = ?", id)
	for _, table := range []string{"github_runner_executions", "github_runner_configs"} {
		d.Exec("DELETE FROM "+table+" WHERE github_app_id IN (SELECT id FROM github_apps WHERE team_id = ? AND is_system_wide = 0) OR server_id IN (SELECT id FROM servers WHERE team_id = ?)", id, id)
	}
	for _, table := range access.ResourceTables {
		for _, r := range d.All(table, "environment_id IN (SELECT e.id FROM environments e JOIN projects p ON p.id=e.project_id WHERE p.team_id = ?) AND (deleted_at IS NULL OR deleted_at IS NOT NULL)", id) {
			resource.Purge(d, r)
		}
	}
	for _, table := range []string{"scheduled_database_backup", "scheduled_volume_backup", "scheduled_task"} {
		d.Exec("DELETE FROM "+table+"_executions WHERE "+table+"_id IN (SELECT id FROM "+table+"s WHERE team_id = ?)", id)
		d.Exec("DELETE FROM "+table+"s WHERE team_id = ?", id)
	}
	for _, s := range d.All("servers", "team_id = ? AND (deleted_at IS NULL OR deleted_at IS NOT NULL)", id) {
		d.Exec("DELETE FROM docker_cleanup_executions WHERE server_id = ?", s.ID())
		d.Exec("DELETE FROM application_deployment_queues WHERE server_id = ?", s.ID())
		d.Purge(s)
	}
	for _, p := range d.All("projects", "team_id = ?", id) {
		d.Delete(p)
	}
	for _, table := range strings.Fields("integration_tokens cloud_provider_tokens cloud_init_scripts team_invitations subscriptions email_notification_settings slack_notification_settings discord_notification_settings webhook_notification_settings telegram_notification_settings pushover_notification_settings") {
		d.Exec("DELETE FROM "+table+" WHERE team_id = ?", id)
	}
	if !deleteTeam {
		app.DeleteTeamRecords(d, team)
		for _, kind := range []string{"email", "discord", "slack", "telegram", "pushover", "webhook"} {
			d.Create(kind+"_notification_settings", map[string]any{"team_id": id})
		}
		return nil
	}
	d.Exec("DELETE FROM sessions WHERE user_id IN (SELECT user_id FROM team_user WHERE team_id = ?)", id)
	d.Exec("UPDATE users SET current_team_id = NULL WHERE current_team_id = ?", id)
	d.Exec("DELETE FROM team_user WHERE team_id = ?", id)
	d.Delete(team)
	return nil
}

// PurgeTeamData keeps the team, its members and fresh notification settings.
func PurgeTeamData(d *store.DB, team *store.Row) error {
	return d.Tx(func(tx *store.DB) error { return removeTeam(tx, team, false) })
}
