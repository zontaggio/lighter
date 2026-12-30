package server

import (
	"jangada/internal/app"
	"jangada/internal/remote"
	"jangada/internal/store"
)

func cleanup(a *app.App, j app.Job, s *store.Row) error {
	db := a.DB
	execution := db.Create("docker_cleanup_executions", map[string]any{"server_id": s.ID()})
	status, message := "success", "Docker cleanup completed."
	log := []any{}
	defer func() {
		db.Update(execution, map[string]any{"status": status, "message": message, "cleanup_log": log, "finished_at": store.Now()})
	}()
	if !app.Functional(db, s) || Transferred(s) {
		status, message = "failed", "Server is not functional."
		return nil
	}
	st := app.SettingsOf(db, s)
	if !j.Bool("manual") && !st.Bool("force_docker_cleanup") {
		disk := remote.Try(j.Context, a.Remote, s, `df -P / | awk 'NR==2 {gsub(/%/,"",$5); print $5}'`)
		if disk != "" && store.ToInt(disk) < st.Int("docker_cleanup_threshold") {
			message = "Disk usage is below the threshold."
			return nil
		}
	}
	commands := []string{`docker ps -a --filter status=created --filter status=exited --filter status=dead --filter label=coolify.managed=true --format '{{.ID}} coolify.proxy={{.Label "coolify.proxy"}} coolify.type={{.Label "coolify.type"}}' | grep -v -E 'coolify\.proxy=true |coolify\.type=(database|application|service)$' | awk '{print $1}' | xargs -r docker rm`, "docker image prune -f"}
	if !db.Exists("application_deployment_queues", "server_id=? AND status='in_progress'", s.ID()) {
		commands = append(commands, "docker builder prune -af")
	}
	if j.Bool("delete_unused_volumes") {
		commands = append(commands, "docker volume prune -af")
	}
	if j.Bool("delete_unused_networks") {
		commands = append(commands, "docker network prune -f")
	}
	for _, cmd := range commands {
		out, err := remote.Run(j.Context, a.Remote, s, cmd)
		if err != nil {
			status, message = "failed", "Docker cleanup failed."
			return err
		}
		log = append(log, map[string]any{"command": cmd, "output": out})
	}
	return nil
}
