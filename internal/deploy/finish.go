package deploy

import (
	"strings"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/store"
)

// finish runs in the transaction that changes the status. The last destination
// to finish sees the whole group and queues exactly one notification.
func finish(a *app.App, db *store.DB, q, r *store.Row) {
	team, ok := a.TeamOf(db, r)
	if !ok {
		return
	}
	if q.Str("status") == "finished" {
		target := r
		if pr := q.Int("pull_request_id"); pr > 0 {
			target = db.One("application_previews", "application_id=? AND pull_request_id=?", r.ID(), pr)
		}
		if target != nil {
			db.Update(target, map[string]any{"restart_count": 0, "restart_limit_reached": false, "last_restart_at": nil, "last_restart_type": nil})
		}
	}
	if a.Jobs.Has("get_containers_status") {
		a.Jobs.Enqueue(db, time.Now(), "", "get_containers_status", map[string]any{"server": q.Int("server_id")})
	}
	parent := q
	if id := q.Str("parent_deployment_uuid"); id != "" {
		parent = db.One(queues, "deployment_uuid=? AND application_id=?", id, r.ID())
		if parent == nil {
			return
		}
		if q.Str("status") == "finished" {
			db.Exec("UPDATE additional_destinations SET status='running:healthy' WHERE application_id=? AND server_id=?", r.ID(), q.Int("server_id"))
		}
	} else if q.Str("status") == "finished" && !q.Bool("only_this_server") && q.Int("pull_request_id") == 0 && r.Str("destination_type") == app.Class("standalone_dockers") && q.Int("destination_id") == r.Int("destination_id") {
		additional(a, db, q, r, team)
		parent = db.Find(queues, q.ID())
	}
	if !a.Jobs.Has("notify") {
		return
	}
	event := "deployment_success"
	if parent.Str("status") != "finished" || db.Value(`SELECT count(*) FROM json_each(?) WHERE json_extract(value,'$.command') IS NULL AND json_extract(value,'$.output') LIKE 'Deployment to % was not queued: %'`, parent.Get("logs")) != int64(0) {
		event = "deployment_failed"
	}
	var failed *store.Row
	for _, child := range db.All(queues, "application_id=? AND parent_deployment_uuid=? ORDER BY id", r.ID(), parent.Str("deployment_uuid")) {
		switch child.Str("status") {
		case "queued", "in_progress":
			return
		case "finished":
		default:
			event = "deployment_failed"
			if failed == nil {
				failed = child
			}
		}
	}
	if failed != nil {
		parent = failed
	}
	a.Jobs.Enqueue(db, time.Now(), "", "notify", map[string]any{"application": r.ID(), "team": team, "event": event, "deployment": parent.ID(), "deployment_uuid": parent.Str("deployment_uuid")})
}

func additional(a *app.App, db *store.DB, q, r *store.Row, team int64) {
	for _, dest := range db.All("standalone_dockers", "id IN (SELECT standalone_docker_id FROM additional_destinations WHERE application_id=?) AND id!=?", r.ID(), q.Int("destination_id")) {
		s := db.One("servers", "id=? AND team_id=?", dest.Get("server_id"), team)
		if s == nil {
			continue
		}
		result := Queue(a, db, r, Options{Server: s, Destination: dest, NoQuestionsAsked: true, ParentDeploymentUUID: q.Str("deployment_uuid"),
			Commit: q.Str("commit"), Rollback: q.Bool("rollback"), DockerRegistryImageTag: q.Str("docker_registry_image_tag"),
			IsAPI: q.Bool("is_api"), IsWebhook: q.Bool("is_webhook"), IsMCP: q.Bool("is_mcp")})
		prefix := "Deployment to " + s.Str("name")
		if result.Status != "queued" {
			appendLog(db, q, prefix+" was not queued: "+result.Message, "stderr", nil, false, 1)
		} else {
			url := strings.TrimSuffix(q.Str("deployment_url"), q.Str("deployment_uuid")) + result.DeploymentUUID
			appendLog(db, q, prefix+". Logs: "+strings.TrimRight(a.URL, "/")+url, "stdout", nil, false, 1)
		}
	}
}
