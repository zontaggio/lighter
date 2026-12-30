// Package deploy schedules and runs application deployments.
package deploy

import (
	"cmp"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"regexp"
	"strings"
	"time"

	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/env"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

const queues = "application_deployment_queues"
const unapproved = "This application builds on a build server of the team, and no deployment there has used its current build settings yet. A user with write access on the whole team must deploy it once."
const limited = "This application builds on a build server of the team. You need write access on the whole team to deploy it."

type Options struct {
	DeploymentUUID, Commit, GitType              string
	DockerRegistryImageTag, ParentDeploymentUUID string
	ScanGatePinnedImage, CancelPrevious          string
	PullRequestID                                int64
	ScanGateBypassedBy                           *int64

	ForceRebuild, IsWebhook, IsAPI, IsMCP                   bool
	RestartOnly, NoQuestionsAsked, OnlyThisServer, Rollback bool
	Server, Destination                                     *store.Row
}

type Queued struct {
	Status, Message, DeploymentUUID string
	ExistingDeployment              *store.Row
}

func optional(s string) any {
	if s == "" {
		return nil
	}
	return s
}

var ref = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9._/-]*$")

func Queue(a *app.App, db *store.DB, application *store.Row, o Options) (result Queued) {
	id := application.ID()
	server := o.Server
	if server == nil {
		server = app.ServerOf(db, application)
	}
	if server == nil {
		panic(app.Fail(404, "Server not found."))
	}
	dest := application.Int("destination_id")
	if o.Destination != nil {
		dest = o.Destination.ID()
	}
	if o.DeploymentUUID == "" {
		o.DeploymentUUID = store.NewID()
	}
	if o.RestartOnly && o.Commit == "" && o.PullRequestID == 0 {
		if last := db.One(queues, "application_id = ? AND status = 'finished' AND pull_request_id = 0 ORDER BY id DESC", id); last != nil && last.Str("commit") != "HEAD" && sameSource(application, last) {
			o.Commit = last.Str("commit")
		}
	}
	commit := cmp.Or(strings.TrimSpace(cmp.Or(o.Commit, application.Str("git_commit_sha"))), "HEAD")
	if why := invalidCommit(commit); why != "" {
		panic(app.Fail(400, why))
	}
	e := db.Find("environments", application.Get("environment_id"))
	project := db.Find("projects", e.Get("project_id"))
	team := project.Int("team_id")
	url := "/project/" + project.UUID() + "/environment/" + e.UUID() + "/application/" + application.UUID() + "/deployment/" + o.DeploymentUUID
	var queuedSnapshot, gate, bypass any
	if by, _ := db.By.(*app.By); by != nil && by.Actor != nil && by.Actor.User != nil {
		uses := len(buildServers(db, application, server, false)) > 0
		if !by.Actor.CanTeam(access.Write, team) {
			if uses {
				panic(app.Fail(403, limited))
			}
			queuedSnapshot = []any{}
		} else if uses && hasLimitedWriter(db, application, team) {
			queuedSnapshot = Snapshot(a, db, application)
		}
	}
	if o.IsWebhook {
		queuedSnapshot = nil
	}
	if o.ScanGatePinnedImage != "" {
		gate = map[string]any{"repo_digest": o.ScanGatePinnedImage}
	}
	if o.ScanGateBypassedBy != nil {
		bypass = *o.ScanGateBypassedBy
	}
	var dispatchError string
	db.Tx(func(d *store.DB) error {
		if d.Count(queues, "server_id = ? AND status = 'queued'", server.ID()) >= app.SettingsOf(d, server).Int("deployment_queue_limit") {
			result = Queued{Status: "queue_full", Message: "Deployment queue is full. Please wait for existing deployments to complete."}
			return nil
		}
		if !o.ForceRebuild && !o.Rollback && !o.NoQuestionsAsked {
			old := d.One(queues, `application_id = ? AND "commit" = ? AND pull_request_id = ? AND docker_registry_image_tag IS ? AND status IN ('queued','in_progress')`, id, commit, o.PullRequestID, optional(o.DockerRegistryImageTag))
			if old != nil {
				result = Queued{"skipped", "Deployment already queued for this commit.", old.Str("deployment_uuid"), old}
				return nil
			}
		}
		q := d.Create(queues, map[string]any{"application_id": id, "application_name": application.Str("name"), "server_id": server.ID(), "server_name": server.Str("name"), "destination_id": dest,
			"deployment_uuid": o.DeploymentUUID, "deployment_url": url, "pull_request_id": o.PullRequestID, "docker_registry_image_tag": optional(o.DockerRegistryImageTag), "force_rebuild": o.ForceRebuild,
			"is_webhook": o.IsWebhook, "is_api": o.IsAPI && !o.IsMCP, "is_mcp": o.IsMCP, "restart_only": o.RestartOnly, "commit": commit, "rollback": o.Rollback, "git_type": optional(o.GitType),
			"only_this_server": o.OnlyThisServer, "parent_deployment_uuid": optional(o.ParentDeploymentUUID), "scan_gate_bypassed_by": bypass, "scan_gate_result": gate, "configuration_snapshot": queuedSnapshot})
		if o.IsWebhook && len(buildServers(d, application, server, true)) > 0 && needsApproval(a, d, application, team) {
			d.Update(q, map[string]any{"status": "failed"})
			appendLog(d, q, unapproved, "stderr", nil, false, 1)
			result = Queued{Status: "skipped", Message: unapproved, DeploymentUUID: o.DeploymentUUID}
			return nil
		}
		switch {
		case !application.Blank("docker_registry_image_name") && !valid.ImageNamePattern.MatchString(application.Str("docker_registry_image_name")):
			dispatchError = "Docker registry image name contains invalid characters."
		case !application.Blank("docker_registry_image_tag") && !valid.ImageTagPattern.MatchString(application.Str("docker_registry_image_tag")):
			dispatchError = "Docker registry image tag contains invalid characters."
		case o.DockerRegistryImageTag != "" && !valid.ImageTagPattern.MatchString(o.DockerRegistryImageTag):
			dispatchError = "Docker registry preview image tag contains invalid characters."
		}
		if dispatchError != "" {
			d.Update(q, map[string]any{"status": "failed", "finished_at": store.Now()})
			appendLog(d, q, "Deployment could not be started: "+dispatchError, "stderr", nil, false, 1)
			return nil
		}
		if !supersede(a, d, q, o, team) {
			start(a, d, q, o.NoQuestionsAsked)
		}
		result = Queued{Status: "queued", Message: "Deployment queued.", DeploymentUUID: o.DeploymentUUID}
		return nil
	})
	if dispatchError != "" {
		panic(app.Fail(400, dispatchError))
	}
	return
}

func supersede(a *app.App, d *store.DB, q *store.Row, o Options, team int64) bool {
	if o.Rollback || o.RestartOnly {
		return false
	}
	mode := ""
	if o.IsWebhook {
		s := d.One("application_settings", "application_id = ?", q.Get("application_id"))
		if s.Bool("is_auto_cancel_building_deployments_enabled") {
			mode = "building"
		} else if s.Bool("is_auto_cancel_queued_deployments_enabled") {
			mode = "queued"
		}
	} else if o.IsAPI || o.IsMCP {
		mode = o.CancelPrevious
	}
	if mode != "building" && mode != "queued" {
		return false
	}
	waiting := false
	for _, old := range d.All(queues, `application_id = ? AND pull_request_id = ? AND server_id = ? AND id != ? AND rollback = 0 AND restart_only = 0 AND deploy_started_at IS NULL AND status IN ('queued','in_progress')`, q.Get("application_id"), o.PullRequestID, q.Get("server_id"), q.ID()) {
		building := old.Str("status") == "in_progress"
		if building && mode != "building" || !old.Bool("is_webhook") && (o.IsWebhook || !old.Bool("is_api") && !old.Bool("is_mcp")) {
			continue
		}
		d.Update(old, map[string]any{"status": "cancelled-by-user"})
		appendLog(d, old, fmt.Sprintf("Deployment cancelled: the newer deployment %s (commit %s) replaces it.", o.DeploymentUUID, q.Str("commit")), "stderr", nil, false, 1)
		if building {
			waiting = true
			a.Jobs.Enqueue(d, time.Now(), "", "cancel_superseded_deployment", map[string]any{"id": old.ID(), "team": team})
		}
	}
	return waiting
}

func buildServers(d *store.DB, r, s *store.Row, usable bool) []*store.Row {
	if r.Str("build_pack") == "dockerimage" || r.Str("build_pack") == "dockercompose" || !r.Blank("docker_registry_image_name") && d.Exists("additional_destinations", "application_id = ? AND server_id = ?", r.ID(), s.ID()) {
		return nil
	}
	if app.SettingsOf(d, s).Str("server_role") != "deployment" && !d.One("application_settings", "application_id = ?", r.ID()).Bool("is_build_server_enabled") {
		return nil
	}
	where := `team_id = ? AND id != ? AND id IN (SELECT server_id FROM server_settings WHERE (server_role = 'build' OR (server_role IS NULL AND is_build_server = 1)) AND is_swarm_worker = 0 AND force_disabled = 0`
	if usable {
		where += " AND is_reachable = 1 AND is_usable = 1"
	}
	return d.All("servers", where+") AND id NOT IN (SELECT server_id FROM github_runner_configs WHERE is_enabled = 1 AND is_dedicated = 1)", s.Get("team_id"), s.ID())
}

func leastBusy(d *store.DB, servers []*store.Row, free bool) *store.Row {
	rand.Shuffle(len(servers), func(i, j int) { servers[i], servers[j] = servers[j], servers[i] })
	var best *store.Row
	var low int64
	for _, s := range servers {
		n := d.Count(queues, "status = 'in_progress' AND COALESCE(build_server_id,server_id) = ?", s.ID())
		if (best == nil || n < low) && (!free || n < app.SettingsOf(d, s).Int("concurrent_builds")) {
			best, low = s, n
		}
	}
	return best
}

func invalidCommit(commit string) string {
	if strings.HasPrefix(commit, "-") {
		return "Invalid deployment commit: must not start with a hyphen."
	}
	if !ref.MatchString(commit) {
		return "Invalid deployment commit: contains disallowed characters. Only alphanumeric characters, dots, hyphens, underscores, and slashes are allowed."
	}
	return ""
}

// start runs inside the writer transaction so admission and reservation are one decision.
func start(a *app.App, d *store.DB, q *store.Row, force bool) bool {
	if q == nil || q.Str("status") != "queued" {
		return false
	}
	if why := invalidCommit(q.Str("commit")); why != "" {
		d.Update(q, map[string]any{"status": "failed", "finished_at": store.Now()})
		appendLog(d, q, "Deployment could not be started: "+why, "stderr", nil, false, 1)
		if r := d.Find("applications", q.Get("application_id")); r != nil {
			finish(a, d, q, r)
		}
		return false
	}
	if !force {
		if d.Exists(queues, "status = 'in_progress' AND application_id = ? AND pull_request_id = ?", q.Get("application_id"), q.Get("pull_request_id")) {
			return false
		}
		s, r := d.Find("servers", q.Get("server_id")), d.Find("applications", q.Get("application_id"))
		if s == nil || r == nil {
			return false
		}
		candidates := buildServers(d, r, s, true)
		if len(candidates) == 0 {
			if leastBusy(d, []*store.Row{s}, true) == nil {
				return false
			}
		} else {
			b := leastBusy(d, candidates, true)
			if b == nil {
				return false
			}
			q.Set("build_server_id", b.ID())
		}
	}
	d.Update(q, map[string]any{"status": "in_progress"})
	a.Jobs.Enqueue(d, time.Now(), "", "application_deployment", map[string]any{"id": q.ID()})
	return true
}

func StartQueued(a *app.App, id int64, force bool) (started bool) {
	a.DB.Tx(func(d *store.DB) error { started = start(a, d, d.Find(queues, id), force); return nil })
	return
}

func NextAfterCancel(a *app.App, server, application *store.Row) {
	d := a.DB
	var ids []int64
	if server != nil {
		ids = append(ids, server.ID())
	}
	if application != nil {
		ids = append(ids, d.Ints("SELECT DISTINCT server_id FROM application_deployment_queues WHERE application_id = ? AND status = 'queued'", application.ID())...)
		if primary := app.ServerOf(d, application); primary != nil {
			ids = append(ids, primary.ID())
			if len(buildServers(d, application, primary, true)) > 0 {
				ids = append(ids, d.Ints("SELECT id FROM servers WHERE team_id = ?", primary.Get("team_id"))...)
			}
		}
	}
	if len(ids) > 0 {
		for _, q := range d.All(queues, "status = 'queued' AND server_id IN (?) ORDER BY created_at, id", ids) {
			StartQueued(a, q.ID(), false)
		}
	}
}

func appendLog(d *store.DB, q *store.Row, text, kind string, command any, hidden bool, batch int) {
	storeLog(d, q, text, kind, command, hidden, batch, false)
}

func storeLog(d *store.DB, q *store.Row, text, kind string, command any, hidden bool, batch int, admin bool) {
	d.Tx(func(tx *store.DB) error {
		r := tx.Find(queues, q.ID())
		if r == nil {
			return nil
		}
		var lines []any
		if raw := r.Str("logs"); raw != "" && json.Unmarshal([]byte(raw), &lines) != nil {
			return nil
		}
		text = strings.TrimSpace(text)
		if strings.HasPrefix(text, "╔") {
			text = "\n" + text
		}
		entry := map[string]any{"command": command, "output": env.RedactText(text, nil, nil), "type": kind, "timestamp": store.Now().UTC().Format("2006-01-02T15:04:05.000000Z"), "hidden": hidden, "batch": batch, "order": len(lines) + 1}
		if admin {
			entry["admin_only"] = true
		}
		lines = append(lines, entry)
		raw, _ := json.Marshal(lines)
		tx.Update(r, map[string]any{"logs": string(raw)})
		return nil
	})
}
