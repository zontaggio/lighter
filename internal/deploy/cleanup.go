package deploy

import (
	"cmp"
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

func registerCleanup(a *app.App) {
	a.DB.On(queues, func(db *store.DB, event store.Event, q *store.Row) {
		if event != store.Updated || !q.Dirty("status") || q.Str("status") != "failed" && q.Str("status") != "cancelled-by-user" {
			return
		}
		team, ok := a.TeamOf(db, db.Find("applications", q.Get("application_id")))
		if !ok {
			return
		}
		for _, h := range db.All("servers", "id IN (?,?) AND team_id=?", q.Get("server_id"), q.Get("build_server_id"), team) {
			a.Jobs.Enqueue(db, store.Now().Add(10*time.Minute), "cleanup-helpers:"+h.Str("id"), "cleanup_helper_containers", map[string]any{"server": h.ID()})
		}
	})
	a.Jobs.Register("cleanup_helper_containers", app.Kind{Run: func(j app.Job) error {
		if s := a.DB.Find("servers", j.Int("server")); s != nil {
			cleanupHelpers(j.Context, a, s)
		}
		return nil
	}})
	a.Jobs.Register("cleanup_orphaned_preview_containers", app.Kind{Timeout: 10 * time.Minute, Run: func(j app.Job) error {
		for _, s := range a.DB.All("servers", "ip IS NOT NULL AND ip NOT IN ('','0.0.0.0','::','1.2.3.4')") {
			if app.Functional(a.DB, s) {
				cleanupPreviews(j.Context, a, s)
			}
		}
		return nil
	}})
	a.Jobs.Register("check_application_deployment_queue", app.Kind{Run: func(j app.Job) error {
		CheckQueue(j.Context, a, time.Duration(cmp.Or(j.Int("seconds"), 3600))*time.Second, j.Bool("force"))
		return nil
	}})
	a.Jobs.Register("cleanup_application_deployment_queue", app.Kind{Run: func(j app.Job) error {
		if j.Args["team"] != nil {
			CleanupQueue(j.Context, a, j.Int("team"))
		}
		return nil
	}})
}

// CheckQueue reports stale deployment IDs. Only force marks them as failed.
func CheckQueue(ctx context.Context, a *app.App, age time.Duration, force bool) []int64 {
	var ids []int64
	for _, q := range a.DB.All(queues, "status IN ('in_progress','queued') ORDER BY id") {
		if q.Time("created_at").After(store.Now().Add(-age)) {
			continue
		}
		ids = append(ids, q.ID())
		if force {
			failStale(ctx, a, q, true)
		}
	}
	return ids
}

func CleanupQueue(ctx context.Context, a *app.App, team int64) {
	for _, q := range a.DB.All(queues, "status IN ('in_progress','queued') AND server_id IN (SELECT id FROM servers WHERE team_id = ?)", team) {
		failStale(ctx, a, q, false)
	}
}

func failStale(ctx context.Context, a *app.App, q *store.Row, check bool) {
	if a.DB.Exec("UPDATE application_deployment_queues SET status='failed',finished_at=?,updated_at=? WHERE id=? AND status IN ('in_progress','queued')", store.Now(), store.Now(), q.ID()) == 0 {
		return
	}
	if s := a.DB.Find("servers", q.Get("server_id")); s != nil && (!check || app.Functional(a.DB, s)) {
		remote.Try(ctx, a.Remote, s, "docker rm -f "+remote.Quote(q.Str("deployment_uuid")))
	}
}

type containerInfo struct{ ID, Names, Labels, CreatedAt string }

var transfer = regexp.MustCompile(`^(?:backup-of|volume-backup|volume-upload|s3-restore|backup-decompress)-(.+)$`)

func cleanupHelpers(ctx context.Context, a *app.App, s *store.Row) {
	active := map[string]bool{}
	for _, row := range a.DB.Rows(`SELECT uuid FROM scheduled_database_backup_executions WHERE status='running'
 UNION SELECT uuid FROM scheduled_volume_backup_executions WHERE status='running'
 UNION SELECT json_extract(properties,'$.operation_uuid') FROM activity_log WHERE json_valid(properties)
 AND json_extract(properties,'$.operation')='database_import' AND json_extract(properties,'$.status') IN ('queued','in_progress')`) {
		active[store.String(row[0])] = true
	}
	remove := func(id string) {
		if safeName.MatchString(id) {
			remote.Try(ctx, a.Remote, s, "docker container rm -f "+remote.Quote(id))
		}
	}
	raw := remote.Try(ctx, a.Remote, s, `docker container ps --format '{{json .}}' | jq -s 'map(select(.Image|test("(^|/)coollabsio/coolify-helper(:|@)")))'`)
	var helpers []containerInfo
	if json.Unmarshal([]byte(raw), &helpers) == nil {
		for _, c := range helpers {
			if c.Names == "" {
				continue
			}
			owner, backup := strings.CutPrefix(c.Names, "backup-of-")
			if backup && !active[owner] || a.DB.Exists(queues, "deployment_uuid=? AND status NOT IN ('queued','in_progress')", c.Names) {
				remove(c.ID)
			}
		}
	}
	raw = remote.Try(ctx, a.Remote, s, "docker container ps --filter label=coolify.type=rclone --format '{{json .}}'")
	for line := range strings.SplitSeq(raw, "\n") {
		var c containerInfo
		if json.Unmarshal([]byte(line), &c) != nil || len(c.CreatedAt) < 25 {
			continue
		}
		t, err := time.Parse("2006-01-02 15:04:05 -0700", c.CreatedAt[:25])
		if err != nil || t.After(store.Now().Add(-15*time.Minute)) {
			continue
		}
		if m := transfer.FindStringSubmatch(c.Names); m == nil || !active[m[1]] {
			remove(c.ID)
		}
	}
}

var prLabel = regexp.MustCompile(`(?:^|,)coolify\.pullRequestId=(\d+)`)

func previewIDs(labels string) []int64 {
	var ids []int64
	for _, m := range prLabel.FindAllStringSubmatch(labels, -1) {
		if n := store.ToInt(m[1]); n > 0 && !slices.Contains(ids, n) {
			ids = append(ids, n)
		}
	}
	return ids
}

func ownerUUID(labels string) string {
	tags := map[string]string{}
	for item := range strings.SplitSeq(labels, ",") {
		k, v, _ := strings.Cut(item, "=")
		tags[k] = v
	}
	if tags["coolify.applicationUuid"] != "" {
		return tags["coolify.applicationUuid"]
	}
	if _, ok := tags["coolify.applicationId"]; ok {
		return cmp.Or(tags["com.docker.compose.project"], tags["com.docker.stack.namespace"])
	}
	return ""
}

func cleanupPreviews(ctx context.Context, a *app.App, s *store.Row) {
	out := remote.Try(ctx, a.Remote, s, "docker ps -a --filter 'label=coolify.pullRequestId' --format '{{json .}}'")
	for line := range strings.SplitSeq(out, "\n") {
		var c containerInfo
		if json.Unmarshal([]byte(line), &c) != nil || !safeName.MatchString(c.Names) {
			continue
		}
		ids, owner := previewIDs(c.Labels), ownerUUID(c.Labels)
		if len(ids) == 0 || owner == "" {
			continue
		}
		r := a.DB.One("applications", `uuid=? AND (deleted_at IS NULL OR deleted_at IS NOT NULL) AND
 ((destination_type=? AND destination_id IN (SELECT id FROM standalone_dockers WHERE server_id=?))
 OR (destination_type=? AND destination_id IN (SELECT id FROM swarm_dockers WHERE server_id=?))
 OR id IN (SELECT application_id FROM additional_destinations WHERE server_id=?))`, owner, app.Class("standalone_dockers"), s.ID(), app.Class("swarm_dockers"), s.ID(), s.ID())
		if r == nil {
			continue
		}
		for _, pr := range ids {
			if !a.DB.Exists("application_previews", "application_id=? AND pull_request_id=? AND (deleted_at IS NULL OR deleted_at IS NOT NULL)", r.ID(), pr) {
				remote.Try(ctx, a.Remote, s, "docker rm -f "+remote.Quote(c.Names))
				break
			}
		}
	}
}

// Recover runs once before workers start. A process restart may interrupt a
// remote operation after Docker has applied it, so do not replay these jobs.
func Recover(a *app.App) error {
	return a.DB.Tx(func(db *store.DB) error {
		db.Exec("UPDATE application_deployment_queues SET finished_at=updated_at WHERE finished_at IS NULL AND updated_at IS NOT NULL AND status IN ('finished','failed','cancelled-by-user')")
		for _, table := range []string{"scheduled_task_executions", "scheduled_database_backup_executions"} {
			db.Exec("UPDATE "+table+" SET status='failed',message=?,finished_at=? WHERE status='running'", "Marked as failed during Lighter startup - job was interrupted", store.Now())
		}
		open := db.All(queues, "status IN ('in_progress','queued') ORDER BY id")
		for _, q := range open {
			db.Update(q, map[string]any{"status": "failed", "finished_at": store.Now(), "current_process_id": nil})
		}
		told := map[string]bool{}
		for _, q := range open { // one message for a deployment to several servers
			key := cmp.Or(q.Str("parent_deployment_uuid"), q.Str("deployment_uuid"))
			if r := db.Find("applications", q.Get("application_id")); r != nil && !told[key] {
				told[key] = true
				finish(a, db, q, r)
			}
		}
		db.Exec("DELETE FROM jobs WHERE kind='application_deployment' AND json_extract(args,'$.id') IN (SELECT id FROM application_deployment_queues WHERE status='failed')")
		return nil
	})
}

func FailStale(ctx context.Context, a *app.App, id int64) {
	if q := a.DB.Find(queues, id); q != nil {
		failStale(ctx, a, q, true)
	}
}
