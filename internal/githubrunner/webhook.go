package githubrunner

import (
	"context"
	"slices"
	"strings"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

// WorkflowJob processes an authenticated workflow_job event. GitHub can give a
// job to any matching runner, even one created for another queued job.
func WorkflowJob(ctx context.Context, a *app.App, source *store.Row, payload fields) string {
	get := func(path string) any { v, _ := valid.Get(payload, path); return v }
	id := store.ToInt(get("workflow_job.id"))
	if id <= 0 {
		return "Nothing to do. No workflow job found."
	}
	if source.Int("installation_id") <= 0 || source.Int("installation_id") != store.ToInt(get("installation.id")) {
		return "Nothing to do. The job belongs to another installation of the GitHub App."
	}
	column := func(path string) any {
		s, ok := get(path).(string)
		if !ok {
			return nil
		}
		chars := []rune(s)
		if len(chars) > 255 {
			if path == "workflow_job.html_url" {
				return nil
			}
			return string(chars[:255])
		}
		return s
	}
	info := fields{"workflow_job_id": id, "workflow_job_html_url": column("workflow_job.html_url"), "workflow_name": column("workflow_job.workflow_name"), "job_name": column("workflow_job.name"), "repository_full_name": column("repository.full_name")}
	action := payload["action"]
	if action == "queued" {
		raw, _ := get("workflow_job.labels").([]any)
		var requested []any
		for _, v := range raw {
			if s, ok := v.(string); ok {
				requested = append(requested, s)
			}
		}
		info["labels"] = requested
		allowed, restricted := matchingConfigs(a.DB, source.ID(), a.DB.New(executions, info))
		if !allowed && !restricted {
			return "Nothing to do. No runner configuration matches the job labels."
		}
		if run := store.ToInt(get("workflow_job.run_id")); restricted && run > 0 {
			event, _ := WorkflowRunEvent(ctx, a, source, store.String(get("repository.full_name")), run)
			pr := slices.Contains([]string{"pull_request", "pull_request_target", "pull_request_review", "pull_request_review_comment"}, event)
			if pr && !allowed {
				return "Nothing to do. The runner configuration does not allow pull request jobs."
			}
			info["is_pull_request"] = pr
		}
		info["github_app_id"], info["trigger_workflow_job_id"], info["queued_at"] = source.ID(), id, store.Now()
	}
	message := "Nothing to do."
	var provision, cleanup *store.Row
	if err := a.DB.Tx(func(db *store.DB) error {
		demand := db.One(executions, "github_app_id=? AND trigger_workflow_job_id=?", source.ID(), id)
		if action == "queued" {
			if demand == nil {
				provision = db.Create(executions, info)
			}
			message = "Runner queued."
			return nil
		}
		if action != "completed" && action != "in_progress" {
			return nil
		}
		var runner *store.Row
		if name := store.String(get("workflow_job.runner_name")); strings.TrimSpace(name) != "" {
			runner = db.One(executions, "github_app_id=? AND runner_name=?", source.ID(), name)
		}
		if runner == nil {
			if action == "completed" {
				if demand != nil && demand.Str("status") == "queued" {
					db.Update(demand, fields{"status": "cancelled", "completed_at": store.Now(), "error_message": "The job ended before a runner started."})
				}
				message = "Queued runner cancelled."
			}
			return nil
		}
		status := runner.Str("status")
		if status == "provisioning" || status == "idle" {
			if demand == nil || !slices.Contains([]string{"provisioning", "idle", "running"}, demand.Str("status")) {
				if demand != nil {
					db.Delete(demand)
				}
				old := fields{"workflow_job_id": runner.Int("trigger_workflow_job_id"), "queued_at": store.Now()}
				for _, k := range strings.Fields("github_app_id trigger_workflow_job_id workflow_job_html_url workflow_name job_name repository_full_name labels is_pull_request provision_attempts") {
					old[k] = runner.Get(k)
				}
				info["trigger_workflow_job_id"] = id
				db.Update(runner, info)
				allowed, restricted := matchingConfigs(db, source.ID(), runner)
				if (demand != nil || runner.Int("provision_attempts") < 3) && (allowed || restricted) {
					provision = db.Create(executions, old)
				}
			}
			info["status"], info["started_at"] = "running", store.Now()
			db.Update(runner, info)
			message = "Runner marked running."
		}
		if action == "completed" {
			info["conclusion"] = column("workflow_job.conclusion")
			if slices.Contains([]string{"queued", "provisioning", "idle", "running"}, status) || status == "failed" && info["conclusion"] != "cancelled" {
				info["status"], info["completed_at"] = "completed", store.Now()
				cleanup = runner
			}
			db.Update(runner, info)
			message = "Runner cleanup queued."
		}
		return nil
	}); err != nil {
		panic(err)
	}
	if provision != nil {
		a.Jobs.Push("provision_github_runner", fields{"id": provision.ID()})
	}
	if cleanup != nil {
		a.Jobs.Push("cleanup_github_runner", fields{"id": cleanup.ID()})
	}
	return message
}

func matchingConfigs(db *store.DB, source int64, e *store.Row) (allowed, restricted bool) {
	for _, c := range db.All(configs, "github_app_id=? AND is_enabled=1", source) {
		if !matches(c, e) {
			continue
		}
		if c.Bool("allow_pull_requests") {
			allowed = true
		} else {
			restricted = true
		}
	}
	return
}
