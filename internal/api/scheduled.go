package api

import (
	"maps"
	"slices"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/schedule"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

func (c *Ctx) requireDeploy(reason string) {
	if !can(c.Actor.Token, "deploy") && !can(c.Actor.Token, "root") {
		c.Fail(403, "Missing required permissions: deploy. "+reason)
	}
}

func scheduledTasks(c *Ctx, r *store.Row) (int, any) {
	col := resourceKind(r) + "_id"
	show := func(task *store.Row) store.Show {
		s := c.Show(task, "id", "team_id", "application_id", "service_id")
		s.Except["command"] = !c.CanReadSecrets(r)
		return s
	}
	find := func() *store.Row {
		return c.need(c.DB.One("scheduled_tasks", col+" = ? AND uuid = ?", r.ID(), c.Param("task")), "Scheduled task not found.")
	}
	audit := func(t *store.Row, action string, fields []string) {
		data := map[string]any{"team_id": c.Team, "task_uuid": t.UUID(), "task_name": t.Str("name"), "resource_type": resourceKind(r), "resource_uuid": r.UUID()}
		if fields != nil {
			data["changed_fields"] = fields
		}
		c.Audit("api.scheduled_task."+action, data)
	}
	switch c.R.Method {
	case "GET":
		c.Authorize("view", r)
		if c.Param("task") == "" {
			out := []store.Show{}
			for _, task := range c.DB.All("scheduled_tasks", col+" = ?", r.ID()) {
				out = append(out, show(task))
			}
			return 200, out
		}
		hidden := []string{"id", "scheduled_task_id", "worker_host"}
		if !c.CanReadSecrets(r) {
			hidden = append(hidden, "message")
		}
		return 200, c.ShowAll(c.DB.All("scheduled_task_executions", "scheduled_task_id = ? ORDER BY created_at DESC", find().ID()), hidden...)
	case "DELETE":
		c.Authorize("delete", r)
		task := find()
		c.DB.Exec("DELETE FROM scheduled_task_executions WHERE scheduled_task_id = ?", task.ID())
		c.DB.Delete(task)
		audit(task, "deleted", nil)
		return 200, msg("Scheduled task deleted.")
	}
	c.Authorize("update", r)
	if c.R.Method == "POST" && c.Param("task") != "" {
		task := find()
		c.Jobs.Push("scheduled_task", map[string]any{"id": task.ID()})
		audit(task, "executed", nil)
		return 200, msg("Scheduled task execution queued.")
	}
	c.NeedJSON()
	rules := valid.Rules{"name": {"string|max:255"}, "command": {"string"}, "frequency": {"string"}, "container": {"nullable|string"}, "timeout": {"integer|min:1|max:36000"}, "enabled": {"boolean"}, "use_shell": {"boolean"}}
	if c.R.Method == "POST" {
		for _, k := range []string{"name", "command", "frequency"} {
			rules[k] = valid.Require(rules[k])
		}
	}
	c.Check(slices.Collect(maps.Keys(rules)), rules, commonRequired)
	if _, err := schedule.Parse(c.Str("frequency")); c.Has("frequency") && err != nil {
		panic(app.Invalid("frequency", "Invalid cron expression or frequency format."))
	}
	var task *store.Row
	if c.R.Method == "PATCH" {
		task = find()
	}
	if c.Bool("enabled", task == nil || task.Bool("enabled")) {
		c.requireDeploy("An enabled scheduled task runs commands in the resource containers, so it needs a token with the deploy permission.")
	}
	if task == nil {
		data := maps.Clone(c.In)
		data["team_id"], data[col] = c.Team, r.ID()
		task = c.DB.Create("scheduled_tasks", data)
		audit(task, "created", nil)
		s := show(task)
		if !task.Bool("enabled") {
			for _, k := range []string{"consecutive_failures", "disabled_reason", "failing_since"} {
				s.Except[k] = true
			}
		}
		return 201, s
	}
	task.Fill(c.In)
	var fields []string
	for _, col := range task.T.Cols {
		if task.Dirty(col.Name) {
			fields = append(fields, col.Name)
		}
	}
	c.DB.Save(task)
	if fields != nil {
		audit(task, "updated", fields)
	}
	return 200, show(task)
}
