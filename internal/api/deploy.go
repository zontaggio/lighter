package api

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/deploy"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

const deploymentTable = "application_deployment_queues"

func (s *Server) deployRoutes() {
	s.on("POST /deploy", "deploy", requestDeployment)
	s.on("GET /deployments", "read", listDeployments)
	s.on("GET /deployments/{uuid}", "read", getDeployment)
	s.on("POST /deployments/{uuid}/cancel", "deploy", cancelDeployment)
	s.on("GET /deployments/applications/{uuid}", "read", applicationDeployments)
}

func (c *Ctx) deploymentApp(q *store.Row, deleted bool) *store.Row {
	if q == nil {
		return nil
	}
	where := "id = ? AND environment_id IN (SELECT e.id FROM environments e JOIN projects p ON p.id = e.project_id WHERE p.team_id = ?)"
	if deleted {
		where += " AND (deleted_at IS NULL OR deleted_at IS NOT NULL)"
	}
	r := c.DB.One("applications", where, q.Get("application_id"), c.Team)
	if r == nil || !c.Actor.Allow("view", r) {
		return nil
	}
	return r
}

func (c *Ctx) showDeployment(q, r *store.Row) store.Show {
	out := c.Show(q, "configuration_snapshot", "configuration_diff")
	out.Secrets = c.CanReadSecrets(r)
	if out.Secrets && !c.Actor.Allow("update", r) && strings.Contains(q.Str("logs"), `"admin_only"`) {
		var lines []map[string]any
		if json.Unmarshal([]byte(q.Str("logs")), &lines) != nil {
			out.Except["logs"] = true
		} else {
			lines = slices.DeleteFunc(lines, func(line map[string]any) bool { return store.ToBool(line["admin_only"]) })
			out.Redacted = map[string]string{"logs": string(store.AppendJSON(nil, lines))}
		}
	}
	return out
}

func listDeployments(c *Ctx) (int, any) {
	out := []store.Show{}
	for _, q := range c.DB.All(deploymentTable, "status IN ('queued','in_progress') ORDER BY id") {
		if r := c.deploymentApp(q, true); r != nil {
			out = append(out, c.showDeployment(q, r))
		}
	}
	return 200, out
}

func (c *Ctx) deployment(cancel bool) (*store.Row, *store.Row) {
	uuid := c.Param("uuid")
	if uuid == "0" || uuid == "" {
		c.Fail(400, "UUID is required.")
	}
	q := c.DB.One(deploymentTable, "deployment_uuid = ?", uuid)
	r := c.need(c.deploymentApp(q, cancel), "Deployment not found.")
	return q, r
}

func getDeployment(c *Ctx) (int, any) {
	q, r := c.deployment(false)
	return 200, c.showDeployment(q, r)
}

func cancelDeployment(c *Ctx) (int, any) {
	q, r := c.deployment(true)
	if c.Session != nil || !c.Actor.WholeTeam(c.Team) {
		c.Authorize("deploy", r)
	}
	if !deploy.Cancel(c.R.Context(), c.App, q) {
		q = c.DB.Find(deploymentTable, q.ID())
		return 400, msg("Deployment cannot be cancelled. Current status: " + q.Str("status"))
	}
	c.Audit("api.deployment.cancelled", map[string]any{"team_id": c.Team, "deployment_uuid": q.Str("deployment_uuid"), "application_id": q.Get("application_id"), "application_uuid": r.UUID(), "server_id": q.Get("server_id")})
	return 200, map[string]any{"message": "Deployment cancelled successfully.", "deployment_uuid": q.Str("deployment_uuid"), "status": "cancelled-by-user"}
}

func applicationDeployments(c *Ctx) (int, any) {
	if errs := valid.Check(c.In, valid.Rules{"skip": {"nullable|integer|min:0"}, "take": {"nullable|integer|min:1"}}); len(errs) > 0 {
		list := append(errs["skip"], errs["take"]...)
		text := list[0]
		if len(list) > 1 {
			text += fmt.Sprintf(" (and %d more error)", len(list)-1)
		}
		return 422, map[string]any{"message": text, "errors": errs}
	}
	r := c.Application(c.Param("uuid"))
	c.Authorize("view", r)
	skip, take := store.ToInt(c.In["skip"]), int64(10)
	if c.Filled("take") {
		take = store.ToInt(c.In["take"])
	}
	count := c.DB.Count(deploymentTable, "application_id = ?", r.ID())
	out := []store.Show{}
	for _, q := range c.DB.All(deploymentTable, "application_id = ? ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?", r.ID(), take, skip) {
		out = append(out, c.showDeployment(q, r))
	}
	return 200, map[string]any{"count": count, "deployments": out}
}

func requestDeployment(c *Ctx) (int, any) {
	uuids, tags := c.Str("uuid"), c.Str("tag")
	pr := max(0, store.ToInt(c.In["pr"]))
	if c.Has("pull_request_id") {
		pr = max(0, store.ToInt(c.In["pull_request_id"]))
	}
	mode := strings.ToLower(strings.TrimSpace(c.Str("cancel_previous")))
	if !c.Has("cancel_previous") {
		mode = "none"
	}
	tag := strings.TrimSpace(c.Str("docker_tag"))
	if tag == "0" {
		tag = ""
	}
	if tags == "0" {
		tags = ""
	}
	if uuids == "0" {
		uuids = ""
	}
	switch {
	case !slices.Contains([]string{"none", "queued", "building"}, mode):
		return 400, msg("cancel_previous must be one of: none, queued, building.")
	case pr > 2147483647:
		return 400, msg("pull_request_id must be between 1 and 2147483647.")
	case uuids != "" && tags != "":
		return 400, msg("You can only use uuid or tag, not both.")
	case tags != "" && pr != 0:
		return 400, msg("You can only use tag or pr, not both.")
	case tag != "" && !previewDockerTag.MatchString(tag):
		return 400, msg("docker_tag must be a valid Docker tag: letters, digits, underscores, periods, and dashes, at most 128 characters.")
	case tag != "" && pr == 0:
		return 400, msg("docker_tag requires pull_request_id.")
	case tags == "" && uuids == "":
		return 400, msg("You must provide uuid or tag.")
	}
	o := deploy.Options{ForceRebuild: c.Bool("force", false), IsAPI: true, IsMCP: c.mcpOrigin, PullRequestID: pr, DockerRegistryImageTag: tag, CancelPrevious: mode}
	var targets []string
	seen := map[string]bool{"": true, "0": true}
	for v := range strings.SplitSeq(uuids+tags, ",") {
		if !seen[v] {
			targets = append(targets, v)
			seen[v] = true
		}
	}
	if tags != "" {
		return deployTags(c, targets, o)
	}
	if len(targets) == 0 {
		return 400, msg("No UUIDs provided.")
	}
	if len(targets) > 100 {
		return 400, msg("Too many UUIDs. Deploy at most 100 resources in one request.")
	}
	var out []map[string]any
	for _, uuid := range targets {
		r := c.find(uuid, access.ResourceTables...)
		if r == nil {
			// A service database cannot be started as a standalone database.
			if child := c.DB.ByUUID("service_databases", uuid); child != nil {
				if parent := c.DB.Find("services", child.Get("service_id")); parent != nil && c.find(parent.UUID(), "services") != nil {
					out = append(out, map[string]any{"resource_uuid": uuid, "message": "Unauthorized to start this database."})
				}
			}
			continue
		}
		text, id := deployResource(c, r, o)
		item := map[string]any{"message": text, "resource_uuid": uuid}
		if id != "" {
			item["deployment_uuid"] = id
		}
		out = append(out, item)
	}
	if len(out) == 0 {
		return 404, msg("No resources found.")
	}
	return 200, map[string]any{"deployments": out}
}

func deployTags(c *Ctx, targets []string, o deploy.Options) (int, any) {
	if len(targets) == 0 {
		return 400, msg("No TAGs provided.")
	}
	if len(targets) > 100 {
		return 400, msg("Too many tags. Deploy at most 100 tags in one request.")
	}
	var messages []string
	var details []map[string]any
	for _, name := range targets {
		tag := c.DB.One("tags", "team_id = ? AND name = ?", c.Team, name)
		if tag == nil {
			continue
		}
		n := len(messages)
		for _, table := range []string{"applications", "services"} {
			for _, r := range c.DB.All(table, "id IN (SELECT taggable_id FROM taggables WHERE tag_id = ? AND taggable_type = ?) AND environment_id IN (SELECT e.id FROM environments e JOIN projects p ON p.id = e.project_id WHERE p.team_id = ?)", tag.ID(), app.Class(table), c.Team) {
				text, id := deployResource(c, r, o)
				messages = append(messages, text)
				if id != "" {
					details = append(details, map[string]any{"resource_uuid": r.UUID(), "deployment_uuid": id})
				}
			}
		}
		if len(messages) == n {
			messages = append(messages, "No resources found for tag "+name+".")
		}
	}
	if len(messages) == 0 {
		return 404, msg("No resources found with this tag.")
	}
	out := map[string]any{"message": messages}
	if len(details) > 0 {
		out["details"] = details
	}
	return 200, out
}

func deployResource(c *Ctx, r *store.Row, o deploy.Options) (text, id string) {
	allowed := c.Actor.Allow("deploy", r)
	if o.PullRequestID != 0 {
		if r.T.Name != "applications" {
			return fmt.Sprintf("Pull request %d not found for this resource.", o.PullRequestID), ""
		}
		p := c.DB.One("application_previews", "application_id = ? AND pull_request_id = ?", r.ID(), o.PullRequestID)
		if r.Str("build_pack") == "dockerimage" {
			if !allowed {
				return "Unauthorized to deploy this application.", ""
			}
			if tag := o.DockerRegistryImageTag; tag != "" && (p == nil || tag != p.Str("docker_registry_image_tag")) {
				if (!can(c.Actor.Token, "write") && !can(c.Actor.Token, "root")) || !c.Actor.Allow("update", r) {
					return "Missing required permissions: write. Opening a preview or changing its docker tag needs the write permission.", ""
				}
				if p == nil {
					p = newPreview(c.DB, r, map[string]any{"pull_request_id": o.PullRequestID, "pull_request_html_url": "", "docker_registry_image_tag": tag})
				} else {
					c.DB.Update(p, map[string]any{"docker_registry_image_tag": tag})
				}
			}
			if p != nil {
				o.DockerRegistryImageTag = p.Str("docker_registry_image_tag")
			}
		}
		if p == nil {
			return fmt.Sprintf("Pull request %d not found for this resource.", o.PullRequestID), ""
		}
		o.GitType = p.Str("git_type")
	}
	switch r.T.Name {
	case "applications":
		if !allowed {
			return "Unauthorized to deploy this application.", ""
		}
		if o.DockerRegistryImageTag != "" && r.Str("build_pack") != "dockerimage" {
			return "docker_tag can only be used with Docker Image applications.", ""
		}
		defer func() {
			if v := recover(); v != nil {
				if p, ok := v.(*app.Problem); ok && p.Status == 403 {
					text = p.Error()
					return
				}
				panic(v)
			}
		}()
		q := deploy.Queue(c.App, c.DB, r, o)
		if q.Status == "queue_full" {
			c.W.Header().Set("Retry-After", "60")
			c.Fail(429, q.Message)
		}
		if q.Status == "skipped" {
			return q.Message, q.DeploymentUUID
		}
		team, ok := c.App.TeamOf(c.DB, r)
		if !ok {
			team = c.Team
		}
		c.Audit("api.deployment.triggered", map[string]any{"team_id": team, "resource_type": "application", "application_uuid": r.UUID(), "application_name": r.Str("name"), "deployment_uuid": q.DeploymentUUID, "force_rebuild": o.ForceRebuild, "pull_request_id": o.PullRequestID})
		return "Application " + r.Str("name") + " deployment queued.", q.DeploymentUUID
	case "services":
		if !allowed {
			return "Unauthorized to deploy this service.", ""
		}
		c.Jobs.Push("start_service", map[string]any{"id": r.ID(), "latest": true})
		c.Audit("api.service.deployed", map[string]any{"team_id": c.Team, "service_uuid": r.UUID(), "service_name": r.Str("name")})
		return "Service " + r.Str("name") + " started. It could take a while, be patient.", ""
	default:
		if !allowed {
			return "Unauthorized to start this database.", ""
		}
		if err := c.startDatabase(r, "start"); err != nil {
			return err.Error(), ""
		}
		if r.Null("started_at") {
			c.DB.Update(r, map[string]any{"started_at": store.Now()})
		}
		c.Audit("api.database.started", map[string]any{"team_id": c.Team, "database_uuid": r.UUID(), "database_name": r.Str("name"), "database_type": app.Class(r.T.Name)})
		return "Database " + r.Str("name") + " started.", ""
	}
}
