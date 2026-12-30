package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
	"jangada/internal/app"
	"jangada/internal/deploy"
	"jangada/internal/env"
	"jangada/internal/remote"
	"jangada/internal/store"
	"jangada/internal/valid"
)

func (s *Server) applicationActionRoutes() {
	const base = "/applications/{uuid}"
	for _, action := range []string{"start", "restart", "stop"} {
		s.on("GET "+base+"/"+action, "deploy", func(c *Ctx) (int, any) {
			c.W.Header().Set("Allow", "POST")
			return 405, msg("This endpoint has changed to a POST request.")
		})
		s.on("POST "+base+"/"+action, "deploy", func(c *Ctx) (int, any) { return applicationAction(c, action) })
	}
	for _, kind := range []string{"stop_application", "stop_application_preview"} {
		s.Jobs.Register(kind, app.Kind{Run: func(j app.Job) error { return stopApplication(s.App, j) }})
	}
	s.on("GET "+base+"/rollback-images", "read", func(c *Ctx) (int, any) {
		r := c.Application(c.Param("uuid"))
		c.Authorize("view", r)
		current, images := RollbackImages(c, r)
		return 200, map[string]any{"current": current, "images": images}
	})
	s.on("POST "+base+"/rollback", "deploy", func(c *Ctx) (int, any) { return applicationAction(c, "rollback") })
	s.UI("POST "+base+"/destinations/{destination}/{operation}", Ready, destinationAction)
	s.on("GET "+base+"/destinations", "read", applicationDestinations)
	s.on("POST "+base+"/destinations", "write", applicationDestinations)
	s.on("DELETE "+base+"/destinations/{destination}", "delete", applicationDestinations)
	s.on("GET "+base+"/logs", "read:sensitive", applicationLogs)
	s.on("GET "+base+"/previews/{pr}/logs", "read:sensitive", applicationLogs)
	s.on("GET "+base+"/previews", "read", applicationPreviews)
	s.on("POST "+base+"/previews", "deploy", savePreview)
	s.on("GET "+base+"/previews/{pr}", "read", applicationPreviews)
	s.on("PATCH "+base+"/previews/{pr}", "write", applicationPreviews)
	s.on("DELETE "+base+"/previews/{pr}", "delete", applicationPreviews)
}

func applicationAction(c *Ctx, action string) (int, any) {
	if action == "rollback" {
		c.NeedJSON()
		c.Check([]string{"commit"}, valid.Rules{"commit": {"required|string"}}, requiredField)
	}
	r := c.Application(c.Param("uuid"))
	c.Authorize("deploy", r)
	o := deploy.Options{IsAPI: true}
	message, event := "Deployment request queued.", "deployed"
	switch action {
	case "stop":
		c.Jobs.Push("stop_application", map[string]any{"id": r.ID(), "docker_cleanup": c.Bool("docker_cleanup", true)})
		c.Audit("api.application.stopped", map[string]any{"application_uuid": r.UUID(), "team_id": c.Team})
		return 200, msg("Application stopping request queued.")
	case "restart":
		o.RestartOnly = true
		message, event = "Restart request queued.", "restarted"
	case "rollback":
		commit := c.Str("commit")
		if strings.HasPrefix(commit, "-") {
			panic(app.Invalid("commit", "Invalid rollback commit: must not start with a hyphen."))
		}
		if !valid.GitRefPattern.MatchString(commit) {
			panic(app.Invalid("commit", "Invalid rollback commit: contains disallowed characters. Only alphanumeric characters, dots, hyphens, underscores, and slashes are allowed."))
		}
		if !c.DB.Exists("application_deployment_queues", `application_id=? AND status='finished' AND pull_request_id=0 AND rollback=0 AND "commit"=?`, r.ID(), commit) {
			_, images := RollbackImages(c, r)
			if !slices.ContainsFunc(images, func(m map[string]any) bool { return m["tag"] == commit }) {
				panic(app.Invalid("commit", "The commit is not a rollback image or a successful deployment of this application."))
			}
		}
		o.Commit, o.Rollback = commit, true
		message, event = "Rollback deployment queued.", "rollback"
	default:
		o.ForceRebuild = c.Bool("force", false)
		o.NoQuestionsAsked = c.Bool("instant_deploy", false)
	}
	q := deploy.Queue(c.App, c.DB, r, o)
	if q.Status == "queue_full" {
		if o.Rollback {
			return 400, msg(q.Message)
		}
		return 429, msg(q.Message)
	}
	if q.Status == "skipped" {
		message = q.Message
		if o.Rollback {
			return 200, msg(message)
		}
	} else {
		c.Audit("api.application."+event, map[string]any{"application_uuid": r.UUID(), "deployment_uuid": q.DeploymentUUID, "team_id": c.Team})
	}
	return 200, map[string]any{"message": message, "deployment_uuid": q.DeploymentUUID}
}

func applicationDestinations(c *Ctx) (int, any) {
	if c.R.Method == "POST" {
		c.NeedJSON()
		c.Check([]string{"destination_uuid"}, valid.Rules{"destination_uuid": {"required|string"}}, requiredField)
	}
	r := c.Application(c.Param("uuid"))
	primary := app.Morph(c.DB, r, "destination")
	if c.R.Method == "GET" {
		c.Authorize("view", r)
		out := []map[string]any{}
		add := func(d *store.Row, main bool) {
			if d == nil {
				return
			}
			item := map[string]any{"uuid": d.UUID(), "name": d.Str("name"), "network": d.Get("network"), "server_id": d.Get("server_id"), "is_primary": main, "server_uuid": nil}
			server := c.DB.One("servers", "id=? AND team_id=?", d.Get("server_id"), c.Team)
			if server == nil {
				return
			}
			item["server_uuid"] = server.UUID()
			out = append(out, item)
		}
		add(primary, true)
		for _, d := range c.DB.All("standalone_dockers", "id IN (SELECT standalone_docker_id FROM additional_destinations WHERE application_id=? AND server_id=standalone_dockers.server_id)", r.ID()) {
			add(d, false)
		}
		return 200, out
	}
	c.Authorize("update", r)
	uuid := c.Param("destination")
	remove := c.R.Method == "DELETE"
	if !remove {
		uuid = c.Str("destination_uuid")
	}
	dest := c.need(c.DB.One("standalone_dockers", "uuid=? AND server_id IN (SELECT id FROM servers WHERE team_id=? AND deleted_at IS NULL)", uuid, c.Team), "Destination not found.")
	server := c.DB.Find("servers", dest.Get("server_id"))
	if !remove {
		if app.BuildOnly(app.SettingsOf(c.DB, server)) {
			c.Fail(404, "Destination not found.")
		}
		c.Authorize("placeResource", server)
		if c.Session != nil && !app.Functional(c.DB, server) {
			c.Fail(422, "The destination server is not available.")
		}
	}
	if primary != nil && primary.UUID() == uuid {
		if remove {
			return 422, msg("Cannot remove the primary destination.")
		}
		return 422, msg("Destination is already the primary destination.")
	}
	link := c.DB.One("additional_destinations", "application_id=? AND standalone_docker_id=? AND server_id=?", r.ID(), dest.ID(), server.ID())
	audit := map[string]any{"team_id": c.Team, "application_uuid": r.UUID(), "destination_uuid": uuid}
	if remove {
		c.DB.Delete(c.need(link, "Destination not found."))
		c.Audit("api.application.destination_removed", audit)
		return 200, msg("Destination detached.")
	}
	if link != nil {
		return 422, msg("Destination is already attached.")
	}
	if primary != nil && primary.Int("server_id") == server.ID() {
		return 422, msg("Cannot attach a destination on the same server as the primary destination.")
	}
	if c.DB.Exists("additional_destinations", "application_id=? AND server_id=?", r.ID(), server.ID()) {
		return 422, msg("A destination on this server is already attached.")
	}
	if r.Str("destination_type") == app.Class("swarm_dockers") {
		return 422, msg("Applications on Docker Swarm cannot use multiple servers.")
	}
	if r.Str("build_pack") == "dockercompose" {
		return 422, msg("Docker Compose applications cannot use multiple servers.")
	}
	if c.DB.Exists("local_persistent_volumes", "resource_type=? AND resource_id=?", app.Class("applications"), r.ID()) {
		return 422, msg("Applications with persistent storage cannot use multiple servers because volumes are not shared between servers.")
	}
	p1, p2 := app.ServerOf(c.DB, r).Map("proxy")["type"], server.Map("proxy")["type"]
	if p1 != p2 && (p1 == "TRAEFIK" || p1 == "CADDY") && (p2 == "TRAEFIK" || p2 == "CADDY") {
		return 422, msg(fmt.Sprintf("The primary server uses %s and %s uses %s. All servers of an application must use the same proxy, because they share the same proxy labels.", p1, server.Str("name"), p2))
	}
	c.DB.Create("additional_destinations", map[string]any{"server_id": server.ID(), "application_id": r.ID(), "standalone_docker_id": dest.ID()})
	c.Audit("api.application.destination_added", audit)
	return 201, map[string]any{"message": "Destination attached.", "uuid": uuid}
}

type appContainer struct{ ID, Names, State, Image, Labels string }

func appContainers(ctx context.Context, a *app.App, server, r *store.Row, pr int64) ([]appContainer, error) {
	q := remote.Quote
	var commands []string
	for _, filter := range []string{q("label=coolify.applicationUuid=" + r.UUID()), "'label=coolify.applicationId' --filter " + q("label=com.docker.compose.project="+r.UUID()), "'label=coolify.applicationId' --filter " + q("name="+r.UUID())} {
		commands = append(commands, "docker ps -a --filter "+filter+" --format '{{json .}}'")
	}
	raw, err := remote.Run(ctx, a.Remote, server, commands...)
	if err != nil {
		return nil, err
	}
	var out []appContainer
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		var x appContainer
		if json.Unmarshal([]byte(line), &x) != nil || x.ID == "" || seen[x.ID] {
			continue
		}
		seen[x.ID] = true
		var pull int64
		for _, label := range strings.Split(x.Labels, ",") {
			if n, ok := strings.CutPrefix(label, "coolify.pullRequestId="); ok && store.ToInt(n) > 0 {
				pull = store.ToInt(n)
			}
		}
		if pr < 0 || pull == pr {
			out = append(out, x)
		}
	}
	return out, nil
}

func stopApplication(a *app.App, j app.Job) error {
	id := j.Int("id")
	if j.Args["application"] != nil {
		id = j.Int("application")
	}
	var target *store.Row
	var pr int64
	if j.Args["preview"] != nil {
		target = a.DB.Find("application_previews", j.Int("preview"))
		if target == nil || target.Int("pull_request_id") < 1 {
			return nil
		}
		pr = target.Int("pull_request_id")
		id = target.Int("application_id")
	} else if j.Bool("preview_deployments") {
		pr = -1
	}
	remove := j.Args["remove_containers"] == nil || j.Bool("remove_containers")
	present := !remove
	r := a.DB.Find("applications", id)
	if r == nil {
		return nil
	}
	ss := a.DB.All("servers", "id IN (SELECT server_id FROM additional_destinations WHERE application_id=?)", r.ID())
	if target != nil {
		ss = nil
	}
	grace := app.StopGracePeriod(a.DB.One("application_settings", "application_id=?", r.ID()))
	if target == nil {
		a.ExpectStop(r, grace)
	}
	var failures []error
	for _, server := range append(ss, app.ServerOf(a.DB, r)) {
		if server == nil || !app.Functional(a.DB, server) {
			failures = append(failures, errors.New("server is not functional"))
			continue
		}
		if target == nil && app.SettingsOf(a.DB, server).Bool("is_swarm_manager") {
			present = false
			if _, err := remote.Run(j.Context, a.Remote, server, "docker stack rm "+remote.Quote(r.UUID())); err != nil {
				failures = append(failures, err)
				continue
			}
			continue
		}
		items, err := appContainers(j.Context, a, server, r, pr)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		for _, x := range items {
			name := remote.Quote(x.Names)
			commands := []string{app.DockerStop(a.DB, server, grace, name)}
			if remove {
				commands = append(commands, "docker rm -f "+name)
			}
			if _, err := remote.Run(j.Context, a.Remote, server, commands...); err != nil {
				failures = append(failures, err)
				continue
			}
		}
		if target == nil && remove && r.Str("build_pack") == "dockercompose" {
			network := remote.Quote(r.UUID())
			remote.Try(j.Context, a.Remote, server, "docker network disconnect "+network+" coolify-proxy")
			remote.Try(j.Context, a.Remote, server, "docker network rm "+network)
		}
		if target == nil && j.Bool("docker_cleanup") {
			a.Jobs.Push("docker_cleanup", map[string]any{"server": server.ID()})
		}
	}
	if len(failures) > 0 {
		return errors.Join(failures...)
	}
	values := map[string]any{"status": "exited"}
	if j.Args["reset_restart_count"] == nil || j.Bool("reset_restart_count") {
		values["restart_count"], values["restart_limit_reached"], values["last_restart_at"], values["last_restart_type"] = 0, false, nil, nil
	}
	if target == nil {
		target = r
		values["container_present"] = present
		a.DB.Exec("UPDATE additional_destinations SET status='exited' WHERE application_id=?", r.ID())
	}
	a.DB.Update(target, values)
	return nil
}

var previewTag = regexp.MustCompile(`^pr-\d+(-|$)`)

func RollbackImages(c *Ctx, r *store.Row) (any, []map[string]any) {
	server := app.ServerOf(c.DB, r)
	ctx := c.R.Context()
	repositories := map[string]bool{}
	name := r.Str("docker_registry_image_name")
	if name == "" {
		name = r.UUID()
	}
	if r.Str("build_pack") == "dockercompose" {
		var doc struct{ Services map[string]any }
		yaml.Unmarshal([]byte(r.Str("docker_compose_raw")), &doc)
		for k := range doc.Services {
			repositories[r.UUID()+"_"+k] = true
		}
	} else {
		repositories[name] = true
	}
	var current any
	images := []map[string]any{}
	seen := map[string]bool{}
	add := func(tag string, date any, source string) {
		if tag != "" && !seen[tag] {
			seen[tag] = true
			images = append(images, map[string]any{"tag": tag, "created_at": date, "is_current": tag == current, "source": source})
		}
	}
	if server != nil && app.Functional(c.DB, server) {
		items, _ := appContainers(ctx, c.App, server, r, 0)
		tags := map[string]bool{}
		for _, x := range items {
			i := strings.LastIndex(x.Image, ":")
			if x.State == "running" && i > strings.LastIndex(x.Image, "/") && !strings.Contains(x.Image, "@") && repositories[x.Image[:i]] {
				tags[x.Image[i+1:]] = true
			}
		}
		if len(tags) == 1 {
			for t := range tags {
				current = t
			}
		}
		raw := remote.Try(ctx, c.Remote, server, "docker images --format '{{.Repository}}#{{.Tag}}#{{.CreatedAt}}'")
		for _, line := range strings.Split(raw, "\n") {
			p := strings.SplitN(line, "#", 3)
			if len(p) >= 2 && repositories[p[0]] && !previewTag.MatchString(p[1]) {
				var date any
				if len(p) == 3 {
					date = p[2]
				}
				add(p[1], date, "local")
			}
		}
	}
	if !r.Blank("docker_registry_image_name") && r.Str("build_pack") != "dockerimage" && r.Str("build_pack") != "dockercompose" && r.Blank("dockerfile") {
		for _, row := range c.DB.Rows(`SELECT "commit",MAX(updated_at) FROM application_deployment_queues WHERE application_id=? AND status='finished' AND pull_request_id=0 AND "commit"!='HEAD' GROUP BY "commit" ORDER BY MAX(updated_at) DESC LIMIT 10`, r.ID()) {
			tag := store.String(row[0])
			add(tag[:min(len(tag), 128)], row[1], "registry")
		}
	}
	return current, images
}

var appANSI = regexp.MustCompile("\x1b\\[[0-9;]*m")

func applicationLogs(c *Ctx) (int, any) {
	r := c.Application(c.Param("uuid"))
	c.Authorize("view", r)
	var pr int64
	if c.Param("pr") != "" {
		pr = findPreview(c, r).Int("pull_request_id")
	}
	server := app.ServerOf(c.DB, r)
	items, err := appContainers(c.R.Context(), c.App, server, r, pr)
	if err != nil {
		panic(err)
	}
	if len(items) == 0 {
		return 400, msg("Application is not running.")
	}
	if c.mcpOrigin {
		if result := composeLogChoices(r, items, c.Str("service_name")); result != nil {
			return 200, result
		}
	}
	container := items[0]
	if svc := c.Str("service_name"); svc != "" {
		i := slices.IndexFunc(items, func(x appContainer) bool {
			return slices.Contains(strings.Split(x.Labels, ","), "com.docker.compose.service="+svc)
		})
		if i < 0 {
			return 404, msg("No container found for service_name '" + svc + "'.")
		}
		container = items[i]
	} else {
		for _, x := range items {
			if x.State == "running" {
				container = x
				break
			}
		}
	}
	cmd := serviceLogCommand(container.ID, c.Str("lines"), c.Str("since"), c.Str("until"), c.Bool("show_timestamps", false), app.SettingsOf(c.DB, server).Bool("is_swarm_manager"))
	logs, err := remote.Run(c.R.Context(), c.Remote, server, cmd)
	if err != nil && !c.mcpOrigin {
		panic(err)
	}
	vars := c.DB.All("environment_variables", "resourceable_type=? AND resourceable_id=? AND (is_preview=0 OR ? > 0)", app.Class("applications"), r.ID(), pr)
	known, locked := env.New(c.DB, r).LogSecrets(vars, true)
	if err != nil {
		return 502, msg(env.RedactText(err.Error(), known, locked))
	}
	return 200, map[string]any{"logs": env.RedactText(appANSI.ReplaceAllString(logs, ""), known, locked)}
}

func destinationAction(c *Ctx) (int, any) {
	r := c.Application(c.Param("uuid"))
	op := c.Param("operation")
	switch op {
	case "remove", "promote":
		c.Authorize("update", r)
	case "redeploy", "stop":
		c.Authorize("deploy", r)
	default:
		c.Fail(404, "Unknown destination action.")
	}
	if r.Str("destination_type") != app.Class("standalone_dockers") {
		c.Fail(422, "Swarm applications cannot use multiple servers.")
	}
	const missing = "Destination not found."
	dest := c.need(c.DB.ByUUID("standalone_dockers", c.Param("destination")), missing)
	server := c.need(c.DB.One("servers", "id=? AND team_id=?", dest.Int("server_id"), c.Team), missing)
	link := c.need(c.DB.One("additional_destinations", "application_id=? AND standalone_docker_id=? AND server_id=?", r.ID(), dest.ID(), server.ID()), missing)
	if remote.Transferred(server) || dest.ID() == r.Int("destination_id") {
		c.Fail(404, missing)
	}
	online := app.Functional(c.DB, server)
	if !online && (op == "promote" || op == "redeploy") {
		c.Fail(422, "The destination server is not available.")
	}
	result := map[string]any{}
	switch op {
	case "promote":
		c.Authorize("placeResource", server)
		c.DB.Tx(func(tx *store.DB) error {
			primary := c.need(tx.Find("standalone_dockers", r.Int("destination_id")), missing)
			c.need(tx.One("servers", "id=? AND team_id=?", primary.Int("server_id"), c.Team), missing)
			if !tx.Exists("applications", "id=? AND destination_id=?", r.ID(), primary.ID()) || !tx.Exists("additional_destinations", "id=? AND standalone_docker_id=? AND server_id=?", link.ID(), dest.ID(), server.ID()) {
				c.Fail(409, "The destinations changed. Reload and try again.")
			}
			tx.Delete(link)
			tx.Create("additional_destinations", map[string]any{"application_id": r.ID(), "standalone_docker_id": primary.ID(), "server_id": primary.Get("server_id"), "status": r.Get("status")})
			tx.Update(r, map[string]any{"destination_id": dest.ID(), "status": link.Get("status")})
			return nil
		})
	case "redeploy":
		if r.Blank("docker_registry_image_name") {
			c.Fail(422, "Set a Docker image before deploying to multiple servers.")
		}
		q := deploy.Queue(c.App, c.DB, r, deploy.Options{Server: server, Destination: dest, OnlyThisServer: true, NoQuestionsAsked: true})
		if q.Status != "queued" {
			c.Fail(409, q.Message)
		}
		result["deployment_uuid"] = q.DeploymentUUID
	case "remove", "stop":
		if op == "remove" {
			c.NeedPassword()
		}
		if op == "stop" || online {
			grace := app.StopGracePeriod(c.DB.One("application_settings", "application_id=?", r.ID()))
			items, err := appContainers(c.R.Context(), c.App, server, r, 0)
			if err != nil {
				c.Fail(502, "Could not list application containers.")
			}
			for _, item := range items {
				labels := strings.Split(item.Labels, ",")
				if !slices.Contains(labels, "coolify.applicationUuid="+r.UUID()) && !slices.Contains(labels, "coolify.applicationId="+r.Str("id")) {
					continue
				}
				name := remote.Quote(item.Names)
				if _, err := remote.Run(c.R.Context(), c.Remote, server, app.DockerStop(c.DB, server, grace, name)+" && docker rm -f "+name); err != nil {
					c.Fail(502, "Could not stop the application on this server.")
				}
			}
		} else {
			result["toast"] = "Server unavailable. Application containers may still be running there."
		}
		if op == "remove" {
			c.DB.Delete(link)
		} else {
			c.DB.Update(link, map[string]any{"status": "exited"})
		}
	}
	c.Audit("ui.application.destination_"+map[string]string{"promote": "promoted", "remove": "removed", "stop": "stopped", "redeploy": "redeployed"}[op], map[string]any{"team_id": c.Team, "application_uuid": r.UUID(), "server_uuid": server.UUID(), "destination_uuid": dest.UUID()})
	return 200, result
}
