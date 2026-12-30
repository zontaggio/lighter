package web

import (
	"encoding/base64"
	"slices"
	"strconv"
	"strings"

	"github.com/zontaggio/jangada/internal/api"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/compose"
	"github.com/zontaggio/jangada/internal/deploy"
	"github.com/zontaggio/jangada/internal/doc"
	"github.com/zontaggio/jangada/internal/env"
	"github.com/zontaggio/jangada/internal/git"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

func swarmApp(x *place) bool { return x.Row.Str("destination_type") == app.Class("swarm_dockers") }
func gitApp(x *place) bool {
	return x.Row.Str("build_pack") != "dockerimage" && x.Row.Blank("dockerfile")
}

func (s *Server) applicationPages() {
	s.api.UI("GET /applications/{uuid}/restart-plan", api.Ready, restartPlan)
	const a = "application"
	s.tab(a, "", "Deployments", "deployment", nil, deploymentList)
	s.tab(a, "", "", "deployment/{deployment}", nil, deploymentDetail)
	s.page("/deployment-log/{uuid}/{deployment}", deploymentLog)
	s.api.UI("POST /applications/{uuid}/deployment/{deployment}/retry", api.Ready, retryBlocked)
	s.api.UI("POST /applications/{uuid}/deployment/{deployment}/start", api.Ready, forceDeployment)
	s.api.UI("POST /applications/{uuid}/deployment/{deployment}/debug", api.Ready, toggleDeploymentDebug)
	s.tab(a, config, "General", "", nil, generalApp)
	s.tab(a, config, "Domains", "domains", nil, appDomains)
	s.tab(a, config, "Maintenance", "maintenance", nil, maintenanceApp)
	s.tab(a, config, "Swarm", "swarm", swarmApp, swarmSettings)
	s.tab(a, config, "Advanced", "advanced", nil, advancedApp)
	s.tab(a, config, "Git Source", "source", gitApp, sourceApp)
	s.tab(a, config, "Servers", "servers", nil, serversApp)
	s.tab(a, config, "Healthcheck", "healthcheck", func(x *place) bool { return x.Row.Str("build_pack") != "dockercompose" }, healthApp)
	s.tab(a, config, "Rollback", "rollback", nil, rollbackApp)
	s.tab(a, config, "Preview Deployments", "preview-deployments", gitApp, previewApp)
	s.api.UI("PATCH /applications/{uuid}/swarm", api.Ready, saveSwarm)
	s.api.UI("PATCH /applications/{uuid}/maintenance", api.Ready, saveMaintenance)
	s.api.UI("POST /applications/{uuid}/compose", api.Ready, saveCompose)
	s.api.UI("PATCH /applications/{uuid}/compose", api.Ready, saveCompose)
	s.api.UI("POST /applications/{uuid}/dns", api.Ready, checkAppDNS)
}

func appSelect(name, label, value, options string) Field {
	f := Field{Name: name, Label: label, Type: "select", Value: value}
	for _, v := range strings.Fields(options) {
		f.Options = append(f.Options, Option{Value: v, Label: v})
	}
	return f
}

func appForm(x *place, title, names string) Form {
	f := Form{Title: title, Action: "PATCH " + x.API, Done: title + " updated.", Locked: !x.can("update")}
	secret := x.can("viewSensitive")
	settings := x.DB.One("application_settings", "application_id=?", x.Row.ID())
	for _, key := range strings.Fields(names) {
		row := x.Row
		if !row.Has(key) {
			row = settings
		}
		for _, col := range row.T.Cols {
			if col.Name != key {
				continue
			}
			if !secret && (col.Hidden || key == "git_repository" || key == "maintenance_page" || key == "git_https_username" || key == "http_basic_auth_username") {
				break
			}
			field := Field{Name: key, Value: row.Get(key)}
			switch col.Kind {
			case store.Bool:
				field.Type = "check"
			case store.Int:
				field.Type = "number"
			case store.Encrypted:
				field.Type = "password"
				field.Value = nil
			}
			switch key {
			case "is_static":
				field = Field{Name: key, Label: "Site type", Type: "select", Value: strconv.FormatBool(row.Bool(key)), Options: []Option{{Value: "false", Label: "Dynamic"}, {Value: "true", Label: "Static"}, {Value: "spa", Label: "Single-page application (SPA)"}}}
				if row.Bool(key) && row.Bool("is_spa") {
					field.Value = "spa"
				}
			case "dockerfile_location":
				if row.Blank(key) {
					field.Value = "/Dockerfile"
				}
			case "build_pack":
				field.Type = "select"
				field.Options = buildPacks
			case "is_build_server_enabled":
				field.Name = "use_build_server"
				field.Disabled = x.Actor.DenyCreate("build_servers", x.Team, x.Row) != ""
			case "http_basic_auth_bcrypt_cost":
				field.Label = "Cost factor"
				field.When = "http_basic_auth_hash_algorithm=bcrypt"
			case "http_basic_auth_argon2id_memory_cost", "http_basic_auth_argon2id_time_cost":
				field.When = "http_basic_auth_hash_algorithm=argon2id"
				field.Label = "Iterations"
				if key == "http_basic_auth_argon2id_memory_cost" {
					field.Label = "Memory (KiB)"
					field.Help = "Default: 65536 KiB (64 MiB)."
				}
			case "custom_network_aliases":
				field.Value = strings.Join(app.NetworkAliases(row), ",")
			case "dockerfile", "custom_labels", "custom_nginx_configuration":
				if key == "custom_labels" {
					if raw, err := base64.StdEncoding.DecodeString(row.Str(key)); err == nil {
						field.Value = string(raw)
					}
				}
				field.Type = "code"
				field.Base64 = true
			case "docker_compose_raw", "maintenance_page":
				field.Type = "code"
			case "swarm_placement_constraints":
				v, _ := base64.StdEncoding.DecodeString(row.Str(key))
				field.Value = string(v)
				field.Type = "area"
			case "http_basic_auth_hash_algorithm":
				field.Type = "select"
				field.Label = "Hash algorithm"
				field.Options = []Option{{Value: "bcrypt", Label: "bcrypt"}, {Value: "argon2id", Label: "Argon2id"}}
			case "health_check_type", "health_check_method", "health_check_scheme", "redirect":
				opts := map[string]string{"health_check_type": "http cmd", "health_check_method": "GET HEAD POST OPTIONS", "health_check_scheme": "http https", "redirect": "both www non-www"}
				field.Options = appSelect(key, "", "", opts[key]).Options
				field.Type = "select"
			}
			if x.Row.Str("build_pack") != "static" && (key == "custom_nginx_configuration" || key == "is_spa" || key == "static_image") {
				field.When = "is_static=true|spa"
			}
			f.Fields = append(f.Fields, field)
			break
		}
	}
	return f
}

func environmentPort(db *store.DB, r *store.Row, preview bool) int {
	v := db.One("environment_variables", "resourceable_type=? AND resourceable_id=? AND is_preview=? AND key='PORT'", app.Class("applications"), r.ID(), preview)
	if v == nil || v.Bool("is_shown_once") {
		return 0
	}
	value, ok := env.New(db, r).Local(v)
	if !ok {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(value))
	return n
}

func generalApp(x *place) []any {
	r := x.Row
	names := "name description"
	if gitApp(x) {
		names += " build_pack base_directory"
		if src := app.Morph(x.DB, r, "source"); src == nil || !src.Bool("is_public") {
			names += " watch_paths"
		}
	}
	switch r.Str("build_pack") {
	case "nixpacks", "railpack":
		names += " install_command build_command start_command is_static publish_directory static_image custom_nginx_configuration"
	case "static":
		names += " is_spa publish_directory static_image custom_nginx_configuration"
	case "dockerfile":
		if gitApp(x) {
			names += " dockerfile_location"
		} else {
			names += " dockerfile"
		}
		names += " dockerfile_target_build"
	case "dockercompose":
		names += " docker_compose_custom_build_command docker_compose_custom_start_command connect_to_docker_network is_raw_compose_deployment_enabled"
	}
	if r.Str("build_pack") != "dockercompose" {
		names += " docker_registry_image_name docker_registry_image_tag ports_exposes ports_mappings custom_network_aliases custom_docker_run_options custom_labels is_container_label_escape_enabled"
	}
	if r.Str("build_pack") != "dockerimage" {
		names += " is_build_server_enabled"
	}
	names += " pre_deployment_command pre_deployment_command_container post_deployment_command post_deployment_command_container"
	out := []any{appForm(x, "General", names)}
	if r.Str("build_pack") != "dockercompose" && x.can("viewSensitive") && x.DB.One("application_settings", "application_id=?", r.ID()).Bool("is_container_label_readonly_enabled") {
		if port := environmentPort(x.DB, r, false); port > 0 && !slices.Contains(strings.Split(r.Str("ports_exposes"), ","), strconv.Itoa(port)) {
			out = append(out, Alert{Kind: "warn", Text: "PORT mismatch detected. The PORT environment variable does not match any exposed port."})
		}
	}
	if r.Str("build_pack") == "dockercompose" && x.can("viewSensitive") {
		if cmd := deploy.ComposePreview(x.DB, r, true); cmd != "" {
			out = append(out, Facts{{"Build command preview", cmd}})
		}
		if cmd := deploy.ComposePreview(x.DB, r, false); cmd != "" {
			out = append(out, Facts{{"Start command preview", cmd}})
		}
		f := appForm(x, "Docker Compose", "docker_compose_raw")
		f.Action = "PATCH /ui" + x.API + "/compose"
		f.Note = "A deployment checks out the Compose file from Git again."
		out = append(out, f)
		if x.can("update") {
			location := appForm(x, "Compose file location", "docker_compose_location")
			location.Action = "POST /ui" + x.API + "/compose"
			location.Submit = "Load compose"
			location.All = true
			location.Done = "Compose file loaded."
			location.OnOpen = r.Blank("docker_compose_raw")
			out = append(out, location)
		}
	}
	return out
}

func loadCompose(x *place) Button {
	return Button{Label: "Load compose", Action: "POST /ui" + x.API + "/compose", Done: "Compose file loaded."}
}

func saveCompose(c *api.Ctx) (int, any) {
	r := c.Application(c.Param("uuid"))
	c.Authorize("update", r)
	c.Authorize("viewSensitive", r)
	if r.Str("build_pack") != "dockercompose" {
		c.Fail(422, "Select Docker Compose first.")
	}
	raw := c.Str("docker_compose_raw")
	if c.R.Method == "POST" {
		if c.Filled("docker_compose_location") {
			location := "/" + strings.TrimLeft(c.Str("docker_compose_location"), "/")
			if !valid.FilePathPattern.MatchString(location) || len(location) > 255 || slices.Contains(strings.Split(location, "/"), "..") {
				c.Fail(422, "Invalid Compose location.")
			}
			r.Set("docker_compose_location", location)
		}
		if c.Bool("automatic", false) && !r.Blank("docker_compose_raw") && !r.Dirty("docker_compose_location") {
			return 200, body{}
		}
		var err error
		raw, err = deploy.LoadCompose(c.R.Context(), c.App, r)
		if err != nil {
			if reason, ok := err.(deploy.ComposeReadError); ok {
				c.Fail(422, reason.Error())
			}
			c.Fail(422, "Could not load Compose from Git. Check the branch and file location.")
		}
	}
	m, err := doc.ParseMap(raw)
	if len(raw) > 5<<20 || err != nil || m.Map("services").Len() == 0 {
		c.Fail(422, "Invalid Docker Compose file.")
	}
	if err := compose.Validate(m); err != nil {
		c.Fail(422, err.Error())
	}
	err = c.DB.Tx(func(d *store.DB) error {
		if c.R.Method == "POST" && c.Bool("automatic", false) {
			current := d.Find("applications", r.ID())
			if current == nil || current.Str("docker_compose_raw") != r.Str("docker_compose_raw") {
				return nil
			}
		}
		if err := env.CheckCompose(d, r, r.Str("docker_compose_raw"), raw, c.Bool("automatic", false)); err != nil {
			return err
		}
		d.Update(r, body{"docker_compose_raw": raw})
		_, err := compose.Parse(d, r, 0)
		return err
	})
	if err != nil {
		c.Fail(422, err.Error())
	}
	return 200, body{}
}

func advancedApp(x *place) []any {
	names := "is_auto_deploy_enabled is_auto_cancel_queued_deployments_enabled is_auto_cancel_building_deployments_enabled is_log_drain_enabled is_consistent_container_name_enabled custom_internal_name custom_container_name_prefix is_container_label_readonly_enabled is_preserve_repository_enabled is_env_sorting_enabled max_restart_count stop_grace_period rolling_update_drain_seconds docker_images_to_keep is_gpu_enabled gpu_driver gpu_count gpu_device_ids gpu_options is_image_scan_enabled"
	if x.Row.Str("build_pack") != "dockerimage" {
		names += " disable_build_cache inject_build_args_to_dockerfile use_build_secrets include_source_commit_in_build include_network_hosts_in_build"
	}
	if x.can("manageEnvironment") {
		names += " redact_all_env_values_in_logs include_coolify_default_variables"
	}
	out := []any{appForm(x, "Advanced", names)}
	for _, h := range x.DB.All("servers", "id=? OR id IN (SELECT server_id FROM additional_destinations WHERE application_id=?)", app.ServerOf(x.DB, x.Row).ID(), x.Row.ID()) {
		gpus := Section{Title: "Detected GPUs on " + h.Str("name"), Body: gpuList(h)}
		if app.Functional(x.DB, h) && x.Actor.Allow("update", h) {
			gpus.Body = append(gpus.Body, Button{Label: "Refresh GPUs", Action: "POST /ui/server/" + h.UUID() + "/jobs/server_connection_check"})
		}
		out = append(out, gpus)
	}
	return out
}

func healthApp(x *place) []any {
	var out []any
	if x.Row.Bool("custom_healthcheck_found") {
		message := "Docker uses the HEALTHCHECK from your Dockerfile."
		if x.Row.Bool("health_check_enabled") {
			message = "Jangada replaces the HEALTHCHECK from your Dockerfile with the check below."
		}
		out = append(out, Text(message))
	}
	return append(out, appForm(x, "Healthcheck", "health_check_enabled health_check_type health_check_command health_check_method health_check_scheme health_check_host health_check_port health_check_path health_check_return_code health_check_response_text health_check_interval health_check_timeout health_check_retries health_check_start_period"))
}

func sourceApp(x *place) []any {
	names := "git_repository git_branch git_commit_sha is_git_submodules_enabled is_git_lfs_enabled is_git_shallow_clone_enabled"
	if x.Row.Null("source_id") && x.Row.Null("private_key_id") {
		names += " git_https_username git_https_password"
	}
	f := appForm(x, "Git Source", names)
	src := app.Morph(x.DB, x.Row, "source")
	if src != nil {
		f.Note = src.Str("name")
	}
	if x.can("viewSensitive") {
		links := git.RepositoryLinks(x.Row, src, "")
		if links.Branch != "" {
			f.Fields = append(f.Fields, Link{Label: "Branch", URL: links.Branch}, Link{Label: "Commits", URL: links.Commits}, Link{Label: "Webhooks", URL: links.Hooks})
		}
	}
	if x.can("update") && x.Row.Null("private_key_id") && x.Actor.DenyCreate("credentials", x.Team, x.Row) == "" {
		for _, provider := range []string{"github_app", "gitea_app", "gitlab_app"} {
			keys := sourceOptions(x.Ctx, provider)
			if src != nil && src.T.Name == provider+"s" {
				keys = slices.DeleteFunc(keys, func(o Option) bool { return o.Value == src.UUID() })
			}
			if len(keys) > 0 {
				f.Fields = append(f.Fields, Field{Name: provider + "_uuid", Label: headline(provider), Type: "select", Options: keys})
			}
		}
	}
	if !x.Row.Null("private_key_id") && x.can("viewSensitive") {
		if key := x.DB.One("private_keys", "id=? AND team_id=?", x.Row.Get("private_key_id"), x.Team); key != nil && x.Actor.Allow("view", key) {
			return []any{Facts{{"Deploy key", key.Str("name")}}, f}
		}
	}
	return []any{f}
}

func swarmSettings(x *place) []any {
	f := appForm(x, "Swarm", "swarm_replicas swarm_placement_constraints is_swarm_only_worker_nodes")
	f.Action = "PATCH /ui" + x.API + "/swarm"
	return []any{f}
}
func saveSwarm(c *api.Ctx) (int, any) {
	r := c.Application(c.Param("uuid"))
	c.Authorize("update", r)
	if r.Str("destination_type") != app.Class("swarm_dockers") {
		c.Fail(422, "Not a Swarm application.")
	}
	c.Check([]string{"swarm_replicas", "swarm_placement_constraints", "is_swarm_only_worker_nodes"}, valid.Rules{"swarm_replicas": {"integer|min:0"}, "swarm_placement_constraints": {"nullable|string"}, "is_swarm_only_worker_nodes": {"boolean"}})
	v := c.Only("swarm_replicas", "swarm_placement_constraints")
	if c.Filled("swarm_placement_constraints") {
		v["swarm_placement_constraints"] = base64.StdEncoding.EncodeToString([]byte(c.Str("swarm_placement_constraints")))
	}
	c.DB.Tx(func(d *store.DB) error {
		d.Update(r, v)
		if c.Has("is_swarm_only_worker_nodes") {
			d.Update(d.One("application_settings", "application_id=?", r.ID()), c.Only("is_swarm_only_worker_nodes"))
		}
		return nil
	})
	return 200, body{}
}

func maintenanceApp(x *place) []any {
	f := appForm(x, "Maintenance", "is_maintenance_enabled maintenance_page")
	f.Action = "PATCH /ui" + x.API + "/maintenance"
	out := []any{f}
	if x.can("update") {
		out = append(out, Button{Label: "Reset to default", Action: f.Action, Body: body{"maintenance_page": nil}})
	}
	return out
}
func saveMaintenance(c *api.Ctx) (int, any) {
	r := c.Application(c.Param("uuid"))
	c.Authorize("update", r)
	fields := []string{"maintenance_page", "is_maintenance_enabled"}
	c.Check(fields, valid.Rules{"maintenance_page": {"nullable|string"}, "is_maintenance_enabled": {"boolean"}})
	if len(c.Str("maintenance_page")) > 1<<20 {
		c.Fail(422, "The maintenance page must not be larger than 1024 KB.")
	}
	enabled, page := c.Bool("is_maintenance_enabled", r.Bool("is_maintenance_enabled")), (*string)(nil)
	if c.Has("maintenance_page") {
		text := c.Str("maintenance_page")
		page = &text
	}
	if err := deploy.SetMaintenance(c.R.Context(), c.App, r, enabled, page); err != nil {
		c.Fail(502, "The maintenance settings are saved, but the proxy did not take them: "+err.Error())
	}
	return 200, body{}
}

func serversApp(x *place) []any {
	t := Table{Head: []string{"Server", "Network", "Status", ""}}
	attached := map[int64]bool{}
	primary := app.Morph(x.DB, x.Row, "destination")
	dests := x.DB.All("standalone_dockers", "id IN (SELECT standalone_docker_id FROM additional_destinations WHERE application_id=? AND server_id=standalone_dockers.server_id)", x.Row.ID())
	for _, d := range append([]*store.Row{primary}, dests...) {
		if d == nil {
			continue
		}
		server := x.DB.Find("servers", d.Int("server_id"))
		if server == nil || server.Int("team_id") != x.Team {
			continue
		}
		attached[server.ID()] = true
		var action any = "Primary"
		if d != primary {
			base := "POST /ui" + x.API + "/destinations/" + d.UUID() + "/"
			var buttons []any
			if x.can("deploy") {
				buttons = append(buttons, Button{Label: "Redeploy", Action: base + "redeploy", Then: x.URL + "/deployment/{deployment_uuid}"}, Button{Label: "Stop", Action: base + "stop", Confirm: &Confirm{Title: "Stop on this server?"}})
			}
			if x.can("update") {
				buttons = append(buttons, Button{Label: "Make primary", Action: base + "promote", Confirm: &Confirm{Title: "Make this the primary server?"}}, Button{Label: "Remove", Action: base + "remove", Confirm: &Confirm{Title: "Stop and remove this destination?", Password: true}})
			}
			action = buttons
		}
		t.Rows = append(t.Rows, Row{Cells: []any{server.Str("name"), d.Str("network"), serverBadge(x.DB, server), action}})
	}
	out := []any{t}
	if x.can("update") && !swarmApp(x) && x.Row.Str("build_pack") != "dockercompose" {
		for _, server := range targets(x.Ctx) {
			if attached[server.ID()] {
				continue
			}
			for _, d := range x.DB.All("standalone_dockers", "server_id=?", server.ID()) {
				out = append(out, Button{Label: "Add " + server.Str("name") + " / " + d.Str("network"), Action: "POST " + x.API + "/destinations", Body: body{"destination_uuid": d.UUID()}})
			}
		}
	}
	return out
}

func rollbackApp(x *place) []any {
	_, images := api.RollbackImages(x.Ctx, x.Row)
	t := Table{Head: []string{"Image", "Created", "Source", ""}, Empty: "No rollback images available."}
	for _, img := range images {
		var action any
		if img["is_current"] == true {
			action = Badge{"Current", "ok"}
		} else if x.can("deploy") {
			action = Button{Label: "Rollback", Action: "POST " + x.API + "/rollback", Body: body{"commit": img["tag"]}, Then: x.URL + "/deployment/{deployment_uuid}", Confirm: &Confirm{Title: "Rollback to " + text(img["tag"]) + "?"}}
		}
		t.Rows = append(t.Rows, Row{Cells: []any{img["tag"], img["created_at"], img["source"], action}})
	}
	return []any{t}
}
