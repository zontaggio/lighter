package deploy

import (
	"slices"
	"strings"

	"jangada/internal/app"
	"jangada/internal/doc"
	"jangada/internal/store"
)

// GenerateConfig returns a full application export. It contains webhook and
// environment secrets, so callers must authorize sensitive reads first.
func GenerateConfig(db *store.DB, r *store.Row) *doc.Map {
	copyFields := func(m *doc.Map, row *store.Row, names string) *doc.Map {
		for _, key := range strings.Fields(names) {
			m.Set(key, row.Get(key))
		}
		return m
	}
	section := func(names string) *doc.Map { return copyFields(doc.New(), r, names) }
	e := db.Find("environments", r.Get("environment_id"))
	project := db.Find("projects", e.Get("project_id"))
	out := section("id name uuid description")
	details := doc.New("project_uuid", project.UUID(), "environment_uuid", e.UUID())
	out.Set("coolify_details", copyFields(details, r, "destination_type destination_id source_type source_id private_key_id"))
	copyFields(out, r, "post_deployment_command post_deployment_command_container pre_deployment_command pre_deployment_command_container")
	build := doc.New("type", r.Str("build_pack"))
	copyFields(build, r, "static_image base_directory publish_directory dockerfile dockerfile_location dockerfile_target_build custom_docker_run_options compose_parsing_version docker_compose docker_compose_location docker_compose_raw docker_compose_domains docker_compose_custom_start_command docker_compose_custom_build_command install_command build_command start_command watch_paths")
	out.Set("build", build)
	out.Set("source", section("git_repository git_branch git_commit_sha repository_project_id"))
	out.Set("docker_registry_image", doc.New("image", r.Get("docker_registry_image_name"), "tag", r.Get("docker_registry_image_tag")))
	out.Set("domains", section("fqdn ports_exposes ports_mappings redirect custom_nginx_configuration"))
	vars := doc.New()
	for _, scope := range []string{"production", "preview"} {
		values := []any{}
		for _, v := range db.All("environment_variables", "resourceable_type=? AND resourceable_id=? AND is_preview=? ORDER BY id", app.Class("applications"), r.ID(), scope == "preview") {
			values = append(values, copyFields(doc.New(), v, "key value is_preview is_multiline"))
		}
		vars.Set(scope, values)
	}
	out.Set("environment_variables", vars)
	settings := db.One("application_settings", "application_id=?", r.ID())
	var keys []string
	for _, col := range settings.T.Cols {
		switch col.Name {
		case "id", "application_id", "created_at", "updated_at":
			continue
		}
		keys = append(keys, col.Name)
	}
	slices.Sort(keys)
	out.Set("settings", copyFields(doc.New(), settings, strings.Join(keys, " ")))
	out.Set("preview", section("preview_url_template"))
	out.Set("limits", section("limits_memory limits_memory_swap limits_memory_swappiness limits_memory_reservation limits_cpus limits_cpuset limits_cpu_shares"))
	out.Set("health_check", section("health_check_path health_check_port health_check_host health_check_method health_check_return_code health_check_scheme health_check_response_text health_check_interval health_check_timeout health_check_retries health_check_start_period health_check_enabled"))
	out.Set("webhooks_secrets", section("manual_webhook_secret_github manual_webhook_secret_gitlab manual_webhook_secret_bitbucket manual_webhook_secret_gitea"))
	out.Set("swarm", section("swarm_replicas swarm_placement_constraints"))
	return out
}
