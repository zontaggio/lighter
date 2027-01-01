package api

import (
	"bytes"
	"encoding/json"
	"github.com/zontaggio/lighter/internal/store"
	"strings"
)

// MCP places serialized JSON inside a text field. Preserve the order of the
// fields in that text, including the fields of nested objects.
type mcpObject []any

func mcpJSON(value any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
func (m mcpObject) MarshalJSON() ([]byte, error) {
	b := []byte{'{'}
	for i, v := range m {
		if i%2 == 1 {
			b = append(b, ':')
		} else if i > 0 {
			b = append(b, ',')
		}
		raw, err := mcpJSON(v)
		if err != nil {
			return nil, err
		}
		b = append(b, raw...)
	}
	return append(b, '}'), nil
}

type suggestion struct {
	Tool string `json:"tool"`
	Args any    `json:"args"`
	Hint string `json:"hint"`
}

func (c *Ctx) mcpProject(p *store.Row) mcpResponse {
	where, values := c.Actor.Visible("environments", c.Team)
	envs := []mcpObject{}
	for _, e := range c.DB.All("environments", "project_id=? AND "+where+" ORDER BY name", append([]any{p.ID()}, values...)...) {
		envs = append(envs, mcpObject{"uuid", e.UUID(), "name", e.Str("name")})
	}
	args := card{"project_uuid": p.UUID()}
	totals := map[string]int{}
	for _, r := range c.mcpRows(args) {
		totals[store.String(r["type"])]++
	}
	counts := mcpObject{"applications", totals["application"], "services", totals["service"], "databases", totals["database"]}
	return mcpResponse{Data: mcpObject{"uuid", p.UUID(), "name", p.Str("name"), "description", p.Get("description"), "environments", envs, "counts", counts}, Actions: []suggestion{
		{"get_project", card{"uuid": p.UUID()}, "Project details"}, {"list_applications", args, "Applications in project"}, {"list_services", args, "Services in project"}, {"list_databases", args, "Databases in project"},
	}}
}
func (c *Ctx) mcpEnvironment(p, e *store.Row, args card) mcpObject {
	limit := 50
	if args["sample_per_type"] != nil {
		limit = int(min(100, max(1, store.ToInt(args["sample_per_type"]))))
	}
	filter := card{"environment_uuid": e.UUID()}
	groups := map[string][]mcpObject{"application": {}, "service": {}, "database": {}}
	for _, r := range c.mcpRows(filter) {
		kind := store.String(r["type"])
		item := mcpObject{"uuid", r["uuid"], "name", r["name"], "status", r["status"]}
		switch kind {
		case "application":
			item = append(item, "fqdn", r["fqdn"])
		case "database":
			item = append(item, "type", r["type"])
		}
		groups[kind] = append(groups[kind], item)
	}
	counts, truncated := mcpObject{}, mcpObject{}
	next := []suggestion{}
	for _, kind := range []string{"application", "service", "database"} {
		size := len(groups[kind])
		counts = append(counts, kind+"s", size)
		truncated = append(truncated, kind+"s", size > limit)
		if size > limit {
			groups[kind] = groups[kind][:limit]
			next = append(next, suggestion{"list_" + kind + "s", filter, "Full " + kind + " list for this environment"})
		}
	}
	return mcpObject{"uuid", e.UUID(), "name", e.Str("name"), "project", mcpObject{"uuid", p.UUID(), "name", p.Str("name")}, "sample_per_type", limit, "counts", counts, "truncated", truncated, "applications", groups["application"], "services", groups["service"], "databases", groups["database"], "next_tools", next}
}

func ordered(row card, keys string) mcpObject {
	out := mcpObject{}
	for _, k := range strings.Fields(keys) {
		if v, ok := row[k]; ok {
			out = append(out, k, v)
		}
	}
	return out
}

func orderedRows(rows []card, keys string) []mcpObject {
	out := make([]mcpObject, 0, len(rows))
	for _, r := range rows {
		out = append(out, ordered(r, keys))
	}
	return out
}

func applicationActions(uuid, status string) []suggestion {
	id := card{"uuid": uuid}
	ref := card{"resource": "application", "uuid": uuid}
	actions := []suggestion{
		{"get_application", id, "Full details"},
		{"list_env_keys", ref, "Env key names (no values)"},
		{"list_deployments", card{"application_uuid": uuid}, "Deployment history"},
		{"list_application_previews", id, "PR preview deployments"},
		{"list_storages", ref, "Volumes / file mounts"},
		{"list_scheduled_tasks", ref, "Scheduled tasks"},
	}
	if strings.HasPrefix(strings.ToLower(status), "running") {
		return append(actions, suggestion{"get_logs", ref, "Live container logs (requires running)"}, suggestion{"control", mcpObject{"resource", "application", "action", "restart", "uuid", uuid}, "Restart (needs deploy ability)"}, suggestion{"control", mcpObject{"resource", "application", "action", "stop", "uuid", uuid, "confirm", true}, "Stop (needs deploy + confirm)"})
	}
	return append(actions, suggestion{"deploy", id, "Deploy/start (needs deploy ability)"}, suggestion{"control", mcpObject{"resource", "application", "action", "start", "uuid", uuid}, "Start (needs deploy ability)"})
}

// Explicitly omit loaded relations and credentials from application details.
const applicationDetails = `uuid name fqdn config_hash git_repository git_branch git_commit_sha docker_registry_image_name
docker_registry_image_tag build_pack static_image install_command build_command start_command ports_exposes
ports_mappings base_directory publish_directory health_check_path health_check_port health_check_host
health_check_method health_check_return_code health_check_scheme health_check_response_text
health_check_interval health_check_timeout health_check_retries health_check_start_period limits_memory
limits_memory_swap limits_memory_swappiness limits_memory_reservation limits_cpus limits_cpuset
limits_cpu_shares status preview_url_template created_at updated_at description health_check_enabled
dockerfile_location dockerfile_target_build docker_compose_location docker_compose_domains deleted_at
docker_compose_custom_start_command docker_compose_custom_build_command swarm_replicas
swarm_placement_constraints custom_docker_run_options post_deployment_command
post_deployment_command_container pre_deployment_command pre_deployment_command_container watch_paths
custom_healthcheck_found redirect compose_parsing_version last_online_at custom_nginx_configuration
custom_network_aliases is_http_basic_auth_enabled http_basic_auth_username restart_count last_restart_at
last_restart_type health_check_type health_check_command max_restart_count noindex_domains container_present
restart_limit_reached is_maintenance_enabled maintenance_page http_basic_auth_hash_algorithm
http_basic_auth_bcrypt_cost http_basic_auth_argon2id_memory_cost http_basic_auth_argon2id_time_cost
git_https_username docker_compose_image_overrides git_ssh_known_hosts additional_servers_count
additional_networks_count server_status`

const serverDetails = `uuid name description ip port user proxy created_at updated_at unreachable_count
high_disk_usage_notification_sent log_drain_notification_sent swarm_cluster sentinel_updated_at deleted_at
ip_previous hetzner_server_status is_validating detected_traefik_version traefik_outdated_info
vultr_instance_id vultr_instance_status digitalocean_droplet_status hostinger_virtual_machine_status
sentinel_waiting_since canvas_position is_coolify_host settings is_reachable is_usable connection_timeout`

const serverSettingsDetails = `is_swarm_manager is_jump_server is_reachable is_usable created_at updated_at wildcard_domain
is_cloudflare_tunnel is_logdrain_newrelic_enabled logdrain_newrelic_base_uri is_logdrain_axiom_enabled
logdrain_axiom_dataset_name is_swarm_worker is_logdrain_custom_enabled concurrent_builds dynamic_timeout
force_disabled is_metrics_enabled generate_exact_labels force_docker_cleanup docker_cleanup_frequency
docker_cleanup_threshold server_timezone delete_unused_volumes delete_unused_networks is_sentinel_enabled
sentinel_metrics_refresh_rate_seconds sentinel_metrics_history_days sentinel_push_interval_seconds
server_disk_usage_notification_threshold is_sentinel_debug_enabled server_disk_usage_check_frequency
is_terminal_enabled deployment_queue_limit disable_application_image_retention connection_timeout
is_traffic_analytics_enabled traffic_topn traffic_sample_threshold traffic_retention_1h_days
traffic_retention_1d_days is_geoip_enabled geoip_refresh_days docker_version docker_version_checked_at
compose_version compose_version_checked_at backup_compression_cpu_percentage server_role
is_logdrain_cloudwatch_enabled logdrain_cloudwatch_region logdrain_cloudwatch_group
logdrain_cloudwatch_stream_prefix server_disk_usage_notification_interval_hours traffic_ip_mode
cloudflare_tunnel_id cloudflare_tunnel_account_id cloudflare_tunnel_integration_token_id
traefik_certificate_resolver patch_check_frequency patch_checked_at is_auto_security_updates_enabled
auto_security_updates_time logdrain_axiom_domain is_image_scan_enabled image_candidate_scans_today
image_candidate_scans_date ssh_host_key ssh_host_key_source ssh_host_key_trusted_at ssh_host_key_pending
is_ssh_host_key_check_disabled is_ssh_host_key_check_enforced image_scan_memory_mb image_scan_syft_timeout
image_scan_grype_timeout image_scan_cpus public_ipv4 public_ipv6`

// Tool projections preserve explicit nulls for optional attributes.
func projectFields(r card, fields string) mcpObject {
	out := mcpObject{}
	for _, k := range strings.Fields(fields) {
		out = append(out, k, r[k])
	}
	return out
}

func projectRows(rows []any, fields string) []mcpObject {
	out := make([]mcpObject, 0, len(rows))
	for _, row := range rows {
		out = append(out, projectFields(object(row), fields))
	}
	return out
}

func resourceActions(kind, uuid, status string) []suggestion {
	id := mcpObject{"uuid", uuid}
	ref := mcpObject{"resource", kind, "uuid", uuid}
	actions := []suggestion{{"get_" + kind, id, "Full details"}}
	if kind == "service" {
		actions = append(actions, suggestion{"list_service_applications", id, "Service applications"}, suggestion{"list_service_databases", id, "Service databases"})
	}
	actions = append(actions, suggestion{"list_env_keys", ref, "Env key names (no values)"})
	if kind == "database" {
		actions = append(actions, suggestion{"list_database_backups", id, "Backup schedules"})
	}
	actions = append(actions, suggestion{"list_storages", ref, "Volumes / file mounts"})
	if kind == "service" {
		actions = append(actions, suggestion{"list_scheduled_tasks", ref, "Scheduled tasks"})
	}
	if strings.Contains(strings.ToLower(status), "running") {
		return append(actions, suggestion{"get_logs", ref, "Live logs if running"}, suggestion{"control", mcpObject{"resource", kind, "action", "restart", "uuid", uuid}, "Restart (needs deploy ability)"})
	}
	return append(actions, suggestion{"control", mcpObject{"resource", kind, "action", "start", "uuid", uuid}, "Start (needs deploy ability)"})
}
