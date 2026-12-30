package api

import (
	"go.yaml.in/yaml/v3"
	"jangada/internal/app"
	"jangada/internal/store"
	"jangada/internal/valid"
	"net/url"
	"regexp"
	"strings"
)

var applicationFields = strings.Fields(`name description is_static is_spa is_auto_deploy_enabled is_force_https_enabled is_preview_deployments_enabled
domains noindex_domains git_repository git_branch git_commit_sha git_https_username git_https_password
docker_registry_image_name docker_registry_image_tag build_pack install_command build_command start_command
ports_exposes ports_mappings custom_network_aliases base_directory publish_directory health_check_enabled
health_check_type health_check_command health_check_path health_check_port health_check_host
health_check_method health_check_return_code health_check_scheme health_check_response_text
health_check_interval health_check_timeout health_check_retries health_check_start_period limits_memory
limits_memory_swap limits_memory_swappiness limits_memory_reservation limits_cpus limits_cpuset
limits_cpu_shares custom_labels custom_docker_run_options post_deployment_command
post_deployment_command_container pre_deployment_command pre_deployment_command_container
manual_webhook_secret_github manual_webhook_secret_gitlab manual_webhook_secret_bitbucket
manual_webhook_secret_gitea redirect github_app_uuid gitea_app_uuid instant_deploy dockerfile
dockerfile_location dockerfile_target_build docker_compose_location docker_compose_custom_start_command
docker_compose_custom_build_command docker_compose_domains watch_paths use_build_server use_build_secrets
static_image custom_nginx_configuration is_http_basic_auth_enabled http_basic_auth_username
http_basic_auth_password http_basic_auth_hash_algorithm http_basic_auth_bcrypt_cost
http_basic_auth_argon2id_memory_cost http_basic_auth_argon2id_time_cost connect_to_docker_network
force_domain_override is_container_label_escape_enabled is_preserve_repository_enabled preview_url_template
max_restart_count is_git_submodules_enabled is_git_lfs_enabled is_git_shallow_clone_enabled
is_auto_cancel_queued_deployments_enabled is_auto_cancel_building_deployments_enabled disable_build_cache
inject_build_args_to_dockerfile include_source_commit_in_build include_network_hosts_in_build
is_env_sorting_enabled redact_all_env_values_in_logs include_coolify_default_variables
is_pr_deployments_public_enabled stop_grace_period rolling_update_drain_seconds docker_images_to_keep
is_gzip_enabled is_stripprefix_enabled is_permanent_redirect_enabled traefik_certificate_resolver
is_container_label_readonly_enabled is_raw_compose_deployment_enabled is_log_drain_enabled is_gpu_enabled
gpu_driver gpu_count gpu_device_ids gpu_options is_consistent_container_name_enabled custom_internal_name
custom_container_name_prefix is_image_scan_enabled`)
var applicationCreateFields = strings.Fields(`project_uuid environment_name environment_uuid server_uuid destination_uuid type private_key_uuid
docker_compose_raw autogenerate_domain tags`)

var gitRef = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._/-]*$`)
var gitBranch = regexp.MustCompile(`^[a-zA-Z0-9_./-]+$`)
var repoPath = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]*(/[a-zA-Z0-9._-]+)+$`)
var sshRepo = regexp.MustCompile(`^[a-zA-Z0-9._-]+@(\[[0-9a-fA-F:.]+\]|[a-zA-Z0-9.-]+):[a-zA-Z0-9_./~%-]+$`)

func branchErrors(v any) []string {
	b := store.String(v)
	switch {
	case strings.ContainsAny(b, ";&|$\x60<>\\\n\r"):
		return []string{"The git branch contains invalid characters."}
	case strings.Contains(b, "..") || strings.Contains(b, "//") || strings.Contains(b, "@{"):
		return []string{"The git branch contains invalid patterns."}
	case strings.Trim(b, "./") != b:
		return []string{"The git branch cannot start or end with / or ."}
	case !gitBranch.MatchString(b):
		return []string{"The git branch contains invalid characters. Only letters, numbers, hyphens, underscores, forward slashes, and dots are allowed."}
	case b == "HEAD":
		return []string{"The git branch cannot be HEAD."}
	case strings.HasSuffix(b, ".lock"):
		return []string{"The git branch cannot end with .lock."}
	}
	return nil
}

func repositoryErrors(v any) []string {
	raw := store.String(v)
	decoded, err := url.PathUnescape(raw)
	if err != nil || strings.ContainsAny(decoded, ";&|$\x60<>\\\n\r\x00") {
		return []string{"The git repository contains invalid characters."}
	}
	if sshRepo.MatchString(raw) {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.Scheme != "https" && u.Scheme != "http" && u.Scheme != "ssh" && u.Scheme != "git" {
		return []string{"The git repository must start with https://, http://, git://, ssh://, or be an SSH URL (user@host:path)."}
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return []string{"The git repository should not contain query parameters or fragments."}
	}
	return nil
}

func applicationRules() valid.Rules {
	rules := valid.Rules{
		"name": valid.OptionalName, "description": valid.Description, "git_branch": {"string", branchErrors}, "git_commit_sha": {"string", gitRef}, "git_repository": {"string"},
		"git_https_username": {"nullable|string|max:255", regexp.MustCompile(`^[^:\r\n]*$`)}, "git_https_password": {"nullable|string|max:2048", regexp.MustCompile(`^[^\r\n]*$`)},
		"build_pack": {"in:nixpacks,static,dockerfile,dockercompose,railpack"}, "redirect": {"in:both,www,non-www"}, "domains": valid.Domains, "noindex_domains": {"nullable|array"}, "noindex_domains.*": {"string"},
		"docker_registry_image_name": valid.ImageName, "docker_registry_image_tag": valid.ImageTag, "ports_exposes": valid.ExposedPorts, "ports_mappings": valid.PortMappings,
		"base_directory": valid.DirectoryPath, "publish_directory": valid.DirectoryPath, "dockerfile_location": valid.FilePath, "docker_compose_location": valid.FilePath, "dockerfile_target_build": valid.DockerTarget,
		"limits_cpus": valid.CPULimit, "limits_cpuset": append([]any{"nullable"}, valid.CPUSet...), "health_check_type": {"in:http,cmd"}, "health_check_port": {"nullable|integer|min:1|max:65535"}, "health_check_method": {"in:GET,HEAD,POST,OPTIONS"}, "health_check_scheme": {"in:http,https"}, "health_check_return_code": {"integer|between:100,599"},
		"health_check_command": {"nullable|string|max:1000", regexp.MustCompile(`^[a-zA-Z0-9 _./:=@,+-]+$`)}, "health_check_path": {"string", regexp.MustCompile(`^[a-zA-Z0-9/_.~%,;-]+$`)},
		"docker_images_to_keep": {"integer|min:0|max:100"}, "max_restart_count": {"integer|min:0"}, "http_basic_auth_password": {"nullable|string|max:72"},
		"docker_compose_domains": {"nullable|array"}, "docker_compose_domains.*.name": {"required|string"}, "docker_compose_domains.*.domain": valid.Domains, "docker_compose_domains.*.redirect": {"nullable|in:www,non-www,both"},
		"health_check_host":                    {"string", valid.Func(valid.HealthCheckHost)},
		"health_check_response_text":           {"nullable|string|max:255", regexp.MustCompile(`^[^\x00-\x1f\x7f]*$`)},
		"http_basic_auth_hash_algorithm":       {"in:bcrypt,argon2id"},
		"http_basic_auth_bcrypt_cost":          {"integer|min:4|max:14"},
		"http_basic_auth_argon2id_memory_cost": {"integer|min:8192|max:262144"},
		"http_basic_auth_argon2id_time_cost":   {"integer|min:1|max:12"},
		"custom_docker_run_options":            {"nullable|string|max:2000", valid.ShellSafePattern},
		"pre_deployment_command_container":     valid.Container, "post_deployment_command_container": valid.Container,
		"static_image": {"in:nginx:alpine"}, "preview_url_template": {"string"},
		"stop_grace_period": {"nullable|integer|min:1|max:3600"}, "rolling_update_drain_seconds": {"integer|min:0|max:300"},
		"traefik_certificate_resolver": {"nullable|string|max:255", regexp.MustCompile(`^[A-Za-z0-9_-]+$`)},
		"gpu_driver":                   {"string"}, "gpu_count": {"nullable|string", regexp.MustCompile(`^(all|\d+)$`)}, "gpu_options": {"nullable|string", valid.Func(gpuOptionsErrors)},
		"custom_container_name_prefix": {"nullable|string|max:30"},
		"custom_internal_name":         {"nullable|string|max:255", valid.ContainerPattern}, "dockerfile": {"string"},
	}
	for _, k := range applicationFields {
		if strings.HasPrefix(k, "is_") {
			rules[k] = []any{"boolean"}
		}
	}
	for _, k := range strings.Fields("use_build_server use_build_secrets disable_build_cache inject_build_args_to_dockerfile include_source_commit_in_build include_network_hosts_in_build redact_all_env_values_in_logs include_coolify_default_variables connect_to_docker_network health_check_enabled instant_deploy force_domain_override") {
		rules[k] = []any{"boolean"}
	}
	for _, k := range strings.Fields("install_command build_command start_command docker_compose_custom_start_command docker_compose_custom_build_command") {
		rules[k] = valid.ShellSafe
	}
	for _, k := range strings.Fields("health_check_interval health_check_timeout health_check_retries health_check_start_period limits_cpu_shares limits_memory_swappiness") {
		rules[k] = []any{"numeric"}
	}
	for _, k := range strings.Fields("limits_memory limits_memory_swap limits_memory_reservation") {
		rules[k] = []any{"string"}
	}
	for _, k := range strings.Fields("gpu_device_ids custom_network_aliases custom_labels pre_deployment_command post_deployment_command") {
		rules[k] = []any{"nullable|string"}
	}
	return rules
}

// A device request accepts a flat YAML mapping or one key=value option per line.
func gpuOptionsErrors(v any) []string {
	text := strings.TrimSpace(store.String(v))
	invalid := []string{"The gpu_options must be key=value pairs or a YAML mapping."}
	var mapping map[string]any
	if yaml.Unmarshal([]byte(text), &mapping) == nil && len(mapping) > 0 {
		for _, value := range mapping {
			switch value.(type) {
			case bool, string, int, uint64, float64:
			default:
				return invalid
			}
		}
		return nil
	}
	for pair := range strings.SplitSeq(text, "\n") {
		if strings.TrimSpace(pair) == "" {
			continue
		}
		k, _, ok := strings.Cut(pair, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return invalid
		}
	}
	return nil
}

func checkContainerNames(db *store.DB, r, server *store.Row, settings map[string]any) {
	name := store.String(settings["custom_internal_name"])
	prefix := store.String(settings["custom_container_name_prefix"])
	if name != "" && settings["is_consistent_container_name_enabled"] != nil && !store.ToBool(settings["is_consistent_container_name_enabled"]) {
		panic(app.Invalid("custom_internal_name", "Set is_consistent_container_name_enabled to true to use custom_internal_name. Coolify ignores the custom internal name while consistent container naming is turned off."))
	}
	if name == "" && prefix == "" {
		return
	}
	for _, other := range db.All("applications", `id != ? AND (uuid IN (?,?) OR id IN (SELECT application_id FROM application_settings WHERE custom_internal_name IN (?,?) OR custom_container_name_prefix IN (?,?)))`, r.ID(), name, prefix, name, prefix, name, prefix) {
		host := app.ServerOf(db, other)
		if host == nil || server == nil || host.ID() != server.ID() {
			continue
		}
		s := db.One("application_settings", "application_id=?", other.ID())
		for _, taken := range []string{other.UUID(), s.Str("custom_internal_name"), s.Str("custom_container_name_prefix")} {
			if taken == "" {
				continue
			}
			if taken == prefix {
				panic(app.Invalid("custom_container_name_prefix", "This container name prefix is already in use by another application."))
			}
			if taken == name {
				panic(app.Invalid("custom_internal_name", "This custom container name is already in use by another application on this server."))
			}
		}
	}
}
