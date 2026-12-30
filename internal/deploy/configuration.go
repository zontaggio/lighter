package deploy

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"

	"jangada/internal/access"
	"jangada/internal/app"
	"jangada/internal/env"
	"jangada/internal/store"
)

func hasLimitedWriter(d *store.DB, r *store.Row, team int64) bool {
	for _, m := range d.All("team_user", "team_id = ? AND role = 'member'", team) {
		actor := access.Actor{DB: d, User: d.Find("users", m.Get("user_id"))}
		if actor.User != nil && actor.Can(access.Write, r) && !actor.CanTeam(access.Write, team) {
			return true
		}
	}
	return false
}

func needsApproval(d *store.DB, r *store.Row, team int64) bool {
	if !hasLimitedWriter(d, r, team) {
		return false
	}
	last := d.One(queues, "application_id = ? AND status = 'finished' AND pull_request_id = 0 AND build_server_id IS NOT NULL AND rollback = 0 ORDER BY created_at DESC, id DESC", r.ID())
	return last == nil || last.Map("configuration_snapshot")["build"] != configuration(d, r)["build"]
}

func digest(value any) string {
	raw, _ := json.Marshal(value)
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

func source(r *store.Row) string {
	return digest(fields(r, "git_repository git_branch git_commit_sha source_id source_type private_key_id docker_registry_image_name docker_registry_image_tag"))
}
func sameSource(r, q *store.Row) bool { return q.Map("configuration_snapshot")["source"] == source(r) }

func fields(r *store.Row, names string) map[string]any {
	values := map[string]any{}
	for _, k := range strings.Fields(names) {
		values[k] = r.Get(k)
	}
	return values
}

func configuration(d *store.DB, r *store.Row) map[string]any {
	s := d.One("application_settings", "application_id = ?", r.ID())
	build := fields(r, "build_pack static_image base_directory publish_directory install_command build_command dockerfile dockerfile_location dockerfile_target_build docker_compose_location docker_compose_raw docker_compose_custom_build_command start_command")
	build["source"] = source(r)
	build["settings"] = fields(s, "is_static is_spa is_git_submodules_enabled is_git_lfs_enabled is_git_shallow_clone_enabled is_env_sorting_enabled use_build_secrets inject_build_args_to_dockerfile include_source_commit_in_build include_network_hosts_in_build disable_build_cache is_build_server_enabled")
	e := env.New(d, r)
	for _, v := range d.All("environment_variables", "resourceable_type = ? AND resourceable_id = ? AND is_buildtime = 1 ORDER BY id", app.Class("applications"), r.ID()) {
		value, _ := e.Local(v)
		build[fmt.Sprintf("env:%t:%s", v.Bool("is_preview"), v.Str("key"))] = []any{value, v.Bool("is_literal"), v.Bool("is_multiline")}
	}
	return map[string]any{"source": build["source"], "build": digest(build)}
}
