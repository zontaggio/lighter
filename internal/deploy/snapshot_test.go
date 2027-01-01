package deploy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/app"
)

func TestSnapshotChanges(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	first := Snapshot(a, db, r)
	db.Update(r, map[string]any{"ports_exposes": "8080"})
	ports := Snapshot(a, db, r)
	if snapshotHash(ports) == snapshotHash(first) || Diff(first, ports)["requires_build"] != false {
		t.Fatal("ports should only trigger redeployment")
	}
	v := db.Create("environment_variables", map[string]any{"resourceable_type": app.Class("applications"), "resourceable_id": r.ID(), "key": "BUILD_TOKEN", "value": "synthetic-never-display", "is_shown_once": true, "is_buildtime": true})
	locked := Snapshot(a, db, r)
	raw, _ := json.Marshal(locked)
	if strings.Contains(string(raw), "synthetic-never-display") || Diff(ports, locked)["requires_build"] != true {
		t.Fatal("locked build variable")
	}
	db.Update(v, map[string]any{"is_buildtime": false, "is_shown_once": false, "value": "public"})
	runtime := Snapshot(a, db, r)
	changes := Diff(locked, runtime)
	raw, _ = json.Marshal(changes)
	if strings.Contains(string(raw), "public") || changes["requires_build"] != true {
		t.Fatal("old flag or sensitivity lost", changes)
	}
	db.Delete(v)
	removed := Diff(runtime, Snapshot(a, db, r))
	raw, _ = json.Marshal(removed)
	if strings.Contains(string(raw), "public") || removed["requires_build"] != false {
		t.Fatal("removed value leaked", removed)
	}
}

func TestSnapshotRoundTrip(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	Queue(a, db, r, Options{})
	q := db.One(queues, "")
	current := Snapshot(a, db, r)
	saveConfiguration(db, r, q, current)
	saved := db.Find(queues, q.ID())
	if saved.Str("configuration_hash") != snapshotHash(saved.Map("configuration_snapshot")) || Diff(saved.Map("configuration_snapshot"), current)["changed"] != false {
		t.Fatal("round trip")
	}
	db.Update(q, map[string]any{"status": "finished"})
	db.Update(r, map[string]any{"build_command": "make"})
	Queue(a, db, r, Options{})
	next := db.One(queues, "id!=?", q.ID())
	saveConfiguration(db, r, next, Snapshot(a, db, r))
	if db.Find(queues, next.ID()).Map("configuration_diff")["requires_build"] != true {
		t.Fatal("build change missing")
	}
}

func TestComparableSnapshotPHP(t *testing.T) {
	var m map[string]any
	json.Unmarshal([]byte(`{"schema_version":1,"sections":{"source":{"items":[{"key":"repo","compare_value":"a/bé","impact":"build"}]},"storage":{"items":[]}}}`), &m)
	if got := snapshotHash(m); got != "757cf9e3670467d89da15b23b511f52e1d99c96e3a63bba3515284194736c8a0" {
		t.Fatal(got)
	}
	for _, tc := range []struct{ a, b, want string }{{"  foo \r\nbar", "foo\nbar", "  foo"}, {"one\ntwo", "two\none", "-"}, {"abc\nabc", "def", "abc\nabc"}} {
		if got := changedLines(tc.a, tc.b); got != tc.want {
			t.Fatal(got)
		}
	}
}

// Generated with ApplicationConfigurationSnapshot::hash against the same
// freshly persisted application and settings, with a fixed test key.
func TestApplicationSnapshotPHP(t *testing.T) {
	a, r := setup(t)
	a.AppKey = "unit-test"
	first := Snapshot(a, a.DB, r)
	if got := snapshotHash(first); got != "0b7bb3e452b7218072a2d00618873bca33467723c3a8345df89669ac5631a643" {
		t.Fatal(got)
	}
	if items(first)["domains.http_basic_auth_password"]["display_value"] != "-" {
		t.Fatal("unset password")
	}
	for _, name := range []string{r.UUID() + "-cache-pr-12", r.UUID() + "_data-pr-35"} {
		a.DB.Create("local_persistent_volumes", map[string]any{"name": name, "mount_path": "/" + name, "resource_type": app.Class("applications"), "resource_id": r.ID()})
	}
	if Diff(first, Snapshot(a, a.DB, r))["changed"] != false {
		t.Fatal("preview changed production")
	}
	for _, key := range []string{"NIXPACKS_PHP_ROOT_DIR", "NIXPACKS_PHP_FALLBACK_PATH"} {
		a.DB.Create("environment_variables", map[string]any{"resourceable_type": app.Class("applications"), "resourceable_id": r.ID(), "key": key, "value": "/", "is_preview": true})
	}
	if first["preview_build_hash"] != Snapshot(a, a.DB, r)["preview_build_hash"] {
		t.Fatal("generated preview variables")
	}
}

func TestSharedBuildChange(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	shared := db.Create("shared_environment_variables", map[string]any{"team_id": 0, "type": "team", "key": "VERSION", "value": "first"})
	db.Create("environment_variables", map[string]any{"resourceable_type": app.Class("applications"), "resourceable_id": r.ID(), "key": "VER", "value": "{{team.VERSION}}", "is_buildtime": true})
	before := Snapshot(a, db, r)
	if reachesBuilder(before, Snapshot(a, db, r)) {
		t.Fatal("unchanged")
	}
	db.Update(shared, map[string]any{"value": "second"})
	after := Snapshot(a, db, r)
	if !reachesBuilder(before, after) {
		t.Fatal("missed changed variable")
	}
	before = Snapshot(a, db, r)
	delete(before["sections"].(map[string]any), "shared_variables")
	if reachesBuilder(before, after) {
		t.Fatal("legacy snapshot")
	}
}

func TestSnapshotDomains(t *testing.T) {
	a, r := setup(t)
	r.Set("fqdn", "https://a.example.com,https://b.example.com")
	first := Snapshot(a, a.DB, r)
	r.Set("noindex_domains", []any{"https://a.example.com"})
	second := Snapshot(a, a.DB, r)
	r.Set("domain_port_overrides", map[string]any{"https://a.example.com": 8080, "https://b.example.com": 8081})
	third := Snapshot(a, a.DB, r)
	for _, change := range []map[string]any{Diff(first, second), Diff(second, third)} {
		if change["changed"] != true || change["requires_build"] != false {
			t.Fatal(change)
		}
	}
	r.Set("domain_port_overrides", map[string]any{"https://b.example.com": 8081, "https://a.example.com": 8080})
	if snapshotHash(third) != snapshotHash(Snapshot(a, a.DB, r)) {
		t.Fatal("port order changed snapshot")
	}
	domains := first["sections"].(map[string]any)["domains"].(map[string]any)
	entries := domains["items"].([]any)
	for i, item := range entries {
		if item.(map[string]any)["key"] == "noindex_domains" {
			domains["items"] = append(entries[:i], entries[i+1:]...)
			break
		}
	}
	if Diff(first, second)["changed"] != false {
		t.Fatal("new field in old snapshot")
	}
}

func TestSnapshotImpact(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	settings := db.One("application_settings", "application_id=?", r.ID())
	for build, keys := range map[bool]string{
		true:  "source_id source_type custom_nginx_configuration is_static is_spa is_git_submodules_enabled is_git_lfs_enabled is_git_shallow_clone_enabled is_env_sorting_enabled",
		false: "fqdn docker_registry_image_name docker_registry_image_tag pre_deployment_command pre_deployment_command_container post_deployment_command post_deployment_command_container custom_docker_run_options http_basic_auth_hash_algorithm http_basic_auth_bcrypt_cost http_basic_auth_argon2id_memory_cost http_basic_auth_argon2id_time_cost is_consistent_container_name_enabled is_container_label_escape_enabled is_container_label_readonly_enabled is_log_drain_enabled is_swarm_only_worker_nodes stop_grace_period is_preserve_repository_enabled",
	} {
		for _, key := range strings.Fields(keys) {
			before := Snapshot(a, db, r)
			row := r
			if !r.Has(key) {
				row = settings
			}
			var v any = "changed"
			switch key {
			case "source_id", "http_basic_auth_bcrypt_cost", "http_basic_auth_argon2id_memory_cost", "http_basic_auth_argon2id_time_cost", "stop_grace_period":
				v = row.Int(key) + 1
			default:
				if strings.HasPrefix(key, "is_") {
					v = !row.Bool(key)
				}
			}
			if row == settings {
				db.Update(row, map[string]any{key: v})
			} else {
				r.Set(key, v)
			}
			if delta := Diff(before, Snapshot(a, db, r)); delta["requires_build"] != build || delta["changed"] != true {
				t.Error(key, delta)
			}
		}
	}
	before := Snapshot(a, db, r)
	db.Update(settings, map[string]any{"is_preview_deployments_enabled": !settings.Bool("is_preview_deployments_enabled")})
	if Diff(before, Snapshot(a, db, r))["changed"] != false {
		t.Error("preview toggle changed production")
	}
	db.Create("local_persistent_volumes", map[string]any{"name": "data", "mount_path": "/data", "resource_type": app.Class("applications"), "resource_id": r.ID()})
	if delta := Diff(before, Snapshot(a, db, r)); delta["requires_build"] != false || delta["changed"] != true {
		t.Error("storage", delta)
	}
	r.Set("http_basic_auth_password", "sensitive-password")
	raw, _ := json.Marshal(Snapshot(a, db, r))
	if strings.Contains(string(raw), "sensitive-password") {
		t.Error("password exposed")
	}
}

func TestSnapshotVariableIdentity(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	empty := Snapshot(a, db, r)
	v := db.Create("environment_variables", map[string]any{"key": "REGION", "value": "west", "resourceable_type": app.Class("applications"), "resourceable_id": r.ID()})
	first := Snapshot(a, db, r)
	db.Update(v, map[string]any{"value": "east"})
	second := Snapshot(a, db, r)
	for _, tc := range []struct {
		before, after map[string]any
		old, want     string
	}{{empty, first, "-", "west"}, {first, second, "west", "east"}} {
		changes := Diff(tc.before, tc.after)["changes"].([]any)
		if len(changes) != 1 || changes[0].(map[string]any)["old_display_value"] != tc.old || changes[0].(map[string]any)["new_display_value"] != tc.want {
			t.Fatal(changes)
		}
	}
	for _, uuid := range []any{nil, "another-variable"} {
		items(first)["environment.REGION"]["variable_uuid"] = uuid
		raw, _ := json.Marshal(Diff(first, second))
		if strings.Contains(string(raw), "west") || strings.Contains(string(raw), "east") {
			t.Error("reused key disclosed a value")
		}
	}
}
