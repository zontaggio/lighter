package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/sshkey"
	"github.com/zontaggio/jangada/internal/store"
)

// Columns that do not arrive unchanged: links that the import makes again, and what only the source knows. A new column
// that is not listed must be in the bundle.
var staysHere = map[string]string{
	"*":                             "id created_at updated_at deleted_at last_online_at team_id environment_id destination_id destination_type project_id",
	"servers":                       "private_key_id cloud_provider_token_id unreachable_count high_disk_usage_notification_sent log_drain_notification_sent validation_logs sentinel_updated_at sentinel_waiting_since ip_previous is_validating detected_traefik_version traefik_outdated_info hetzner_server_status vultr_instance_status digitalocean_droplet_status hostinger_virtual_machine_status server_metadata canvas_position",
	"server_settings":               "server_id is_reachable is_usable force_disabled is_sentinel_enabled is_sentinel_debug_enabled sentinel_token sentinel_custom_url cloudflare_tunnel_integration_token_id patch_check_result patch_check_error patch_checked_at image_candidate_scans_today image_candidate_scans_date ssh_host_key_pending ssh_host_key_source",
	"standalone_dockers":            "server_id",
	"swarm_dockers":                 "server_id",
	"dns_provider_zones":            "integration_token_id",
	"managed_dns_records":           "integration_token_id dns_provider_zone_id owned",
	"secret_manager_links":          "resourceable_type resourceable_id integration_token_id",
	"ssl_certificates":              "server_id resource_type resource_id",
	"image_scan_policies":           "uuid scope_type scope_id",
	"image_scan_ignores":            "uuid resource_type resource_id created_by",
	"github_apps":                   "private_key_id is_system_wide",
	"gitlab_apps":                   "private_key_id is_system_wide",
	"gitea_apps":                    "private_key_id is_system_wide",
	"github_runner_configs":         "server_id github_app_id is_enabled",
	"s3_storages":                   "private_key_id unusable_email_sent is_usable",
	"projects":                      "icon_path icon_storage_type icon_s3_storage_id canvas_position",
	"environments":                  "canvas_positions",
	"resource_links":                "source_type source_id target_type target_id created_by",
	"shared_environment_variables":  "uuid type server_id version",
	"applications":                  "source_type source_id private_key_id",
	"application_settings":          "application_id",
	"application_previews":          "application_id domain_dns_statuses restart_count restart_limit_reached last_restart_at last_restart_type",
	"environment_variables":         "resourceable_type resourceable_id",
	"local_persistent_volumes":      "resource_type resource_id standalone_sqlite_id container_id service_mount",
	"local_file_volumes":            "resource_type resource_id variable_fs_path fs_path_hash service_mount",
	"scheduled_tasks":               "application_id service_id consecutive_failures failing_since",
	"tags":                          "",
	"scheduled_database_backups":    "database_type database_id s3_storage_id last_execution_at",
	"scheduled_volume_backups":      "backupable_type backupable_id s3_storage_id",
	"services":                      "server_id",
	"service_applications":          "service_id",
	"service_databases":             "service_id",
	"private_keys":                  "",
	"cloud_provider_tokens":         "",
	"integration_tokens":            "",
	"managed_dns_record_references": "managed_dns_record_id resource_type resource_id",
}

var neverMoves = strings.Fields(`activity_log additional_destinations application_deployment_queues audit_events cloud_init_scripts database_backup_s3_replicas
 discord_notification_settings docker_cleanup_executions email_notification_settings github_runner_executions image_sboms image_scan_notification_states image_scans
 instance_settings notification_throttles oauth_identities oauth_settings passkeys password_reset_tokens personal_access_tokens project_settings pushover_notification_settings
 scheduled_database_backup_executions scheduled_job_deliveries scheduled_job_states scheduled_task_executions scheduled_volume_backup_executions server_host_scans sessions
 slack_notification_settings stars subscriptions team_invitations team_user teams telegram_notification_settings user_changelog_reads users jobs git_provider_keys transfer_webhooks image_scan_state key_rotations volume_backup_s3_replicas webhook_notification_settings`)

// coverageValue makes a value that differs from the default of the column and that the checks of a bundle accept.
func coverageValue(table string, c store.Column) any {
	special := map[string]any{
		"fqdn": "https://coverage.example.test", "docker_compose_domains": `{"web":{"domain":"https://web.example.test"}}`, "ports_mappings": "8088:80", "public_port": 5433,
		"frequency": "0 4 * * *", "html_url": "https://git.example.test", "api_url": "https://api.example.test", "endpoint": "https://93.184.216.34", "bucket": "coverage",
		"network": "coverage-net", "docker_cleanup_frequency": "0 3 * * *", "server_disk_usage_check_frequency": "0 5 * * *", "patch_check_frequency": "0 6 * * *",
		"auto_security_updates_time": "03:15", "public_ipv4": "95.217.1.9", "public_ipv6": "2a01:4f8::9", "mount_path": "/mnt/" + table, "host_path": "/srv/" + table, "fs_path": "/srv/file-" + table,
		"chown": "1000:1000", "chmod": "640", "container": "web", "configuration_dir": "/srv/ssl", "common_name": "coverage.example.test", "subject_alternative_names": []any{"DNS:coverage.example.test"},
		"http_basic_auth_bcrypt_cost": 11, "http_basic_auth_argon2id_memory_cost": 9000, "http_basic_auth_argon2id_time_cost": 5, "labels": []any{"coverage"}, "docker_mode": "dind",
		"runner_image": "example/runner:1", "cpu_limit": "1.5", "memory_limit": "512m", "gate_mode": "strict", "on_scan_error": "block", "databases_to_backup": "one,two",
		"capabilities": []any{"dns", "tunnel"}, "domain_port_overrides": map[string]any{"https://coverage.example.test": 81}, "vulnerability_id": "CVE-2026-1", "server_role": "deployment",
		"ssh_host_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f", "is_directory": false, "is_host_file": false, "compose_parsing_version": "4", "custom_type": "postgresql",
		"exclude_from_status": true, "pull_request_id": 41, "version": "4.7.12", "expires_at": "2099-01-01 00:00:00", "valid_until": "2099-01-01 00:00:00",
	}
	if table == "servers" && c.Name == "ip" {
		return "192.0.2.77"
	}
	if v, ok := special[c.Name]; ok && (c.Name != "expires_at" || c.Kind != store.Int) {
		return v
	}
	switch c.Kind {
	case store.Int:
		return 7
	case store.Float:
		return 1.5
	case store.Bool:
		return !store.ToBool(c.Default)
	case store.JSON, store.EncryptedJSON:
		return map[string]any{"coverage": c.Name}
	case store.Time, store.RawTime, store.Date:
		return "2026-02-03 04:05:06"
	}
	return "coverage-" + strings.ReplaceAll(c.Name, "_", "-")
}

func TestTransferCoverage(t *testing.T) {
	src, dst := apptest.New(t), apptest.New(t)
	Register(src)
	Register(dst)
	src.URL, dst.URL = "https://source.example.test", "https://target.example.test"
	src.Remote, dst.Remote = &apptest.Remote{}, &apptest.Remote{}
	jpeg := []byte("\xFF\xD8\xFF\xE0\x00\x10JFIF\x00coverage")
	src.ProjectIcon = func(*store.Row) ([]byte, error) { return jpeg, nil }
	var icon []byte
	dst.SaveProjectIcon = func(_ *store.Row, data []byte) error { icon = data; return nil }
	db := src.DB
	made := map[string][]*store.Row{}
	keep := func(r *store.Row) *store.Row { made[r.T.Name] = append(made[r.T.Name], r); return r }
	create := func(table string, fixed payload) *store.Row {
		r := db.New(table)
		skip := strings.Fields(staysHere["*"] + " uuid " + staysHere[table])
		for _, c := range r.T.Cols {
			if v, ok := fixed[c.Name]; ok {
				r.Set(c.Name, v)
			} else if !slices.Contains(skip, c.Name) && c.Name != "server_role" {
				r.Set(c.Name, coverageValue(table, c))
			}
		}
		for k, v := range fixed {
			r.Set(k, v)
		}
		if table == "private_keys" {
			r.With("legacy", true)
		}
		db.Save(r)
		return keep(db.Find(table, r.ID()))
	}
	team := payload{"team_id": 0}
	with := func(base payload, more payload) payload { out := maps.Clone(base); maps.Copy(out, more); return out }
	newKey := func(name string) *store.Row {
		material, _, err := sshkey.Generate(0)
		if err != nil {
			t.Fatal(err)
		}
		return create("private_keys", payload{"team_id": 0, "name": name, "private_key": material, "fingerprint": nil})
	}
	hostKey, deployKey := newKey("host"), newKey("deploy")
	cloud := create("cloud_provider_tokens", with(team, payload{"provider": "hetzner"}))
	h := create("servers", with(team, payload{"private_key_id": hostKey.ID(), "cloud_provider_token_id": cloud.ID(), "ip": "192.0.2.77", "port": 2222, "user": "deploy", "proxy": payload{"type": "TRAEFIK", "status": "running", "redirect_enabled": false, "last_saved_settings": strings.Repeat("a", 32), "last_saved_proxy_configuration": "services: {}"}}))
	cloudflare := create("integration_tokens", with(team, payload{"provider": "cloudflare"}))
	secrets := create("integration_tokens", with(team, payload{"provider": "infisical", "capabilities": []any{"secrets"}}))
	st := app.SettingsOf(db, h)
	for _, c := range st.T.Cols {
		if movesSetting(c.Name) {
			st.Set(c.Name, coverageValue("server_settings", c))
		}
	}
	db.Update(st, payload{"server_role": "deployment", "cloudflare_tunnel_integration_token_id": cloudflare.ID()})
	keep(st)
	dest := db.One("standalone_dockers", "server_id=?", h.ID())
	db.Update(dest, payload{"name": "coverage", "network": "coverage-net"})
	keep(dest)
	create("swarm_dockers", payload{"server_id": h.ID(), "network": "overlay-net"})
	project := create("projects", with(team, payload{"icon_path": "set"}))
	env := db.One("environments", "project_id=?", project.ID())
	db.Update(env, payload{"description": "coverage"})
	keep(env)
	place := payload{"environment_id": env.ID(), "destination_id": dest.ID(), "destination_type": app.Class("standalone_dockers")}
	source := func(table string) *store.Row {
		return create(table, with(team, payload{"private_key_id": deployKey.ID(), "is_public": false, "custom_port": 2222}))
	}
	application := func(src *store.Row) *store.Row {
		r := create("applications", with(place, payload{"source_type": app.Class(src.T.Name), "source_id": src.ID(), "private_key_id": deployKey.ID(), "build_pack": "nixpacks", "custom_labels": "Y292ZXJhZ2U="}))
		settings := db.One("application_settings", "application_id=?", r.ID())
		for _, c := range settings.T.Cols {
			if c.Name != "id" && c.Name != "application_id" && c.Name != "created_at" && c.Name != "updated_at" {
				settings.Set(c.Name, coverageValue("application_settings", c))
			}
		}
		db.Save(settings)
		keep(settings)
		return r
	}
	github := source("github_apps")
	application(source("gitlab_apps"))
	application(source("gitea_apps"))
	r := application(github)
	create("github_runner_configs", payload{"server_id": h.ID(), "github_app_id": github.ID(), "is_enabled": true})
	preview := create("application_previews", payload{"application_id": r.ID()})
	svc := create("services", with(place, payload{"server_id": h.ID(), "docker_compose_raw": "services: {}"}))
	part := create("service_applications", payload{"service_id": svc.ID(), "fqdn": "https://part.example.test"})
	partDB := create("service_databases", payload{"service_id": svc.ID()})
	var databases []*store.Row
	for _, table := range access.DatabaseTables {
		databases = append(databases, create(table, maps.Clone(place)))
	}
	sqlite := made["standalone_sqlites"][0]
	storage := create("s3_storages", with(team, payload{"type": "s3"}))
	sftp := create("s3_storages", with(team, payload{"type": "sftp", "endpoint": "sftp://93.184.216.34:22/backups", "private_key_id": deployKey.ID()}))
	resources := append([]*store.Row{r, svc, part}, databases...)
	for _, owner := range resources {
		class := app.Class(owner.T.Name)
		create("environment_variables", payload{"resourceable_type": class, "resourceable_id": owner.ID(), "key": "COVERAGE", "value": "{{ team.WORD }}", "is_preview": false})
	}
	create("environment_variables", payload{"resourceable_type": app.Class("applications"), "resourceable_id": r.ID(), "key": "LEGACY", "value": "x", "is_preview": true})
	db.Exec("UPDATE environment_variables SET key='legacy.key-1' WHERE key='LEGACY'") // from before the rule for names
	for _, owner := range append([]*store.Row{preview, partDB}, resources...) {
		if owner.T.Name == "services" {
			continue
		}
		link := payload{"resource_type": app.Class(owner.T.Name), "resource_id": owner.ID(), "name": "volume-" + owner.UUID()}
		if owner == r {
			link["standalone_sqlite_id"] = sqlite.ID()
		}
		create("local_persistent_volumes", link)
		if owner != preview {
			delete(link, "standalone_sqlite_id")
			delete(link, "name")
			create("local_file_volumes", link)
		}
	}
	backup := payload{"team_id": 0, "s3_storage_id": storage.ID(), "save_s3": true}
	for _, owner := range append([]*store.Row{partDB}, databases...) {
		if owner.T.Name != "standalone_sqlites" {
			create("scheduled_database_backups", with(backup, payload{"database_type": app.Class(owner.T.Name), "database_id": owner.ID()}))
		}
	}
	for _, table := range []string{"local_persistent_volumes", "local_file_volumes"} {
		for _, volume := range made[table] {
			create("scheduled_volume_backups", with(backup, payload{"backupable_type": app.Class(table), "backupable_id": volume.ID(), "s3_storage_id": sftp.ID()}))
		}
	}
	create("scheduled_tasks", with(team, payload{"application_id": r.ID()}))
	create("scheduled_tasks", with(team, payload{"service_id": svc.ID()}))
	tag := create("tags", with(team, payload{"name": "coverage"}))
	for _, owner := range resources {
		if owner != part {
			db.Exec("INSERT INTO taggables(tag_id,taggable_type,taggable_id) VALUES(?,?,?)", tag.ID(), app.Class(owner.T.Name), owner.ID())
		}
	}
	for kind, id := range map[string]int64{"team": 0, "server": h.ID(), "project": project.ID(), "environment": env.ID()} {
		vals := payload{"team_id": 0, "type": kind, "key": map[string]string{"team": "WORD"}[kind] + strings.ToUpper(kind)}
		if kind == "team" {
			vals["key"] = "WORD"
		} else {
			vals[kind+"_id"] = id
		}
		create("shared_environment_variables", vals)
	}
	zone := create("dns_provider_zones", payload{"integration_token_id": cloudflare.ID()})
	record := create("managed_dns_records", with(team, payload{"integration_token_id": cloudflare.ID(), "dns_provider_zone_id": zone.ID(), "owned": true, "type": "A", "name": "coverage.example.test", "content": "8.8.8.8"}))
	for _, owner := range []*store.Row{h, r, preview, part} {
		db.Create("managed_dns_record_references", payload{"managed_dns_record_id": record.ID(), "resource_type": app.Class(owner.T.Name), "resource_id": owner.ID()})
	}
	create("secret_manager_links", payload{"resourceable_type": app.Class("applications"), "resourceable_id": r.ID(), "integration_token_id": secrets.ID()})
	create("ssl_certificates", payload{"server_id": h.ID(), "resource_type": app.Class("standalone_postgresqls"), "resource_id": made["standalone_postgresqls"][0].ID()})
	create("image_scan_policies", payload{"scope_type": app.Class("servers"), "scope_id": h.ID()})
	create("image_scan_policies", payload{"scope_type": app.Class("applications"), "scope_id": r.ID()})
	create("image_scan_ignores", with(team, payload{"resource_type": app.Class("applications"), "resource_id": r.ID()}))
	create("resource_links", payload{"environment_id": env.ID(), "source_type": app.Class("applications"), "source_id": r.ID(), "target_type": app.Class("services"), "target_id": svc.ID()})
	db.Update(env, payload{"canvas_positions": payload{r.UUID(): payload{"x": 5, "y": 6}, "gone": payload{"x": 1, "y": 1}}})

	for _, name := range db.Rows("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'") {
		table := store.String(name[0])
		_, moves := staysHere[table]
		moves = moves || slices.Contains(access.DatabaseTables, table)
		if link := table == "taggables" || strings.HasSuffix(table, "_s3_storage"); !moves && !link && !slices.Contains(neverMoves, table) {
			t.Errorf("decide whether a transfer moves %s", table)
		}
		if moves && table != "managed_dns_record_references" && len(made[table]) == 0 {
			t.Errorf("the test has no %s", table)
		}
	}

	b, err := exportHost(src, db.Find("servers", h.ID()))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	b = nil
	json.Unmarshal(raw, &b)
	if errs := BundleErrors(b); len(errs) > 0 {
		t.Fatal(errs)
	}
	comment := store.String(object(list(b["managed_dns_records"])[0])["ownership_comment"])
	t.Setenv("APP_ID", "target")
	patched := false
	dst.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		if r.Method == "PATCH" {
			patched = true
		}
		return 200, fmt.Sprintf(`{"success":true,"result":{"type":"A","name":"coverage.example.test","content":"8.8.8.8","comment":%q}}`, comment)
	})
	result, err := ImportHost(t.Context(), dst, 0, b, true, true)
	if err != nil {
		t.Fatal(err)
	}
	if result["claimed"] != true || !strings.HasPrefix(store.String(result["server_url"]), "https://target.example.test/server/") {
		t.Error("claim", result["claimed"], result["warnings"])
	}
	for _, warning := range result["warnings"].([]string) {
		if !strings.Contains(warning, "S3 storage credentials") {
			t.Error("warning:", warning)
		}
	}
	d := dst.DB
	for table, rows := range made {
		skip := strings.Fields(staysHere["*"] + " " + staysHere[table])
		for _, old := range rows {
			old = db.Find(table, old.ID())
			var moved *store.Row
			switch {
			case table == "server_settings":
				moved = app.SettingsOf(d, d.ByUUID("servers", h.UUID()))
			case table == "application_settings":
				moved = d.One(table, "application_id=?", d.ByUUID("applications", db.Find("applications", old.Int("application_id")).UUID()).ID())
			case table == "shared_environment_variables":
				moved = d.One(table, "type=? AND key=?", old.Str("type"), old.Str("key"))
			case table == "image_scan_policies":
				moved = d.One(table, "scope_type=? AND scope_id<>0", old.Str("scope_type"))
			case table == "image_scan_ignores":
				moved = d.One(table, "1")
			case table == "ssl_certificates":
				moved = d.One(table, "common_name=?", old.Str("common_name"))
			case old.Has("uuid"):
				moved = d.ByUUID(table, old.UUID())
			}
			if moved == nil {
				t.Errorf("%s did not arrive", table)
				continue
			}
			for _, c := range old.T.Cols {
				if slices.Contains(skip, c.Name) {
					continue
				}
				if want, got := old.Get(c.Name), moved.Get(c.Name); !reflect.DeepEqual(want, got) && store.String(want) != store.String(got) {
					t.Errorf("%s.%s: %v became %v", table, c.Name, want, got)
				}
			}
		}
	}
	moved, newApp := d.ByUUID("servers", h.UUID()), d.ByUUID("applications", r.UUID())
	for _, table := range []string{"environment_variables", "local_persistent_volumes", "local_file_volumes", "scheduled_volume_backups", "scheduled_tasks", "taggables"} {
		if got, want := d.Count(table, "1"), db.Count(table, "1"); got != want {
			t.Errorf("%s: %d records became %d", table, want, got)
		}
	}
	if !d.Find("managed_dns_records", 1).Bool("owned") || !patched || d.Count("managed_dns_record_references", "1") != 4 {
		t.Error("the DNS record was not taken over")
	}
	if app.SettingsOf(d, moved).Int("cloudflare_tunnel_integration_token_id") != d.ByUUID("integration_tokens", cloudflare.UUID()).ID() || app.SettingsOf(d, moved).Str("ssh_host_key_source") != "transfer" {
		t.Error("server settings")
	}
	if !slices.Equal(icon, jpeg) || d.One("environments", "project_id=(SELECT id FROM projects WHERE uuid=?)", project.UUID()).Map("canvas_positions")[r.UUID()] == nil {
		t.Error("icon or canvas position")
	}
	if volume := d.One("local_persistent_volumes", "resource_type=? AND resource_id=?", app.Class("applications"), newApp.ID()); d.Find("standalone_sqlites", volume.Get("standalone_sqlite_id")).UUID() != sqlite.UUID() {
		t.Error("SQLite volume link")
	}
	if cfg := d.One("github_runner_configs", "server_id=?", moved.ID()); cfg == nil || cfg.Bool("is_enabled") || d.Find("github_apps", cfg.Get("github_app_id")).UUID() != github.UUID() {
		t.Error("runner config", cfg)
	}
	if d.Exists("s3_storages", "is_usable=1") {
		t.Error("a storage is usable before this instance reached it")
	}
	if keys := d.Count("private_keys", "uuid IN (?,?)", hostKey.UUID(), deployKey.UUID()); keys != 2 {
		t.Error("private keys", keys)
	}
	if base64.StdEncoding.EncodeToString(jpeg) != object(object(list(b["projects"])[0])["icon"])["content_base64"] {
		t.Error("icon content")
	}
	steps := map[string]bool{}
	for _, step := range list(FinishState(moved)["items"]) {
		kind, _, _ := strings.Cut(store.String(object(step)["key"]), ":")
		steps[kind] = true
	}
	for _, kind := range strings.Fields("server_connection sentinel previous_ssh_key github_app_webhook github_app_urls gitlab_webhook dns_record domain s3_storage github_runners") {
		if !steps[kind] {
			t.Error("no step to finish for", kind)
		}
	}
}
