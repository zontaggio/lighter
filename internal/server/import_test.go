package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/sshkey"
	"github.com/zontaggio/lighter/internal/store"
)

type arrival struct {
	*testing.T
	a        *app.App
	d        *store.DB
	key      string
	warnings string
	result   map[string]any
}

// bring imports a small bundle, after the edit, into an instance that the setup prepared.
func bring(t *testing.T, setup func(x *arrival), edit func(b, project, env, r payload), preserve, adopt bool) (*arrival, error) {
	t.Helper()
	a := apptest.New(t)
	Register(a)
	a.URL, a.Remote = "https://target.test", &apptest.Remote{}
	key, _, err := sshkey.Generate(0)
	if err != nil {
		t.Fatal(err)
	}
	x := &arrival{T: t, a: a, d: a.DB, key: key}
	if setup != nil {
		setup(x)
	}
	r := payload{"uuid": "site", "destination_uuid": "net", "attributes": payload{"name": "site", "git_repository": "x/y", "git_branch": "main", "build_pack": "nixpacks", "status": "running:healthy"}}
	env := payload{"uuid": "prod", "name": "production", "applications": []any{r}}
	project := payload{"uuid": "shop", "name": "shop", "environments": []any{env}}
	b := payload{"schema_version": 1, "export_id": "e1", "coolify_version": app.Version, "private_key": payload{"private_key": key, "uuid": "hostkey", "name": "host"},
		"server":       payload{"uuid": "moved", "name": "moved", "ip": "192.0.2.90", "port": 22, "user": "root"},
		"destinations": []any{payload{"uuid": "net", "name": "net", "network": "net"}}, "projects": []any{project}}
	if edit != nil {
		edit(b, project, env, r)
	}
	raw, _ := json.Marshal(b)
	b = nil
	json.Unmarshal(raw, &b)
	if errs := BundleErrors(b); len(errs) > 0 {
		return x, errors.New(strings.Join(errs, " "))
	}
	x.result, err = ImportHost(t.Context(), a, 0, b, preserve, adopt)
	if err == nil {
		x.warnings = strings.Join(x.result["warnings"].([]string), "\n")
	}
	return x, err
}

func (x *arrival) app() *store.Row { return x.d.One("applications", "name='site'") }

func TestImportGitSources(t *testing.T) {
	for _, tc := range []struct {
		name, kind, table string
		wide, foreign     bool
		found             bool
	}{
		{"system-wide GitHub App", "github_app", "github_apps", true, false, true}, {"system-wide GitLab App", "gitlab_app", "gitlab_apps", true, false, true},
		{"system-wide App of another team", "github_app", "github_apps", true, true, true}, {"private App of another team", "github_app", "github_apps", false, true, false},
		{"App of the team", "gitlab_app", "gitlab_apps", false, false, true},
	} {
		x, err := bring(t, func(x *arrival) {
			team := x.d.Create("teams", payload{"name": "other"}).ID()
			if !tc.foreign {
				team = 0
			}
			x.d.Create(tc.table, payload{"uuid": "forge", "name": "forge", "team_id": team, "is_system_wide": tc.wide, "html_url": "https://git.test", "api_url": "https://api.git.test"})
		}, func(b, _, _, r payload) {
			r["source"] = payload{"type": tc.kind, "uuid": "forge", "system_wide": tc.wide}
			b["github_runner_config"] = payload{"github_app_uuid": "forge", "labels": []any{"self"}, "max_runners": 2, "docker_mode": "none", "capacity_wait_timeout": 10, "idle_timeout": 10, "job_timeout": 60, "is_enabled": true}
		}, true, true)
		if err != nil {
			t.Fatal(tc.name, err)
		}
		if linked := x.app().Str("source_type") == app.Class(tc.table) && !x.app().Null("source_id"); linked != tc.found || strings.Contains(x.warnings, "was not found on this instance; set the source again") == tc.found {
			t.Error(tc.name, linked, x.warnings)
		}
		cfg := x.d.One("github_runner_configs", "1")
		if want := tc.found && tc.table == "github_apps"; (cfg != nil) != want || want && cfg.Bool("is_enabled") || want == strings.Contains(x.warnings, "their GitHub App was not found") {
			t.Error(tc.name, "runner", cfg, x.warnings)
		}
	}
	// An application that had a source of an unknown kind is checked by hand, and invalid runner settings are left out.
	x, err := bring(t, func(x *arrival) {
		x.d.Create("github_apps", payload{"uuid": "forge", "name": "forge", "team_id": 0, "html_url": "https://git.test", "api_url": "https://api.git.test"})
	}, func(b, _, _, r payload) {
		r["had_git_source"], r["had_private_key"] = true, true
		b["github_runner_config"] = payload{"github_app_uuid": "forge", "labels": []any{"Bad label"}, "max_runners": 99}
	}, true, true)
	if err != nil {
		t.Fatal(err)
	}
	contains(t, x.warnings, "Application site: its git source was not found", "Application site: its private key was not found", "runner settings of this server were not imported, because they are not valid")
	steps := list(object(object(x.d.ByUUID("servers", "moved").Map("server_metadata")["transfer"])["finish"])["items"])
	if x.d.Exists("github_runner_configs", "1") || !slices.ContainsFunc(steps, func(v any) bool {
		return strings.Contains(store.String(object(v)["key"])+store.String(object(v)["kind"]), "git_source")
	}) {
		t.Error("runner settings or finish list", steps)
	}
}

func TestImportStorages(t *testing.T) {
	bucket := func(key string) payload {
		return payload{"uuid": "bucket", "type": "s3", "name": "backups", "endpoint": "https://93.184.216.34", "bucket": "backups", "region": "us-east-1", "key": key, "secret": "s"}
	}
	for _, tc := range []struct {
		name, key      string
		count          int64
		usable         bool
		moved, present payload
	}{
		{"same key", "same", 1, true, nil, nil}, {"another key", "different", 2, false, nil, nil},
		{"SFTP", "", 2, false, payload{"uuid": "bucket", "type": "sftp", "name": "files", "endpoint": "sftp://93.184.216.34:22/a", "key": "me", "secret": "s", "sftp_host_key": "ssh-ed25519 AAAA"}, payload{"type": "sftp", "endpoint": "sftp://93.184.216.34:22/a", "key": "me", "secret": "s", "name": "mine", "team_id": 0}},
	} {
		x, err := bring(t, func(x *arrival) {
			here := tc.present
			if here == nil {
				here = bucket("same")
				delete(here, "uuid")
				here["is_usable"], here["team_id"] = true, 0
			}
			x.d.Create("s3_storages", here)
		}, func(b, _, _, r payload) {
			storage := tc.moved
			if storage == nil {
				storage = bucket(tc.key)
			}
			b["s3_storages"] = []any{storage}
			r["persistent_storages"] = []any{payload{"uuid": "vol", "name": "vol", "mount_path": "/data"}}
			b["volume_backups"] = []any{payload{"uuid": "vb", "backupable_uuid": "vol", "frequency": "daily", "save_s3": true, "s3_storage_uuid": "bucket"}, payload{"uuid": "vb2", "backupable_uuid": "gone", "frequency": "daily"}}
		}, false, false)
		if err != nil {
			t.Fatal(tc.name, err)
		}
		plan := x.d.One("scheduled_volume_backups", "1")
		storage := x.d.Find("s3_storages", plan.Get("s3_storage_id"))
		if x.d.Count("s3_storages", "1") != tc.count || storage.Bool("is_usable") != tc.usable || storage.Str("sftp_host_key") != store.String(tc.moved["sftp_host_key"]) {
			t.Error(tc.name, x.d.Count("s3_storages", "1"), storage)
		}
		contains(t, x.warnings, "A volume backup was not imported, because its volume is not in the bundle.")
		if x.app().UUID() == "site" || x.app().Str("status") != "exited" {
			t.Error("without preserve_uuids and adopt_mode the resource is a new, stopped one")
		}
	}
	x, err := bring(t, nil, func(b, _, env, r payload) {
		env["databases"] = []any{payload{"type": "StandaloneRedis", "uuid": "cache", "destination_uuid": "net", "attributes": payload{"name": "cache"}, "scheduled_backups": []any{payload{"uuid": "bk", "frequency": "daily", "save_s3": true, "s3_storage_uuid": "lost"}}}}
	}, true, true)
	if err != nil || x.d.One("scheduled_database_backups", "1").Bool("save_s3") || !strings.Contains(x.warnings, "S3 upload was turned off because its S3 storage was not found") {
		t.Error("lost storage", err, x.warnings)
	}
	for _, endpoint := range []string{"https://127.0.0.1", "http://localhost:9000"} {
		if _, err := bring(t, nil, func(b, _, _, _ payload) { s := bucket("k"); s["endpoint"] = endpoint; b["s3_storages"] = []any{s} }, true, true); err == nil {
			t.Error("accepted", endpoint)
		}
	}
	if x, err := bring(t, nil, func(b, _, _, _ payload) {
		s := bucket("k")
		s["private_key_uuid"] = "lost"
		b["s3_storages"] = []any{s}
	}, true, true); err == nil || !strings.Contains(err.Error(), "Backup storage private key is missing.") || x.d.ByUUID("servers", "moved") != nil {
		t.Error("lost key of a storage", err)
	}
}

// Rows of other teams on the target are never taken, linked or replaced.
func TestImportOtherTeams(t *testing.T) {
	x, err := bring(t, func(x *arrival) {
		team := x.d.Create("teams", payload{"name": "other"}).ID()
		x.d.Create("integration_tokens", payload{"uuid": "token", "team_id": team, "name": "theirs", "provider": "cloudflare", "token": "theirs", "capabilities": []any{"dns"}})
		x.d.Create("private_keys", payload{"team_id": team, "name": "theirs", "private_key": x.key})
		x.d.Create("projects", payload{"uuid": "shop", "team_id": team, "name": "theirs"})
		x.d.Create("shared_environment_variables", payload{"team_id": 0, "type": "team", "key": "KEPT", "value": "here"})
		x.d.Create("shared_environment_variables", payload{"team_id": team, "type": "team", "key": "NEW", "value": "theirs"})
	}, func(b, _, _, r payload) {
		b["integration_tokens"] = []any{payload{"uuid": "token", "name": "ours", "provider": "cloudflare", "token": "ours", "capabilities": []any{"dns"}}}
		b["server"].(payload)["settings"] = payload{"cloudflare_tunnel_integration_token_uuid": "token"}
		b["shared_environment_variables"] = payload{"team": []any{payload{"key": "KEPT", "value": "there"}, payload{"key": "NEW", "value": "ours"}}}
		r["environment_variables"] = []any{payload{"key": "A", "value": "first"}, payload{"key": "A", "value": "last"}}
	}, true, true)
	if err != nil {
		t.Fatal(err)
	}
	d := x.d
	h := d.ByUUID("servers", "moved")
	token := d.One("integration_tokens", "name='ours'")
	key := d.Find("private_keys", h.Get("private_key_id"))
	if token == nil || token.UUID() == "token" || token.Int("team_id") != 0 || app.SettingsOf(d, h).Int("cloudflare_tunnel_integration_token_id") != token.ID() || key.Int("team_id") != 0 || key.Str("name") != "host" {
		t.Error("token or key of another team", token, key)
	}
	if env := d.Find("environments", x.app().Get("environment_id")); d.Find("projects", env.Get("project_id")).Int("team_id") != 0 {
		t.Error("project of another team")
	}
	contains(t, x.warnings, "Team shared variable KEPT already exists on this instance.")
	if d.One("shared_environment_variables", "team_id=0 AND key='KEPT'").Str("value") != "here" || d.One("shared_environment_variables", "team_id=0 AND key='NEW'").Str("value") != "ours" || strings.Contains(x.warnings, "NEW") {
		t.Error("team variables")
	}
	if rows := d.All("environment_variables", "resourceable_id=? AND key='A'", x.app().ID()); len(rows) != 1 || rows[0].Str("value") != "last" {
		t.Error("a repeated variable", rows)
	}

	x, err = bring(t, func(x *arrival) { // an archive of another team is not an archive for this one
		team := x.d.Create("teams", payload{"name": "other"}).ID()
		x.d.Create("servers", payload{"uuid": "moved", "name": "theirs", "ip": "192.0.2.91", "port": 22, "user": "root", "team_id": team, "private_key_id": 0, "server_metadata": payload{"transfer": payload{"status": "transferred"}}})
	}, nil, true, true)
	if err == nil || !strings.Contains(err.Error(), "A server with UUID moved already exists") || x.d.ByUUID("servers", "moved").Str("name") != "theirs" {
		t.Error("archive of another team", err)
	}

	setup := func(x *arrival) {
		archive := x.d.Create("servers", payload{"uuid": "moved", "name": "old", "ip": "192.0.2.90", "port": 22, "user": "root", "team_id": 0, "private_key_id": 0, "server_metadata": payload{"transfer": payload{"status": "transferred"}}})
		project := x.d.Create("projects", payload{"uuid": "shop", "team_id": 0, "name": "shop"})
		dest := x.d.One("standalone_dockers", "server_id=?", archive.ID())
		x.d.Create("applications", payload{"uuid": "site", "name": "old site", "git_repository": "x/y", "git_branch": "main", "build_pack": "nixpacks", "ports_exposes": "80", "environment_id": x.d.One("environments", "project_id=?", project.ID()).ID(), "destination_id": dest.ID(), "destination_type": app.Class("standalone_dockers")})
	}
	x, err = bring(t, setup, func(_, _, env, _ payload) {
		env["databases"] = []any{payload{"type": "Application", "uuid": "bad"}}
	}, true, true)
	if err == nil || x.d.ByUUID("servers", "moved").Str("name") != "old" || x.d.ByUUID("applications", "site") == nil {
		t.Error("a failed transfer back lost the archive", err)
	}
	x, err = bring(t, setup, nil, true, true)
	if err != nil || x.d.ByUUID("servers", "moved").Str("name") != "moved" || x.d.ByUUID("applications", "site").Str("name") != "site" || x.d.Count("projects", "uuid='shop'") != 1 {
		t.Error("the archive was not replaced", err)
	}
}

func TestImportDefaults(t *testing.T) {
	x, err := bring(t, nil, func(b, _, _, r payload) { // a bundle from before these fields
		r["attributes"].(payload)["health_check_response_text"] = "old text"
		r["environment_variables"] = []any{payload{"key": "OLD", "value": "a\\nb"}, payload{"key": "NEW", "value": "x", "uses_legacy_escaping": false}}
		r["persistent_storages"] = []any{payload{"uuid": "v1", "name": "v1", "mount_path": "/a"}, payload{"uuid": "v2", "name": "v2", "mount_path": "/b", "ignores_compose_driver_options": false}}
		b["image_scan_policies"] = []any{payload{"scope_kind": "server", "gate_enabled": true, "min_severity": "high"}, payload{"scope_kind": "application", "scope_uuid": "gone", "gate_mode": "on"}, payload{"scope_kind": "application", "scope_uuid": "site", "gate_enabled": "maybe"}}
		b["image_scan_ignores"] = []any{payload{"resource_kind": "application", "resource_uuid": "site", "vulnerability_id": "CVE-1", "reason": "ok"}, payload{"resource_kind": "application", "resource_uuid": "site", "vulnerability_id": "CVE-1", "reason": "ok"},
			payload{"resource_kind": "application", "resource_uuid": "gone", "vulnerability_id": "CVE-2", "reason": "ok"}, payload{"resource_kind": "application", "resource_uuid": "site", "package": "zlib", "reason": " "}}
		b["server"].(payload)["is_build_server"] = true
		b["server"].(payload)["settings"] = payload{"ssh_host_key": "", "ssh_host_key_trusted_at": "2026-01-01 00:00:00"}
	}, true, true)
	if err != nil {
		t.Fatal(err)
	}
	d, r := x.d, x.app()
	if !r.Null("health_check_response_text") || !d.One("environment_variables", "key='OLD'").Bool("uses_legacy_escaping") || d.One("environment_variables", "key='NEW'").Bool("uses_legacy_escaping") ||
		!d.ByUUID("local_persistent_volumes", "v1").Bool("ignores_compose_driver_options") || d.ByUUID("local_persistent_volumes", "v2").Bool("ignores_compose_driver_options") || r.Str("status") != "running:healthy" {
		t.Error("defaults of older bundles")
	}
	h := d.ByUUID("servers", "moved")
	if st := app.SettingsOf(d, h); st.Str("server_role") != "build" || !st.Null("ssh_host_key_trusted_at") || !st.Null("ssh_host_key_source") {
		t.Error("server settings", st)
	}
	if d.Count("image_scan_policies", "scope_id<>0") != 1 || !d.Exists("image_scan_policies", "scope_type=? AND scope_id=? AND gate_mode='strict'", app.Class("servers"), h.ID()) || d.Count("image_scan_ignores", "1") != 1 {
		t.Error("scan rules")
	}
	contains(t, x.warnings, "Vulnerability scan rules were not imported, because their server or application is not in the bundle.", "The vulnerability scan rules of application site were not imported", "The vulnerability ignore for CVE-2 was not imported, because its resource", "The vulnerability ignore for package zlib was not imported, because it is not valid.")

	x, err = bring(t, nil, func(b, _, _, r payload) {
		b["destinations"], r["destination_uuid"] = []any{payload{"uuid": "over", "type": "swarm", "network": "over"}}, "over"
		b["server"].(payload)["settings"] = payload{"is_swarm_manager": true}
	}, true, true)
	if err != nil || x.d.Exists("standalone_dockers", "server_id=?", x.d.ByUUID("servers", "moved").ID()) || x.app().Str("destination_type") != app.Class("swarm_dockers") {
		t.Error("a swarm got another network", err)
	}
}

func TestImportPictures(t *testing.T) {
	picture := func(size int, head string) payload {
		data := append([]byte(head), make([]byte, size)...)
		return payload{"content_base64": base64.StdEncoding.EncodeToString(data), "mime": "image/jpeg", "extension": "jpg"}
	}
	for name, tc := range map[string]struct {
		icon payload
		fail bool
		want string
	}{
		"JPEG": {picture(100, "\xFF\xD8\xFF\xE0"), false, ""}, "page": {picture(100, "<html><script>"), false, "it is not a JPEG image"}, "large": {picture(maxProjectIcon, "\xFF\xD8\xFF\xE0"), false, "larger than 2 MB"},
		"broken": {payload{"content_base64": "***"}, false, "its content is not valid"}, "storage": {picture(100, "\xFF\xD8\xFF\xE0"), true, "the icon storage of this instance is not available"},
	} {
		saved := false
		x, err := bring(t, func(x *arrival) {
			x.a.SaveProjectIcon = func(*store.Row, []byte) error {
				if tc.fail {
					return errors.New("full")
				}
				saved = true
				return nil
			}
		}, func(_, project, _, _ payload) { project["icon"] = tc.icon }, true, true)
		if err != nil || saved != (tc.want == "") || !strings.Contains(x.warnings, tc.want) || tc.want == "" && x.warnings != "" {
			t.Error(name, err, saved, x.warnings)
		}
	}
}

// The provider decides who owns a DNS record: only a record that still carries the mark of the source is taken over.
func TestImportDNS(t *testing.T) {
	record := payload{"uuid": "rec", "dns_provider_zone_uuid": "zone", "provider_record_id": "r1", "type": "A", "name": "web.example.test", "content": "192.0.2.90", "proxied": false, "ttl": 1, "owned": true,
		"ownership_comment": "managed-by: coolify source/rec", "references": []any{payload{"kind": "application", "uuid": "site"}, payload{"kind": "server", "uuid": "moved"}, payload{"kind": "application", "uuid": "elsewhere"}}}
	answer := func(comment, content string) string {
		return `{"success":true,"result":{"id":"r1","type":"A","name":"web.example.test","content":"` + content + `","comment":"` + comment + `"}}`
	}
	for name, tc := range map[string]struct {
		status int
		body   string
		owned  bool
	}{
		"source": {200, answer("managed-by: coolify source/rec", "192.0.2.90"), true}, "changed owner": {200, answer("mine", "192.0.2.90"), false}, "changed address": {200, answer("managed-by: coolify source/rec", "1.1.1.1"), false},
		"deleted": {404, `{"success":false}`, false}, "refused": {403, `{"success":false}`, false},
	} {
		var patched bool
		x, err := bring(t, func(x *arrival) {
			x.a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
				if r.Method == "PATCH" {
					patched = true
				}
				return tc.status, tc.body
			})
		}, func(b, _, _, _ payload) {
			b["integration_tokens"] = []any{payload{"uuid": "token", "name": "dns", "provider": "cloudflare", "token": "x", "capabilities": []any{"dns"}}}
			b["dns_zones"] = []any{payload{"uuid": "zone", "integration_token_uuid": "token", "name": "example.test", "provider_zone_id": "z1"}}
			b["managed_dns_records"] = []any{record, payload{"uuid": "lost", "name": "lost.example.test", "type": "A", "content": "192.0.2.90", "provider_record_id": "r2", "dns_provider_zone_uuid": "nowhere"}}
		}, true, true)
		if err != nil {
			t.Fatal(name, err)
		}
		r := x.d.ByUUID("managed_dns_records", "rec")
		if r.Bool("owned") != tc.owned || patched != tc.owned || x.d.Count("managed_dns_record_references", "1") != 2 || x.d.Count("managed_dns_records", "1") != 1 || strings.Contains(x.warnings, "web.example.test: this instance could not take ownership") == tc.owned {
			t.Error(name, r, patched, x.warnings)
		}
		contains(t, x.warnings, "DNS record lost.example.test: its DNS zone or resources were not imported")
	}
}

func TestImportCanvas(t *testing.T) {
	x, err := bring(t, nil, func(b, _, env, _ payload) {
		env["databases"] = []any{payload{"type": "StandaloneRedis", "uuid": "cache", "destination_uuid": "net", "attributes": payload{"name": "cache"}}}
		env["canvas_positions"] = payload{"site": payload{"x": 10, "y": 20}, "gone": payload{"x": 1, "y": 1}}
		end := func(kind, uuid string) payload { return payload{"kind": kind, "uuid": uuid} }
		env["resource_links"] = []any{payload{"source": end("application", "site"), "target": end("database", "cache"), "label": strings.Repeat("é", 80)}, payload{"source": end("application", "site"), "target": end("application", "gone")}}
	}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	links := x.d.All("resource_links", "1")
	env := x.d.Find("environments", x.app().Get("environment_id"))
	if len(links) != 1 || len([]rune(links[0].Str("label"))) != 64 || links[0].Int("source_id") != x.app().ID() {
		t.Error("links", links)
	}
	if positions := env.Map("canvas_positions"); len(positions) != 1 {
		t.Error("positions", positions, x.app().UUID())
	}
	contains(t, x.warnings, "A link between resources on the canvas of environment production was not imported")
}
