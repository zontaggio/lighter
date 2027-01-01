package server

import (
	"encoding/json"
	"fmt"
	"github.com/zontaggio/lighter/internal/remote"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/sshkey"
	"github.com/zontaggio/lighter/internal/store"
)

func TestImportHost(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	fake := &apptest.Remote{}
	a.Remote = fake
	a.URL = "https://example.test"
	key, _, e := sshkey.Generate(0)
	if e != nil {
		t.Fatal(e)
	}
	b := map[string]any{"schema_version": 1, "export_id": "transfer", "coolify_version": app.Version, "server": map[string]any{"name": "test", "ip": "192.0.2.56", "user": "root", "port": int64(22), "uuid": "imported", "server_role": "deployment"}, "private_key": map[string]any{"private_key": key, "uuid": "import-key"}, "destinations": []any{map[string]any{"uuid": "dest1", "network": "coolify"}, map[string]any{"uuid": "dest2", "network": "testnet"}}, "projects": []any{}}
	if errs := BundleErrors(b); len(errs) > 0 {
		t.Fatal(errs)
	}
	result, e := ImportHost(t.Context(), a, 0, b, true, true)
	if e != nil || result["claimed"] != true || result["server_uuid"] != "imported" {
		t.Fatal(e, result["warnings"])
	}
	h := a.DB.ByUUID("servers", "imported")
	if !strings.Contains(strings.Join(fake.Calls(), "\n"), "owner.json") || a.DB.Count("standalone_dockers", "server_id=?", h.ID()) != 2 || app.SettingsOf(a.DB, h).Str("server_role") != "deployment" {
		t.Fatal("import")
	}
	if _, e = ImportHost(t.Context(), a, 0, b, true, true); e == nil {
		t.Fatal("duplicate")
	}
	if released(a, h, `{"claim_id":"new","claimed_at":"2020-01-01T00:00:00Z","instance_url":"https://other.test"}`) {
		t.Fatal("stale marker")
	}
	if !released(a, h, `{"claim_id":"new","claimed_at":"2099-01-01T00:00:00Z","instance_url":"https://other.test"}`) || !app.SettingsOf(a.DB, h).Bool("force_disabled") {
		t.Fatal("new marker")
	}
	h = a.DB.Find("servers", h.ID())
	if Validate(t.Context(), a, h, true, 0) == nil {
		t.Error("validated transferred host")
	}
	if _, err := ImportHost(t.Context(), a, 0, b, true, true); err != nil {
		t.Fatal(err)
	}
	if returned := a.DB.ByUUID("servers", "imported"); returned == nil || Transferred(returned) {
		t.Fatal("archive was not replaced")
	}
}

func TestMigrateHost(t *testing.T) {
	for _, claimed := range []bool{false, true} {
		a := apptest.New(t)
		Register(a)
		a.Remote = &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Stdout: "up"} }}
		h := a.DB.Create("servers", map[string]any{"name": "test", "ip": "192.0.2.71", "team_id": 0, "user": "root", "port": 22, "private_key_id": 0})
		a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
			if r.Header.Get("Authorization") != "Bearer simulated-token" {
				t.Error("authorization")
			}
			if r.Method == "GET" {
				return 200, `{"checks":[{"ok":true}]}`
			}
			var payload map[string]any
			json.NewDecoder(r.Body).Decode(&payload)
			b := object(payload["bundle"])
			if len(BundleErrors(b)) != 0 || object(b["server"])["uuid"] != h.UUID() {
				t.Error("bundle")
			}
			return 201, fmt.Sprintf(`{"claimed":%t,"server_uuid":%q,"export_id":%q,"warnings":[%q]}`, claimed, h.UUID(), b["export_id"], strings.Repeat("x", 100000))
		})
		if _, e := StartMigration(t.Context(), a, h, "https://target.test", "simulated-token"); e != nil {
			t.Fatal(e)
		}
		raw := a.DB.Value("SELECT args FROM jobs WHERE kind='migrate_server_to_instance'").(string)
		if strings.Contains(raw, "simulated-token") {
			t.Fatal("unencrypted job")
		}
		a.Jobs.Drain()
		current := a.DB.Find("servers", h.ID())
		if meta, _ := json.Marshal(current.Map("server_metadata")); len(meta) > 65536 {
			t.Fatal("unbounded migration state")
		}
		status := object(current.Map("server_metadata")["migration"])["status"]
		if Transferred(current) != claimed || claimed != (status == "succeeded") {
			t.Fatal("handoff", claimed, status)
		}
	}
}

func TestParkDNS(t *testing.T) {
	a := apptest.New(t)
	a.Remote = &apptest.Remote{}
	a.URL = "https://example.test"
	d := a.DB
	h := d.Create("servers", map[string]any{"name": "server", "team_id": 0, "ip": "192.0.2.10", "private_key_id": 0})
	token := d.Create("integration_tokens", map[string]any{"team_id": 0, "provider": "cloudflare", "name": "test", "token": "dummy", "capabilities": []string{"dns"}})
	zone := d.Create("dns_provider_zones", map[string]any{"integration_token_id": token.ID(), "provider_zone_id": "zone", "name": "example.test"})
	r := d.Create("managed_dns_records", map[string]any{"team_id": 0, "name": "host.example.test", "type": "A", "content": "8.8.8.8", "owned": true, "integration_token_id": token.ID(), "dns_provider_zone_id": zone.ID(), "provider_record_id": "record"})
	d.Create("managed_dns_record_references", map[string]any{"resource_type": app.Class("servers"), "resource_id": h.ID(), "managed_dns_record_id": r.ID()})
	MarkTransferred(a, h, "https://other.test", "id", false)
	if d.Find("managed_dns_records", r.ID()).Bool("owned") {
		t.Fatal("still owned")
	}
	a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
		return 200, `{"result":{"type":"A","name":"host.example.test","content":"8.8.8.8","comment":"managed-by: coolify other/` + r.UUID() + `"}}`
	})
	if _, err := Claim(t.Context(), a, d.Find("servers", h.ID())); err != nil || !d.Find("managed_dns_records", r.ID()).Bool("owned") {
		t.Fatal("take back", err)
	}
}

func TestTransferWorkloads(t *testing.T) {
	src, dst := apptest.New(t), apptest.New(t)
	Register(dst)
	dst.URL = "https://target.test"
	dst.Remote = &apptest.Remote{}
	db := src.DB
	key, _, _ := sshkey.Generate(0)
	token := db.Create("cloud_provider_tokens", payload{"team_id": 0, "name": "Example", "provider": "hetzner", "token": "fake"})
	h := db.Create("servers", payload{"ip": "192.0.2.61", "name": "Example", "team_id": 0, "private_key_id": 0, "port": 22, "user": "root", "cloud_provider_token_id": token.ID(), "hetzner_server_id": "123"})
	dest := db.One("standalone_dockers", "server_id=?", h.ID())
	project := db.Create("projects", payload{"name": "Imported", "team_id": 0})
	env := db.One("environments", "project_id=?", project.ID())
	db.Create("shared_environment_variables", payload{"team_id": 0, "server_id": h.ID(), "type": "server", "key": "COLOR", "value": "{{ team.PRIMARY }}"})
	db.Create("shared_environment_variables", payload{"team_id": 0, "type": "team", "key": "PRIMARY", "value": "green"})
	db.Create("shared_environment_variables", payload{"team_id": 0, "type": "team", "key": "UNUSED", "value": "red"})
	appRow := db.Create("applications", payload{"name": "API", "git_repository": "repo", "git_branch": "main", "build_pack": "nixpacks", "environment_id": env.ID(), "destination_id": dest.ID(), "destination_type": app.Class("standalone_dockers")})
	db.Create("environment_variables", payload{"key": "PORT", "value": "8123", "resourceable_id": appRow.ID(), "resourceable_type": app.Class("applications")})
	vol := db.Create("local_persistent_volumes", payload{"name": "data", "mount_path": "/data", "resource_id": appRow.ID(), "resource_type": app.Class("applications")})
	pg := db.Create("standalone_postgresqls", payload{"name": "db", "postgres_password": "test", "environment_id": env.ID(), "destination_id": dest.ID(), "destination_type": app.Class("standalone_dockers")})
	db.Create("scheduled_tasks", payload{"team_id": 0, "application_id": appRow.ID(), "name": "task", "command": "echo ok", "frequency": "daily"})
	db.Create("application_previews", payload{"application_id": appRow.ID(), "pull_request_id": 7, "pull_request_html_url": "https://example.test/7"})
	tag := db.Create("tags", payload{"team_id": 0, "name": "web"})
	db.Exec("INSERT INTO taggables(tag_id,taggable_type,taggable_id) VALUES(?,?,?)", tag.ID(), app.Class("applications"), appRow.ID())
	replica := db.Create("s3_storages", payload{"team_id": 0, "name": "replica", "key": "example", "secret": "example"})
	storage := db.Create("s3_storages", payload{"team_id": 0, "skip_tls_verification": true, "name": "backup", "key": "example", "secret": "example"})
	db.Create("scheduled_database_backups", payload{"team_id": 0, "frequency": "daily", "database_type": app.Class(pg.T.Name), "database_id": pg.ID(), "s3_storage_id": storage.ID(), "save_s3": true})
	db.Create("scheduled_volume_backups", payload{"team_id": 0, "frequency": "weekly", "backupable_type": app.Class(vol.T.Name), "backupable_id": vol.ID(), "s3_storage_id": storage.ID(), "save_s3": true})
	for _, kind := range []string{"database", "volume"} {
		base := "scheduled_" + kind + "_backup"
		for _, id := range []int64{replica.ID(), storage.ID()} {
			db.Create(base+"_s3_storage", payload{base + "_id": db.One(base+"s", "1").ID(), "s3_storage_id": id})
		}
	}
	svc := db.Create("services", payload{"name": "web", "environment_id": env.ID(), "server_id": h.ID(), "destination_id": dest.ID(), "destination_type": app.Class("standalone_dockers"), "docker_compose_raw": "services: {}"})
	db.Create("service_applications", payload{"name": "front", "service_id": svc.ID()})
	dns := db.Create("integration_tokens", payload{"name": "dns", "provider": "cloudflare", "team_id": 0, "token": "dummy", "capabilities": []any{}})
	if _, err := app.CreateCA(db, h.ID()); err != nil {
		t.Fatal(err)
	}
	db.Create("image_scan_policies", payload{"scope_type": app.Class("teams"), "scope_id": 0, "gate_mode": "strict"})
	db.Create("image_scan_policies", payload{"scope_type": app.Class("applications"), "scope_id": appRow.ID(), "count_medium": true})
	db.Create("image_scan_ignores", payload{"team_id": 0, "resource_type": app.Class(pg.T.Name), "resource_id": pg.ID(), "package": "test", "reason": "fixture"})
	secret := db.Create("integration_tokens", payload{"name": "secret", "provider": "infisical", "team_id": 0, "token": "example", "capabilities": []any{}})
	db.Create("secret_manager_links", payload{"integration_token_id": secret.ID(), "resourceable_type": app.Class("applications"), "resourceable_id": appRow.ID(), "settings": payload{"path": "test"}})
	zone := db.Create("dns_provider_zones", payload{"integration_token_id": dns.ID(), "name": "example.test", "provider_zone_id": "test"})
	record := db.Create("managed_dns_records", payload{"team_id": 0, "integration_token_id": dns.ID(), "dns_provider_zone_id": zone.ID(), "provider_record_id": "record", "type": "A", "name": "web.example.test", "content": "192.0.2.61", "owned": true})
	db.Create("managed_dns_record_references", payload{"managed_dns_record_id": record.ID(), "resource_type": app.Class("applications"), "resource_id": appRow.ID()})
	b := payload{"server": selected(h, "name ip user port uuid"), "private_key": payload{"private_key": key, "uuid": "key"}, "destinations": []any{selected(dest, "uuid name network")}, "projects": []any{}, "export_id": "test", "coolify_version": app.Version, "schema_version": 1}
	if err := exportWorkloads(db, h, b); err != nil {
		t.Fatal(err)
	}
	d := dst.DB
	d.Create("s3_storages", payload{"team_id": 0, "name": "unrelated", "key": "example", "secret": "example"})
	d.Create("projects", payload{"team_id": 0, "name": "Other"})
	d.Create("servers", payload{"ip": "192.0.2.62", "name": "Other", "port": 22, "private_key_id": 0, "team_id": 0, "user": "root"})
	taken := d.Create("projects", payload{"team_id": 0, "name": "Taken"})
	conflict := d.Create("services", payload{"uuid": svc.UUID(), "name": "taken", "server_id": 0, "environment_id": d.One("environments", "project_id=?", taken.ID()).ID(), "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "docker_compose_raw": "services: {}"})
	if _, err := ImportHost(t.Context(), dst, 0, b, true, true); err == nil || !strings.Contains(err.Error(), "service UUID") || d.ByUUID("servers", h.UUID()) != nil || d.ByUUID("projects", project.UUID()) != nil {
		t.Fatal("a UUID that is in use did not roll back the import", err)
	}
	d.Purge(conflict)
	if _, err := ImportHost(t.Context(), dst, 0, b, true, true); err != nil {
		t.Fatal(err)
	}
	moved := d.ByUUID("servers", h.UUID())
	newApp := d.ByUUID("applications", appRow.UUID())
	if app.CA(d, moved.ID()) == nil || app.CA(d, moved.ID()).Str("ssl_certificate") != app.CA(db, h.ID()).Str("ssl_certificate") {
		t.Fatal("CA not restored")
	}
	if !d.Exists("image_scan_policies", "scope_type=? AND scope_id=? AND gate_mode='strict'", app.Class("servers"), moved.ID()) || !d.Exists("image_scan_policies", "scope_type=? AND scope_id=? AND count_medium=1", app.Class("applications"), newApp.ID()) || !d.Exists("image_scan_ignores", "resource_type=? AND resource_id=?", app.Class(pg.T.Name), d.ByUUID(pg.T.Name, pg.UUID()).ID()) {
		t.Fatal("scan settings not restored")
	}
	if !d.Exists("secret_manager_links", "resourceable_id=? AND integration_token_id=?", newApp.ID(), d.ByUUID("integration_tokens", secret.UUID()).ID()) {
		t.Fatal("secret link not restored")
	}
	checks := map[string]bool{}
	backupChecks(d, moved, func(kind, id, label string) { checks[id] = true })
	if len(checks) != 2 || !checks[storage.UUID()] || !checks[replica.UUID()] {
		t.Fatal("backup checklist", checks)
	}
	if moved.ID() == h.ID() || newApp.Int("environment_id") == env.ID() || app.ServerOf(d, newApp).ID() != moved.ID() || d.Find("cloud_provider_tokens", moved.Int("cloud_provider_token_id")).UUID() != token.UUID() {
		t.Fatal("source identifiers were not remapped")
	}
	for _, table := range []string{"applications", "services", "standalone_postgresqls"} {
		if len(Resources(d, moved, table)) != 1 {
			t.Fatal(table)
		}
	}
	for _, table := range []string{"environment_variables", "local_persistent_volumes", "managed_dns_record_references", "service_applications"} {
		if !d.Exists(table, "1") {
			t.Fatal(table)
		}
	}
	if !d.Exists("scheduled_tasks", "application_id=?", newApp.ID()) || !d.Exists("application_previews", "application_id=? AND pull_request_id=7", newApp.ID()) || !d.Exists("taggables", "taggable_id=?", newApp.ID()) {
		t.Fatal("task, tag or preview missing")
	}
	for _, kind := range []string{"database", "volume"} {
		b := d.One("scheduled_"+kind+"_backups", "1")
		if b == nil || d.Find("s3_storages", b.Int("s3_storage_id")).UUID() != storage.UUID() || !d.Exists("scheduled_"+kind+"_backup_s3_storage", "s3_storage_id=?", b.Int("s3_storage_id")) {
			t.Fatal(kind, "backup storage")
		}
		if !b.Bool("save_s3") || !d.Find("s3_storages", b.Int("s3_storage_id")).Bool("skip_tls_verification") || !d.Exists("scheduled_"+kind+"_backup_s3_storage", "s3_storage_id=?", d.ByUUID("s3_storages", replica.UUID()).ID()) {
			t.Fatal(kind, "lost secondary storage or TLS setting")
		}
	}
	if !d.Exists("shared_environment_variables", "type='team' AND key='PRIMARY'") || d.Exists("shared_environment_variables", "key='UNUSED'") {
		t.Fatal("team variable selection")
	}
	if !d.Exists("shared_environment_variables", "server_id=? AND key='COLOR'", moved.ID()) {
		t.Fatal("server variable")
	}
}

func TestTransferWebhook(t *testing.T) {
	a := apptest.New(t)
	a.URL = "https://instance.test"
	h := a.DB.Find("servers", 0)
	material, _, err := sshkey.Generate(2048)
	if err != nil {
		t.Fatal(err)
	}
	key := a.DB.Create("private_keys", payload{"team_id": 0, "name": "App signing key", "private_key": material})
	src := a.DB.Create("github_apps", payload{"name": "example", "team_id": 0, "api_url": "https://api.github.com", "html_url": "https://github.com", "app_id": 2, "private_key_id": key.ID(), "is_public": false})
	target := "https://previous.test"
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		if r.URL.Path != "/app/hook/config" || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			t.Error("unexpected request")
		}
		if r.Method == "PATCH" {
			var data payload
			json.NewDecoder(r.Body).Decode(&data)
			target, _ = data["url"].(string)
		}
		return 200, fmt.Sprintf(`{"url":%q}`, target)
	})
	item := payload{"type": "github_app_webhook", "key": "hook", "subject": src.UUID()}
	a.DB.Update(h, payload{"server_metadata": payload{"transfer": payload{"finish": payload{"started_at": time.Now().UTC().Format(time.RFC3339), "items": []any{item}}}}})
	if status, _ := checkItem(t.Context(), a, h, item); status != "action" {
		t.Fatal(status)
	}
	if err := FinishStep(t.Context(), a, h, "hook", "fix", 0); err != nil {
		t.Fatal(err)
	}
	if status, _ := checkItem(t.Context(), a, h, item); status != "ok" || target != "https://instance.test/webhooks/source/github/events" {
		t.Fatal(status, target)
	}

	a.HTTP = apptest.HTTP(func(*http.Request) (int, string) { return 503, "{}" })
	for typ, kind := range map[string]string{"github_app_webhook": "github_app", "gitlab_webhook": "gitlab_app", "manual_webhook": "application"} {
		item["type"] = typ
		for _, delta := range []int64{-10, 10} {
			a.DB.Exec("INSERT OR REPLACE INTO transfer_webhooks(kind,uuid,seen_at) VALUES(?,?,?)", kind, src.UUID(), time.Now().Unix()+delta)
			if status, _ := checkItem(t.Context(), a, h, item); (status == "ok") != (delta > 0) {
				t.Error(typ, status, delta)
			}
		}
	}
}

func TestBundleErrors(t *testing.T) {
	if len(BundleErrors(payload{})) != 7 {
		t.Error("missing fields")
	}
	for _, v := range []payload{{"schema_version": 2}, {"coolify_version": "99.0.0"}, {"private_key": payload{}}, {"server": payload{}}} {
		if len(BundleErrors(v)) < 7 {
			t.Error(v)
		}
	}
}

func TestPreviewOwnership(t *testing.T) {
	a := apptest.New(t)
	db := a.DB
	h := db.Find("servers", 0)
	project := db.Create("projects", payload{"team_id": 0, "name": "preview"})
	env := db.One("environments", "project_id=?", project.ID())
	create := func(name string) *store.Row {
		return db.Create("applications", payload{"name": name, "build_pack": "nixpacks", "git_repository": "repo", "git_branch": "main", "environment_id": env.ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": 0})
	}
	old, next := create("old"), create("next")
	const domain = "https://pr.example.test"
	preview := db.Create("application_previews", payload{"application_id": old.ID(), "fqdn": domain, "pull_request_id": 42, "pull_request_html_url": "https://example.test/42"})
	volume := db.Create("local_persistent_volumes", payload{"name": "data", "mount_path": "/data", "resource_type": app.Class("application_previews"), "resource_id": preview.ID()})
	data := payload{"uuid": preview.UUID(), "fqdn": domain, "pull_request_id": 42, "pull_request_html_url": "https://example.test/42"}
	imp := importer{db: db, host: h, preserve: true, adopt: true, records: map[string]*store.Row{}}
	other := db.Create("teams", payload{"name": "other"})
	db.Update(project, payload{"team_id": other.ID()})
	for _, archived := range []bool{false, true} {
		if archived {
			db.Exec("UPDATE application_previews SET deleted_at=CURRENT_TIMESTAMP WHERE id=?", preview.ID())
		}
		for _, preserve := range []bool{true, false} {
			imp.preserve = preserve
			if _, err := imp.preview(next, data); err == nil {
				t.Fatal("foreign preview accepted", archived, preserve)
			}
		}
	}
	db.Update(project, payload{"team_id": 0})
	imp.preserve = true
	moved, err := imp.preview(next, data)
	if err != nil || moved.ID() != preview.ID() || moved.Int("application_id") != next.ID() || !moved.Null("deleted_at") || db.Find("local_persistent_volumes", volume.ID()).Int("resource_id") != moved.ID() {
		t.Fatal("handoff", err)
	}
	data["uuid"] = store.NewID()
	data["pull_request_id"] = 43
	if _, err := imp.preview(old, data); err != nil || !db.Find("application_previews", moved.ID()).Null("fqdn") {
		t.Fatal("same-team domain", err)
	}
}

func TestBundleFields(t *testing.T) {
	attrs, db, settings := payload{}, payload{}, payload{}
	preview := payload{}
	env := payload{"applications": []any{payload{"attributes": attrs, "previews": []any{preview}}}, "databases": []any{payload{"attributes": db}}}
	storage := payload{"endpoint": "https://93.184.216.34", "bucket": "backups"}
	cert := payload{"common_name": "database", "subject_alternative_names": []any{"DNS:db", "IP:10.0.0.5"}}
	volume := payload{"s3_storage_uuids": []any{"abc_DEF-123", "9efac021-1e0c-4746-a938-1476f014a80f"}}
	b := payload{"server": payload{"settings": settings}, "projects": []any{payload{"environments": []any{env}}}, "s3_storages": []any{storage, payload{"type": "sftp", "endpoint": "sftp://93.184.216.34:2222/backups"}}, "ssl_certificates": []any{cert, payload{"common_name": "Coolify CA Certificate", "is_ca_certificate": true}}, "volume_backups": []any{volume}}
	for _, ports := range []string{"", "5432:5432, 8080:80,", "5432", "127.0.0.1:8000-8010:8000-8010/udp,[::1]::80"} {
		db["ports_mappings"] = ports
		db["public_port"] = "543"
		attrs["docker_compose_domains"] = `{"web":{"domain":"https://app.example.com"},"db":{"domain":""}}`
		if errs := contentErrors(b); len(errs) > 0 {
			t.Fatal(ports, errs)
		}
	}
	for _, tc := range []struct {
		m     payload
		key   string
		value any
	}{
		{db, "ports_mappings", "5432:5432\nprivileged: true"}, {db, "ports_mappings", []any{"80:80"}}, {db, "ports_mappings", "abc:def"}, {db, "public_port", 0}, {db, "public_port", "70000"},
		{settings, "patch_check_frequency", "*/-1 * * * *"}, {settings, "server_disk_usage_check_frequency", "*/-1 * * * *"}, {settings, "docker_cleanup_frequency", "59-1e400 * * * *"},
		{attrs, "http_basic_auth_bcrypt_cost", 31}, {attrs, "http_basic_auth_argon2id_memory_cost", 1048576}, {attrs, "http_basic_auth_argon2id_time_cost", 32767},
		{preview, "docker_compose_domains", `{"web":{"domain":"https://demo.test,ftp://demo.test"}}`}, {attrs, "docker_compose_domains", `{"web":{"domain":"ftp://demo.test"}}`},
		{cert, "common_name", "a$b"}, {cert, "subject_alternative_names", []any{"DNS:abc\ndef"}}, {cert, "subject_alternative_names", "DNS:db"},
		{storage, "endpoint", "http://localhost:9000"}, {storage, "endpoint", "http://10.0.0.1"}, {storage, "endpoint", nil}, {storage, "type", "sftp"}, {storage, "bucket", "../data"},
		{volume, "s3_storage_uuids", []any{"ok", "../../x"}},
	} {
		old := tc.m[tc.key]
		tc.m[tc.key] = tc.value
		if errs := contentErrors(b); len(errs) == 0 {
			t.Error(tc.key, tc.value)
		}
		tc.m[tc.key] = old
	}
}

func TestTransferSettings(t *testing.T) {
	a, dst := apptest.New(t), apptest.New(t)
	Register(a)
	Register(dst)
	a.Remote = &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Stdout: "up"} }}
	dst.URL = "https://target.test"
	dst.Remote = &apptest.Remote{}
	key, _, _ := sshkey.Generate(0)
	k := a.DB.Create("private_keys", payload{"team_id": 0, "name": "test", "private_key": key})
	h := a.DB.Create("servers", payload{"name": "test", "ip": "192.0.2.67", "team_id": 0, "user": "root", "port": 22, "private_key_id": k.ID()})
	settings := payload{"public_ipv4": "95.217.1.10", "public_ipv6": "2a01:4f8::10", "patch_check_frequency": "daily", "server_disk_usage_check_frequency": "0 12 * * *", "docker_cleanup_frequency": "weekly", "is_auto_security_updates_enabled": true, "auto_security_updates_time": "04:30"}
	a.DB.Update(app.SettingsOf(a.DB, h), settings)
	a.DB.Update(app.SettingsOf(a.DB, h), payload{"patch_check_error": "old"})
	fail := "GET"
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		if r.Method == fail {
			return 422, strings.Repeat("é", 500000)
		}
		if r.Method == "GET" {
			return 200, `{"checks":[{"ok":true}]}`
		}
		var data payload
		json.NewDecoder(r.Body).Decode(&data)
		b := object(data["bundle"])
		current := object(a.DB.Find("servers", h.ID()).Map("server_metadata")["migration"])
		if b["export_id"] == nil || current["export_id"] != b["export_id"] {
			t.Error("missing export id before send")
		}
		if errs := BundleErrors(b); len(errs) > 0 {
			t.Error(errs)
			return 422, ""
		}
		if _, err := ImportHost(t.Context(), dst, 0, b, true, true); err != nil {
			t.Error(err)
			return 422, ""
		}
		return 201, fmt.Sprintf(`{"claimed":true,"server_uuid":%q,"export_id":%q}`, h.UUID(), b["export_id"])
	})
	for _, method := range []string{"GET", "POST", ""} {
		fail = method
		_, err := StartMigration(t.Context(), a, h, dst.URL, "simulated")
		if (err != nil) != (method == "GET") {
			t.Fatal(err)
		}
		a.Jobs.Drain()
		h = a.DB.Find("servers", h.ID())
		m := object(h.Map("server_metadata")["migration"])
		raw, _ := json.Marshal(m)
		if method != "" && (m["status"] != "failed" || !strings.Contains(store.String(m["error"]), "HTTP 422") || len(raw) > 65536) {
			t.Fatal(method, string(raw))
		}
	}
	moved := dst.DB.ByUUID("servers", h.UUID())
	if moved == nil {
		t.Fatal("missing imported host")
	}
	st := app.SettingsOf(dst.DB, moved)
	for field, want := range settings {
		if st.Str(field) != store.String(want) {
			t.Error(field, st.Get(field), want)
		}
	}
	if !st.Blank("patch_check_error") {
		t.Error("transferred transient error")
	}
}

func TestSingleBackupDestination(t *testing.T) {
	d := apptest.New(t).DB
	s := d.Create("s3_storages", payload{"team_id": 0, "name": "old", "key": "example", "secret": "example"})
	i := importer{db: d, host: d.Find("servers", 0), records: map[string]*store.Row{"s3_storages:" + s.UUID(): s}}
	for _, volume := range []bool{true, false} {
		base, _ := backupTables(volume)
		table := "standalone_postgresqls"
		if volume {
			table = "local_persistent_volumes"
		}
		if err := i.backup(d.New(table, payload{"id": 1}), payload{"s3_storage_uuid": s.UUID(), "frequency": "daily", "save_s3": true}, volume); err != nil {
			t.Fatal(err)
		}
		b := d.One(base+"s", "1")
		if b.Int("s3_storage_id") != s.ID() || !d.Exists(base+"_s3_storage", "s3_storage_id=?", s.ID()) {
			t.Error(base)
		}
	}
}
