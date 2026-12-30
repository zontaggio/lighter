package server

import (
	"encoding/json"
	"fmt"
	"jangada/internal/remote"
	"net/http"
	"strings"
	"testing"

	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/sshkey"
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
	result, e := ImportHost(t.Context(), a, 0, b, true)
	if e != nil || result["claimed"] != true || result["server_uuid"] != "imported" {
		t.Fatal(e, result["warnings"])
	}
	h := a.DB.ByUUID("servers", "imported")
	if !strings.Contains(strings.Join(fake.Calls(), "\n"), "owner.json") || a.DB.Count("standalone_dockers", "server_id=?", h.ID()) != 2 || app.SettingsOf(a.DB, h).Str("server_role") != "deployment" {
		t.Fatal("import")
	}
	if _, e = ImportHost(t.Context(), a, 0, b, true); e == nil {
		t.Fatal("duplicate")
	}
	if released(a, h, `{"claim_id":"new","claimed_at":"2020-01-01T00:00:00Z","instance_url":"https://other.test"}`) {
		t.Fatal("stale marker")
	}
	if !released(a, h, `{"claim_id":"new","claimed_at":"2099-01-01T00:00:00Z","instance_url":"https://other.test"}`) || !app.SettingsOf(a.DB, h).Bool("force_disabled") {
		t.Fatal("new marker")
	}
	if _, err := ImportHost(t.Context(), a, 0, b, true); err != nil {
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
			return 201, fmt.Sprintf(`{"claimed":%t,"server_uuid":%q,"export_id":%q}`, claimed, h.UUID(), b["export_id"])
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
	vb := object(list(b["volume_backups"])[0])
	refs := vb["s3_storage_uuids"]
	vb["s3_storage_uuids"] = []any{"unknown"}
	if _, err := ImportHost(t.Context(), dst, 0, b, true); err == nil || d.ByUUID("servers", h.UUID()) != nil {
		t.Fatal("missing backup storage did not roll back")
	}
	vb["s3_storage_uuids"] = refs
	zoneRef := object(list(b["managed_dns_records"])[0])
	original := zoneRef["dns_provider_zone_uuid"]
	zoneRef["dns_provider_zone_uuid"] = "missing"
	if _, err := ImportHost(t.Context(), dst, 0, b, true); err == nil || d.ByUUID("servers", h.UUID()) != nil {
		t.Fatal("broken dependency did not roll back")
	}
	zoneRef["dns_provider_zone_uuid"] = original
	if _, err := ImportHost(t.Context(), dst, 0, b, true); err != nil {
		t.Fatal(err)
	}
	moved := d.ByUUID("servers", h.UUID())
	newApp := d.ByUUID("applications", appRow.UUID())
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
