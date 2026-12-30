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
