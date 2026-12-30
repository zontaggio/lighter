package server

import (
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/store"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTraefikVersions(t *testing.T) {
	for image, want := range map[string]string{"traefik:v3.6": "v3.6", "traefik:3.6.0": "3.6.0", "traefik:latest": "latest", "traefik:v3.5.1": "v3.5.1", "traefik:3.6": "3.6", "traefik": "", "": "", "TRAEFIK:v3.6": "v3.6", "registry.example.org/library/traefik:v3.6": "v3.6", "other:3.6.0": ""} {
		if tag := traefikTag(image); tag != want {
			t.Error(image, tag)
		}
	}
	a := apptest.New(t)
	Register(a)
	a.Jobs.Register("notify", app.Kind{Run: func(app.Job) error { return nil }})
	versions := map[string]any{"v3.9": "3.9.5", "v3.10": "v3.10.2"}
	for current, kind := range map[string]string{"2.11.59": "minor_upgrade", "3.9.5": "minor_upgrade", "3.10.0": "patch_update", "3.10.2": "", "3.10.3": "", "3.11.0": ""} {
		info := traefikUpdate(current, versions)
		if kind == "" && info != nil || kind != "" && info["type"] != kind {
			t.Error(current, info)
		}
	}
	h := a.DB.Find("servers", 0)
	SetProxy(a.DB, h, map[string]any{"type": "TRAEFIK", "status": "running"})
	image := "traefik:v3.9.1"
	a.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "inspect") {
			return remote.Result{Stdout: image}
		}
		return remote.Result{Stdout: "Version: 3.9.1"}
	}}
	j := app.Job{Context: t.Context()}
	checkTraefik(a, h, j, versions)
	checkTraefik(a, h, j, versions)
	if len(a.DB.Rows("SELECT 1 FROM jobs WHERE kind='notify'")) != 1 {
		t.Fatal("notification count")
	}
	image = "traefik:latest"
	checkTraefik(a, h, j, versions)
	if !h.Null("traefik_outdated_info") {
		t.Fatal("latest")
	}
}
func TestRenewCertificate(t *testing.T) {
	a := apptest.New(t)
	h := a.DB.Find("servers", 0)
	p := a.DB.Create("projects", map[string]any{"name": "p", "team_id": 0})
	env := a.DB.One("environments", "project_id=?", p.ID())
	db := a.DB.Create("standalone_postgresqls", map[string]any{"name": "db", "environment_id": env.ID(), "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "postgres_password": "test"})
	if _, e := app.CreateCA(a.DB, 0); e != nil {
		t.Fatal(e)
	}
	old, e := app.CreateCertificate(a.DB, db, h, "db", nil, "/db", "/certs", false)
	if e != nil {
		t.Fatal(e)
	}
	if e = regenerate(a, app.Job{}); e != nil || a.DB.Find("ssl_certificates", old.ID()) == nil {
		t.Fatal("premature renewal", e)
	}
	other := a.DB.Create("servers", payload{"name": "remote", "team_id": 0, "ip": "192.0.2.40", "user": "root", "private_key_id": 0, "port": 22})
	if _, err := app.CreateCA(a.DB, other.ID()); err != nil {
		t.Fatal(err)
	}
	remoteDB := a.DB.Create("standalone_postgresqls", payload{"name": "remote", "environment_id": env.ID(), "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "postgres_password": "test"})
	remoteCert, err := app.CreateCertificate(a.DB, remoteDB, other, "remote", nil, "/remote", "/certs", false)
	if err != nil {
		t.Fatal(err)
	}
	a.DB.Update(old, payload{"subject_alternative_names": nil, "valid_until": "2020-01-01 00:00:00"})
	a.DB.Update(remoteCert, payload{"valid_until": "2020-01-01 00:00:00"})
	if e = regenerate(a, app.Job{}); e != nil {
		t.Fatal(e)
	}
	renewed := a.DB.One("ssl_certificates", "resource_id=?", db.ID())
	if renewed == nil || renewed.Str("ssl_certificate") == old.Str("ssl_certificate") || a.DB.Count("local_file_volumes", "resource_id=?", db.ID()) != 2 {
		t.Fatal("renewal")
	}
	remoteCert = a.DB.One("ssl_certificates", "resource_id=?", remoteDB.ID())
	if !remoteCert.Time("valid_until").After(store.Now()) {
		t.Fatal("skipped renewal after certificate without SANs")
	}
	if _, err := app.CreateCA(a.DB, 0); err != nil {
		t.Fatal(err)
	}
	if err := regenerate(a, app.Job{Args: payload{"server": 0, "force_regeneration": true}}); err != nil {
		t.Fatal(err)
	}
	if a.DB.Find("ssl_certificates", renewed.ID()) != nil || a.DB.Find("ssl_certificates", remoteCert.ID()) == nil {
		t.Fatal("wrong server renewed")
	}
}

func TestServerMaintenance(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	db := a.DB
	h := db.Find("servers", 0)
	db.Update(app.SettingsOf(db, h), payload{"is_reachable": true, "is_usable": true})
	SetProxy(db, h, payload{"type": "TRAEFIK", "status": "running"})
	fake := &apptest.Remote{Reply: func(cmd string) remote.Result { return remote.Result{Stdout: "traefik:v3.8.0"} }}
	a.Remote = fake
	a.Jobs.Push("close_server_data_directories", payload{"dry_run": true})
	a.Jobs.Drain()
	if len(fake.Calls()) != 0 {
		t.Error("dry run opened a connection")
	}
	a.Jobs.Push("close_server_data_directories", nil)
	if a.Jobs.Kind("check_traefik_version").Tries != 3 {
		t.Error("retry count")
	}
	a.Jobs.Push("check_traefik_version", nil)
	a.Jobs.Drain()
	commands := strings.Join(fake.Calls(), "\n")
	if !strings.Contains(commands, "chmod 700") || !strings.Contains(commands, "inspect") {
		t.Error(commands)
	}
	other := db.Create("servers", payload{"name": "Other", "ip": "192.0.2.66", "team_id": 0, "user": "deploy", "private_key_id": 0, "port": 22})
	db.Update(app.SettingsOf(db, other), payload{"is_reachable": true, "is_usable": true})
	a.Jobs.Push("close_server_data_directory", payload{"server": other.ID()})
	a.Jobs.Drain()
	if len(fake.Calls()) != 0 {
		t.Error("changed permissions for a non-root account")
	}
}

func TestServerTransitions(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	db := a.DB
	h := db.Find("servers", 0)
	SetProxy(db, h, payload{"type": "TRAEFIK", "force_stop": true, "last_saved_proxy_configuration": DefaultProxy(a, h)})
	fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "uptime") {
			return remote.Result{Stdout: "up"}
		}
		return remote.Result{}
	}}
	a.Remote = fake
	db.Update(h, payload{"server_metadata": payload{"transfer": payload{"finish": newChecklist(db, h)}}})
	a.Jobs.Push("check_transfer_finish_steps", payload{"server": 0})
	a.Jobs.Push("restart_proxy", payload{"server": 0})
	a.Jobs.Drain()
	calls := strings.Join(fake.Calls(), "\n")
	if !strings.Contains(calls, " pull") || strings.Index(calls, "docker stop") < strings.Index(calls, " pull") {
		t.Error("must pull before stopping")
	}
	items := list(FinishState(db.Find("servers", 0))["items"])
	if object(items[0])["status"] != "ok" || object(items[2])["status"] != "pending" {
		t.Error(items)
	}
}

func TestTraefikBranches(t *testing.T) {
	branches := app.TraefikVersions()
	for k, min := range map[string]string{"v3.8": "3.8.0", "v3.7": "3.7.20", "v3.6": "3.6.23", "v2.11": "2.11.52"} {
		if branches[k] == "" || newerVersion(min, branches[k]) {
			t.Error(k, branches[k])
		}
	}
}

func TestTraefikWarnings(t *testing.T) {
	a := apptest.New(t)
	os.WriteFile(filepath.Join(a.DataDir, "versions.json"), []byte(`{"stable":{"traefik":{"v3.7":"3.7.99"}}}`), 0o600)
	h := a.DB.Create("servers", payload{"name": "edge", "ip": "192.0.2.8", "team_id": 0, "private_key_id": 0})
	image := func(tag string) string { return "services:\n  traefik:\n    image: 'traefik:" + tag + "' # note" }
	for _, tc := range []struct {
		detected    string
		proxy       payload
		patch, next string
	}{
		{"3.6.1", payload{"type": "TRAEFIK", "status": "running"}, "Running version v3.6.1. The latest patch for this branch is v3.6.25", "v3.8 is available"},
		{"", payload{"type": "TRAEFIK", "status": "running", "last_saved_proxy_configuration": image("v3.7.5")}, "Configured image v3.7.5. The latest patch for this branch is v3.7.99", "v3.8 is available"},
		{"", payload{"type": "TRAEFIK", "status": "running", "last_saved_settings": "new", "last_applied_settings": "old", "last_saved_proxy_configuration": image("v3.6.5")}, "", ""},
		{"", payload{"type": "TRAEFIK", "status": "exited", "last_saved_proxy_configuration": image("v3.6.5")}, "", ""},
		{"", payload{"type": "TRAEFIK", "status": "running", "last_saved_proxy_configuration": image("latest")}, "", ""},
		{"3.6.25", payload{"type": "TRAEFIK", "status": "running", "last_saved_proxy_configuration": image("v3.8")}, "", ""},
		{"3.6.25", payload{"type": "TRAEFIK", "status": "running", "last_saved_proxy_configuration": image("v3.7")}, "", "v3.8 is available"},
		{"3.8.0", payload{"type": "TRAEFIK", "status": "running"}, "", ""},
		{"3.6.1", payload{"type": "CADDY", "status": "running"}, "", ""},
	} {
		a.DB.Update(h, payload{"proxy": tc.proxy, "detected_traefik_version": tc.detected})
		got := strings.Join(TraefikWarnings(a, h), "\n")
		if strings.Contains(got, "patch update") != (tc.patch != "") || strings.Contains(got, "minor version") != (tc.next != "") || !strings.Contains(got, tc.patch) || !strings.Contains(got, tc.next) {
			t.Errorf("%s %v: %s", tc.detected, tc.proxy, got)
		}
	}
}
