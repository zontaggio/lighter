package api

import (
	"errors"
	"strings"
	"testing"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/compose"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/resource"
)

func TestCloneSourceFailures(t *testing.T) {
	for _, tc := range []struct{ table, active, fail, steps string }{
		{"services", "web", "stop_service", "stop_service start_service notify"},
		{"services", "", "volume_clone", "stop_service volume_clone start_service notify"},
		{"services", "", "start_service", "stop_service volume_clone volume_clone start_service notify"},
		{"applications", "web", "stop_application", "stop_application start_application notify"},
		{"applications", "web worker", "stop_application", "stop_application notify"},
		{"applications", "", "", "stop_application volume_clone volume_clone start_application"},
	} {
		f := commonFixture(t, tc.table)
		var steps []string
		f.Remote = &apptest.Remote{Reply: func(string) remote.Result {
			if len(steps) == 0 {
				return remote.Result{Stdout: "web worker"}
			}
			return remote.Result{Stdout: tc.active}
		}}
		for _, kind := range strings.Fields("start_application stop_application start_service stop_service volume_clone notify") {
			f.Jobs.Register(kind, app.Kind{Run: func(j app.Job) error {
				steps = append(steps, kind)
				if kind == "start_service" && j.Bool("only_stopped") != (tc.active != "") {
					t.Error("wrong restart scope")
				}
				if kind == tc.fail {
					return errors.New("failed")
				}
				return nil
			}})
		}
		err := f.Jobs.RunStep(t.Context(), "clone_volume_data_with_source_stopped", card{"table": tc.table, "id": f.row.ID(), "was_running": true, "copies": []any{map[string]any{}, map[string]any{}}})
		f.Jobs.Drain()
		if (err != nil) != (tc.fail != "") || strings.Join(steps, " ") != tc.steps {
			t.Error(tc, steps, err)
		}
	}
}

func TestMigrationStopsAtFailure(t *testing.T) {
	for _, table := range []string{"services", "applications"} {
		f := commonFixture(t, table)
		d := f.DB
		owner := f.row
		if table == "services" {
			owner = d.Create("service_applications", card{"name": "web", "service_id": f.row.ID()})
		}
		d.Update(owner, card{"fqdn": "https://site.example.org"})
		host := d.Create("servers", card{"team_id": 0, "name": "target", "private_key_id": 0, "ip": "192.0.2.2", "proxy": card{"type": "TRAEFIK", "status": "exited"}})
		dest := d.One("standalone_dockers", "server_id=?", host.ID())
		d.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1")
		if _, err := resource.Migrate(t.Context(), f.App, f.row, dest, true); err == nil || !strings.Contains(err.Error(), "proxy") {
			t.Fatal(err)
		}
		d.Update(host, card{"proxy": card{"type": "TRAEFIK", "status": "running"}})
		for _, v := range []string{"first", "second"} {
			d.Create(resource.Volumes, card{"resource_type": app.Class(owner.T.Name), "resource_id": owner.ID(), "name": v, "mount_path": "/" + v})
		}
		f.Jobs.Register("stop_"+strings.TrimSuffix(table, "s"), app.Kind{Run: func(app.Job) error { return nil }})
		count := 0
		f.Jobs.Register("volume_clone", app.Kind{Run: func(app.Job) error { count++; return errors.New("failed") }})
		if n, err := resource.Migrate(t.Context(), f.App, f.row, dest, true); err != nil || n != 2 {
			t.Fatal(n, err)
		}
		f.Jobs.Drain()
		if count != 1 || d.Find(table, f.row.ID()).Int("destination_id") != 0 {
			t.Error(table, count)
		}
	}
}

func TestCloneArchiveDirectories(t *testing.T) {
	f := commonFixture(t, "applications")
	d := f.DB
	host := d.Create("servers", card{"team_id": 0, "name": "other", "private_key_id": 0, "ip": "192.0.2.33"})
	for _, tc := range []struct {
		user, dir string
		fail      bool
	}{
		{"root", "", false}, {"alice", "/var/tmp/jangada-clone.A123456789", false}, {"alice", "/var/tmp/jangada-clone.A123456789", true}, {"alice", "/var/tmp/other", true},
	} {
		d.Exec("UPDATE servers SET user=?", tc.user)
		fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
			if strings.Contains(cmd, "mktemp") {
				return remote.Result{Stdout: tc.dir}
			}
			if tc.fail && strings.Contains(cmd, "tar czf") {
				return remote.Result{Code: 1}
			}
			return remote.Result{}
		}}
		f.Remote = fake
		err := f.Jobs.RunStep(t.Context(), "host_path_clone", card{"source_server_id": 0, "target_server_id": host.ID(), "source_volume": "/source", "target_volume": "/dest"})
		calls := strings.Join(fake.Calls(), "\n")
		if (err != nil) != tc.fail {
			t.Fatal(tc, err)
		}
		if tc.dir == "/var/tmp/other" {
			if strings.Contains(calls, "rm -rf") {
				t.Fatal(calls)
			}
			continue
		}
		if strings.Count(calls, "rm -rf --") != 2 || tc.user == "root" && strings.Count(calls, "mkdir -m 700") != 2 || tc.user != "root" && strings.Count(calls, "mktemp -d") != 2 {
			t.Error(calls)
		}
	}
}

func TestCloneUnsavedConfiguration(t *testing.T) {
	f := commonFixture(t, "services")
	d := f.DB
	raw := "services:\n  web:\n    image: nginx\n    volumes: [./site.conf:/site.conf]"
	d.Update(f.row, card{"docker_compose_raw": raw})
	if _, err := compose.Parse(d, f.row, 0); err != nil {
		t.Fatal(err)
	}
	file := d.One(resource.Files, "mount_path='/site.conf'")
	d.Update(file, card{"is_directory": false, "content": nil, "chmod": "640"})
	f.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		switch {
		case strings.Contains(cmd, "base=$(resolve"):
			return remote.Result{Stdout: "OK"}
		case strings.Contains(cmd, "state=missing"):
			return remote.Result{Stdout: "1:file"}
		case strings.Contains(cmd, "head -c") && strings.Contains(cmd, f.row.UUID()):
			return remote.Result{Stdout: "cmVtb3Rl"}
		}
		return remote.Result{}
	}}
	f.call("POST", "/clone", `{"destination_uuid":"`+d.Find("standalone_dockers", 0).UUID()+`"}`, 201)
	files := d.All(resource.Files, "mount_path='/site.conf'")
	if len(files) != 2 {
		t.Fatal(len(files))
	}
	for _, row := range files {
		if row.Str("content") != "remote" || row.Str("chmod") != "640" || row.Bool("is_directory") {
			t.Error("lost cloned configuration")
		}
	}
}
