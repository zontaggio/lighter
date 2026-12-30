package server

import (
	"context"
	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/remote"
	"jangada/internal/sshkey"
	"jangada/internal/store"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestChecks(t *testing.T) {
	for count, want := range map[int64]int{0: 1, 2: 1, 3: 3, 5: 3, 6: 6, 11: 6, 12: 12} {
		if backoff(count) != want {
			t.Error(count)
		}
	}
	a := apptest.New(t)
	Register(a)
	s := a.DB.Find("servers", 0)
	fake := &apptest.Remote{}
	a.Remote = fake
	a.DB.Update(s, map[string]any{"sentinel_updated_at": time.Date(2026, 12, 26, 4, 0, 0, 0, time.UTC)})
	scheduleServer(a, s, time.Date(2026, 12, 27, 4, 0, 0, 0, time.UTC))
	for _, k := range []string{"server_connection_check", "server_check", "check_and_start_sentinel", "server_patch_check"} {
		if a.DB.Value("SELECT 1 FROM jobs WHERE kind=?", k) == nil {
			t.Error(k)
		}
	}
	a.DB.Exec("DELETE FROM jobs")
	a.Jobs.Register("notify", app.Kind{Run: func(app.Job) error { return nil }})
	for _, p := range []int64{81, 85, 78, 82, 75, 83} {
		storageCheck(a, s, p)
	}
	if len(a.DB.Rows("SELECT 1 FROM jobs WHERE kind='notify'")) != 2 {
		t.Error("throttling")
	}
	ctx := context.Background()
	if e := StartSentinel(ctx, a, s, "1.1.5"); e != nil {
		t.Fatal(e)
	}
	if cmd := strings.Join(fake.Calls(), "\n"); !strings.Contains(cmd, "--network coolify") || strings.Contains(cmd, app.SettingsOf(a.DB, s).Str("sentinel_token")) {
		t.Fatal("agent launch")
	}
	fake.Reply = func(cmd string) remote.Result {
		switch {
		case strings.Contains(cmd, "os-release"):
			return remote.Result{Stdout: "ID=ubuntu"}
		case strings.Contains(cmd, "apt list"):
			return remote.Result{Stdout: "curl/noble-security 8.1 amd64 [upgradable from: 8.0]"}
		case strings.Contains(cmd, "REBOOT"):
			return remote.Result{Stdout: "REBOOT=yes"}
		default:
			return remote.Result{Stdout: "{}"}
		}
	}
	if _, e := SentinelQuery(ctx, a, s, "/metrics/summary", nil); e != nil {
		t.Fatal(e)
	}
	if e := CheckUpdates(ctx, a, s); e != nil {
		t.Fatal(e)
	}
	data := app.SettingsOf(a.DB, s).Map("patch_check_result")
	if store.ToInt(data["security_updates"]) != 1 || !store.ToBool(data["reboot_required"]) {
		t.Fatal(data)
	}
	for _, bad := range []string{"--help", "bad name", "a;b", ""} {
		if UpdatePackage(ctx, a, s, "apt", []string{bad}, false) == nil {
			t.Error(bad)
		}
	}
	if e := UpdatePackage(ctx, a, s, "apt", []string{"curl", "curl"}, false); e != nil {
		t.Fatal(e)
	}
}

func TestServerJobs(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	db := a.DB
	h := db.Find("servers", 0)
	var mu sync.Mutex
	notices := map[string]int{}
	a.Jobs.Register("notify", app.Kind{Run: func(j app.Job) error {
		mu.Lock()
		defer mu.Unlock()
		notices[j.Str("event")]++
		return nil
	}})
	connected := false
	a.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		switch {
		case strings.Contains(cmd, "owner.json") && !connected:
			return remote.Result{Code: 1, Stderr: "offline"}
		case strings.Contains(cmd, "docker version"):
			return remote.Result{Stdout: `{"Server":{"Version":"29.1.1"}}`}
		case strings.Contains(cmd, "docker container inspect"):
			return remote.Result{Stdout: `{"Name":"/coolify-proxy","State":{"Status":"running"},"Config":{"Labels":{"coolify.managed":"true"}}}`}
		case strings.Contains(cmd, "coolify-sentinel"):
			return remote.Result{Stdout: "running"}
		case strings.Contains(cmd, "os-release"):
			return remote.Result{Stdout: "ID=ubuntu"}
		case strings.Contains(cmd, "apt list"):
			return remote.Result{Stdout: "curl/noble-security 8.1 amd64 [upgradable from: 8.0]"}
		}
		return remote.Result{}
	}}
	for attempt := range 4 {
		if probe(t.Context(), a, h) == nil {
			t.Fatal("connection should have failed")
		}
		if UnreachableSent(db, h) != (attempt >= 1) {
			t.Fatal("notification threshold", attempt)
		}
	}
	if app.Functional(db, h) {
		t.Fatal("host still usable")
	}
	connected = true
	db.Update(app.SettingsOf(db, h), payload{"is_sentinel_enabled": true})
	for _, kind := range []string{"server_connection_check", "server_storage_check", "server_patch_check", "server_check", "docker_cleanup"} {
		a.Jobs.Push(kind, payload{"server": 0, "percentage": 96})
		a.Jobs.Drain()
	}
	if UnreachableSent(db, h) || !app.Functional(db, h) || db.Find("servers", 0).Map("proxy")["status"] != "running" {
		t.Fatal("server did not recover")
	}
	for _, event := range []string{"unreachable", "reachable", "server_patch_check", "high_disk_usage", "docker_cleanup_success"} {
		if notices[event] != 1 {
			t.Errorf("%s: %v", event, notices)
		}
	}
	unused := a.KeyPath("unused")
	if err := os.WriteFile(unused, []byte("unused"), 0600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(unused, old, old); err != nil {
		t.Fatal(err)
	}
	a.Jobs.Push("cleanup_unused_ssh_keys", nil)
	a.Jobs.Drain()
	if _, err := os.Stat(unused); !os.IsNotExist(err) {
		t.Fatal("unused key remained")
	}
}

func TestUnreachableCleanup(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	db := a.DB
	notices, mu := map[string]int{}, sync.Mutex{}
	a.Jobs.Register("notify", app.Kind{Run: func(j app.Job) error {
		mu.Lock()
		defer mu.Unlock()
		notices[j.Str("event")]++
		return nil
	}})
	h := db.Create("servers", payload{"user": "root", "ip": "192.0.2.88", "team_id": 0, "port": 22, "private_key_id": 0, "name": "offline"})
	st := app.SettingsOf(db, h)
	db.Update(st, payload{"ssh_host_key_pending": "pending"})
	a.Remote = &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Code: 1, Stderr: "offline"} }}
	for range 3 {
		probe(t.Context(), a, h)
	}
	cleanup(a, app.Job{Context: t.Context()}, h)
	a.Jobs.Drain()
	for _, event := range []string{"host_key_changed", "unreachable", "docker_cleanup_failed"} {
		if notices[event] != 1 {
			t.Error(notices)
		}
	}
	for _, id := range []int64{0, h.ID()} {
		db.Exec("UPDATE servers SET unreachable_count=4,updated_at=? WHERE id=?", store.Now().AddDate(0, 0, -8), id)
		if id == 0 {
			db.Create("notification_throttles", payload{"notifiable_type": app.Class("servers"), "notifiable_id": id, "notification": unreachableNotice, "sent_at": store.Now()})
		}
	}
	for i, tc := range []struct {
		count, days int
		notified    bool
	}{{2, 8, true}, {10, 3, true}, {10, 8, false}} {
		row := db.Create("servers", payload{"user": "root", "ip": []string{"192.0.2.81", "192.0.2.82", "192.0.2.83"}[i], "team_id": 0, "port": 22, "private_key_id": 0, "name": "protected"})
		db.Exec("UPDATE servers SET unreachable_count=?,updated_at=? WHERE id=?", tc.count, store.Now().AddDate(0, 0, -tc.days), row.ID())
		if tc.notified {
			db.Create("notification_throttles", payload{"notifiable_type": app.Class("servers"), "notifiable_id": row.ID(), "notification": `App\Notifications\Server\Unreachable`, "sent_at": store.Now()})
		}
	}
	a.Jobs.Push("cleanup_unreachable_servers", nil)
	a.Jobs.Drain()
	if db.Find("servers", h.ID()).Str("ip") != h.Str("ip") || db.Count("server_settings", "force_disabled=1") != 1 {
		t.Error("changed IP or disabled protected server")
	}
	if !app.SettingsOf(db, h).Bool("force_disabled") || app.SettingsOf(db, db.Find("servers", 0)).Bool("force_disabled") {
		t.Error("incorrect unreachable cleanup scope")
	}
}

func TestKeyServers(t *testing.T) {
	a := apptest.New(t)
	db := a.DB
	if !KeyInUse(db, db.Find("private_keys", 0)) || KeyInUse(db, db.New("private_keys")) {
		t.Error("missing id matched localhost")
	}
	key, _, _ := sshkey.Generate(0)
	k := db.Create("private_keys", map[string]any{"name": "demo", "private_key": key, "team_id": 0})
	if KeyInUse(db, k) {
		t.Fatal("unreferenced key")
	}
	var peers []*store.Row
	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
		peers = append(peers, db.Create("servers", map[string]any{"team_id": 0, "private_key_id": k.ID(), "ip": ip, "name": ip}))
		if !KeyInUse(db, k) {
			t.Fatal(ip)
		}
	}
	db.Delete(peers[2])
	dropped := map[int64]int{}
	a.DropConnection = func(id int64) { dropped[id]++ }
	key, _, _ = sshkey.Generate(0)
	db.Update(k, map[string]any{"private_key": key})
	db.Update(k, map[string]any{"name": "renamed"})
	if len(dropped) != 2 || dropped[peers[0].ID()] != 1 || dropped[peers[1].ID()] != 1 {
		t.Error(dropped)
	}
	db.Delete(peers[0])
	db.Delete(peers[1])
	if KeyInUse(db, k) {
		t.Error("only deleted servers remain")
	}
}

func TestOfflineDestinations(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	d := a.DB
	h := d.Create("servers", payload{"team_id": 0, "name": "other", "ip": "192.0.2.5", "private_key_id": 0})
	dest := d.One("standalone_dockers", "server_id=?", h.ID())
	if dest == nil {
		dest = d.Create("standalone_dockers", payload{"server_id": h.ID(), "name": "test", "network": "coolify"})
	}
	p := d.Create("projects", payload{"team_id": 0, "name": "test"})
	env := d.One("environments", "project_id=?", p.ID())
	create := func(id int64) *store.Row {
		return d.Create("applications", payload{"name": "web", "environment_id": env.ID(), "destination_id": id, "destination_type": app.Class("standalone_dockers"), "git_repository": "a/b", "git_branch": "main", "build_pack": "dockerimage", "status": "running:healthy"})
	}
	multi, local := create(0), create(dest.ID())
	replica := d.Create("additional_destinations", payload{"application_id": multi.ID(), "server_id": h.ID(), "standalone_docker_id": dest.ID(), "status": "running:healthy"})
	preview := d.Create("application_previews", payload{"application_id": local.ID(), "pull_request_id": 7, "pull_request_html_url": "https://example.test/7", "status": "running:healthy"})
	markOffline(d, h)
	for r, want := range map[*store.Row]string{multi: "running:healthy", local: "exited", replica: "exited", preview: "exited"} {
		if got := d.Find(r.T.Name, r.ID()).Str("status"); got != want {
			t.Error(r.T.Name, got)
		}
	}
	d.Update(h, payload{"server_metadata": payload{"transfer": payload{"status": "transferred"}}})
	d.Update(app.SettingsOf(d, h), payload{"force_disabled": true})
	if Validate(t.Context(), a, h, true, 0) == nil {
		t.Fatal("validated transferred host")
	}
	a.Jobs.Push("validate_and_install_server", payload{"server": h.ID()})
	a.Jobs.Drain()
	if !app.SettingsOf(d, h).Bool("force_disabled") || !Transferred(d.Find("servers", h.ID())) {
		t.Fatal("re-enabled transferred server")
	}
}
