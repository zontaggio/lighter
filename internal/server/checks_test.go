package server

import (
	"context"
	"encoding/base64"
	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/notify"
	"jangada/internal/remote"
	"jangada/internal/sshkey"
	"jangada/internal/store"
	"net/http"
	"os"
	"regexp"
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
	a.Jobs.Register("scan_host_packages", app.Kind{Run: func(app.Job) error { return nil }})
	a.DB.Update(app.SettingsOf(a.DB, s), map[string]any{"is_image_scan_enabled": true})
	if e := UpdatePackage(ctx, a, s, "apt", []string{"curl", "curl"}, false); e != nil {
		t.Fatal(e)
	}
	if a.DB.Value("SELECT 1 FROM jobs WHERE kind = 'scan_host_packages'") == nil {
		t.Error("no scan of the new packages")
	}
}

func TestServerJobs(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	db := a.DB
	h := db.Find("servers", 0)
	var mu sync.Mutex
	notices := map[string]int{}
	notify.Register(a)
	deliver := a.Jobs.Kind("notify").Run
	db.Update(db.One("webhook_notification_settings", "team_id=0"), payload{"webhook_enabled": true, "webhook_url": "https://hook.example.com", "server_unreachable_webhook_notifications": true, "server_reachable_webhook_notifications": true})
	sent := 0
	a.HTTP = apptest.HTTP(func(*http.Request) (int, string) { sent++; return 200, "{}" })
	a.Jobs.Register("notify", app.Kind{Run: func(j app.Job) error {
		mu.Lock()
		defer mu.Unlock()
		notices[j.Str("event")]++
		if j.Str("event") == "unreachable" || j.Str("event") == "reachable" {
			return deliver(j)
		}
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
		if attempt == 2 {
			db.Exec("UPDATE notification_throttles SET sent_at=? WHERE notification=?", store.Now().AddDate(0, 0, -400), unreachableNotice)
		}
		if probe(t.Context(), a, h) == nil {
			t.Fatal("connection should have failed")
		}
		a.Jobs.Drain()
		if UnreachableSent(db, h) != (attempt >= 1) {
			t.Fatal("notification threshold", attempt)
		}
	}
	if app.Functional(db, h) {
		t.Fatal("host still usable")
	}
	a.Jobs.Drain()
	if sent != 1 {
		t.Fatal("outage delivery", sent)
	}
	connected = true
	db.Update(app.SettingsOf(db, h), payload{"is_sentinel_enabled": true})
	for _, kind := range []string{"server_connection_check", "server_storage_check", "server_patch_check", "server_check", "docker_cleanup"} {
		a.Jobs.Push(kind, payload{"server": 0, "percentage": 96})
		a.Jobs.Drain()
	}
	if sent != 2 || UnreachableSent(db, h) || !app.Functional(db, h) || db.Find("servers", 0).Map("proxy")["status"] != "running" {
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
		db.Create("notification_throttles", payload{"notifiable_type": app.Class("servers"), "notifiable_id": id, "notification": unreachableNotice, "sent_at": store.Now()})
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

func TestHostDefaults(t *testing.T) {
	a := apptest.New(t)
	db := a.DB
	h := db.Create("servers", payload{"team_id": 0, "ip": "[2001:DB8:0::1]", "name": "IPv6", "private_key_id": 0, "user": "  root ", "port": 22})
	if h.Str("ip") != "2001:db8::1" || h.Str("user") != "root" {
		t.Error(h.Str("ip"), h.Str("user"))
	}
	for _, id := range []int64{0, h.ID()} {
		d := db.One("standalone_dockers", "server_id=?", id)
		if d == nil || d.UUID() == "" || d.Str("network") != "coolify" {
			t.Error(id)
		}
	}
	st := app.SettingsOf(db, h)
	if st.Int("connection_timeout") != 10 {
		t.Error(st.Int("connection_timeout"))
	}
	db.Update(st, payload{"is_build_server": true, "server_role": "build", "is_metrics_enabled": true, "is_sentinel_enabled": true, "is_sentinel_debug_enabled": true, "connection_timeout": 42, "ssh_host_key": "fixture"})
	st = app.SettingsOf(db, h)
	if st.Bool("is_metrics_enabled") || st.Bool("is_sentinel_enabled") || st.Bool("is_sentinel_debug_enabled") || st.Int("connection_timeout") != 42 {
		t.Error("build-only settings")
	}
	db.Update(h, payload{"ip": "[2001:db8::2]"})
	if h.Str("ip_previous") != "2001:db8::1" || !app.SettingsOf(db, h).Blank("ssh_host_key") {
		t.Error("previous address or host key")
	}
	key := db.Find("private_keys", 0)
	if !KeyInUse(db, key) {
		t.Fatal("id 0")
	}
	db.Delete(h)
	if !KeyInUse(db, key) {
		t.Fatal("localhost still uses key")
	}
	db.Delete(db.Find("servers", 0))
	if KeyInUse(db, key) {
		t.Error("deleted server counted")
	}
}

func TestCheckSchedule(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	db := a.DB
	s := db.Find("servers", 0)
	st := app.SettingsOf(db, s)
	db.Update(st, payload{"is_sentinel_enabled": true, "server_disk_usage_check_frequency": "* * * * *", "server_timezone": "UTC"})
	now := time.Date(2026, 12, 27, 4, 0, 0, 0, time.UTC)
	db.Update(s, payload{"sentinel_updated_at": now})
	scheduleServer(a, s, now)
	has := func(k string) bool { return db.Value("SELECT 1 FROM jobs WHERE kind=?", k) != nil }
	if !has("check_and_start_sentinel") || has("server_storage_check") || has("server_check") || has("server_connection_check") {
		t.Error("fresh sentinel")
	}
	db.Exec("DELETE FROM jobs")
	scheduleServer(a, s, now.Add(15*time.Minute))
	if !has("server_storage_check") || !has("server_check") || !has("server_connection_check") || has("check_and_start_sentinel") {
		t.Error("stale sentinel")
	}
	db.Exec("DELETE FROM jobs")
	db.Update(st, payload{"force_disabled": true})
	scheduleServer(a, s, now.Add(time.Hour))
	if db.Value("SELECT 1 FROM jobs") != nil {
		t.Error("disabled server")
	}
}

func TestSentinelUpdates(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	h := a.DB.Find("servers", 0)
	for _, v := range []string{"", "next", "1.1.5", "1.2.0"} {
		ReportSentinelVersion(a, h, v)
	}
	if a.DB.Value("SELECT 1 FROM jobs WHERE kind='check_and_start_sentinel'") != nil {
		t.Error("unnecessary update")
	}
	current := "1.0.1"
	f := &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "/api/version") {
			return remote.Result{Stdout: current}
		}
		return remote.Result{Stdout: "running"}
	}}
	a.Remote = f
	a.DB.Update(app.SettingsOf(a.DB, h), payload{"is_sentinel_enabled": true, "is_traffic_analytics_enabled": true, "is_geoip_enabled": true})
	SetProxy(a.DB, h, payload{"type": "TRAEFIK"})
	ReportSentinelVersion(a, h, current)
	a.Jobs.Drain()
	calls := strings.Join(f.Calls(), " ")
	if !strings.Contains(calls, "sentinel:1.1.5") || !strings.Contains(calls, ":ro") {
		t.Fatal("missing update or traffic mount")
	}
	ReportSentinelVersion(a, h, current)
	if a.DB.Value("SELECT 1 FROM jobs WHERE kind='check_and_start_sentinel'") != nil {
		t.Error("hourly limit")
	}
	current = "1.1.5\n" + `{"consecutive_failures":1,"last_error":"offline"}`
	a.DB.Update(h, payload{"sentinel_updated_at": store.Now(), "sentinel_waiting_since": nil})
	if err := checkSentinel(t.Context(), a, h); err != nil || strings.Contains(strings.Join(f.Calls(), " "), "docker run") {
		t.Error("current agent restarted")
	}
	if !strings.Contains(SentinelProblem(a, h), "offline") {
		t.Error("push error missing")
	}
	SetSentinelProblem(a, h, strings.Repeat("x", 510))
	if len(SentinelProblem(a, h)) != 503 {
		t.Error("diagnostic size")
	}
	key := "sentinel-problem:" + h.UUID()
	a.ServerProgress.Store(key, pushProblem{"offline", store.Now().Add(-time.Second)})
	if SentinelProblem(a, h) != "" {
		t.Error("expired diagnostic")
	}
}

func TestMissedSchedule(t *testing.T) {
	a := apptest.New(t)
	now := time.Date(2026, 12, 26, 23, 59, 0, 0, time.UTC)
	for _, expr := range []string{"0 0 * * *", "0 0 * * 0", "0 * * * *"} {
		if cronDue(a, expr, expr, now) || !cronDue(a, expr, expr, now.Add(3*time.Minute)) || cronDue(a, expr, expr, now.Add(4*time.Minute)) {
			t.Error(expr)
		}
	}
	Register(a)
	h := a.DB.Create("servers", payload{"name": "remote", "team_id": 0, "private_key_id": 0, "ip": "192.0.2.99", "user": "deploy", "port": 22})
	a.DB.Update(app.SettingsOf(a.DB, h), payload{"is_reachable": true, "is_usable": true, "is_sentinel_enabled": true, "server_timezone": "UTC"})
	scheduleServer(a, h, now)
	scheduleServer(a, h, now.Add(2*time.Minute))
	if a.DB.Value("SELECT 1 FROM jobs WHERE kind='check_and_start_sentinel'") == nil {
		t.Error("server minute missed")
	}
}
func TestPlaceholderAddresses(t *testing.T) {
	a := apptest.New(t)
	f := &apptest.Remote{}
	a.Remote = f
	h := a.DB.Find("servers", 0)
	for _, ip := range []string{"1.2.3.4", "0.0.0.0", "::", "[::]"} {
		h.Set("ip", ip)
		if probe(t.Context(), a, h) != nil || checkConnection(t.Context(), a, h) == nil || len(f.Calls()) != 0 {
			t.Error(ip)
		}
	}
}

func TestSentinelEligibility(t *testing.T) {
	a := apptest.New(t)
	h := a.DB.Find("servers", 0)
	st := app.SettingsOf(a.DB, h)
	st.Fill(payload{"is_metrics_enabled": false, "is_sentinel_enabled": false})
	if !SentinelEnabled(h, st) {
		t.Error("legacy flag")
	}
	for _, field := range []string{"force_disabled", "is_swarm_manager", "is_swarm_worker"} {
		st.Set(field, true)
		if SentinelEnabled(h, st) {
			t.Error(field)
		}
		st.Set(field, false)
	}
	st.Set("server_role", "build")
	if SentinelEnabled(h, st) {
		t.Error("builder")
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

func TestReachabilityDelivery(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	notify.Register(a)
	d := a.DB
	h := d.Find("servers", 0)
	d.Update(d.One("webhook_notification_settings", "team_id=0"), payload{"webhook_enabled": true, "webhook_url": "https://hook.example.com", "server_unreachable_webhook_notifications": true, "server_reachable_webhook_notifications": true})
	offline := true
	a.Remote = &apptest.Remote{Reply: func(string) remote.Result {
		if offline {
			return remote.Result{Code: 1, Stderr: "offline"}
		}
		return remote.Result{}
	}}
	calls := 0
	a.HTTP = apptest.HTTP(func(*http.Request) (int, string) { calls++; return 200, "{}" })
	for i, want := range []int{0, 1, 1, 2, 2} {
		offline = i < 3
		_ = probe(t.Context(), a, h)
		a.Jobs.Drain()
		if calls != want || UnreachableSent(d, h) != (i == 1 || i == 2) {
			t.Fatal(i, calls)
		}
	}
}

func TestHostRoles(t *testing.T) {
	a := apptest.New(t)
	st := app.SettingsOf(a.DB, a.DB.Find("servers", 0))
	for _, tc := range []struct {
		role          any
		legacy, build bool
	}{{nil, true, true}, {nil, false, false}, {"both", true, false}, {"deployment", true, false}, {"build", false, true}} {
		st.Fill(payload{"server_role": tc.role, "is_build_server": tc.legacy})
		if app.BuildOnly(st) != tc.build {
			t.Error(tc)
		}
	}
}

func TestSentinelTraffic(t *testing.T) {
	a := apptest.New(t)
	s := a.DB.Find("servers", 0)
	fake := &apptest.Remote{}
	a.Remote = fake
	st := app.SettingsOf(a.DB, s)
	SetProxy(a.DB, s, map[string]any{"type": "TRAEFIK"})
	for _, enabled := range []bool{false, true} {
		for _, geo := range []bool{false, true} {
			a.DB.Update(st, map[string]any{"is_traffic_analytics_enabled": enabled, "traffic_topn": 42, "traffic_ip_mode": "off", "is_geoip_enabled": geo, "geoip_maxmind_license_key": "fixture"})
			if err := StartSentinel(t.Context(), a, s, ""); err != nil {
				t.Fatal(err)
			}
			cmd := strings.Join(fake.Calls(), "\n")
			raw, err := base64.StdEncoding.DecodeString(regexp.MustCompile("[a-zA-Z0-9+/]{100,}={0,2}").FindString(cmd))
			if err != nil || !strings.Contains(cmd, "--restart unless-stopped") || !strings.Contains(cmd, "--userns host --pid host") {
				t.Fatal("launch options")
			}
			for key, want := range map[string]bool{"TRAFFIC_ENABLED=true": enabled, "TRAFFIC_TOPN=42": enabled, "TRAFFIC_IP_MODE=off": enabled, "GEOIP_MAXMIND_LICENSE_KEY=fixture": geo && enabled} {
				if strings.Contains(string(raw), key) != want {
					t.Fatal(key, enabled, geo)
				}
			}
			if i := strings.Index(cmd, "touch "); (i >= 0) != enabled || i > strings.Index(cmd, "docker run") {
				t.Fatal("access log")
			}
		}
	}
}

func TestSentinelSchedule(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	s := a.DB.Find("servers", 0)
	st := app.SettingsOf(a.DB, s)
	a.DB.Update(st, map[string]any{"server_timezone": "Asia/Kathmandu"})
	for i := range 24 {
		now := time.Date(2026, 12, 30, i, 15, 0, 0, time.UTC)
		for _, minute := range []int{-1, 0, 0} {
			scheduleServer(a, s, now.Add(time.Duration(minute)*time.Minute))
			count := len(a.DB.Rows("SELECT 1 FROM jobs WHERE kind='check_and_start_sentinel'"))
			if (minute < 0 && count != 0) || (minute == 0 && count != 1) {
				t.Fatal(i, minute, count)
			}
		}
		a.DB.Exec("DELETE FROM jobs")
	}
	a.DB.Update(st, map[string]any{"server_role": "build"})
	scheduleServer(a, s, time.Date(2026, 12, 30, 1, 15, 0, 0, time.UTC))
	if a.DB.Value("SELECT 1 FROM jobs WHERE kind='check_and_start_sentinel'") != nil {
		t.Fatal("build server")
	}
}

func TestStatusRefreshQueue(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	const kind = "get_containers_status"
	job := a.Jobs.Kind(kind)
	if job.Timeout != 2*time.Minute {
		t.Fatal(job.Timeout)
	}
	args := payload{"server": 0}
	var mu sync.Mutex
	runs := map[int64]int{}
	job.Run = func(j app.Job) error {
		mu.Lock()
		defer mu.Unlock()
		id := j.Int("server")
		runs[id]++
		if id == 0 && runs[id] == 1 {
			a.Jobs.Push(kind, args)
		}
		return nil
	}
	a.Jobs.Register(kind, job)
	a.Jobs.PushAt(time.Now().Add(-61*time.Second), "", kind, payload{"server": 1})
	for range 3 {
		a.Jobs.Push(kind, args)
		a.Jobs.Push(kind, payload{"server": 1})
	}
	if n := a.DB.Value("SELECT COUNT(*) FROM jobs WHERE kind=?", kind); store.ToInt(n) != 3 {
		t.Fatal(n)
	}
	a.Jobs.Drain()
	mu.Lock()
	defer mu.Unlock()
	if runs[0] != 2 || runs[1] != 2 {
		t.Error(runs)
	}
}

func TestSentinelEndpoint(t *testing.T) {
	a := apptest.New(t)
	a.UpdateSettings(map[string]any{"fqdn": nil, "public_ipv4": nil, "public_ipv6": nil})
	for raw, want := range map[string]string{
		"http://[::1]:8000/": "", "http://[0:0:0:0:0:0:0:1]:8000/": "", "http://[::]:8000/": "", "http://127.0.0.1:8000/": "", "http://dev.localhost/": "", "http://[2a01:4f8::1]:8000/": "http://[2a01:4f8::1]:8000", "https://203.0.113.10/": "https://203.0.113.10",
	} {
		a.URL = raw
		if v := SentinelEndpoint(a); v != want {
			t.Error(raw, v)
		}
	}
	for _, ip := range []string{"2a01:4f8::1", "[2a01:4f8::1]"} {
		a.UpdateSettings(map[string]any{"public_ipv6": ip})
		if got := SentinelEndpoint(a); got != "http://[2a01:4f8::1]:8000" {
			t.Error(ip, got)
		}
	}
	a.UpdateSettings(map[string]any{"public_ipv4": "203.0.113.10"})
	if got := SentinelEndpoint(a); got != "http://203.0.113.10:8000" {
		t.Error(got)
	}
}

func TestSentinelRecovery(t *testing.T) {
	for _, status := range []string{"offline", "", "running (unhealthy)", "running", "running (health: starting)"} {
		t.Run("state-"+status, func(t *testing.T) {
			a := apptest.New(t)
			h := a.DB.Find("servers", 0)
			a.DB.Update(h, payload{"user": "deploy", "sentinel_updated_at": store.Now().Add(-time.Hour), "sentinel_waiting_since": nil})
			if strings.Contains(status, "starting") {
				a.DB.Update(h, payload{"sentinel_waiting_since": store.Now()})
			}
			a.DB.Update(app.SettingsOf(a.DB, h), payload{"is_sentinel_enabled": true})
			fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
				if strings.Contains(cmd, "docker ps") {
					if status == "offline" {
						return remote.Result{Code: 1, Stderr: "offline"}
					}
					return remote.Result{Stdout: status}
				}
				return remote.Result{Stdout: "1.1.5"}
			}}
			a.Remote = fake
			if e := checkSentinel(t.Context(), a, h); (e != nil) != (status == "offline") {
				t.Fatal(e)
			}
			if status == "running" {
				a.DB.Update(h, payload{"sentinel_waiting_since": nil, "sentinel_updated_at": store.Now().Add(-time.Hour)})
				if e := checkSentinel(t.Context(), a, h); e != nil {
					t.Fatal(e)
				}
			}
			calls := strings.Join(fake.Calls(), " ")
			want := 1
			if status == "offline" || strings.Contains(status, "starting") {
				want = 0
			}
			if !strings.Contains(calls, "sudo docker ps") || strings.Count(calls, "docker run -d") != want {
				t.Error(status, strings.Count(calls, "docker run -d"), len(calls))
			}
		})
	}
}

func TestCaddyTrafficMounts(t *testing.T) {
	a := apptest.New(t)
	h := a.DB.Find("servers", 0)
	SetProxy(a.DB, h, payload{"type": "CADDY"})
	raw := "services:\n  caddy:\n    volumes:\n      - /custom:/data:ro\n      - stale:/traffic/:ro\n      - {type: bind, source: /old, target: /traffic}\n      - {type: bind, source: /keep, target: /traffic-extra}\n"
	for _, enable := range []bool{true, true, false} {
		next, _, err := trafficConfig(a, h, raw, enable)
		want := 0
		if enable {
			want = 1
		}
		if err != nil || strings.Count(next, ":/traffic") != want || strings.Contains(next, "stale") || strings.Contains(next, "/old") || !strings.Contains(next, "/keep") || !strings.Contains(next, "/custom:/data:ro") {
			t.Fatal(next, err)
		}
		raw = next
	}
}

func TestStoppedResource(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	notify.Register(a)
	d := a.DB
	h := d.Find("servers", 0)
	d.Update(app.SettingsOf(d, h), payload{"is_reachable": true, "is_usable": true})
	p := d.Create("projects", payload{"team_id": 0, "name": "test"})
	e := d.One("environments", "project_id=?", p.ID())
	r := d.Create("standalone_postgresqls", payload{"name": "store", "environment_id": e.ID(), "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "postgres_password": "fixture"})
	j := app.Job{Context: t.Context(), Args: payload{"table": r.T.Name, "id": r.ID()}}
	for _, mode := range []string{"sentinel", "ssh", "already", "expected"} {
		status := "running:healthy"
		if mode == "already" {
			status = "exited"
		}
		if mode == "expected" {
			a.ExpectStop(r, 30)
		}
		d.Update(d.Find(r.T.Name, r.ID()), payload{"status": status})
		var err error
		if mode == "ssh" {
			a.Remote = &apptest.Remote{Reply: func(string) remote.Result {
				return remote.Result{Stdout: `{"Name":"/` + r.UUID() + `","State":{"Status":"exited"},"Config":{"Labels":{"coolify.managed":"true","com.docker.compose.service":"` + r.UUID() + `"}}}`}
			}}
			err = GetContainersStatus(t.Context(), a, h)
		} else {
			err = pushServerUpdate(a, app.Job{Context: t.Context(), Args: payload{"containers": []any{payload{"name": r.UUID(), "state": "exited", "labels": payload{"coolify.managed": "true", "com.docker.compose.service": r.UUID()}}}}}, h)
		}
		if err != nil || (d.Value("SELECT 1 FROM jobs WHERE kind='notify_resource_stopped'") != nil) != (mode == "ssh" || mode == "sentinel") {
			t.Fatal(mode, err)
		}
		d.Exec("DELETE FROM jobs")
	}
	a.Limits.Clear("expected-stop:" + r.UUID())
	for _, status := range []string{"running:healthy", "exited"} {
		d.Update(d.Find(r.T.Name, r.ID()), payload{"status": status})
		if err := a.Jobs.Kind("notify_resource_stopped").Run(j); err != nil || (d.Value("SELECT 1 FROM jobs WHERE kind='notify'") != nil) != (status == "exited") {
			t.Fatal(status, err)
		}
	}
}

func TestSentinelURLChange(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	a.UpdateSettings(payload{"fqdn": "https://old.example.com"})
	for _, name := range []string{"default", "custom"} {
		h := a.DB.Create("servers", payload{"name": name, "team_id": 0, "private_key_id": 0, "ip": name + ".example.com", "user": "deploy", "port": 22})
		st := app.SettingsOf(a.DB, h)
		if name == "custom" {
			a.DB.Update(st, payload{"sentinel_custom_url": "https://custom.example.com"})
		}
	}
	a.UpdateSettings(payload{"fqdn": "https://new.example.com"})
	for _, name := range []string{"default", "custom"} {
		h := a.DB.One("servers", "name=?", name)
		want := "https://new.example.com"
		if name == "custom" {
			want = "https://custom.example.com"
		}
		if got := app.SettingsOf(a.DB, h).Str("sentinel_custom_url"); got != want {
			t.Errorf("%s: %s", name, got)
		}
	}
	if a.DB.Value("SELECT count(*) FROM jobs WHERE kind='start_sentinel'") != int64(1) {
		t.Error("expected one restart")
	}
}

func TestSentinelVersionSchedule(t *testing.T) {
	for _, v := range []string{"", "next", "v1.1.5", "1.1.5", "1.2.0"} {
		a := apptest.New(t)
		Register(a)
		h := a.DB.Find("servers", 0)
		a.DB.Update(app.SettingsOf(a.DB, h), payload{"server_timezone": "UTC"})
		now := store.Now().UTC().Truncate(time.Hour).Add(time.Hour)
		ReportSentinelVersion(a, h, v)
		scheduleServer(a, h, now)
		if (a.DB.Value("SELECT 1 FROM jobs WHERE kind='check_and_start_sentinel'") != nil) != (v != "1.1.5" && v != "1.2.0") {
			t.Errorf("hourly check for %q", v)
		}
		a.DB.Exec("DELETE FROM jobs")
		scheduleServer(a, h, now.Add(2*time.Hour))
		if !(a.DB.Value("SELECT 1 FROM jobs WHERE kind='check_and_start_sentinel'") != nil) {
			t.Errorf("missing fallback for %q", v)
		}
	}
}

func TestSentinelStartLock(t *testing.T) {
	a := apptest.New(t)
	s := a.DB.Find("servers", 0)
	st := app.SettingsOf(a.DB, s)
	a.DB.Update(st, payload{"sentinel_push_interval_seconds": 33})
	var held bool
	fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "docker run") {
			if v, ok := a.ServerProgress.Load("sentinel-lock:" + s.UUID()); ok {
				lock := v.(*sync.Mutex)
				held = !lock.TryLock()
				if !held {
					lock.Unlock()
				}
			}
		}
		return remote.Result{}
	}}
	a.Remote = fake
	if err := StartSentinel(t.Context(), a, s, ""); err != nil {
		t.Fatal(err)
	}
	if !held {
		t.Fatal("replacement without lock")
	}
	v, _ := a.ServerProgress.Load("sentinel-lock:" + s.UUID())
	lock := v.(*sync.Mutex)
	if !lock.TryLock() {
		t.Fatal("lock not released")
	}
	lock.Unlock()
	raw, err := base64.StdEncoding.DecodeString(regexp.MustCompile("[a-zA-Z0-9+/]{100,}={0,2}").FindString(strings.Join(fake.Calls(), "\n")))
	if err != nil || !strings.Contains(string(raw), "PUSH_INTERVAL_SECONDS=33") {
		t.Fatal("stale interval")
	}
}

func TestConnectionProbe(t *testing.T) {
	a := apptest.New(t)
	h := a.DB.Create("servers", payload{"team_id": 0, "private_key_id": 0, "name": "remote", "ip": "192.0.2.31", "user": "deploy", "unreachable_count": 3})
	probes := 0
	a.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		switch {
		case strings.Contains(cmd, "owner.json"):
			if !strings.Contains(cmd, "sudo cat /data/coolify/transfer/owner.json") {
				t.Error(cmd)
			}
			probes++
			if probes != 2 {
				return remote.Result{Code: 255}
			}
		case strings.Contains(cmd, "docker version"):
			return remote.Result{Stdout: `{"Server":{"Version":"29.1.1"}}`}
		case strings.Contains(cmd, "compose version"):
			return remote.Result{Code: 1}
		}
		return remote.Result{}
	}}
	if probe(t.Context(), a, h) != nil || probes != 2 || !app.Functional(a.DB, h) || h.Int("unreachable_count") != 0 {
		t.Fatal(probes)
	}
	if probe(t.Context(), a, h) == nil || probes != 4 || !app.Functional(a.DB, h) || h.Int("unreachable_count") != 1 {
		t.Fatal(probes)
	}
}

func TestSentinelCredentials(t *testing.T) {
	a := apptest.New(t)
	h := a.DB.Find("servers", 0)
	st := app.SettingsOf(a.DB, h)
	f := &apptest.Remote{}
	a.Remote = f
	for _, token := range []string{"", "bad\nvalue", "bad token", "bad'quote", "valid_+/=-.123"} {
		a.DB.Update(st, payload{"sentinel_token": token})
		if err := StartSentinel(t.Context(), a, h, "1.1.5"); err != nil {
			t.Fatal(err)
		}
		got := app.SettingsOf(a.DB, h).Str("sentinel_token")
		if strings.HasPrefix(token, "valid") {
			if got != token {
				t.Error("valid token rotated")
			}
		} else if plain, e := a.DB.Crypt().Decrypt(got); e != nil || !strings.Contains(plain, h.UUID()) {
			t.Error("missing server identity")
		}
		cmd := strings.Join(f.Calls(), "\n")
		for _, part := range []string{"umask 077", "trap ", "rm -f ", " EXIT", "--env-file"} {
			if !strings.Contains(cmd, part) {
				t.Error(part)
			}
		}
	}
}

func TestManagedServerSelection(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	d := a.DB
	team := d.Create("teams", payload{"name": "Second"})
	d.Update(d.Find("servers", 0), payload{"sentinel_updated_at": store.Now().Add(-time.Hour)})
	for i, owner := range []int64{0, team.ID(), team.ID()} {
		h := d.Create("servers", payload{"name": "Server", "team_id": owner, "private_key_id": 0, "ip": []string{"192.0.2.31", "192.0.2.32", "192.0.2.33"}[i]})
		if i == 2 {
			d.Update(h, payload{"server_metadata": payload{"transfer": payload{"status": "transferred"}}})
		}
	}
	for range 2 {
		if err := a.Jobs.Kind("server_manager").Run(app.Job{Context: t.Context()}); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(d.Rows("SELECT 1 FROM jobs WHERE kind='server_connection_check'")); n != 3 {
		t.Error(n)
	}
}

func TestRestartProxyOverlap(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	h := a.DB.Find("servers", 0)
	SetProxy(a.DB, h, payload{"type": "TRAEFIK", "force_stop": true, "last_saved_proxy_configuration": DefaultProxy(a, h)})
	k := a.Jobs.Kind("restart_proxy")
	if k.Timeout != 2*time.Minute || k.Tries > 1 {
		t.Fatal("unexpected restart job limits")
	}
	j := app.Job{Context: t.Context(), Args: payload{"server": h.ID()}}
	pulls := 0
	a.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.HasSuffix(cmd, "docker-compose.yml' pull") {
			pulls++
			if pulls == 1 {
				if err := k.Run(j); err != nil {
					t.Fatal(err)
				}
			}
		}
		return remote.Result{}
	}}
	for want := 1; want <= 2; want++ {
		if err := k.Run(j); err != nil || pulls != want {
			t.Fatal(err, pulls)
		}
	}
}

func TestReportedVersionSchedule(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	h := a.DB.Find("servers", 0)
	st := app.SettingsOf(a.DB, h)
	a.DB.Update(st, payload{"server_timezone": "UTC", "is_sentinel_enabled": true, "is_usable": true, "is_reachable": true})
	now := store.Now().UTC().Truncate(time.Hour)
	a.DB.Update(h, payload{"sentinel_updated_at": now})
	ReportSentinelVersion(a, h, "1.1.5")
	scheduleServer(a, h, now)
	if a.DB.Value("SELECT 1 FROM jobs WHERE kind IN ('check_and_start_sentinel','server_connection_check')") != nil {
		t.Fatal("redundant SSH for current push")
	}
	scheduleServer(a, h, now.Add(time.Hour))
	if a.DB.Value("SELECT 1 FROM jobs WHERE kind='server_connection_check'") == nil {
		t.Error("no check after a stale push")
	}
}

func TestArchivedValidation(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	h := a.DB.Find("servers", 0)
	a.DB.Update(h, payload{"validation_logs": "original", "server_metadata": payload{"transfer": payload{"status": "transferred"}}})
	f := &apptest.Remote{}
	a.Remote = f
	if Validate(t.Context(), a, h, false, 0) == nil {
		t.Fatal("validated archive")
	}
	a.Jobs.Push("validate_and_install_server", payload{"server": h.ID()})
	a.Jobs.Drain()
	if len(f.Calls()) != 0 || a.DB.Find("servers", 0).Str("validation_logs") != "original" {
		t.Fatal("touched archive")
	}
}

func TestCanceledProbe(t *testing.T) {
	a := apptest.New(t)
	h := a.DB.Find("servers", 0)
	a.DB.Update(h, payload{"unreachable_count": 1})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a.Remote = &apptest.Remote{Reply: func(string) remote.Result { cancel(); return remote.Result{Code: 255} }}
	if probe(ctx, a, h) != context.Canceled || a.DB.Find("servers", 0).Int("unreachable_count") != 1 || !app.Functional(a.DB, h) {
		t.Error("canceled probe marked host offline")
	}
}

func TestFunctionalNow(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		reachable, usable, disabled bool
		answers                     int // of the server: 0 none, 1 no Docker, 2 all
		want, asked                 bool
	}{
		{"back", false, false, false, 2, true, true},
		{"offline", false, false, false, 0, false, true},
		{"no Docker", false, false, false, 1, false, true},
		{"unusable", true, false, false, 2, false, false},
		{"functional", true, true, false, 0, true, false},
		{"disabled", false, false, true, 2, false, false},
	} {
		a := apptest.New(t)
		h := a.DB.Create("servers", payload{"team_id": 0, "private_key_id": 0, "name": "remote", "ip": "192.0.2.31"})
		a.DB.Update(app.SettingsOf(a.DB, h), payload{"is_reachable": tc.reachable, "is_usable": tc.usable, "force_disabled": tc.disabled})
		fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
			switch {
			case tc.answers == 0:
				return remote.Result{Code: 255}
			case strings.Contains(cmd, "docker version") && tc.answers == 2:
				return remote.Result{Stdout: `{"Server":{"Version":"29.4.3"}}`}
			case strings.Contains(cmd, "docker"):
				return remote.Result{Code: 1}
			}
			return remote.Result{}
		}}
		a.Remote = fake
		if got := FunctionalNow(t.Context(), a, h); got != tc.want || app.Functional(a.DB, h) != tc.want || (len(fake.Calls()) > 0) != tc.asked {
			t.Error(tc.name, got)
		}
	}
}
