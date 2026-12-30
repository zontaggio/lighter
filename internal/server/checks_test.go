package server

import (
	"context"
	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/remote"
	"jangada/internal/store"
	"strings"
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
