package server

import (
	"jangada/internal/apptest"
	"jangada/internal/remote"
	"strings"
	"testing"
)

func TestSentinelMetrics(t *testing.T) {
	a := apptest.New(t)
	c := SentinelClient{a, a.DB.Find("servers", 0)}
	fake := &apptest.Remote{Reply: func(command string) remote.Result {
		out := "{}"
		switch {
		case strings.Contains(command, "disk/history"):
			out = `[{"time":300001,"mount":"/","usedPercent":25},{"time":300002,"mount":"/data","usedPercent":1},{"time":300003,"mount":"/","usedPercent":50},{"time":1,"mount":"/","usedPercent":2}]`
		case strings.Contains(command, "summary"):
			out = `{"disk":[{"mount":"/other","used":1},{"mount":"/app/db","used":7}]}`
		case strings.Contains(command, "containers/current"):
			out = `[{"id":"a","status":{"state":"running"},"disk":{"writableLayer":3,"volumesTotal":7}},{"status":{"state":"exited"}}]`
		}
		return remote.Result{Stdout: out}
	}}
	a.Remote = fake
	m, e := c.Summary(t.Context())
	if e != nil || m["diskUsed"] != float64(7) {
		t.Error(m, e)
	}
	rows, e := c.Containers(t.Context())
	if e != nil || len(rows) != 1 || rows[0]["diskBytes"] != int64(10) {
		t.Error(rows, e)
	}
	history, e := c.History(t.Context(), "disk", "24h")
	if e != nil || len(history["disk"]) != 2 || history["disk"][1] != [2]float64{300000, 37.5} {
		t.Error(history, e)
	}
	a.DB.Exec("UPDATE server_settings SET is_reachable=1 WHERE server_id=0")
	if _, e := c.Traffic(t.Context(), "resource", "test", "breakdown/country", "7d", 8); e != nil {
		t.Fatal(e)
	}
	if _, e := c.Traffic(t.Context(), "app", "bad/key", "series", "7d", 0); e == nil {
		t.Fatal("invalid key")
	}
	if _, e := c.Traffic(t.Context(), "app", "test", "breakdown/other", "7d", 0); e == nil {
		t.Fatal("invalid dimension")
	}
	if !strings.Contains(strings.Join(fake.Calls(), "\n"), "/resource/test/traffic/breakdown/country?") {
		t.Fatal("scope")
	}
}

func TestSentinelBatch(t *testing.T) {
	a := apptest.New(t)
	c := SentinelClient{a, a.DB.Find("servers", 0)}
	fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
		if !strings.Contains(cmd, "COOLIFY_SENTINEL_SCRIPT") || strings.Count(cmd, "curl ") != 6 {
			t.Error("expected six metrics in one command")
		}
		return remote.Result{Stdout: strings.Join([]string{`{"cpu":{"percent":12}}`, "[]", "[]", "[]", "[]", "[]"}, "\x1e")}
	}}
	a.Remote = fake
	for range 2 {
		r := c.Report(t.Context(), 60)
		if object(r["current"])["cpu_percent"] != float64(12) {
			t.Error(r)
		}
	}
	if len(fake.Calls()) != 1 {
		t.Error("repeated request")
	}
}

func TestTrafficAvailability(t *testing.T) {
	a := apptest.New(t)
	c := SentinelClient{a, a.DB.Find("servers", 0)}
	calls := 0
	a.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		calls++
		first, _, _ := strings.Cut(cmd, "\n")
		if !strings.Contains(first, "-H @-") || !strings.Contains(first, "--max-time 3") || strings.Contains(first, "sample-value") || !strings.Contains(cmd, "\nAuthorization: Bearer sample-value\n") {
			t.Fatal("unexpected curl request")
		}
		if calls == 2 {
			return remote.Result{Code: 1}
		}
		return remote.Result{Stdout: `{"requests":20}`}
	}}
	traffic := func(key string, want bool, n int) {
		t.Helper()
		_, err := c.Traffic(t.Context(), "resource", key, "series", "24h", 10)
		if (err == nil) != want || calls != n {
			t.Fatal(key, err, calls)
		}
	}
	a.DB.Exec("UPDATE server_settings SET is_reachable=0")
	traffic("sample", false, 0)
	st := a.DB.One("server_settings", "server_id=0")
	a.DB.Update(st, map[string]any{"is_reachable": true, "sentinel_token": "sample-value"})
	traffic("sample", true, 1)
	traffic("sample", true, 1)
	traffic("other", false, 2)
	traffic("another", false, 2)
}
