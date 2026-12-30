package server

import (
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/store"
	"slices"
	"strings"
	"testing"
	"time"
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
	calls := strings.Join(fake.Calls(), "\n")
	if !strings.Contains(calls, "-H @- ") || !strings.Contains(calls, "\nAuthorization: Bearer "+app.SettingsOf(a.DB, c.Server).Str("sentinel_token")+"\n") {
		t.Fatal("missing header on stdin")
	}
	if !strings.Contains(calls, "/resource/test/traffic/breakdown/country?") {
		t.Fatal("scope")
	}
}

func TestSentinelBatch(t *testing.T) {
	a := apptest.New(t)
	c := SentinelClient{a, a.DB.Find("servers", 0)}
	fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
		if !strings.Contains(cmd, "COOLIFY_SENTINEL_SCRIPT") || strings.Count(cmd, "curl ") != 6 || strings.Count(cmd, "-H @- ") != 6 || strings.Count(cmd, "\nAuthorization: Bearer "+app.SettingsOf(a.DB, c.Server).Str("sentinel_token")+"\n") != 6 {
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

func TestFleetTotals(t *testing.T) {
	rows := []map[string]any{
		{"name": "a", "online": true, "cpu": 20, "memUsed": 10, "memTotal": 10, "diskUsed": 0, "diskTotal": 90, "netRx": 10, "netTx": 1, "load1": 0.5},
		{"name": "b", "online": true, "cpu": 80, "memUsed": 0, "memTotal": 90, "diskUsed": 10, "diskTotal": 10, "netRx": 20, "netTx": 2, "load1": 2.5},
		{"online": true, "reporting": false, "cpu": 100}, {"online": false, "cpu": 100},
	}
	f := FleetSummary(rows)
	if f.Online != 3 || f.Reporting != 2 || f.CPU != 50 || f.Memory != 10 || f.Disk != 10 || f.RX != 30 || f.TX != 3 || f.Load != 1.5 || f.PeakLoad != 2.5 || f.Busiest != "b" || f.Attention != 1 {
		t.Error(f)
	}
	if FleetSummary(nil) != (Fleet{}) {
		t.Error("empty fleet")
	}
	series := [][][2]float64{{{2000, 5}, {1000, 1}}, {{1000, 2}, {3000, 9}}}
	sum, mean := MergeSeries(series, false), MergeSeries(series, true)
	if len(sum) != 3 || sum[0] != [2]float64{1000, 3} || sum[2][1] != 9 || mean[0][1] != 1.5 || mean[1][1] != 5 {
		t.Error(sum, mean)
	}
}

func TestChartSeries(t *testing.T) {
	a := apptest.New(t)
	c := SentinelClient{a, a.DB.Find("servers", 0)}
	if v, e := c.Charts(t.Context(), "", 5); e == nil || v != nil {
		t.Fatal("disabled", v)
	}
	a.DB.Exec("UPDATE server_settings SET is_metrics_enabled=1")
	for _, tc := range []struct {
		minutes int
		bucket  string
	}{
		{60, ""}, {720, "60000"}, {10080, "660000"}, {43200, "2640000"},
	} {
		a.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
			if !strings.Contains(cmd, "/container/app-uuid/cpu/history?") || strings.Contains(cmd, "bucket_ms=") != (tc.bucket != "") || tc.bucket != "" && !strings.Contains(cmd, "bucket_ms="+tc.bucket) {
				t.Error(tc)
			}
			return remote.Result{Stdout: "[]\x1e" + `[{"time":60000,"used":84996096},{"time":120000,"used":104857600},{"time":180000,"used":0}]`}
		}}
		v, e := c.Charts(t.Context(), "app-uuid", tc.minutes)
		if e != nil || len(v["cpu"]) != 0 || !slices.Equal(v["memory"], [][2]float64{{60000, 81.06}, {120000, 100}, {180000, 0}}) {
			t.Error(tc, v, e)
		}
	}
	for i, tc := range []struct {
		mounts string
		want   float64
	}{
		{`{"mount":"/","time":1000,"usedPercent":40},{"mount":"/other","time":1000,"usedPercent":20}`, 40},
		{`{"mount":"/a","time":1000},{"mount":"/b","time":1000}`, 0},
		{`{"mount":"/only","time":1000,"usedPercent":19}`, 19},
		{`{"mount":"/app/db","time":1000,"usedPercent":30},{"mount":"/a","time":1000}`, 30},
		{`{"time":1000,"usedPercent":40}`, 40},
	} {
		a.Remote = &apptest.Remote{Reply: func(string) remote.Result {
			return remote.Result{Stdout: strings.Join([]string{"[]", "[" + tc.mounts + "]", `[{"time":1000,"load1":0.5}]`, "[]", `[{"time":1000,"rxBytesPerSec":12,"txBytesPerSec":34}]`}, "\x1e")}
		}}
		v, e := c.Charts(t.Context(), "", 5+i)
		if e != nil || v["load"][0][1] != 0.5 || v["rx"][0][1] != 12 || v["tx"][0][1] != 34 {
			t.Fatal(v, e)
		}
		if tc.want == 0 && len(v["disk"]) != 0 || tc.want != 0 && !slices.Equal(v["disk"], [][2]float64{{1000, tc.want}}) {
			t.Error(tc, v)
		}
	}
}

// A containerized Sentinel may report only the host filesystem mounted
// at /etc/hosts, with millisecond timestamps serialized as strings.
func TestSentinelDiskSample(t *testing.T) {
	rows := []any{map[string]any{"time": "1798614898153", "mount": "/etc/hosts", "usedPercent": 24.119920292464798}}
	if got := metricSeries(rows, "usedPercent", 1, true); !slices.Equal(got, [][2]float64{{1798614898153, 24.12}}) {
		t.Fatal(got)
	}
}

func TestDownsample(t *testing.T) {
	data := make([][2]float64, 100000)
	for i := range data {
		data[i] = [2]float64{float64(i), 10}
	}
	data[100][1] = 100
	data[90000][1] = 0
	for _, n := range []int{1, 2, 10, 1000, len(data) + 1} {
		points := downsample(data, n)
		if n <= 2 || n >= len(data) {
			if !slices.Equal(points, data) {
				t.Error(n)
			}
			continue
		}
		if len(points) != n || points[0] != data[0] || points[n-1] != data[len(data)-1] || !slices.Contains(points, data[100]) || !slices.Contains(points, data[90000]) {
			t.Error(n)
		}
		for i := 1; i < len(points); i++ {
			if points[i][0] <= points[i-1][0] {
				t.Fatal(i)
			}
		}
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

func TestTrafficCache(t *testing.T) {
	a := apptest.New(t)
	c := SentinelClient{a, a.DB.Find("servers", 0)}
	st := app.SettingsOf(a.DB, c.Server)
	fake := &apptest.Remote{}
	a.Remote = fake
	fetch := func(span string) (any, error) { return c.Traffic(t.Context(), "", "", "overview", span, 0) }
	a.DB.Update(st, map[string]any{"is_reachable": false})
	if _, err := fetch("24h"); err == nil || len(fake.Calls()) != 0 {
		t.Fatal("unreachable")
	}
	a.DB.Update(st, map[string]any{"is_reachable": true})
	fake.Reply = func(string) remote.Result {
		return remote.Result{Code: 1, Stderr: "No such container: coolify-sentinel"}
	}
	if _, err := fetch("24h"); err == nil || !strings.Contains(err.Error(), "No such container") {
		t.Fatal(err)
	}
	if _, err := fetch("7d"); err == nil || len(fake.Calls()) != 1 {
		t.Fatal("failure was not cached")
	}
	c.cache(true).offline = time.Time{}
	fake.Reply = func(string) remote.Result { return remote.Result{Stdout: "null"} }
	if _, err := fetch("24h"); err == nil || err.Error() != "Traffic analytics returned an invalid response." {
		t.Fatal(err)
	}
	fake.Calls()
	old := store.Now
	defer func() { store.Now = old }()
	now := time.Date(2026, 9, 30, 10, 0, 5, 0, time.UTC)
	store.Now = func() time.Time { return now }
	fake.Reply = func(string) remote.Result { return remote.Result{Stdout: `{"requests":7}`} }
	for range 2 {
		v, err := fetch("24h")
		if err != nil || object(v)["requests"] != float64(7) {
			t.Fatal(v, err)
		}
		now = now.Add(30 * time.Second)
	}
	calls := fake.Calls()
	if len(calls) != 1 || !strings.Contains(calls[0], "2026-09-29T10%3A01%3A00Z") || !strings.Contains(calls[0], "--max-time") {
		t.Fatal("unexpected range, timeout or cache miss")
	}
	fake.Reply = func(string) remote.Result { return remote.Result{Stdout: "404 page not found"} }
	for range 2 {
		if v, err := fetch("7d"); err != nil || len(object(v)) != 0 {
			t.Fatal(v, err)
		}
	}
	if calls := fake.Calls(); len(calls) != 1 || !strings.Contains(calls[0], "2026-09-23T10%3A02%3A00Z") {
		t.Fatal("missing route not cached")
	}
}

func TestCanvasUsage(t *testing.T) {
	for _, age := range []time.Duration{2 * time.Minute, 11 * time.Minute} {
		a := apptest.New(t)
		c := SentinelClient{a, a.DB.Find("servers", 0)}
		a.DB.Update(app.SettingsOf(a.DB, c.Server), map[string]any{"is_metrics_enabled": true, "is_reachable": true})
		now := time.Now()
		a.Remote = &apptest.Remote{Reply: func(string) remote.Result {
			rows := `[{"time":` + store.String(now.Add(-age).UnixMilli()) + `,"percent":16,"usedPercent":42.36,"mount":"/"},{"time":` + store.String(now.Add(-age+time.Second).UnixMilli()) + `,"usedPercent":99,"mount":"/boot"}]`
			return remote.Result{Stdout: rows + "\x1e" + rows + "\x1e" + rows}
		}}
		got := c.Usage(t.Context())
		var disk any
		if age < 10*time.Minute {
			disk = 42.4
		}
		if got["cpu"] != nil || got["memory"] != nil || got["disk"] != disk {
			t.Fatal(age, got)
		}
	}
}

func TestSentinelPartialBatch(t *testing.T) {
	for _, raw := range []string{"", strings.Join([]string{`{"cpu":{"percent":12}}`, "[]", "invalid", "[]", "[]", ""}, "\x1e")} {
		a := apptest.New(t)
		c := SentinelClient{a, a.DB.Find("servers", 0)}
		f := &apptest.Remote{Reply: func(cmd string) remote.Result {
			if !strings.Contains(cmd, "\nexit 0\nCOOLIFY_SENTINEL_SCRIPT") {
				t.Error("batch must preserve earlier results when the final request fails")
			}
			return remote.Result{Stdout: raw}
		}}
		a.Remote = f
		for range 2 {
			if r := c.Report(t.Context(), 60); r["online"] != (raw != "") {
				t.Error(r)
			}
		}
		if len(f.Calls()) != 1 {
			t.Error("retried failed endpoints", len(f.Calls()))
		}
	}
}
