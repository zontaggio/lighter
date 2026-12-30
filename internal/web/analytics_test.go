package web

import (
	"jangada/internal/apptest"
	"jangada/internal/remote"
	"strings"
	"testing"
)

func TestTrafficAnalytics(t *testing.T) {
	x := start(t)
	pages := x.resources()
	b := x.root()
	b.sees("/analytics", "No traffic data")
	x.app.DB.Exec("UPDATE server_settings SET is_traffic_analytics_enabled=1,traffic_ip_mode='off'")
	fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
		return remote.Result{Stdout: `{"overview":{"requests":100,"status":{"s4xx":2,"s5xx":1},"bytes_in":8,"bytes_out":22,"latency":{"p95":0.23}},"paths":[{"path":"/docs","requests":40}],"breakdowns":{"country":[{"value":"BR","requests":20}],"ip":[{"value":"hidden-address"}]},"series":[{"bucket":10000,"requests":50}]}`}
	}}
	x.app.Remote = fake
	b.sees("/?range=7d", "30 bytes", "3.00%", "View analytics")
	for _, path := range []string{"", pages["server"], pages["application"], pages["service"]} {
		b.sees(path+"/analytics?range=30d", "0.23 ms", "/docs", "Traffic over time", "BR")
	}
	_, page := b.open("/analytics")
	if strings.Contains(page, "hidden-address") {
		t.Fatal("IP mode ignored")
	}
	calls := strings.Join(fake.Calls(), "\n")
	for _, part := range []string{"/resource/", "/traffic/dashboard", "range=7d", "range=30d"} {
		if !strings.Contains(calls, part) {
			t.Error(part)
		}
	}
}
