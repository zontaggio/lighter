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
	x.app.DB.Exec("UPDATE server_settings SET is_reachable=1,is_traffic_analytics_enabled=1,traffic_ip_mode='off'")
	fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
		return remote.Result{Stdout: `{"overview":{"requests":100,"status":{"s4xx":2,"s5xx":1},"bytes_in":8,"bytes_out":22,"latency":{"p95":0.23}},"paths":[{"path":"/docs","requests":40}],"breakdowns":{"referer":[{"value":"https://www.example.com/one","requests":7,"bytesOut":700},{"value":"http://example.com/two","requests":3,"bytesOut":300}],"country":[{"value":"BR","requests":20}],"ip":[{"value":"hidden-address"}]},"series":[{"bucket":10000,"requests":50}]}`}
	}}
	x.app.Remote = fake
	b.sees("/?range=7d", `data-refresh="60"`, "30 bytes", "3.00%", "View analytics")
	for _, path := range []string{"", pages["server"], pages["application"], pages["service"]} {
		b.sees(path+"/analytics?range=30d", `data-refresh="60"`, "0.23 ms", "/docs", "Traffic over time", "🇧🇷 BR", "1000")
		b.sees(path+"/analytics?range=30d", "0.23 ms", "/docs", "Traffic over time", "🇧🇷 BR", "1000")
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

func TestTrafficAccess(t *testing.T) {
	x := start(t)
	u := x.user("limited@example.test")
	d := x.app.DB
	d.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", u.ID())
	b := x.login(u.Str("email"), rootPassword)
	b.must("POST", "/ui/team/switch", body{"team": 0})
	b.sees("/analytics", "No traffic data")
	d.Exec("UPDATE team_user SET access='[]' WHERE user_id=? AND team_id=0", u.ID())
	if status, _ := b.open("/analytics"); status != 403 {
		t.Fatal("narrowed grants", status)
	}
	d.Exec("DELETE FROM team_user WHERE user_id=? AND team_id=0", u.ID())
	d.Exec("UPDATE server_settings SET is_traffic_analytics_enabled=1,is_reachable=1 WHERE server_id=0")
	x.app.Remote = &apptest.Remote{Reply: func(string) remote.Result { t.Error("former member triggered remote traffic"); return remote.Result{} }}
	if _, page := b.open("/analytics"); strings.Contains(page, "Traffic unavailable for localhost") {
		t.Fatal("former member can still see team traffic")
	}
}

func TestTrafficLabels(t *testing.T) {
	if flag(" de ") != "🇩🇪" {
		t.Error("country flag")
	}
	for _, tc := range []struct{ dim, raw, want string }{
		{"device", "pc", "Desktop"}, {"device", "smartphone", "Mobile"}, {"device", "mobilephone", "Mobile"}, {"device", "crawler", "Bot"}, {"device", "tablet", "Tablet"}, {"device", "", "Unknown"},
		{"status", "0", "No response status (0)"}, {"status", "200", "200"}, {"status", "", "Unknown"}, {"status", "__other__", "Other"}, {"path", "0", "0"},
		{"referer", "https://www.example.com/search?q=x", "example.com"}, {"referer", "http://news.example.com", "news.example.com"}, {"referer", "example.com", "example.com"}, {"referer", "", ""},
	} {
		if got := trafficLabel(tc.dim, tc.raw); got != tc.want {
			t.Error(tc, got)
		}
	}
	for _, agent := range strings.Fields("docker docker-client buildkit containerd podman skopeo cri-o Docker") {
		if !containerAgent.MatchString(agent + "/1.0") {
			t.Error(agent)
		}
	}
	for _, agent := range []string{"docker", "curl/8.5 docker/1", "dockerd/29.6.2", ""} {
		if containerAgent.MatchString(agent) {
			t.Error(agent)
		}
	}
	for _, invalid := range []string{"ZZZ", "", "a1", "../"} {
		if trafficCell("country", invalid) != invalid {
			t.Error(invalid)
		}
	}
}
