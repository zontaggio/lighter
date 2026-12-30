package web

import (
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/remote"
	"strings"
	"testing"
)

func TestTrafficAnalytics(t *testing.T) {
	runScript(t, "traffic")
	x := start(t)
	pages := x.resources()
	b := x.root()
	b.sees("/analytics", "No traffic data", "Set up on localhost", "Dismiss")
	b.sees(pages["application"]+"/analytics", "Traffic analytics is not enabled", "Enable Sentinel traffic analytics")
	for _, field := range []string{"is_build_server", "is_swarm_manager", "is_swarm_worker"} {
		x.app.DB.Exec("UPDATE server_settings SET " + field + "=1")
		if _, page := b.open("/analytics"); strings.Contains(page, "Set up on localhost") {
			t.Fatal(field)
		}
		x.app.DB.Exec("UPDATE server_settings SET " + field + "=0")
	}
	x.app.DB.Exec("UPDATE server_settings SET is_reachable=1,is_traffic_analytics_enabled=1,traffic_ip_mode='off'")
	fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
		return remote.Result{Stdout: `{"overview":{"requests":100,"status":{"s4xx":2,"s5xx":1},"bytes_in":8,"bytes_out":22,"latency":{"p95":0.23}},"paths":[{"path":"/docs","requests":40}],"breakdowns":{"country":[{"value":"BR","requests":20}],"city":[{"value":"DE|BE|Berlin","requests":5,"lat":52.52,"lon":13.405},{"value":"bad","requests":3}],"useragent":[{"value":"docker/22","requests":4},{"value":"podman/6","requests":2},{"value":"Firefox","requests":1}],"ip":[{"value":"hidden-address"}]},"series":[{"bucket":10000,"requests":50}]}`}
	}}
	x.app.Remote = fake
	b.sees("/?range=7d", `data-refresh="60"`, "30 B", "3.00%", "View analytics")
	for _, path := range []string{"", pages["server"], pages["application"], pages["service"]} {
		b.sees(path+"/analytics?range=30d", `data-refresh="60"`, "0.2 ms", "/docs", "Traffic over time", "🇧🇷", "Brazil", "Germany", `data-map="country"`, `data-map="city"`, "Cities", "Berlin", "52.52, 13.405", "Other", "Show 2 container tooling agents", "data-tool hidden", "Firefox")
	}
	for _, resource := range []string{pages["application"], pages["service"], pages["server"]} {
		_, html := b.open(resource + "/analytics")
		for _, private := range []string{"hidden-address", "flagcdn.com", "duckduckgo.com"} {
			if strings.Contains(html, private) {
				t.Error(resource, private)
			}
		}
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

func TestDashboardLabels(t *testing.T) {
	for bytes, want := range map[int64]string{-100: "0 B", 0: "0 B", 512: "512 B", 1023: "1023 B", 1024: "1 KB", 1536: "1.5 KB", 2048: "2 KB", 1 << 20: "1 MB", 5 << 20: "5 MB", 1 << 30: "1 GB", 2 << 30: "2 GB", 1 << 40: "1 TB", 1572864: "1.5 MB", 10 << 30: "10 GB"} {
		if got := formatBytes(bytes, 2); got != want {
			t.Error(bytes, got, want)
		}
	}
	for precision, want := range []string{"2 KB", "1.5 KB", "1.5 KB", "1.5 KB"} {
		if got := formatBytes(1536, precision); got != want {
			t.Error(precision, got)
		}
	}
	for ms, want := range map[float64]string{0: "0.0 ms", 85.44: "85.4 ms", 999.9: "999.9 ms", 2450: "2.5 s", 312000: "5.2 min"} {
		if got := formatLatency(ms); got != want {
			t.Error(ms, got)
		}
	}
	for status, want := range map[string]string{
		"": "", "running": "Running", "stopped": "Stopped", "exited": "Exited", "restarting": "Restarting", "degraded": "Degraded",
		"running:unhealthy": "Running (unhealthy)", "exited:0": "Exited (0)", "restarting:starting": "Restarting (starting)", "degraded:unhealthy": "Degraded (unhealthy)",
		"running:healthy:excluded": "Running (healthy, excluded)", "running:unhealthy:excluded": "Running (unhealthy, excluded)", "exited:excluded": "Exited (excluded)", "stopped:excluded": "Stopped (excluded)",
		"Proxy:running": "Proxy:running", "Proxy:exited": "Proxy:exited", "Proxy:healthy": "Proxy:healthy", "proxy:running": "Proxy (running)",
		"RUNNING": "R U N N I N G", "RuNnInG": "Ru Nn In G", "RUNNING:healthy": "R U N N I N G (healthy)", "running:healthy:extra:data": "Running (healthy)", "running:health check failed": "Running (health check failed)", "running:": "Running ()",
	} {
		if got := statusBadge(status).Label; got != want {
			t.Error(status, got, want)
		}

	}
}

func TestTrafficData(t *testing.T) {
	var totals trafficTotals
	for _, latlon := range [][2]any{{nil, nil}, {1, nil}, {"x", 1}, {"Inf", 1}, {91, 0}, {0, -181}} {
		totals.add(body{"lat": latlon[0], "lon": latlon[1]})
		if totals.point != "" {
			t.Fatal(latlon)
		}
	}
	totals.add(body{"lat": 52.52, "lon": 13.405, "requests": 10, "unique_visitors": 4, "s4xx": 1, "bytes_out": 4, "latency": body{"p95": 50}})
	totals.add(body{"lat": 1, "lon": 2, "requests": 20, "unique_visitors": 6, "status": body{"s4xx": 2, "s5xx": 1}, "bytes_out": 2, "p95": 40})
	if totals.point != "52.52, 13.405" || totals.requests != 30 || totals.visitors != 10 || totals.out != 6 || totals.errors != 4 || totals.latency != 50 {
		t.Fatal(totals)
	}
	for _, tc := range []struct{ input, name, region, code string }{
		{"de|BE|Berlin", "Berlin", "BE, ", "DE"}, {"FR|IDF|Paris", "Paris", "IDF, ", "FR"}, {"AT|3|Neunkirchen", "Neunkirchen", "", "AT"}, {"SE|O|Lidköping", "Lidköping", "", "SE"}, {"DE|Land Berlin|Berlin", "Berlin", "", "DE"}, {"US|MO|O'Fallon <b>", "O'Fallon <b>", "MO, ", "US"}, {"DE||", "Unknown", "", "DE"}, {"__other__", "Other", "", ""},
	} {
		got := trafficLocation("city", tc.input, "1, 2")
		if got.Name != tc.name || got.Region != tc.region || got.Country != tc.code || (got.Point == "") != (tc.name == "Other" || tc.name == "Unknown") {
			t.Error(got)
		}
	}
	for _, prefix := range []string{"Docker", "DOCKER-client", "buildkit", "containerd", "podman", "skopeo", "cri-o"} {
		if !containerAgent.MatchString(prefix+"/1") || containerAgent.MatchString("Mozilla "+prefix+"/1") {
			t.Error(prefix)
		}
	}
}

func TestTrafficAccess(t *testing.T) {
	x := start(t)
	p := x.resources()
	d := x.app.DB
	d.Exec("UPDATE server_settings SET is_traffic_analytics_enabled=1")
	x.app.Remote = &apptest.Remote{Reply: func(command string) remote.Result { return remote.Result{Stdout: `{"overview":{"requests":876543}}`} }}
	u := x.user("reader@example.test")
	d.Exec("INSERT INTO team_user(team_id,user_id,role,access) VALUES(0,?,'member',NULL)", u.ID())
	b := x.login(u.Str("email"), rootPassword)
	b.must("POST", "/ui/team/switch", body{"team": 0})
	b.sees("/analytics", "876543")
	d.Exec(`UPDATE team_user SET access='[{"scope":"project","uuid":"other","levels":["read"]}]' WHERE user_id=? AND team_id=0`, u.ID())
	for _, path := range []string{"/analytics", p["server"] + "/analytics", p["application"] + "/analytics"} {
		if code, html := b.open(path); code == 200 || strings.Contains(html, "876543") {
			t.Error(path, code)
		}
	}
	d.Exec("DELETE FROM team_user WHERE user_id=? AND team_id=0", u.ID())
	if _, html := b.open("/analytics"); strings.Contains(html, "876543") {
		t.Error("removed member")
	}
}

func TestTrafficMembership(t *testing.T) {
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
	for n, want := range map[int64]string{0: "0", 999: "999", 1000: "1K", 26360: "26.36K", 1200000: "1.2M", 3456789012: "3.46B"} {
		if got := compactNumber(n); got != want {
			t.Error(n, got)
		}
	}
	for _, code := range []string{"US", "us"} {
		if flag(code) != "🇺🇸" || countryName(code) != "United States" {
			t.Error(code, countryName(code))
		}
	}
	for _, code := range []string{"ZZ", "XX", "", "U", "USA", "1!"} {
		if trafficLabel("country", code) != "Unknown" {
			t.Error(code)
		}
	}
	if flag(" de ") != "🇩🇪" {
		t.Error("country flag")
	}
	for _, tc := range []struct{ dim, raw, want string }{
		{"country", "Brazil", "BR"}, {"country", "us", "US"},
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
		if flag(invalid) != "🌐" || trafficLocation("country", trafficLabel("country", invalid), "").Name != "🌐 Unknown" {
			t.Error(invalid)
		}
	}
}

func TestLegacyTraffic(t *testing.T) {
	x := start(t)
	page := x.resources()["application"] + "/analytics"
	d := x.app.DB
	d.Exec("UPDATE server_settings SET is_reachable=1,is_traffic_analytics_enabled=1")
	key := d.One("applications", "name='web'").UUID()
	x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		switch {
		case strings.Contains(cmd, "/resource/"+key+"/"):
			return remote.Result{Stdout: "404 page not found"}
		case strings.Contains(cmd, "/traffic/apps"):
			return remote.Result{Stdout: `["` + key + `","` + key + `-api","` + key + `x","` + key + `-bad key"]`}
		case strings.Contains(cmd, "/app/"+key+"/"), strings.Contains(cmd, "/app/"+key+"-api/"):
			if strings.Count(cmd, "/traffic/dashboard") != 2 || strings.Contains(cmd, key+"x") {
				t.Fatal("incorrect legacy batch")
			}
			raw := `{"overview":{"requests":13,"bytes_out":24,"status":{"s2xx":10,"s4xx":3},"latency":{"p50":2,"p95":9,"p99":12}},"breakdowns":{"device":[{"value":"pc","requests":5}],"referer":[{"value":"https://www.example.com/path?q=hidden","requests":3}],"useragent":[{"value":"docker/29.5","requests":1}],"city":[{"value":"DE|BE|Berlin","requests":2}]}}`
			return remote.Result{Stdout: raw + "\x1e" + raw}
		}
		t.Error("unrelated resource", cmd)
		return remote.Result{}
	}}
	b := x.root()
	b.sees(page+"?server=unrelated&chart=other", "48 B", "23.08%", "Berlin", "multiple traffic sources")
}

func TestTrafficFleet(t *testing.T) {
	x := start(t)
	b := x.root()
	d := x.app.DB
	d.Create("servers", body{"name": "second", "ip": "192.0.2.1", "team_id": 0, "private_key_id": 0})
	d.Create("servers", body{"name": "hidden", "ip": "192.0.2.2", "team_id": d.Create("teams", body{"name": "other"}).ID(), "private_key_id": 0})
	d.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1,is_traffic_analytics_enabled=1")
	x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		return remote.Result{Stdout: `{"overview":{"requests":123,"bytes_out":47}}`}
	}}
	b.sees("/analytics", "246", "94 B")
}

func TestCityRows(t *testing.T) {
	for _, tc := range []struct{ key, country, region, name, point string }{
		{"de|BE|Berlin", "DE", "BE, ", "Berlin", "52,13"},
		{"SG||Singapore", "SG", "", "Singapore", "52,13"},
		{"DE|Land Berlin|Berlin", "DE", "", "Berlin", "52,13"},
		{"AT|3|Neunkirchen", "AT", "", "Neunkirchen", "52,13"},
		{"SE|O|Lidköping", "SE", "", "Lidköping", "52,13"},
		{"US|MO|O'Fallon <b>", "US", "MO, ", "O'Fallon <b>", "52,13"},
		{"DE||", "DE", "", "Unknown", ""},
		{"__other__", "", "", "Other", ""},
	} {
		got := trafficLocation("city", tc.key, "52,13")
		if got.Country != tc.country || got.Region != tc.region || got.Name != tc.name || got.Point != tc.point {
			t.Error(tc, got)
		}
	}
}

func TestTrafficKeys(t *testing.T) {
	x := start(t)
	pages := x.resources()
	d := x.app.DB
	d.Exec("UPDATE server_settings SET is_reachable=1,is_traffic_analytics_enabled=1")
	r := d.One("applications", "name='web'")
	svc := d.One("services", "name='blog'")
	d.Update(r, body{"docker_compose_domains": `{"api":{"domain":"https://api.example.com"}}`})
	d.Create("application_previews", body{"application_id": r.ID(), "pull_request_id": 12, "pull_request_html_url": "https://example.org/12", "fqdn": "https://12.example.com", "docker_compose_domains": `{"api":{"domain":"https://api-12.example.com"}}`})
	for suffix, want := range map[string]string{"": "web.example.com", "pr-12": "12.example.com", "12": "12.example.com", "12-api": "api-12.example.com", "api": "api.example.com"} {
		if got := trafficDomain(d, r, suffix); got != want {
			t.Error(suffix, got)
		}
	}
	x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "/resource/"+svc.UUID()+"/") {
			return remote.Result{Stdout: `{"overview":{"requests":777}}`}
		}
		return remote.Result{Stdout: `{"overview":{"requests":600},"apps":[{"uuid":"` + r.UUID() + `-api","overview":{"requests":100}},{"uuid":"` + r.UUID() + `-web","overview":{"requests":51}},{"uuid":"` + svc.UUID() + `-worker","overview":{"requests":64}},{"uuid":"foreign","overview":{"requests":99999}}],"paths":[{"app":"` + r.UUID() + `-api","path":"/v1","requests":4}]}`}
	}}
	b := x.root()
	b.sees("/analytics", "151", "api.example.com/v1", pages["service"]+"/analytics", pages["application"]+"/analytics")
	if _, page := b.open("/analytics"); strings.Contains(page, "99999") {
		t.Fatal("foreign key linked")
	}
	b.sees("/analytics?resource="+svc.UUID(), "777")
	if code, _ := b.open("/analytics?resource=foreign"); code != 404 {
		t.Fatal(code)
	}
}
