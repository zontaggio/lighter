package service

import (
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/compose"
	"github.com/zontaggio/jangada/internal/doc"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/store"
)

func TestStatus(t *testing.T) {
	a := apptest.New(t)
	db := a.DB
	r := db.New("services", map[string]any{"uuid": "starting"})
	a.Limits.Hit("start-service:"+r.UUID(), time.Hour)
	if got := CurrentStatus(a, r, nil); got != "starting:unhealthy" {
		t.Fatal(got)
	}
	for _, tc := range []struct{ states, want string }{
		{"", "unknown:unknown:excluded"}, {"running:healthy", "running:healthy"}, {"exited", "exited"}, {"running:unknown exited", "degraded:unhealthy"},
		{"running:unknown running:unhealthy", "running:unhealthy"}, {"running:healthy running:starting", "running:starting"}, {"running:healthy created", "starting:unknown"},
		{"restarting:unknown", "degraded:unhealthy"}, {"paused", "paused:unknown"}, {"dead", "degraded:unhealthy"}, {"running:unknown:excluded", "running:unknown:excluded"},
		{"running:healthy exited:excluded", "running:healthy"}, {"exited:excluded", "exited"},
		{"running:healthy running:unknown", "running:unknown"}, {"running:healthy running:unhealthy", "running:unhealthy"},
		{"running:healthy starting:unknown", "starting:unknown"}, {"running:", "running:healthy"}, {"removing", "degraded:unhealthy"}, {"created", "starting:unknown"},
		{"running:healthy:excluded exited:excluded", "degraded:unhealthy:excluded"}, {"running:healthy:excluded", "running:healthy:excluded"},
		{"running:healthy running:healthy", "running:healthy"},
	} {
		parts := []*store.Row{db.New("service_applications", map[string]any{"is_removed_from_compose": true, "status": "dead"})}
		for i, s := range strings.Fields(tc.states) {
			table := "service_applications"
			if i > 0 {
				table = "service_databases"
			}
			parts = append(parts, db.New(table, map[string]any{"status": s}))
		}
		if got := Status(parts); got != tc.want {
			t.Errorf("%q: got %s want %s", tc.states, got, tc.want)
		}
	}
}

func TestJobs(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	var refreshes atomic.Int32
	var synced atomic.Int64
	a.Jobs.Register("server_files_from_server", app.Kind{Run: func(j app.Job) error {
		if j.Str("table") != "service_applications" {
			t.Error(j.Str("table"))
		}
		synced.Add(1)
		return nil
	}})
	a.Jobs.Register("get_containers_status", app.Kind{Run: func(j app.Job) error { refreshes.Add(1); return nil }})
	fake := &apptest.Remote{}
	a.Remote = fake
	db := a.DB
	project := db.Create("projects", map[string]any{"team_id": 0, "name": "test"})
	e := db.One("environments", "project_id = ?", project.ID())
	r := db.Create("services", map[string]any{"name": "test", "environment_id": e.ID(), "server_id": 0, "destination_type": app.Class("standalone_dockers"), "destination_id": 0, "docker_compose_raw": `services:
  web:
    image: nginx
    environment:
      PASSWORD: ${SERVICE_PASSWORD_WEB}
      OPTIONAL: ${OPTIONAL:-default}
    volumes:
      - data:/srv
      - ./config:/etc/site
      - ./extras:/etc/extra
  db:
    image: postgres
`})
	if _, err := compose.Parse(db, r, 0); err != nil {
		t.Fatal(err)
	}
	if db.Value("SELECT 1 FROM jobs WHERE kind='server_files_from_server'") != nil {
		t.Fatal("parse started a server sync")
	}
	part := Parts(db, r)[0]
	db.Update(part, map[string]any{"fqdn": "https://example.com:8080/api"})
	originalPorts := part.Get("domain_port_overrides")
	ConfigurationChanged(a, r, true)
	db.Update(part, map[string]any{"domain_port_overrides": map[string]any{"example.com": 8081, "other.com": 80}})
	if !ConfigurationChanged(a, r, false) {
		t.Error("missed port change")
	}
	ConfigurationChanged(a, r, true)
	db.Update(part, map[string]any{"domain_port_overrides": map[string]any{"other.com": 80, "example.com": 8081}})
	if ConfigurationChanged(a, r, false) {
		t.Error("port order")
	}
	db.Update(part, map[string]any{"domain_port_overrides": originalPorts})
	if URL(part) != "https://example.com:8080/api" {
		t.Fatal(URL(part))
	}
	text, err := Dotenv(db, r)
	if err != nil || !strings.HasPrefix(text, "SERVICE_NAME_WEB=web\nSERVICE_NAME_DB=db\nCOOLIFY_RESOURCE_UUID="+r.UUID()+"\nSERVICE_PASSWORD_WEB=") || !strings.HasSuffix(text, `PASSWORD="${SERVICE_PASSWORD_WEB}"`) {
		t.Fatal(err, "unexpected dotenv order or escaping")
	}
	for _, tc := range []struct{ kind, contains string }{
		{"start_service", "up -d --remove-orphans --force-recreate --build"},
		{"restart_service", "up --no-start --no-recreate"},
		{"deploy_service_application", "up -d --no-deps --build 'web'"},
		{"restart_service_application", "docker restart 'web-" + r.UUID() + "'"},
		{"stop_service_application", "docker stop 'web-" + r.UUID() + "'"},
		{"stop_service", "docker stop --time=30 'web-" + r.UUID() + "' 'db-" + r.UUID() + "'"},
	} {
		row := r
		if strings.HasSuffix(tc.kind, "_application") {
			row = part
		}
		a.Jobs.Push(tc.kind, map[string]any{"table": row.T.Name, "id": row.ID(), "force": true})
		a.Jobs.Drain()
		calls := strings.Join(fake.Calls(), "\n")
		if tc.kind == "start_service" && !strings.Contains(calls, "chmod 700 '/data/coolify' || true\nmkdir -p '/data/coolify/services/") {
			t.Fatal("service data directory is not private")
		}
		if tc.kind == "start_service" && synced.Load() != 1 {
			t.Fatal("unexpected sync count", synced.Load())
		}
		if tc.kind == "restart_service" {
			check := strings.Index(calls, "up --no-start --no-recreate < /dev/null")
			stop := strings.Index(calls, "docker stop ")
			if check < 0 || stop < check || strings.Index(calls, " up -d ") < stop || !strings.Contains(calls, "set -e") {
				t.Fatal("unsafe restart order")
			}
		}
		if strings.Contains(calls, " up -d ") && strings.LastIndex(calls, " coolify-proxy") < strings.LastIndex(calls, " up -d ") {
			t.Fatal("missing proxy connection")
		}
		if !strings.Contains(calls, tc.contains) {
			t.Fatalf("%s: missing %q", tc.kind, tc.contains)
		}
	}
	if refreshes := refreshes.Load(); refreshes != 3 {
		t.Fatalf("got %d status refreshes", refreshes)
	}
	if err := start(t.Context(), a, r, nil, true, false, true); err != nil {
		t.Fatal(err)
	}
	latest := strings.Join(fake.Calls(), "\n")
	if strings.Contains(latest, "docker stop ") || !strings.Contains(latest, " pull < /dev/null") || strings.Index(latest, " pull ") > strings.Index(latest, " up -d ") {
		t.Fatal("pull latest restart")
	}
	for _, child := range Parts(db, r) {
		name := child.Str("name")
		db.Update(child, map[string]any{"name": name + "$(id)"})
		a.Jobs.Push("restart_service_application", map[string]any{"table": child.T.Name, "id": child.ID()})
		a.Jobs.Drain()
		if !strings.Contains(strings.Join(fake.Calls(), " "), "docker restart '"+name+"$(id)-"+r.UUID()+"'") {
			t.Fatal(child.T.Name)
		}
		db.Update(child, map[string]any{"name": name})
	}
	db.Update(part, map[string]any{"restart_count": 4})
	a.Jobs.Push("stop_service_application", map[string]any{"table": part.T.Name, "id": part.ID(), "remove_container": true, "reset_restart_count": false})
	a.Jobs.Drain()
	if db.Find(part.T.Name, part.ID()).Int("restart_count") != 4 || !strings.Contains(strings.Join(fake.Calls(), "\n"), "docker rm -f 'web-"+r.UUID()+"'") {
		t.Fatal("removed container lost its restart count")
	}
	r = db.Find("services", r.ID())
	if r.Blank("config_hash") || ConfigurationChanged(a, r, false) {
		t.Fatal("saved configuration did not match")
	}
	key := a.AppKey
	a.AppKey = "other"
	if !ConfigurationChanged(a, r, false) {
		t.Fatal("unkeyed configuration")
	}
	a.AppKey = key
	db.Update(part, map[string]any{"fqdn": "https://new.example.com"})
	if !ConfigurationChanged(a, r, false) {
		t.Fatal("domain change went unnoticed")
	}
	raw, _ := doc.ParseMap(r.Str("docker_compose_raw"))
	for _, tc := range []struct {
		volume, dest string
		remove       bool
	}{
		{r.UUID() + "_deleted", "/data/", true},
		{r.UUID() + "_data", "/data", false},
		{"external", "/data", false},
		{r.UUID() + "_deleted", "/srv", false},
		{r.UUID() + "_deleted", "/other", false},
	} {
		fake.Reply = func(cmd string) remote.Result {
			return remote.Result{Stdout: `{"name":"/web","service":"web","imageVolumes":{"/data":{},"/srv":{}},"mounts":[{"Type":"volume","Name":"` + tc.volume + `","Destination":"` + tc.dest + `"}]}`}
		}
		commands := removedMountCommands(t.Context(), a, r, part, raw.Map("services"))
		if (len(commands) > 0) != tc.remove {
			t.Errorf("mount %v: %v", tc, commands)
		}
	}
	fake.Calls()
	for _, name := range []string{"busy", "available"} {
		db.Create("local_persistent_volumes", map[string]any{"name": name, "mount_path": "/" + name, "resource_type": app.Class(part.T.Name), "resource_id": part.ID()})
	}
	fake.Reply = func(cmd string) remote.Result {
		if strings.Contains(cmd, "docker volume rm -f 'busy'") {
			return remote.Result{Code: 1, Stderr: "in use"}
		}
		return remote.Result{}
	}
	if err := CleanupRemote(t.Context(), a, r, nil, true, true, true); err == nil {
		t.Fatal("lost failed removal")
	}
	calls := strings.Join(fake.Calls(), "\n")
	for _, child := range Parts(db, r) {
		if child.T.Name == "service_databases" && !strings.Contains(calls, child.UUID()+"-proxy") {
			t.Error("proxy left behind")
		}
	}
	if strings.Index(calls, "docker rm -f") > strings.Index(calls, "docker volume rm") || !strings.Contains(calls, "docker volume rm -f 'available'") || !strings.Contains(calls, "docker network rm ") || !strings.Contains(calls, "rm -rf -- '/data/coolify/services/"+r.UUID()+"'") {
		t.Fatal("configuration retained after volume error")
	}
	db.Purge(r)
	if len(Parts(db, r)) != 0 || db.Exists("environment_variables", "resourceable_id = ?", r.ID()) {
		t.Fatal("parts or variables left behind")
	}
}

func TestExtraFields(t *testing.T) {
	for _, tc := range []struct {
		image string
		match bool
	}{
		{"grafana/grafana", true}, {"grafana/grafana-oss", true}, {"localhost/grafana/grafana-enterprise", true}, {"registry.example:5000/grafana/grafana", true}, {"grafana/loki", false}, {"grafana/tempo", false}, {"grafana/grafana-agent", false}, {"acme/grafana/grafana", false},
	} {
		if matchesImage("grafana/grafana", tc.image) != tc.match {
			t.Error(tc.image)
		}
	}
	db := apptest.New(t).DB
	project := db.Create("projects", map[string]any{"team_id": 0, "name": "test"})
	e := db.One("environments", "project_id = ?", project.ID())
	r := db.Create("services", map[string]any{"docker_compose_raw": "services: {}", "environment_id": e.ID(), "server_id": 0, "name": "test", "destination_type": app.Class("standalone_dockers"), "destination_id": 0})
	db.Create("service_applications", map[string]any{"service_id": r.ID(), "name": "web", "image": "localhost:5000/grafana/grafana:12"})
	db.Create("service_databases", map[string]any{"service_id": r.ID(), "name": "db", "image": "postgres:16"})
	fields := doc.New("password", doc.New("key", "SERVICE_PASSWORD_GRAFANA", "value", "$SERVICE_PASSWORD_POSTGRES"), "db", doc.New("key", "SERVICE_PASSWORD_POSTGRES", "value", app.Secret(24)))
	if err := SaveExtraFields(db, r, fields); err != nil {
		t.Fatal(err)
	}
	db.Create("service_applications", map[string]any{"service_id": r.ID(), "name": "jean", "image": "ghcr.io/coollabsio/jean-server:latest"})
	if err := SaveExtraFields(db, r, doc.New("token", doc.New("key", "SERVICE_PASSWORD_64_JEAN", "value", "secret-token"), "origins", doc.New("key", "JEAN_ALLOWED_ORIGINS", "value", "https://example.org"))); err != nil {
		t.Fatal(err)
	}
	result := ExtraFields(db, r)
	jean := result.Map("")
	if jean.Map("Token").Str("value") != "secret-token" || jean.Map("Token").Get("isPassword") != true || jean.Map("Allowed Origins").Str("value") != "https://example.org" || jean.Map("Allowed Origins").Str("sortOrder") != "2" {
		t.Error("Jean settings")
	}
	if result.Map("Grafana").Map("Admin User").Str("value") != "admin" || result.Map("Grafana").Map("Admin Password").Str("value") != fields.Map("db").Str("value") || result.Map("PostgreSQL").Map("Password").Str("key") != "SERVICE_PASSWORD_POSTGRES" {
		t.Fatal("missing generated fields")
	}
	v := db.One("environment_variables", "key = ?", "SERVICE_PASSWORD_POSTGRES")
	db.Update(v, map[string]any{"is_shown_once": true})
	locked := ExtraFields(db, r).Map("Grafana").Map("Admin Password")
	if locked.Get("value") != nil || locked.Get("isLocked") != true {
		t.Fatal("locked reference exposed")
	}
}

func TestDatabaseType(t *testing.T) {
	db := apptest.New(t).DB
	for _, tc := range []struct{ image, custom, want string }{
		{"timescale/timescaledb:latest", "", "postgresql"},
		{"timescale/timescaledb-ha:pg17", "", "postgresql"},
		{"pgvector/pgvector:pg17", "", "postgresql"},
		{"supabase/postgres:15", "", "postgresql"},
		{"postgis/postgis:16", "", "postgresql"},
		{"mysql/mysql-server:8", "", "mysql"},
		{"mongo:8", "", "mongodb"},
		{"example:5000/redis:7", "", "redis"},
		{"private/image:latest", "mariadb", "mariadb"},
	} {
		part := db.New("service_databases", map[string]any{"image": tc.image, "custom_type": tc.custom})
		if got := DatabaseType(part); got != tc.want {
			t.Errorf("%s got %s want %s", tc.image, got, tc.want)
		}
	}
}

func TestServiceEvents(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	db := a.DB
	fake := &apptest.Remote{}
	a.Remote = fake
	var notifications atomic.Int32
	a.Jobs.Register("notify", app.Kind{Run: func(j app.Job) error {
		if j.Str("event") == "status_changed" && j.Int("service_application") != 0 {
			notifications.Add(1)
		}
		return nil
	}})
	a.Jobs.Register("scan_resource_images", app.Kind{Run: func(j app.Job) error { return nil }})
	db.Update(app.SettingsOf(db, db.Find("servers", 0)), map[string]any{"is_image_scan_enabled": true, "is_logdrain_custom_enabled": true})
	p := db.Create("projects", map[string]any{"name": "test", "team_id": 0})
	e := db.One("environments", "project_id=?", p.ID())
	r := db.Create("services", map[string]any{"server_id": 0, "name": "stack", "environment_id": e.ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": 0, "connect_to_docker_network": true, "docker_compose_raw": "services:\n  web: {image: nginx, restart: always}\n  init: {image: nginx, restart: 'no', network_mode: host}\n"})
	if _, err := compose.Parse(db, r, 0); err != nil {
		t.Fatal(err)
	}
	parts := Parts(db, r)
	web := parts[0]
	if !parts[1].Bool("exclude_from_status") {
		t.Fatal("one-shot included")
	}
	db.Update(web, map[string]any{"status": "running:healthy", "is_log_drain_enabled": true})
	events, unsubscribe := a.Events.Subscribe(0)
	defer unsubscribe()
	db.Update(web, map[string]any{"status": "exited"})
	found := false
	for len(events) > 0 {
		m := <-events
		if m.Type == "service_status_changed" && m.UUID == r.UUID() {
			found = true
		}
	}
	if !found {
		t.Fatal("no live status event")
	}
	if db.Value("SELECT 1 FROM jobs WHERE kind='confirm_service_stop' AND run_at>?", store.Now().UnixMilli()) == nil {
		t.Fatal("missing delay")
	}
	db.Exec("UPDATE jobs SET run_at=0 WHERE kind='confirm_service_stop'")
	a.Jobs.Drain()
	if notifications.Load() != 1 {
		t.Fatal("missing unplanned stop notification")
	}
	db.Update(web, map[string]any{"status": "running:healthy"})
	if err := Stop(t.Context(), a, r); err != nil {
		t.Fatal(err)
	}
	for _, stage := range []string{"stop", "rm", "missing"} {
		web = db.Find(web.T.Name, web.ID())
		db.Update(web, map[string]any{"status": "running:healthy"})
		fake.Reply = func(cmd string) remote.Result {
			if stage == "missing" {
				return remote.Result{Code: 1, Stderr: "No such container: web"}
			}
			if strings.Contains(cmd, "docker "+stage+" ") {
				return remote.Result{Code: 1, Stderr: "denied"}
			}
			return remote.Result{}
		}
		err := Stop(t.Context(), a, r)
		if (err == nil) != (stage == "missing") || (db.Find(web.T.Name, web.ID()).Str("status") == "exited") != (stage != "stop") {
			t.Fatal(stage, err)
		}
	}
	if db.Value("SELECT 1 FROM jobs WHERE kind='confirm_service_stop'") != nil {
		t.Fatal("expected stop notified")
	}
	TakeImagePins = func(*app.App, *store.Row) map[string]string {
		return map[string]string{"nginx": "docker.io/library/nginx@sha256:" + strings.Repeat("1", 64)}
	}
	defer func() { TakeImagePins = nil }()
	checked := false
	fake.Reply = func(command string) remote.Result {
		if strings.Contains(command, " up -d ") {
			checked = CurrentStatus(a, r, parts) == "starting:unhealthy"
		}
		return remote.Result{}
	}
	if err := start(t.Context(), a, r, nil, true, false, false); err != nil {
		t.Fatal(err)
	}
	if !checked || CurrentStatus(a, r, parts) == "starting:unhealthy" {
		t.Fatal("incorrect start status")
	}
	if db.Value("SELECT 1 FROM jobs WHERE kind='scan_resource_images' AND run_at>?", store.Now().UnixMilli()) == nil {
		t.Fatal("no delayed scan")
	}
	calls := strings.Join(fake.Calls(), "\n")
	for _, want := range []string{"docker tag 'docker.io/library/nginx@sha256:", "|| docker pull 'nginx'", "docker network connect --alias 'web-", "coolify-log-drain", "--no-start", " start < /dev/null"} {
		if !strings.Contains(calls, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Index(calls, "--no-start") > strings.Index(calls, "connect --alias") || strings.Index(calls, "connect --alias") > strings.Index(calls, " start < /dev/null") || !strings.Contains(calls, "grep -qxF") {
		t.Fatal("network connection order")
	}
	for _, line := range strings.Split(calls, "\n") {
		if strings.HasPrefix(line, "docker compose ") && (!strings.Contains(line, "/docker-compose.yml") || !strings.HasSuffix(line, " < /dev/null")) {
			t.Fatal("compose invocation")
		}
	}
	if strings.Contains(calls, "connect --alias 'init-") {
		t.Fatal("host network container")
	}
	m, _ := doc.ParseMap(r.Str("docker_compose"))
	svc := m.Map("services").Map("web")
	if svc.Str("restart") != "always" || svc.Map("logging").Str("driver") != "fluentd" {
		t.Fatal("logging or restart")
	}
	for _, network := range []bool{false, true} {
		db.Update(r, map[string]any{"connect_to_docker_network": network})
		db.Update(app.SettingsOf(db, db.Find("servers", 0)), map[string]any{"is_logdrain_custom_enabled": !network})
		empty := &apptest.Remote{}
		a.Remote = empty
		if err := start(t.Context(), a, r, nil, true, false, false); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.Join(empty.Calls(), "\n"), "coolify-log-drain") {
			t.Fatal("unexpected drain connection")
		}
	}
}

func TestProxyBasicAuth(t *testing.T) {
	db := apptest.New(t).DB
	part := db.New("service_applications", map[string]any{"name": "web"})
	for _, tc := range []struct {
		labels string
		want   bool
	}{
		{"[traefik.http.middlewares.login.basicauth.users=reader]", true},
		{"{caddy_0.basic_auth.reader: value}", true},
		{"{unrelated: basicauth}", false}, {"[BASIC_AUTH]", true}, {"bad: [", false},
	} {
		r := db.New("services", map[string]any{"docker_compose_raw": "services:\n  web:\n    labels: " + tc.labels})
		if HasProxyBasicAuth(r, part) != tc.want {
			t.Error(tc.labels)
		}
	}
}

func TestCatalogRouting(t *testing.T) {
	for _, tc := range []struct{ template, body, port string }{
		{"", "expose: [53/udp,8080/tcp]", "8080"}, {"", "expose: [53/udp]", ""},
		{"grafana", "image: nginx", ""}, {"", "environment: [SERVICE_URL_WORDPRESS]", ""},
		{"wordpress-without-database", "environment: [SERVICE_URL_WORDPRESS]", "80"},
		{"", "environment: [SERVICE_URL_WEB_8080]\nexpose: [80]", "8080"},
	} {
		m, err := doc.ParseMap(tc.body)
		if err != nil || compose.ServicePort(m, tc.template) != tc.port {
			t.Error(tc, err)
		}
	}
	for _, name := range []string{"denoKV", "deno-kv"} {
		if key, _, ok := Lookup(name); !ok || key != "deno-kv" {
			t.Error(name)
		}
	}
	_, seafile, _ := Lookup("seafile")
	for _, s := range []string{"seafileltd/sdoc-server:", "SERVICE_URL_SEADOC_80", "ENABLE_SEADOC=${ENABLE_SEADOC:-true}", "SEADOC_SERVER_URL=${SERVICE_URL_SEADOC}", "JWT_PRIVATE_KEY=${SERVICE_PASSWORD_64_JWT}", "DB_NAME=${SEAFILE_MYSQL_DB_SEAHUB_DB_NAME:-seahub_db}"} {
		if !strings.Contains(seafile.Compose, s) {
			t.Error(s)
		}
	}
}

func TestSecretRestart(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	f := &apptest.Remote{}
	a.Remote = f
	db := a.DB
	p := db.Create("projects", map[string]any{"name": "fixture", "team_id": 0})
	e := db.One("environments", "project_id=?", p.ID())
	raw := "services:\n  web:\n    image: nginx\n"
	r := db.Create("services", map[string]any{"name": "stack", "server_id": 0, "environment_id": e.ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": 0, "docker_compose_raw": raw, "docker_compose": raw})
	v := db.Create("environment_variables", map[string]any{"resourceable_type": app.Class("services"), "resourceable_id": r.ID(), "key": "PASSWORD", "value": "{{vault.PASS}}", "is_literal": true})
	if out, err := Dotenv(db, r); err != nil || !strings.Contains(out, "{{vault.PASS}}") {
		t.Fatal("literal reference lost", err)
	}
	db.Update(v, map[string]any{"is_literal": false})
	restart := func() {
		t.Helper()
		if err := start(t.Context(), a, r, nil, false, false, true); err == nil || len(f.Calls()) != 0 {
			t.Fatal("restart touched host before fetching secrets", err)
		}
	}
	restart()
	token := db.Create("integration_tokens", map[string]any{"team_id": 0, "provider": "vault", "name": "vault", "token": "fixture", "capabilities": []string{"secrets"}, "metadata": map[string]any{"base_url": "https://example.com"}})
	db.Create("secret_manager_links", map[string]any{"resourceable_type": app.Class("services"), "resourceable_id": r.ID(), "integration_token_id": token.ID(), "settings": map[string]any{"mount": "kv", "path": "demo"}})
	a.HTTP = apptest.HTTP(func(*http.Request) (int, string) { return 503, "{}" })
	restart()
	a.HTTP = apptest.HTTP(func(*http.Request) (int, string) { return 200, `{"data":{"data":{"PASS":"a $OTHER # test"}}}` })
	for _, literal := range []bool{true, false} {
		db.Update(v, map[string]any{"is_literal": literal})
		if out, err := Dotenv(db, r); err != nil || !strings.Contains(out, "PASSWORD='a $OTHER # test'") {
			t.Fatal("remote interpolation", err)
		}
	}
}

func TestLargeComposeWrite(t *testing.T) {
	a := apptest.New(t)
	f := &apptest.Remote{}
	a.Remote = f
	db := a.DB
	project := db.Create("projects", map[string]any{"team_id": 0, "name": "test"})
	e := db.One("environments", "project_id=?", project.ID())
	raw := "services:\n  web:\n    image: nginx\n    labels:\n      test: " + strings.Repeat("x", 210000) + "\n"
	r := db.Create("services", map[string]any{"name": "test", "environment_id": e.ID(), "server_id": 0, "destination_type": app.Class("standalone_dockers"), "destination_id": 0, "docker_compose_raw": raw})
	for _, user := range []string{"root", "deploy"} {
		db.Update(db.Find("servers", 0), map[string]any{"user": user})
		if err := start(t.Context(), a, r, nil, false, false, false); err != nil {
			t.Fatal(err)
		}
		var wrote, env, moved bool
		for _, call := range f.Calls() {
			cmd, input, _ := strings.Cut(call, "\n<<< ")
			if len(cmd) > 8192 {
				t.Fatal("compose in command")
			}
			if strings.Contains(cmd, "tee ") && strings.Contains(cmd, "docker-compose.yml") {
				wrote = len(input) > 204800 && input == r.Str("docker_compose") && strings.HasPrefix(cmd, "sudo ") == (user != "root")
			}
			if strings.Contains(cmd, "tee ") && strings.Contains(cmd, ".env.tmp") {
				env = strings.HasPrefix(input, "SERVICE_NAME_WEB=web\n")
			}
			if strings.Contains(cmd, "mv ") && strings.Contains(cmd, ".env.tmp") {
				moved = env && strings.HasSuffix(cmd, "/.env'")
			}
		}
		if !wrote || !moved {
			t.Fatal(user, wrote, env, moved)
		}
	}
}

func TestExternalServiceWarning(t *testing.T) {
	a := apptest.New(t)
	db := a.DB
	fake := &apptest.Remote{}
	a.Remote = fake
	db.Update(db.Find("servers", 0), map[string]any{"user": "deploy"})
	project := db.Create("projects", map[string]any{"team_id": 0, "name": "test"})
	e := db.One("environments", "project_id=?", project.ID())
	r := db.Create("services", map[string]any{"name": "test", "environment_id": e.ID(), "server_id": 0, "destination_type": app.Class("standalone_dockers"), "destination_id": 0, "docker_compose_raw": "services:\n  web: {image: nginx, volumes: [shared:/data]}\nvolumes:\n  shared: {external: true}"})
	if err := start(t.Context(), a, r, nil, false, false, false); err != nil {
		t.Fatal(err)
	}
	if calls := strings.Join(fake.Calls(), "\n"); strings.Contains(calls, "Warning: Volume") {
		t.Fatal(calls)
	}
	part := Parts(db, r)[0]
	db.Create("local_persistent_volumes", map[string]any{"resource_type": app.Class(part.T.Name), "resource_id": part.ID(), "mount_path": "/data", "name": r.UUID() + "_shared"})
	for _, whole := range []bool{false, true} {
		if whole {
			part = nil
		}
		if err := start(t.Context(), a, r, part, false, false, false); err != nil {
			t.Fatal(err)
		}
		calls := strings.Join(fake.Calls(), "\n")
		i := strings.Index(calls, "Warning: Volume")
		if i < 0 || i >= strings.Index(calls, " up -d ") || !strings.Contains(calls, "delete the storage entry") {
			t.Fatal(calls)
		}
	}
}
