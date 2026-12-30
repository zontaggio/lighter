package service

import (
	"strings"
	"sync/atomic"
	"testing"

	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/compose"
	"jangada/internal/doc"
	"jangada/internal/remote"
	"jangada/internal/store"
)

func TestStatus(t *testing.T) {
	db := apptest.New(t).DB
	for _, tc := range []struct{ states, want string }{
		{"", "unknown:unknown:excluded"}, {"running:healthy", "running:healthy"}, {"exited", "exited"}, {"running:unknown exited", "degraded:unhealthy"},
		{"running:unknown running:unhealthy", "running:unhealthy"}, {"running:healthy running:starting", "running:starting"}, {"running:healthy created", "starting:unknown"},
		{"restarting:unknown", "degraded:unhealthy"}, {"paused", "paused:unknown"}, {"dead", "degraded:unhealthy"}, {"running:unknown:excluded", "running:unknown:excluded"},
		{"running:healthy exited:excluded", "running:healthy"}, {"exited:excluded", "exited"},
	} {
		parts := []*store.Row{db.New("service_applications", map[string]any{"is_removed_from_compose": true, "status": "dead"})}
		for _, s := range strings.Fields(tc.states) {
			parts = append(parts, db.New("service_databases", map[string]any{"status": s}))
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
  db:
    image: postgres
`})
	if _, err := compose.Parse(db, r, 0); err != nil {
		t.Fatal(err)
	}
	part := Parts(db, r)[0]
	db.Update(part, map[string]any{"fqdn": "https://example.com:8080/api"})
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
		if !strings.Contains(calls, tc.contains) {
			t.Fatalf("%s: missing %q", tc.kind, tc.contains)
		}
	}
	if refreshes := refreshes.Load(); refreshes != 3 {
		t.Fatalf("got %d status refreshes", refreshes)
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
	fake.Reply = func(cmd string) remote.Result {
		if strings.Contains(cmd, "docker volume rm") {
			return remote.Result{Code: 1, Stderr: "in use"}
		}
		return remote.Result{}
	}
	if err := CleanupRemote(t.Context(), a, r, nil, true, true, true); err == nil {
		t.Fatal("lost failed removal")
	}
	if !strings.Contains(strings.Join(fake.Calls(), "\n"), "rm -rf -- '/data/coolify/services/"+r.UUID()+"'") {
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
	result := ExtraFields(db, r)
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
