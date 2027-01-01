package database

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/dockeropts"
	"github.com/zontaggio/lighter/internal/imagescan"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

func fixture(t *testing.T, table string, fields map[string]any) (*app.App, *store.Row, *apptest.Remote) {
	t.Helper()
	a := apptest.New(t)
	Register(a)
	server := a.DB.Find("servers", 0)
	a.DB.Update(app.SettingsOf(a.DB, server), map[string]any{"is_reachable": true, "is_usable": true})
	p := a.DB.Create("projects", map[string]any{"name": "Example", "team_id": 0})
	fields["environment_id"] = a.DB.One("environments", "project_id = ?", p.ID()).ID()
	fields["name"] = "test"
	fields["destination_type"] = app.Class("standalone_dockers")
	fields["destination_id"] = 0
	fields["status"] = "exited"
	r := a.DB.Create(table, fields)
	fake := &apptest.Remote{}
	a.Remote = fake
	return a, r, fake
}
func TestSQLite(t *testing.T) {
	a, r, f := fixture(t, "standalone_sqlites", map[string]any{"image": "test/sqlite", "sqlite_databases": "one.sqlite,two.sqlite"})
	if err := Start(t.Context(), a, r); err != nil {
		t.Fatal(err)
	}
	_, raw, _ := strings.Cut(f.Calls()[0], "echo 'Starting database.'")
	_, raw, _ = strings.Cut(raw, "echo '")
	raw, _, _ = strings.Cut(raw, "'")
	data, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || !strings.Contains(string(data), "SQLITE_DATABASES=one.sqlite,two.sqlite") || !strings.Contains(string(data), "sqlite-data-"+r.UUID()+":/var/lib/sqlite") {
		t.Fatal(err, string(data))
	}
}
func TestStopFailure(t *testing.T) {
	a, r, f := fixture(t, "standalone_redis", map[string]any{})
	a.DB.Update(r, map[string]any{"status": "running"})
	f.Reply = func(string) remote.Result { return remote.Result{Code: 1, Stderr: "denied"} }
	if Stop(t.Context(), a, r) == nil || r.Str("status") != "running" {
		t.Fatal("marked stopped after failure")
	}
	f.Reply = func(cmd string) remote.Result {
		if strings.Contains(cmd, "docker rm ") {
			return remote.Result{Code: 1, Stderr: "denied"}
		}
		return remote.Result{}
	}
	if Stop(t.Context(), a, r) == nil || r.Str("status") != "exited" {
		t.Fatal("failed removal after stop")
	}
	a.DB.Update(r, map[string]any{"status": "running"})
	f.Reply = func(string) remote.Result { return remote.Result{Code: 1, Stderr: "denied"} }
	if Flush(t.Context(), a, r) == nil {
		t.Fatal("flush ignored error")
	}
	f.Reply = func(string) remote.Result { return remote.Result{Stdout: "OK"} }
	if err := Flush(t.Context(), a, r); err != nil {
		t.Fatal(err)
	}
	if err := Stop(t.Context(), a, r); err != nil || r.Str("status") != "exited" {
		t.Fatal(err)
	}
}

type chunkOutput struct{ remote.Runner }

func (f chunkOutput) Do(ctx context.Context, c remote.Call) (remote.Result, error) {
	if c.Output != nil {
		c.Output(false, "begin\nprivate-")
		c.Output(true, "warning\r")
		c.Output(false, "password\nend")
		return remote.Result{Code: 7, Stderr: "private-password"}, nil
	}
	return f.Runner.Do(ctx, c)
}

func TestQueuedStart(t *testing.T) {
	a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "private-password"})
	a.Remote = chunkOutput{f}
	if err := QueueStart(a, a.DB, r, "start"); err != nil {
		t.Fatal(err)
	}
	raw := a.DB.Value("SELECT args FROM jobs WHERE kind='database_start'").(string)
	if len(f.Calls()) != 0 || !strings.Contains(raw, "activity_id") || !strings.Contains(raw, "standalone_postgresqls") || strings.Contains(raw, "private-password") || strings.Contains(raw, "docker compose") || strings.Contains(raw, "base64") {
		t.Fatal("unexpected queued start")
	}
	if QueueStart(a, a.DB, r, "restart") == nil {
		t.Fatal("concurrent start")
	}
	x := a.DB.One("activity_log", "event='inline'")
	if x == nil || x.Map("properties")["status"] != "queued" {
		t.Fatal("not queued")
	}
	a.Jobs.Drain()
	x = a.DB.Find("activity_log", x.ID())
	p := x.Map("properties")
	if p["status"] != "error" || store.ToInt(p["exitCode"]) != 7 {
		t.Fatal(p)
	}
	out := x.Str("description")
	for _, want := range []string{"begin", "warning", "end", "stderr", "stdout"} {
		if !strings.Contains(out, want) {
			t.Fatal(out)
		}
	}
	if strings.Contains(out, "private-") || strings.Contains(out, "password") {
		t.Fatal("leaked split credential")
	}
}

func TestProxyPortInUse(t *testing.T) {
	a, r, f := fixture(t, "standalone_redis", map[string]any{"is_public": true, "public_port": 16379})
	f.Reply = func(s string) remote.Result { return remote.Result{Code: 1, Stderr: "port is already allocated"} }
	if err := Proxy(t.Context(), a, r); err != nil || r.Bool("is_public") {
		t.Fatal(err)
	}
}

func TestExpiredReservation(t *testing.T) {
	a, r, f := fixture(t, "standalone_redis", map[string]any{})
	for _, status := range []string{"queued", "in_progress"} {
		var x *store.Row
		if err := a.DB.Tx(func(d *store.DB) error { // the job starts after the commit, when an hour has passed
			if err := QueueStart(a, d, r, "restart"); err != nil {
				return err
			}
			x = d.One("activity_log", "event='inline' ORDER BY id DESC")
			p := x.Map("properties")
			p["status"] = status
			d.Exec("UPDATE activity_log SET created_at=?,properties=? WHERE id=?", store.Now().Add(-time.Hour), string(store.AppendJSON(nil, p)), x.ID())
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		a.Jobs.Drain()
		if len(f.Calls()) != 0 || a.DB.Find("activity_log", x.ID()).Map("properties")["status"] != "error" {
			t.Fatal(status)
		}
	}
}

// A start uses the build that the image scanner chose once, and queues a scan.
func TestScannedStart(t *testing.T) {
	a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "test", "image": "postgres:17"})
	a.Jobs.Register("notify", app.Kind{Run: func(app.Job) error { return nil }})
	imagescan.Register(a)
	a.DB.Update(a.DB.One("server_settings", "server_id = 0"), map[string]any{"is_image_scan_enabled": true})
	digest := "sha256:" + strings.Repeat("a", 64)
	x := &imagescan.Action{Type: "pull_latest", Button: true, Parts: []imagescan.Part{{Owner: r, Image: "postgres:17", Digest: digest}}}
	if err := imagescan.Update(a, r, x, func(*store.DB) error { return nil }); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Pulling the scanned build of postgres:17.", "Pulling postgres:17 image."} {
		if err := Start(t.Context(), a, r); err != nil {
			t.Fatal(err)
		}
		calls := strings.Join(f.Calls(), "\n")
		if !strings.Contains(calls, want) || strings.Contains(calls, "@"+digest) == strings.Contains(calls, "docker-compose.yml pull") {
			t.Error("wrong pull:", want)
		}
	}
	if a.DB.Value("SELECT count(*) FROM jobs WHERE kind = 'scan_resource_images'") != int64(2) {
		t.Error("no scan after the start")
	}
}

func TestRegenerateCertificate(t *testing.T) {
	for _, kind := range []string{"postgresql", "mysql", "mariadb", "mongodb", "redis", "keydb", "dragonfly"} {
		table := "standalone_" + kind + "s"
		if kind == "redis" {
			table = "standalone_redis"
		}
		if kind == "dragonfly" {
			table = "standalone_dragonflies"
		}
		fields := map[string]any{"enable_ssl": true}
		for _, key := range strings.Fields(map[string]string{"postgresql": "postgres_password", "mysql": "mysql_root_password mysql_password", "mariadb": "mariadb_root_password mariadb_password", "mongodb": "mongo_initdb_root_password", "keydb": "keydb_password", "dragonfly": "dragonfly_password"}[kind]) {
			fields[key] = app.Secret(24)
		}
		a, r, f := fixture(t, table, fields)
		f.Reply = func(script string) remote.Result {
			if strings.Contains(script, "state=missing") {
				return remote.Result{Stdout: "1:file"}
			}
			return remote.Result{Stdout: "OK"}
		}
		configs := map[string]string{"postgresql": "postgres_conf", "mysql": "mysql_conf", "mariadb": "mariadb_conf", "mongodb": "mongo_conf"}
		if key := configs[kind]; key != "" {
			a.DB.Update(r, map[string]any{key: "example"})
		}
		if kind == "postgresql" {
			a.DB.Update(r, map[string]any{"init_scripts": []any{map[string]any{"filename": "init.sql", "content": "SELECT 1;"}}})
		}
		if kind == "mongodb" {
			a.DB.Update(r, map[string]any{"mongo_initdb_database": "example"})
		}
		_, script := generatedService(t, a, r, f)
		ca := app.CA(a.DB, 0)
		cert := a.DB.One("ssl_certificates", "resource_id=?", r.ID())
		parse := func(row *store.Row) *x509.Certificate {
			block, _ := pem.Decode([]byte(row.Str("ssl_certificate")))
			crt, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			return crt
		}
		if parse(cert).CheckSignatureFrom(parse(ca)) != nil || !strings.Contains(script, write(a.BasePath+"/ssl/coolify-ca.crt", ca.Str("ssl_certificate"))) {
			t.Fatal(kind, "wrong signing CA")
		}
		before := func(first, last string) {
			t.Helper()
			i, j := strings.Index(script, first), strings.Index(script, last)
			if i < 0 || j <= i {
				t.Error(kind, first, last, i, j)
			}
		}
		script = strings.ReplaceAll(script, "'", "")
		dir := a.BasePath + "/databases/" + r.UUID()
		before("mkdir -p "+dir, "docker-compose.yml up -d")
		for _, file := range a.DB.All("local_file_volumes", "resource_id=?", r.ID()) {
			if !strings.HasPrefix(file.Str("fs_path"), dir+"/ssl/") {
				t.Fatal(kind, "certificate outside database directory", file.Str("fs_path"))
			}
			before("tee "+file.Str("fs_path"), "docker-compose.yml up -d")
			if kind == "mongodb" {
				before("tee "+file.Str("fs_path"), "--entrypoint chown")
			}
		}
		for _, name := range strings.Fields(map[string]string{"postgresql": "custom-postgres.conf docker-entrypoint-initdb.d/init.sql", "mysql": "custom-config.cnf", "mariadb": "custom-config.cnf", "mongodb": "mongod.conf docker-entrypoint-initdb.d/01-default-database.js"}[kind]) {
			path := a.BasePath + "/databases/" + r.UUID() + "/" + name
			before("tee "+path, "chmod 644 "+path)
			before("chmod 644 "+path, "docker-compose.yml up -d")
		}
		if kind == "postgresql" {
			for _, tc := range []struct {
				image, conf string
				ssl         bool
				extra       []any
			}{
				{"supabase/postgres:17", "", true, []any{"-D", "/etc/postgresql"}}, {"supabase/postgres:17", "", false, nil}, {"supabase/postgres:17", "custom", true, []any{"-c", "config_file=/etc/postgresql/postgresql.conf"}}, {"postgres:18", "", true, nil},
			} {
				a.DB.Update(r, map[string]any{"postgres_user": "supabase_admin", "postgres_db": "postgres", "image": tc.image, "enable_ssl": tc.ssl, "postgres_conf": tc.conf})
				svc, _ := generatedService(t, a, r, f)
				var want []any
				if tc.ssl {
					want = append([]any{"postgres"}, tc.extra...)
					want = append(want, "-c", "ssl=on", "-c", "ssl_cert_file=/var/lib/postgresql/certs/server.crt", "-c", "ssl_key_file=/var/lib/postgresql/certs/server.key")
				}
				if !slices.Equal(svc.List("command"), want) {
					t.Error(tc, svc.List("command"))
				}
				if strings.HasPrefix(tc.image, "supabase/") && !slices.Equal(svc.Map("healthcheck").List("test"), []any{"CMD", "psql", "-h", "127.0.0.1", "-U", "supabase_admin", "-d", "postgres", "-c", "SELECT 1"}) {
					t.Error("supabase healthcheck")
				}
			}
		}

		old := ""
		for range 2 {
			if err := RegenerateCertificate(a, r); err != nil {
				t.Fatal(kind, err)
			}
			cert := a.DB.One("ssl_certificates", "resource_id=?", r.ID())
			if cert.Str("ssl_certificate") == old {
				t.Fatal(kind, "unchanged")
			}
			old = cert.Str("ssl_certificate")
			files := a.DB.All("local_file_volumes", "resource_id=?", r.ID())
			if kind == "mongodb" {
				if len(files) != 1 || files[0].Str("mount_path") != "/etc/mongo/certs/server.pem" {
					t.Fatal(kind)
				}
			} else if len(files) != 2 {
				t.Fatal(kind, len(files))
			}
		}
	}
}

func TestStopCleanup(t *testing.T) {
	a, r, _ := fixture(t, "standalone_redis", map[string]any{})
	a.Jobs.Register("docker_cleanup_after_stop", app.Kind{PendingBy: "server"})
	for _, cleanup := range []bool{false, true} {
		a.DB.Update(r, map[string]any{"status": "running:healthy", "restart_count": 3})
		a.Jobs.Push("database_stop", map[string]any{"table": r.T.Name, "id": r.ID(), "docker_cleanup": cleanup})
		a.Jobs.Drain()
		queued := a.DB.Value("SELECT 1 FROM jobs WHERE kind='docker_cleanup_after_stop'") != nil
		if a.DB.Find(r.T.Name, r.ID()).Int("restart_count") != 0 || queued != cleanup {
			t.Error(cleanup, queued)
		}
	}
}

func TestConfigurationHash(t *testing.T) {
	for _, table := range []string{"standalone_postgresqls", "standalone_redis"} {
		fields := map[string]any{}
		if table == "standalone_postgresqls" {
			fields["postgres_password"] = "test"
		}
		a, r, _ := fixture(t, table, fields)
		db := a.DB
		variable := db.Create("environment_variables", map[string]any{"key": "PIN", "value": "123456", "resourceable_type": app.Class(table), "resourceable_id": r.ID()})
		if err := Start(t.Context(), a, r); err != nil || r.Blank("config_hash") || ConfigurationChanged(a, r, false) {
			t.Fatal(table, err)
		}
		if table == "standalone_postgresqls" {
			for _, field := range []string{"image", "postgres_initdb_args", "postgres_host_auth_method", "ports_mappings", "health_check_interval"} {
				prev := r.Get(field)
				a.DB.Update(r, map[string]any{field: "27"})
				if !ConfigurationChanged(a, r, false) {
					t.Fatal(field)
				}
				a.DB.Update(r, map[string]any{field: prev})
			}
		}
		key := a.AppKey
		a.AppKey = "other"
		if !ConfigurationChanged(a, r, false) {
			t.Fatal("unkeyed configuration")
		}
		a.AppKey = key
		db.Update(variable, map[string]any{"value": "changed"})
		if !ConfigurationChanged(a, r, false) {
			t.Fatal("environment value ignored")
		}
		for _, name := range []string{"enabled", "interval", "timeout", "retries", "start_period"} {
			r.Set("health_check_"+name, nil)
		}
		if got := healthCheck(r); got != (healthSettings{true, 15, 5, 5, 5}) {
			t.Error(got)
		}
		r.Set("health_check_enabled", true).Set("health_check_interval", 5)
		first := configuration(r)
		r.Set("health_check_enabled", false).Set("health_check_interval", 15)
		if second := configuration(r); first == second || healthCheck(r).enabled {
			t.Error("ambiguous healthcheck values")
		}
		r.Set("health_check_enabled", true).Set("health_check_interval", 30).Set("health_check_timeout", 7).Set("health_check_retries", 4).Set("health_check_start_period", 12)
		if got := healthCheck(r); got != (healthSettings{true, 30, 7, 4, 12}) {
			t.Error(got)
		}
	}
}

func TestLegacyInitScript(t *testing.T) {
	a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"image": "postgres:16", "postgres_password": "example", "init_scripts": []any{map[string]any{"filename": "../../legacy.sql", "content": "SELECT 1;"}}})
	if err := Start(t.Context(), a, r); err != nil {
		t.Fatal(err)
	}
	text := strings.Join(f.Calls(), "\n")
	if strings.Contains(text, "../legacy.sql") || !strings.Contains(text, "docker-entrypoint-initdb.d/legacy.sql") {
		t.Error("script escaped initialization directory or was dropped")
	}
}

func TestMongoHealth(t *testing.T) {
	a, r, _ := fixture(t, "standalone_mongodbs", map[string]any{"mongo_initdb_root_password": "example"})
	for _, mode := range []string{"", "allow", "prefer", "require", "verify-full"} {
		a.DB.Update(r, map[string]any{"ssl_mode": mode})
		s := start{App: a, db: r, id: "test", kind: "mongodb", ssl: mode != "", service: doc.New(), values: map[string]string{}}
		s.engine()
		script := s.test[1]
		if !strings.Contains(script, "command -v mongosh") || strings.Count(script, "quit(db.adminCommand({ ping: 1 }).ok === 1 ? 0 : 1)") != 2 {
			t.Fatal(script)
		}
		for _, flag := range []string{"--sslCAFile", "--tlsCAFile", "--sslPEMKeyFile", "--tlsCertificateKeyFile"} {
			want := mode == "verify-full" || mode != "" && strings.HasSuffix(flag, "CAFile")
			if strings.Contains(script, flag) != want {
				t.Errorf("%s: %s", mode, script)
			}
		}
		if mode != "" {
			cmd := doc.Text(s.service.Get("command"))
			want := mode
			if mode == "verify-full" {
				want = "require"
			}
			if !strings.Contains(cmd, "--tlsMode="+want+"TLS") || strings.Contains(cmd, "--tlsAllowConnectionsWithoutCertificates") != (mode != "verify-full") {
				t.Error(mode, cmd)
			}
		}
	}
}

func TestMissingStartActivity(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	mine, stop := a.Events.SubscribeUser(2, 42)
	defer stop()
	other, stopOther := a.Events.SubscribeUser(2, 43)
	defer stopOther()
	err := a.Jobs.Kind("database_start").Run(app.Job{Context: t.Context(), Args: map[string]any{"table": "missing", "id": 123, "user_id": 42, "activity_id": 789}})
	if err == nil {
		t.Fatal("unknown database")
	}
	select {
	case m := <-mine:
		if m.Type != "database_status_changed" {
			t.Fatal(m)
		}
	default:
		t.Fatal("missing start notification")
	}
	select {
	case <-other:
		t.Fatal("notification leaked to another user")
	default:
	}

}

func TestRedisPasswordArguments(t *testing.T) {
	for _, tc := range []struct{ table, engine, pass, want string }{
		{"standalone_redis", "redis", "p4$$w'o rd$X", `redis-server --requirepass 'p4$$$$w'\''o rd$$X' --appendonly yes`},
		{"standalone_keydbs", "keydb", "p4$$word", "keydb-server --requirepass 'p4$$$$word' --appendonly yes"},
		{"standalone_dragonflies", "dragonfly", "p4$$word", "dragonfly --requirepass 'p4$$$$word'"},
	} {
		fields := map[string]any{"image": tc.engine + ":7"}
		if tc.engine != "redis" {
			fields[tc.engine+"_password"] = "column"
		}
		a, r, f := fixture(t, tc.table, fields)
		d := a.DB
		v := d.Create("environment_variables", map[string]any{"resourceable_type": app.Class(tc.table), "resourceable_id": r.ID(), "key": "REDIS_PASSWORD", "value": tc.pass, "uses_legacy_escaping": false})
		var service *doc.Map
		check := func(want string) {
			t.Helper()
			if err := Start(t.Context(), a, r); err != nil {
				t.Fatal(err)
			}
			for _, cmd := range f.Calls() {
				for _, line := range strings.Split(cmd, "\n") {
					if !strings.Contains(line, "/docker-compose.yml") || !strings.Contains(line, "base64 -d") {
						continue
					}
					_, raw, _ := strings.Cut(line, "echo '")
					raw, _, _ = strings.Cut(raw, "'")
					data, _ := base64.StdEncoding.DecodeString(raw)
					root, err := doc.ParseMap(string(data))
					if err != nil || root.Map("services").Map(r.UUID()).Str("command") != want {
						t.Fatalf("%s command differs for %q", tc.engine, want)
					}
					service = root.Map("services").Map(r.UUID())
					return
				}
			}
			t.Fatal("no generated compose")
		}
		check(tc.want)
		if tc.engine != "redis" {
			field := tc.engine + "_password"
			verify := func(arg, pass, value string) {
				t.Helper()
				check(strings.Replace(tc.want, "'p4$$$$word'", arg, 1))
				health := service.Map("healthcheck").List("test")
				if len(health) < 4 || health[3] != pass || !slices.Contains(service.List("environment"), any("REDIS_PASSWORD="+value)) {
					t.Fatal("wrong health check or environment", tc.engine)
				}
				url, _ := URLs(d, r, nil, &access.Actor{DB: d, User: d.Find("users", 0)})
				if !strings.Contains(store.String(url), ":"+strings.ReplaceAll(pass, ";", "%3B")+"@") {
					t.Fatal("wrong connection password", url)
				}
			}
			d.Update(v, map[string]any{"value": ""})
			verify("'column'", "column", "column")
			d.Update(v, map[string]any{"value": "override"})
			verify("'override'", "override", "override")
			d.Update(r, map[string]any{field: "stored;pass"})
			d.Update(r, map[string]any{"legacy_password_quoting": true})
			verify("stored;pass", "stored;pass", "override")
			d.Create("shared_environment_variables", map[string]any{"team_id": 0, "type": "environment", "environment_id": r.Int("environment_id"), "key": "PASS", "value": "shared"})
			d.Update(v, map[string]any{"value": "{{environment.PASS}}"})
			verify("stored;pass", "stored;pass", "shared")
			d.Update(r, map[string]any{field: "changed"})
			if r.Bool("legacy_password_quoting") {
				t.Fatal("legacy quoting after password change")
			}
			verify("'shared'", "shared", "shared")
			token := d.Create("integration_tokens", map[string]any{"team_id": 0, "provider": "vault", "name": "vault", "token": "fixture", "capabilities": []string{"secrets"}, "metadata": map[string]any{"base_url": "https://example.com"}})
			d.Create("secret_manager_links", map[string]any{"resourceable_type": app.Class(r.T.Name), "resourceable_id": r.ID(), "integration_token_id": token.ID(), "settings": map[string]any{"mount": "kv", "path": "demo"}})
			d.Update(v, map[string]any{"value": "{{vault.PASS}}"})
			d.Update(r, map[string]any{"legacy_password_quoting": true})
			calls := 0
			a.HTTP = apptest.HTTP(func(*http.Request) (int, string) { calls++; return 200, `{"data":{"data":{"PASS":"remote;pass"}}}` })
			url, _ := URLs(d, r, nil, &access.Actor{DB: d, User: d.Find("users", 0)})
			if calls != 0 || !strings.Contains(store.String(url), "%7B%7Bvault.PASS%7D%7D@") {
				t.Fatal("resolved secret while rendering URL", url)
			}
			check(strings.Replace(tc.want, "'p4$$$$word'", "'remote;pass'", 1))
			if calls == 0 || d.Find(tc.table, r.ID()).Str(field) != "changed" || d.Find("environment_variables", v.ID()).Str("value") != "{{vault.PASS}}" {
				t.Fatal("remote secret was not used transiently")
			}
			d.Delete(v)
			verify("'changed'", "changed", "changed")
		}
		if tc.engine == "keydb" {
			d.Update(r, map[string]any{"keydb_password": "p4$$word"})
			check("keydb-server --requirepass 'p4$$word' --appendonly yes")
		}
		if tc.engine == "redis" {
			d.Update(v, map[string]any{"value": "p4$$word", "uses_legacy_escaping": true})
			check("redis-server --requirepass 'p4$$word' --appendonly yes")
			d.Update(v, map[string]any{"uses_legacy_escaping": false})
		}
		if tc.engine != "redis" {
			continue
		}
		d.Create("shared_environment_variables", map[string]any{"team_id": 0, "type": "environment", "environment_id": r.Int("environment_id"), "key": "RPW", "value": "s3cret"})
		d.Update(v, map[string]any{"value": "{{environment.RPW}}"})
		check("redis-server --requirepass 's3cret' --appendonly yes")
		if url, _ := URLs(d, r, nil, &access.Actor{DB: d, User: d.Find("users", 0)}); !strings.Contains(store.String(url), ":s3cret@") {
			t.Error("unresolved URL")
		}
		d.Update(r, map[string]any{"legacy_password_quoting": true})
		check("redis-server --requirepass '{{environment.RPW}}' --appendonly yes")
		if url, _ := URLs(d, r, nil, &access.Actor{DB: d, User: d.Find("users", 0)}); !strings.Contains(store.String(url), "%7B%7Benvironment.RPW%7D%7D@") {
			t.Error("changed legacy password")
		}
		for _, old := range []string{`ab\c`, "a'b", "a b", "ab;cd"} {
			d.Update(v, map[string]any{"value": old})
			check("redis-server --requirepass " + old + " --appendonly yes")
		}
		d.Update(r, map[string]any{"legacy_password_quoting": false, "redis_conf": "port 6379"})
		d.Update(v, map[string]any{"value": "a b"})
		check("redis-server /usr/local/etc/redis/redis.conf --requirepass 'a b'")
	}
}

func TestActivityPrivateKey(t *testing.T) {
	for _, complete := range []bool{false, true} {
		var lines strings.Builder
		o := startOutput{progress: func(s string) { lines.WriteString(s) }, locked: []string{"sample-value"}}
		o.write(false, "before\n-----BEGIN OPEN")
		o.write(false, "SSH PRIVATE KEY-----\nKEYBODY1\n")
		o.write(false, "KEYBODY2\n")
		if complete {
			o.write(false, "-----END OPENSSH PRIVATE KEY-----\nafter\n")
		}
		o.write(true, "tail sample-value\n")
		got := lines.String()
		if strings.Contains(got, "KEYBODY") || strings.Contains(got, "sample-value") || !strings.Contains(got, "tail <REDACTED>") || strings.Contains(got, "after") != complete {
			t.Fatal(got)
		}
	}
}

func TestRedisUsername(t *testing.T) {
	a, r, f := fixture(t, "standalone_redis", map[string]any{})
	for _, name := range []string{"first", "latest"} {
		a.DB.Create("environment_variables", map[string]any{"key": "REDIS_USERNAME", "value": name, "resourceable_type": app.Class(r.T.Name), "resourceable_id": r.ID()})
	}
	if err := Start(t.Context(), a, r); err != nil {
		t.Fatal(err)
	}
	raw, _, _ := strings.Cut(f.Calls()[0], "' | base64 -d | tee ")
	raw = raw[strings.LastIndex(raw, "'")+1:]
	data, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || strings.Count(string(data), "REDIS_USERNAME=") != 1 || !strings.Contains(string(data), "REDIS_USERNAME=latest") || len(a.DB.All("environment_variables", "key='REDIS_USERNAME'")) != 1 {
		t.Fatal(err, string(data))
	}
}

func TestRedisListURLs(t *testing.T) {
	for _, tc := range []struct{ table, engine string }{{"standalone_redis", "redis"}, {"standalone_keydbs", "keydb"}, {"standalone_dragonflies", "dragonfly"}} {
		values := map[string]any{"image": tc.engine + ":7"}
		if tc.engine != "redis" {
			values[tc.engine+"_password"] = "column"
		}
		a, first, _ := fixture(t, tc.table, values)
		d := a.DB
		second := d.Create(tc.table, values)
		rows := []*store.Row{first, second}
		for i, r := range rows {
			for _, preview := range []bool{false, true} {
				d.Create("environment_variables", map[string]any{"resourceable_type": app.Class(tc.table), "resourceable_id": r.ID(), "key": "REDIS_PASSWORD", "value": store.String(i + 1), "is_preview": preview, "is_shown_once": preview})
			}
		}
		vars := LoadURLVariables(d, rows)
		d.Exec("DELETE FROM environment_variables WHERE is_preview=0")
		for i, r := range rows {
			in, _ := vars.URLs(d, r, nil, &access.Actor{DB: d, User: d.Find("users", 0)})
			if !strings.Contains(store.String(in), ":"+store.String(i+1)+"@") || tc.engine == "redis" && !strings.HasPrefix(store.String(in), "redis://default:") {
				t.Fatal(tc.engine, in)
			}
		}
		if d.Exists("environment_variables", "key='REDIS_USERNAME'") {
			t.Fatal("read created a username")
		}
	}
}

func TestProxyConfig(t *testing.T) {
	a, r, f := fixture(t, "standalone_redis", map[string]any{"is_public": true, "public_port": 16379})
	for _, ipv6 := range []bool{false, true} {
		f.Reply = func(cmd string) remote.Result {
			if ipv6 && strings.Contains(cmd, "EnableIPv6") {
				return remote.Result{Stdout: "true"}
			}
			return remote.Result{}
		}
		r.Set("public_port_timeout", 0)
		if err := Proxy(t.Context(), a, r); err != nil {
			t.Fatal(err)
		}
		cmd := strings.Join(f.Calls(), "\n")
		_, raw, _ := strings.Cut(cmd, "echo '")
		raw, _, _ = strings.Cut(raw, "'")
		conf, err := base64.StdEncoding.DecodeString(raw)
		writes := strings.Split(cmd, "echo '")
		if len(writes) < 3 || !strings.Contains(cmd, "yaml pull") || strings.Index(cmd, "yaml pull") > strings.Index(cmd, "docker rm -f") {
			t.Fatal("proxy must pull before replacing the container")
		}
		encoded, _, _ := strings.Cut(writes[2], "'")
		compose, e := base64.StdEncoding.DecodeString(encoded)
		if e != nil || !strings.Contains(string(compose), "coolify.databaseProxyConfigVersion: '3'") {
			t.Fatal("missing proxy version", string(compose))
		}
		if err != nil || strings.Contains(string(conf), "listen [::]") != ipv6 || !strings.Contains(string(conf), "proxy_timeout 3600s") || !strings.Contains(string(conf), "resolver 127.0.0.11") || !strings.Contains(string(conf), "proxy_pass $upstream") || strings.Count(cmd, "/docker-compose.yaml ") < 2 {
			t.Fatal(string(conf), err)
		}
	}
}

func TestReplacedStart(t *testing.T) {
	a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"enable_ssl": true, "postgres_password": "example"})
	if err := QueueStart(a, a.DB, r, "restart"); err != nil {
		t.Fatal(err)
	}
	if app.CA(a.DB, 0) == nil {
		t.Fatal("start queued without CA")
	}
	old := a.DB.One("activity_log", "event='inline'")
	a.DB.Exec("UPDATE activity_log SET created_at=? WHERE id=?", store.Now().Add(-time.Hour), old.ID())
	if err := QueueStart(a, a.DB, r, "start"); err != nil {
		t.Fatal(err)
	}
	if a.DB.Find("activity_log", old.ID()).Map("properties")["status"] != "error" {
		t.Fatal("old reservation still active")
	}
	for _, id := range []int64{old.ID(), 99999} {
		if runStart(a, app.Job{Context: t.Context(), Args: map[string]any{"activity_id": id}}, r) == nil || len(f.Calls()) != 0 {
			t.Fatal("ran obsolete restart", id)
		}
	}
	if err := QueueStart(a, a.DB, r, "restart"); err == nil {
		t.Fatal("lost new reservation")
	}
}

func TestUnexpectedStartFailure(t *testing.T) {
	a, r, f := fixture(t, "standalone_redis", map[string]any{})
	f.Reply = func(string) remote.Result { panic("SQLSTATE: internal details") }
	if err := QueueStart(a, a.DB, r, "start"); err != nil {
		t.Fatal(err)
	}
	x := a.DB.One("activity_log", "event='inline'")
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("worker failure swallowed")
			}
		}()
		_ = runStart(a, app.Job{Context: t.Context(), Args: map[string]any{"activity_id": x.ID()}}, r)
	}()
	x = a.DB.Find("activity_log", x.ID())
	if x.Map("properties")["status"] != "error" || x.Map("properties")["error"] != "Database start failed." || strings.Contains(x.Str("description"), "SQLSTATE") {
		t.Fatal("invalid activity after worker failure")
	}
}

func TestStartPrerequisites(t *testing.T) {
	a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"enable_ssl": true, "postgres_password": "example"})
	db := a.DB
	for _, table := range []string{"ssl_certificates", "jobs"} {
		db.Exec("CREATE TRIGGER unavailable BEFORE INSERT ON " + table + " BEGIN SELECT RAISE(ABORT, 'unavailable'); END")
		for _, action := range []string{"start", "restart"} {
			func() {
				defer func() {
					if recover() == nil {
						t.Fatal("ignored failed insert", table)
					}
				}()
				_ = QueueStart(a, db, r, action)
			}()
			if db.Value("SELECT id FROM jobs WHERE kind IN ('database_start','database_restart')") != nil || len(f.Calls()) > 0 {
				t.Fatal("partially queued", action)
			}
			x := db.One("activity_log", "event='inline'")
			if table == "jobs" {
				if x == nil || x.Map("properties")["status"] != "error" || x.Map("properties")["error"] != "Database start could not be queued." || store.ToInt(x.Map("properties")["exitCode"]) != 1 {
					t.Fatal("missing queue failure", action)
				}
				db.Delete(x)
			} else if x != nil {
				t.Fatal("activity before CA check")
			}
		}
		db.Exec("DROP TRIGGER unavailable")
	}
	ca, err := app.CreateCA(db, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := QueueStart(a, db, r, "restart"); err != nil {
		t.Fatal(err)
	}
	db.Update(ca, map[string]any{"ssl_certificate": "damaged"})
	a.Jobs.Drain()
	x := db.One("activity_log", "event='inline'")
	if len(f.Calls()) != 0 || x.Map("properties")["status"] != "error" || !strings.Contains(store.String(x.Map("properties")["error"]), "CA certificate") {
		t.Fatal("failed to stop before restart", x.Map("properties"))
	}
}

func TestDatabaseRunOptions(t *testing.T) {
	for _, want := range []string{"128", "256"} {
		v := doc.New("ulimits", doc.New("nofile", "128"))
		opts := "--ip 10.0.0.2 --ip6=::2 --ulimit core=-1"
		if want == "256" {
			opts += " --ulimit nofile=256"
		}
		applyRunOptions(v, dockeropts.Parse(opts), "net")
		network := v.Map("networks").Map("net")
		if v.Map("ulimits").Str("nofile") != want || v.Map("ulimits").Str("core") != "-1" || network.Str("ipv4_address") != "10.0.0.2" || network.Str("ipv6_address") != "::2" {
			t.Fatal(v)
		}
	}
}

func TestSecretStartFailure(t *testing.T) {
	a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "fixture"})
	db := a.DB
	db.Update(r, map[string]any{"status": "running:healthy"})
	token := db.Create("integration_tokens", map[string]any{"team_id": 0, "provider": "vault", "name": "vault", "token": "fixture", "capabilities": []string{"secrets"}, "metadata": map[string]any{"base_url": "https://example.com"}})
	db.Create("secret_manager_links", map[string]any{"resourceable_type": app.Class(r.T.Name), "resourceable_id": r.ID(), "integration_token_id": token.ID(), "settings": map[string]any{"mount": "kv", "path": "demo"}})
	db.Create("environment_variables", map[string]any{"resourceable_type": app.Class(r.T.Name), "resourceable_id": r.ID(), "key": "POSTGRES_PASSWORD", "value": "{{vault.PASS}}", "is_runtime": true})
	a.HTTP = apptest.HTTP(func(*http.Request) (int, string) { return 503, "{}" })
	if err := Start(t.Context(), a, r); err == nil || !strings.Contains(err.Error(), "503") || db.Find(r.T.Name, r.ID()).Str("status") != "running:healthy" || strings.Contains(strings.Join(f.Calls(), " "), "docker stop") {
		t.Fatal("missing preflight", err)
	}
}
