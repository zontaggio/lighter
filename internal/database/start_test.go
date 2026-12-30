package database

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/doc"
	"jangada/internal/remote"
	"jangada/internal/store"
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
					return
				}
			}
			t.Fatal("no generated compose")
		}
		check(tc.want)
		if tc.engine != "redis" {
			continue
		}
		d.Create("shared_environment_variables", map[string]any{"team_id": 0, "type": "environment", "environment_id": r.Int("environment_id"), "key": "RPW", "value": "s3cret"})
		d.Update(v, map[string]any{"value": "{{environment.RPW}}"})
		check("redis-server --requirepass 's3cret' --appendonly yes")
		if url, _ := URLs(d, r, nil); !strings.Contains(store.String(url), ":s3cret@") {
			t.Error("unresolved URL")
		}
		d.Update(r, map[string]any{"legacy_password_quoting": true})
		check("redis-server --requirepass '{{environment.RPW}}' --appendonly yes")
		if url, _ := URLs(d, r, nil); !strings.Contains(store.String(url), "%7B%7Benvironment.RPW%7D%7D@") {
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

func TestDatabaseConfiguration(t *testing.T) {
	a, r, _ := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "private-password"})
	if err := Start(t.Context(), a, r); err != nil {
		t.Fatal(err)
	}
	if ConfigurationChanged(a, r, false) {
		t.Fatal("changed immediately after start")
	}
	for _, field := range []string{"image", "postgres_initdb_args", "postgres_host_auth_method", "ports_mappings", "health_check_interval"} {
		prev := r.Get(field)
		a.DB.Update(r, map[string]any{field: "27"})
		if !ConfigurationChanged(a, r, false) {
			t.Fatal(field)
		}
		a.DB.Update(r, map[string]any{field: prev})
	}
	a.DB.Create("environment_variables", map[string]any{"resourceable_type": app.Class(r.T.Name), "resourceable_id": r.ID(), "key": "FLAG", "value": "first"})
	if !ConfigurationChanged(a, r, false) {
		t.Fatal("missed environment change")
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
			in, _ := vars.URLs(d, r, nil)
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
		if err != nil || strings.Contains(string(conf), "listen [::]") != ipv6 || !strings.Contains(string(conf), "proxy_timeout 3600s") || !strings.Contains(string(conf), "resolver 127.0.0.11") || !strings.Contains(string(conf), "proxy_pass $upstream") || strings.Count(cmd, "/docker-compose.yaml ") < 2 {
			t.Fatal(string(conf), err)
		}
	}
}
