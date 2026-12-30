package database

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

// The baseline host has its own Docker daemon. Never run these commands on the outer host.
type baselineHost struct {
	remote.Runner
	name string
}

func (h baselineHost) Do(ctx context.Context, c remote.Call) (remote.Result, error) {
	// A shared registry rate limit can prevent a second pull of the same images for TLS.
	if os.Getenv("JANGADA_BASELINE_CACHED") == "1" {
		c.Script = strings.ReplaceAll(c.Script, " pull", " pull --policy missing")
		c.Command = strings.ReplaceAll(c.Command, " pull", " pull --policy missing")
	}
	args := []string{"exec", "-i", h.name, "bash", "-se"}
	input := c.Script
	if c.Command != "" {
		args = append(args[:4], "-ec", c.Command)
		input = c.Input
	}
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.Output()
	if e, ok := err.(*exec.ExitError); ok {
		return remote.Result{Code: e.ExitCode(), Stderr: string(e.Stderr), Stdout: string(out)}, nil
	}
	if c.Output != nil {
		c.Output(false, string(out))
	}
	return remote.Result{Stdout: string(out)}, err
}

func TestLiveDatabase(t *testing.T) {
	slot := os.Getenv("JANGADA_BASELINE_SLOT")
	if len(slot) != 1 || slot[0] < '1' || slot[0] > '9' {
		t.Skip("requires a disposable baseline slot")
	}
	for _, engine := range []string{"postgresql", "redis"} {
		t.Run(engine, func(t *testing.T) {
			ctx := t.Context()
			table, fields := "standalone_postgresqls", map[string]any{"postgres_password": app.Secret(32), "image": "postgres:18-alpine"}
			redis := engine == "redis"
			if redis {
				table, fields = "standalone_redis", map[string]any{"image": "redis:7.4-alpine"}
			}
			tls := os.Getenv("JANGADA_BASELINE_TLS") == "1"
			fields["enable_ssl"] = tls
			a, r, _ := fixture(t, table, fields)
			if redis {
				for k, v := range map[string]string{"REDIS_USERNAME": "default", "REDIS_PASSWORD": app.Secret(32)} {
					a.DB.Create("environment_variables", map[string]any{"resourceable_type": app.Class(table), "resourceable_id": r.ID(), "key": k, "value": v})
				}
			}
			a.Remote = baselineHost{a.Remote, "coolify-baseline" + slot + "-host-1"}
			server := app.ServerOf(a.DB, r)
			a.BasePath = "/data/jangada-test-" + r.UUID()
			vol := a.DB.One("local_persistent_volumes", "resource_type=? AND resource_id=?", app.Class(table), r.ID()).Str("name")
			defer remote.Try(context.Background(), a.Remote, server, "docker rm -f "+r.UUID()+" || true; docker volume rm "+vol+" || true; rm -rf "+a.BasePath)
			run := func(cmd string) string {
				t.Helper()
				out, err := remote.Run(ctx, a.Remote, server, cmd)
				if err != nil {
					t.Fatal(err)
				}
				return out
			}
			prefix := "docker exec " + r.UUID() + " "
			cli := func(s string) string {
				if tls {
					s = "--tls --cacert /etc/redis/certs/coolify-ca.crt -p 6380 " + s
				}
				return prefix + "sh -c " + remote.Quote("REDISCLI_AUTH=\"$REDIS_PASSWORD\" redis-cli "+s)
			}
			start := func() {
				if err := Start(ctx, a, r); err != nil {
					t.Fatal(err)
				}
				probe := prefix + "pg_isready -h 127.0.0.1 -U postgres"
				if redis {
					probe = cli("PING") + " | grep PONG"
				}
				for range 50 {
					if _, err := remote.Run(ctx, a.Remote, server, probe); err == nil {
						return
					}
					time.Sleep(500 * time.Millisecond)
				}
				t.Fatal("not ready", remote.Try(ctx, a.Remote, server, "docker logs "+r.UUID()+" 2>&1 | tail -8"))
			}
			start()
			var b *store.Row
			sql := func(stmt string) string { return run(prefix + "psql -U postgres -Atc " + remote.Quote(stmt)) }
			if redis {
				if run(cli("SET marker restored")) != "OK" || run(cli("SAVE")) != "OK" {
					t.Fatal("could not save")
				}
				b = volumeSchedule(a, r)
			} else {
				if tls && sql("SHOW ssl") != "on" {
					t.Fatal("SSL disabled")
				}
				sql("CREATE TABLE marker(value text); INSERT INTO marker VALUES ('restored')")
				b = schedule(a, r)
			}
			var s3 *store.Row
			if os.Getenv("JANGADA_BASELINE_S3") == "1" {
				name := "backup-" + r.UUID()
				defer remote.Try(context.Background(), a.Remote, server, "docker rm -fv "+name)
				run("docker run -d --name " + name + " --tmpfs /objects docker.io" + rcloneImage + " serve s3 /objects --addr :9000")
				ip := run("docker inspect --format '{{.NetworkSettings.Networks.bridge.IPAddress}}' " + name)
				a.UpdateSettings(map[string]any{"webhook_allowed_internal_hosts": []any{ip}})
				s3 = a.DB.Create("s3_storages", map[string]any{"name": "temporary", "endpoint": "http://" + ip + ":9000", "team_id": 0, "bucket": "backups", "key": "example", "secret": app.Secret(24), "is_usable": true})
				a.DB.Update(b, map[string]any{"save_s3": true, "s3_storage_id": s3.ID(), "disable_local_backup": true})
			}
			if err := Backup(ctx, a, b, ""); err != nil {
				t.Fatal(err)
			}
			x := a.DB.One(executionTable(b), "status='success'")
			file := x.Str("filename")
			if s3 != nil {
				if !x.Bool("s3_uploaded") || !x.Bool("local_storage_deleted") {
					t.Fatal("archive missing", x.Str("message"))
				}
				run("test ! -f " + remote.Quote(file))
				if redis {
					if err := transfer(ctx, a, server, s3, "download", file, file); err != nil {
						t.Fatal(err)
					}
				}
			}
			if redis {
				if err := Stop(ctx, a, r); err != nil {
					t.Fatal(err)
				}
				run("docker volume rm " + vol)
				if err := restoreVolume(ctx, a, server, vol, file); err != nil {
					t.Fatal(err)
				}
				start()
				if got := run(cli("GET marker")); got != "restored" {
					t.Fatal(got)
				}
			} else {
				sql("DROP TABLE marker")
				if s3 != nil {
					if _, err := importSource(app.Job{Context: ctx, Args: map[string]any{"source": "s3", "path": file, "s3_storage_uuid": s3.UUID(), "team": 0}}, a, r); err != nil {
						t.Fatal(err)
					}
				} else if _, err := Restore(ctx, a, r, file, app.Job{}); err != nil {
					t.Fatal(err)
				}
				if got := sql("SELECT value FROM marker"); got != "restored" {
					t.Fatal(got)
				}
			}
		})
	}
}

func TestLiveEngines(t *testing.T) {
	slot := os.Getenv("JANGADA_BASELINE_SLOT")
	if len(slot) != 1 || slot[0] < '1' || slot[0] > '9' {
		t.Skip("requires disposable baseline slot")
	}
	for _, tc := range []struct{ table, image string }{
		{"mysqls", "mysql:8.4"}, {"mariadbs", "mariadb:11"}, {"mongodbs", "mongo:8.0"}, {"keydbs", "eqalpha/keydb:latest"}, {"dragonflies", "docker.dragonflydb.io/dragonflydb/dragonfly"}, {"clickhouses", "clickhouse/clickhouse-server:25.8"}, {"sqlites", "peakimages/sqlite:3.54.1-v0.2.0"},
	} {
		t.Run(tc.table, func(t *testing.T) {
			ctx := t.Context()
			if tc.table == "sqlites" && os.Getenv("JANGADA_BASELINE_MIRROR") == "1" {
				tc.image = "mirror.gcr.io/" + tc.image
			}
			if tc.table == "keydbs" && os.Getenv("JANGADA_BASELINE_CACHED") == "1" {
				tc.image = "eqalpha/keydb:cached"
			}
			fields := map[string]any{"image": tc.image}
			for _, key := range strings.Fields(map[string]string{"mysqls": "mysql_root_password mysql_password", "mariadbs": "mariadb_root_password mariadb_password", "mongodbs": "mongo_initdb_root_password", "keydbs": "keydb_password", "dragonflies": "dragonfly_password", "clickhouses": "clickhouse_admin_password"}[tc.table]) {
				fields[key] = app.Secret(30)
			}
			a, r, _ := fixture(t, "standalone_"+tc.table, fields)
			k := Type(r)
			id := r.UUID()
			tls := os.Getenv("JANGADA_BASELINE_TLS") == "1" && r.Has("enable_ssl")
			v := map[string]any{}
			if tls {
				v["enable_ssl"] = true
			}
			if k != "sqlite" {
				v["public_port"] = 25439
			}
			runCLI := ""
			switch k {
			case "mysql", "mariadb":
				v[k+"_root_password"] = app.Secret(30)
				v[k+"_password"] = app.Secret(30)
				v[k+"_user"] = "sample"
				v[k+"_database"] = "example"
				runCLI = k + " -uroot -p\"$MYSQL_ROOT_PASSWORD\" -N -B example -e "
				if k == "mariadb" {
					runCLI = "mariadb -uroot -p\"$MARIADB_ROOT_PASSWORD\" -N -B example -e "
				}
			case "mongodb":
				v["mongo_initdb_root_username"] = "root"
				v["mongo_initdb_root_password"] = app.Secret(30)
				v["mongo_initdb_database"] = "example"
				runCLI = `mongosh --quiet -u "$MONGO_INITDB_ROOT_USERNAME" -p "$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin `
				if tls {
					runCLI += "--tls --tlsCAFile /etc/mongo/certs/ca.pem --tlsCertificateKeyFile /etc/mongo/certs/server.pem "
				}
				runCLI += "example --eval "
			case "keydb", "dragonfly":
				v[k+"_password"] = app.Secret(30)
				runCLI = `REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli `
				if k == "keydb" {
					runCLI = `REDISCLI_AUTH="$REDIS_PASSWORD" keydb-cli `
				}
				if tls {
					p := "/etc/" + k + "/certs/"
					runCLI += "--tls --cacert " + p + "coolify-ca.crt --cert " + p + "server.crt --key " + p + "server.key "
					if k == "keydb" {
						runCLI += "-p 6380 "
					}
				}
			case "clickhouse":
				v["clickhouse_admin_user"] = "example"
				v["clickhouse_admin_password"] = app.Secret(30)
				v["clickhouse_db"] = "example"
				runCLI = `clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" --database example --query `
			case "sqlite":
				v["sqlite_databases"] = "main.db"
				runCLI = "sqlite3 /var/lib/sqlite/main.db "
			}
			a.DB.Update(r, v)
			a.Remote = baselineHost{a.Remote, "coolify-baseline" + slot + "-host-1"}
			a.BasePath = "/data/jangada-test-" + id
			server := app.ServerOf(a.DB, r)
			defer remote.Try(context.Background(), a.Remote, server, "docker rm -fv "+id+" "+id+"-proxy || true; docker volume ls -q | grep "+id+" | xargs -r docker volume rm; rm -rf "+a.BasePath)
			run := func(cmd string) string {
				t.Helper()
				out, err := remote.Run(ctx, a.Remote, server, cmd)
				if err != nil {
					t.Fatal(err)
				}
				return out
			}
			if tc.image == "eqalpha/keydb:cached" {
				// Compose pulls :latest even with --policy missing.
				run("docker tag eqalpha/keydb:latest eqalpha/keydb:cached")
				defer remote.Try(context.Background(), a.Remote, server, "docker image rm eqalpha/keydb:cached")
			}
			start := func() {
				if err := Start(ctx, a, r); err != nil {
					t.Fatal(err)
				}
				for range 100 {
					if remote.Try(ctx, a.Remote, server, "docker inspect --format '{{.State.Health.Status}}' "+id) == "healthy" {
						return
					}
					time.Sleep(time.Second)
				}
				t.Fatal("unhealthy", remote.Try(ctx, a.Remote, server, "docker logs "+id+" 2>&1|tail -5"))
			}
			start()
			if k != "sqlite" {
				if err := Proxy(ctx, a, r); err != nil {
					t.Fatal(err)
				}
				run("nc -z -w 5 localhost 25439")
			}
			kv := k == "keydb" || k == "dragonfly"
			cli := func(query string) string {
				t.Helper()
				if !kv {
					query = remote.Quote(query)
				}
				return run("docker exec " + id + " sh -c " + remote.Quote(runCLI+query))
			}
			insert, drop, read := "CREATE TABLE marker(value TEXT); INSERT INTO marker VALUES ('restored')", "DROP TABLE marker", "SELECT value FROM marker"
			switch k {
			case "mongodb":
				insert, drop, read = "db.marker.insertOne({v:'restored'})", "db.marker.drop()", "db.marker.findOne().v"
			case "clickhouse":
				insert = "CREATE TABLE marker(value String) ENGINE=MergeTree ORDER BY value; INSERT INTO marker VALUES ('restored')"
			case "keydb", "dragonfly":
				insert, read = "SET marker restored", "GET marker"
			}
			cli(insert)
			if cli(read) != "restored" {
				t.Fatal("insert failed")
			}
			if kv {
				cli("SAVE")
			}
			var b *store.Row
			if kv {
				b = volumeSchedule(a, r)
			} else {
				b = schedule(a, r)
			}
			if err := Backup(ctx, a, b, ""); err != nil {
				t.Fatal(err)
			}
			file := a.DB.One(executionTable(b), "status='success'").Str("filename")
			if kv {
				vol := app.Morph(a.DB, b, "backupable").Str("name")
				if err := Stop(ctx, a, r); err != nil {
					t.Fatal(err)
				}
				run("docker volume rm " + vol)
				if err := restoreVolume(ctx, a, server, vol, file); err != nil {
					t.Fatal(err)
				}
				start()
			} else {
				cli(drop)
				if k == "clickhouse" {
					run("docker cp " + remote.Quote(file) + " " + id + ":/var/lib/clickhouse/backups/test.zip")
					cli("RESTORE DATABASE example FROM File('test.zip')")
				} else if _, err := Restore(ctx, a, r, file, app.Job{Args: map[string]any{"path": file, "replace_existing": true, "sqlite_database": "main.db"}}); err != nil {
					t.Fatal(err)
				}
			}
			if got := cli(read); got != "restored" {
				t.Fatal("restore failed", got)
			}
		})
	}
}

// restoreVolume refuses to merge an archive into a populated volume.
func restoreVolume(ctx context.Context, a *app.App, server *store.Row, name, file string) error {
	if !valid.VolumeNamePattern.MatchString(name) {
		return errors.New("Invalid volume name.")
	}
	_, err := remote.Run(ctx, a.Remote, server, "docker run --rm -i --network none --mount "+remote.Quote("type=volume,src="+name+",dst=/target")+" alpine:3.22 sh -ec 'cd /target; test -z \"$(ls -A)\"; tar -xzf -' < "+remote.Quote(file))
	return err
}
