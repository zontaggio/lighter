package database

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"jangada/internal/app"
	"jangada/internal/remote"
	"jangada/internal/store"
)

// The baseline host has its own Docker daemon. Never run these commands on the outer host.
type baselineHost struct {
	remote.Runner
	name string
}

func (h baselineHost) Do(ctx context.Context, c remote.Call) (remote.Result, error) {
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
				if err := RestoreVolume(ctx, a, server, vol, file); err != nil {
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
