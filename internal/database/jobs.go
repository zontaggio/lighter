package database

import (
	"context"
	"errors"
	"fmt"
	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/doc"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
	"slices"
	"strings"
)

const clickhouseData = "/var/lib/clickhouse"

// AnonymousVolume names the unnamed volume with the data of a ClickHouse database, or returns "". Before Coolify 4.4 a
// file mount removed the data volume from the container, which then wrote to an unnamed one. A new container would
// start on the empty data volume.
func AnonymousVolume(ctx context.Context, a *app.App, r *store.Row) string {
	server := app.ServerOf(a.DB, r)
	if Type(r) != "clickhouse" || server == nil || !app.Functional(a.DB, server) {
		return ""
	}
	out := remote.Try(ctx, a.Remote, server, `docker inspect --format '{{range .Mounts}}{{if eq .Destination "`+clickhouseData+`"}}{{.Type}} {{.Name}}{{end}}{{end}}' `+remote.Quote(r.UUID())+" 2>/dev/null || true")
	name, ok := strings.CutPrefix(out, "volume ")
	if !ok || !valid.VolumeNamePattern.MatchString(name) || a.DB.Exists("local_persistent_volumes", "resource_type = ? AND resource_id = ? AND name = ?", app.Class(r.T.Name), r.ID(), name) {
		return ""
	}
	return name
}

// StartBlocked tells why the database cannot start now.
func StartBlocked(ctx context.Context, a *app.App, r *store.Row) error {
	if name := AnonymousVolume(ctx, a, r); name != "" {
		return app.Fail(422, "This database keeps its current data in the unnamed Docker volume "+name+". A start would use the data volume instead, and the current data would seem lost. Open the database in Jangada and click \"Keep current data\" first.")
	}
	return nil
}

// KeepAnonymousVolume makes the unnamed volume the data volume of the database.
func KeepAnonymousVolume(ctx context.Context, a *app.App, d *store.DB, r *store.Row) bool {
	name := AnonymousVolume(ctx, a, r)
	if name == "" {
		return false
	}
	if v := d.One("local_persistent_volumes", "resource_type = ? AND resource_id = ? AND mount_path = ?", app.Class(r.T.Name), r.ID(), clickhouseData); v != nil {
		d.Update(v, map[string]any{"name": name})
	} else {
		d.Create("local_persistent_volumes", map[string]any{"resource_type": app.Class(r.T.Name), "resource_id": r.ID(), "mount_path": clickhouseData, "name": name})
	}
	return true
}

func Proxy(ctx context.Context, a *app.App, r *store.Row) error {
	if r.Int("public_port") == 0 {
		return nil
	}
	server := app.ServerOf(a.DB, r)
	id, p := r.UUID(), r.Int("public_port")
	kind, container := Target(a.DB, r)
	var n string
	if r.T.Name == "service_databases" {
		stack := a.DB.Find("services", r.Int("service_id"))
		if stack == nil || !valid.ContainerPattern.MatchString(container) {
			return errors.New("The database name is not a valid container name.")
		}
		n = stack.UUID()
	} else {
		n = app.Morph(a.DB, r, "destination").Str("network")
	}
	port := ports[kind]
	if !safeID.MatchString(id) || port == 0 || p < 1 || p > 65535 {
		return errors.New("Invalid database proxy configuration.")
	}
	if port == 6379 && r.Has("enable_ssl") && r.Bool("enable_ssl") {
		port = 6380
	}
	listen := fmt.Sprintf("listen %d;", p)
	if remote.Try(ctx, a.Remote, server, "docker network inspect "+remote.Quote(n)+" --format '{{.EnableIPv6}}'") == "true" {
		listen += fmt.Sprintf("\n        listen [::]:%d;", p)
	}
	timeout := r.Int("public_port_timeout")
	if timeout < 1 {
		timeout = 3600
	}
	conf := fmt.Sprintf(`user  nginx;
worker_processes  2;

error_log  /var/log/nginx/error.log;

events {
    worker_connections  1024;
}
stream {
   resolver 127.0.0.11 valid=10s;
   server {
        %s
        set $upstream %s:%d;
        proxy_pass $upstream;
        proxy_timeout %ds;
   }
}`, listen, container, port, timeout)
	name := id + "-proxy"
	dir := a.BasePath + "/databases/" + id + "/proxy"
	target := "/etc/nginx/nginx.conf"
	v := doc.New("image", "nginx:stable-alpine", "container_name", name, "restart", "unless-stopped", "labels", doc.New("coolify.databaseProxyConfigVersion", app.DatabaseProxyVersion), "ports", []string{fmt.Sprintf("%d:%d", p, p)}, "networks", []string{n}, "volumes", []any{doc.New("type", "bind", "source", dir+"/nginx.conf", "target", target)}, "healthcheck", doc.New("test", []string{"CMD", "stat", target}, "interval", "5s", "timeout", "5s", "retries", 3, "start_period", "1s"))
	compose := doc.Dump(doc.New("services", doc.New(name, v), "networks", network(n)), 4, 2)
	cmd := "docker compose --project-directory " + dir + " -f " + dir + "/docker-compose.yaml"
	_, err := remote.Run(ctx, a.Remote, server, "mkdir -p "+dir, write(dir+"/nginx.conf", conf), write(dir+"/docker-compose.yaml", compose), cmd+" pull", remote.IgnoreMissingContainer("docker rm -f "+remote.Quote(name)), cmd+" up -d")
	if err != nil {
		for _, reason := range []string{"port is already allocated", "address already in use", "Bind for"} {
			if strings.Contains(err.Error(), reason) {
				a.DB.Update(r, map[string]any{"is_public": false})
				if a.Jobs.Has("notify") {
					a.Jobs.Push("notify", map[string]any{"team": server.Int("team_id"), "event": "container_restarted", "server_id": server.ID(), "database_id": r.ID(), "message": "TCP Proxy for " + r.Str("name") + " database has been disabled due to error: " + err.Error()})
				}
				return nil
			}
		}
	}
	return err
}
func Stop(ctx context.Context, a *app.App, r *store.Row) error {
	return stop(ctx, a, r, app.Job{})
}
func stop(ctx context.Context, a *app.App, r *store.Row, j app.Job) error {
	server := app.ServerOf(a.DB, r)
	if server == nil || !app.Functional(a.DB, server) {
		return errors.New("Server is not functional")
	}
	a.ExpectStop(r, 30)
	defer a.Events.Send(app.Message{Team: server.Int("team_id"), Type: "service_status_changed", UUID: r.UUID()})
	enabled := func(key string) bool { return j.Args[key] == nil || j.Bool(key) }
	remove := enabled("remove_container") && enabled("remove_containers") && (!enabled("keep_anonymous_data_volume") || AnonymousVolume(ctx, a, r) == "")
	if _, err := remote.Run(ctx, a.Remote, server, remote.IgnoreMissingContainer(app.DockerStop(a.DB, server, 30, remote.Quote(r.UUID())))); err != nil {
		return err
	}
	update := map[string]any{"status": "exited"}
	if enabled("reset_restart_count") {
		update["restart_count"], update["last_restart_at"], update["last_restart_type"] = 0, nil, nil
	}
	a.DB.Update(r, update)
	if r.Has("is_public") && r.Bool("is_public") {
		if err := StopProxy(ctx, a, r); err != nil {
			return err
		}
	}
	if remove {
		_, err := remote.Run(ctx, a.Remote, server, remote.IgnoreMissingContainer("docker rm -f "+remote.Quote(r.UUID())))
		if err != nil {
			return err
		}
	}
	if enabled("docker_cleanup") {
		a.CleanupAfterStop(server.ID())
	}
	return nil
}
func StopProxy(ctx context.Context, a *app.App, r *store.Row) error {
	server := app.ServerOf(a.DB, r)
	if server == nil {
		return errors.New("Server not found.")
	}
	_, err := remote.Run(ctx, a.Remote, server, remote.IgnoreMissingContainer("docker rm -f "+remote.Quote(r.UUID()+"-proxy")))
	if err == nil {
		a.Events.Send(app.Message{Team: server.Int("team_id"), Type: "database_proxy_stopped", UUID: r.UUID()})
	}
	return err
}
func Flush(ctx context.Context, a *app.App, r *store.Row) error {
	if ports[Type(r)] != 6379 {
		return errors.New("Unsupported database type.")
	}
	cli := "redis-cli"
	if Type(r) == "keydb" {
		cli = "keydb-cli"
	}
	if Type(r) == "dragonfly" && r.Bool("enable_ssl") {
		cli += " --tls --cacert /etc/dragonfly/certs/coolify-ca.crt --cert /etc/dragonfly/certs/server.crt --key /etc/dragonfly/certs/server.key"
	}
	out, err := remote.Run(ctx, a.Remote, app.ServerOf(a.DB, r), "docker exec "+remote.Quote(r.UUID())+` sh -c 'REDISCLI_AUTH="$REDIS_PASSWORD" `+cli+" FLUSHALL ASYNC'")
	if err != nil {
		return err
	}
	if strings.HasPrefix(out, "NOAUTH ") || strings.HasPrefix(out, "NOPERM ") {
		return errors.New(out)
	}
	if out != "OK" {
		return errors.New("Failed to flush the database.")
	}
	return nil
}
func Register(a *app.App) {
	a.ValidateStorage = ValidateStorage
	for table, field := range map[string]string{"standalone_keydbs": "keydb_password", "standalone_dragonflies": "dragonfly_password"} {
		a.DB.On(table, func(_ *store.DB, event store.Event, r *store.Row) {
			if event == store.Saving && r.Stored && r.Dirty(field) {
				r.Set("legacy_password_quoting", false)
			}
		})
	}
	registerBackups(a)
	registerImports(a)
	registerDownloads(a)
	for kind, run := range map[string]func(context.Context, *app.App, *store.Row) error{"database_start": Start, "database_restart": Start, "database_stop": Stop, "database_flush": Flush, "start_database_proxy": Proxy, "stop_database_proxy": StopProxy} {
		a.Jobs.Register(kind, app.Kind{Run: func(j app.Job) error {
			if kind == "database_start" || kind == "database_restart" {
				if j.Args["user_id"] != nil {
					user := j.Int("user_id")
					defer a.Events.Send(app.Message{User: &user, Type: "database_status_changed"})
				}
				if !slices.Contains(access.DatabaseTables, j.Str("table")) {
					return errors.New("Unknown database type.")
				}
			}
			r := a.DB.Find(j.Str("table"), j.Int("id"))
			if r == nil {
				return nil
			}
			if j.Bool("reconcile") && (r.Bool("is_public") != (kind == "start_database_proxy") || !strings.HasPrefix(r.Str("status"), "running")) {
				return nil
			}
			if kind == "database_stop" {
				return stop(j.Context, a, r, j)
			}
			if kind == "database_start" || kind == "database_restart" {
				return runStart(a, j, r)
			}
			return run(j.Context, a, r)
		}})
	}
}
