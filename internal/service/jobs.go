package service

import (
	"context"
	"errors"

	"path"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/compose"
	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/imagescan"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/resource"
	host "github.com/zontaggio/lighter/internal/server"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

// TakeImagePins uses up the exact builds that the image scanner chose for the next start of this service.
var TakeImagePins = func(a *app.App, r *store.Row) map[string]string { return imagescan.TakePins(a, r, nil) }

func Register(a *app.App) {
	registerStatus(a)
	registerTemplates(a)
	for _, kind := range strings.Fields("start_service restart_service stop_service deploy_service_application restart_service_application stop_service_application") {
		a.Jobs.Register(kind, app.Kind{Run: func(j app.Job) error {
			table := j.Str("table")
			if table == "" {
				table = "services"
			}
			r := a.DB.Find(table, j.Int("id"))
			if r == nil {
				return nil
			}
			if table != "services" {
				part := r
				r = a.DB.Find("services", part.Get("service_id"))
				if r == nil {
					return nil
				}
				if kind == "deploy_service_application" {
					return start(j.Context, a, r, part, j.Bool("latest"), j.Bool("force"), false)
				}
				server := app.ServerOf(a.DB, r)
				expectStop(a, part)
				command := "docker restart "
				if kind == "stop_service_application" {
					command = "docker stop "
					if j.Bool("remove_container") {
						command = "docker rm -f "
					}
				}
				_, err := remote.Run(j.Context, a.Remote, server, command+remote.Quote(part.Str("name")+"-"+r.UUID()))
				if kind == "stop_service_application" && (err == nil || j.Bool("remove_container")) {
					if j.Args["reset_restart_count"] == nil || j.Bool("reset_restart_count") {
						stopped(a.DB, part)
					} else {
						a.DB.Update(part, map[string]any{"status": "exited"})
					}
					return nil
				}
				return err
			}
			if kind == "stop_service" {
				if err := Stop(j.Context, a, r); err != nil {
					return err
				}
				if j.Bool("docker_cleanup") {
					a.CleanupAfterStop(r.Int("server_id"))
				}
				return nil
			}
			if j.Bool("only_stopped") {
				parsed, err := doc.ParseMap(r.Str("docker_compose"))
				if err != nil {
					return err
				}
				dir := Workdir(a, r)
				command := "docker compose --project-directory " + remote.Quote(dir) + " -f " + remote.Quote(dir+"/docker-compose.yml") + " --project-name " + remote.Quote(r.UUID())
				_, err = remote.Run(j.Context, a.Remote, app.ServerOf(a.DB, r), composeUp(a, r, nil, parsed, command, " --no-recreate", "")...)
				return err
			}
			return start(j.Context, a, r, nil, j.Bool("latest"), false, kind == "restart_service")
		}})
	}
	a.DB.On("services", func(db *store.DB, event store.Event, r *store.Row) {
		if event == store.Saving && r.Stored && r.Blank("docker_compose") && r.Dirty("docker_compose") && r.Blank("service_type") {
			raw, _ := doc.ParseMap(r.Str("docker_compose_raw"))
			saved, _ := doc.ParseMap(store.String(r.Original("docker_compose")))
			for _, part := range db.All("service_applications", "service_id = ? AND fqdn IS NOT NULL", r.ID()) {
				name := part.Str("name")
				port := compose.LegacyPort(raw.Map("services").Map(name), saved.Map("services").Map(name))
				if port == "" {
					continue
				}
				overrides := map[string]any{}
				for _, d := range valid.DomainList(part.Str("fqdn")) {
					key := valid.WithoutPort(d)
					overrides[key] = store.ToInt(port)
					if old := part.Map("domain_port_overrides")[key]; old != nil {
						overrides[key] = old
					}
				}
				db.Update(part, map[string]any{"domain_port_overrides": overrides})
			}
		}
		if event == store.Purging {
			for _, part := range Parts(db, r) {
				db.Purge(part)
			}
			app.DeleteBelongings(db, r)
		}
	})
}

func Workdir(a *app.App, r *store.Row) string { return path.Join(a.BasePath, "services", r.UUID()) }
func stopCommands(db *store.DB, server, r *store.Row, parts []*store.Row) []string {
	var names []string
	for _, part := range parts {
		names = append(names, remote.Quote(part.Str("name")+"-"+r.UUID()))
	}
	if len(names) == 0 {
		return nil
	}
	containers := strings.Join(names, " ")
	timeout := 30
	if len(names) > 5 {
		timeout = 10
	}
	return []string{app.DockerStop(db, server, int64(timeout), containers), "docker rm -f " + containers}
}
func stopped(db *store.DB, part *store.Row) {
	fields := map[string]any{"status": "exited"}
	if part.Has("restart_count") {
		fields["restart_count"] = 0
		fields["restart_limit_reached"] = false
	}
	db.Update(part, fields)
}
func Stop(ctx context.Context, a *app.App, r *store.Row) error {
	a.Limits.Clear("start-service:" + r.UUID())
	server := app.ServerOf(a.DB, r)
	if server == nil || !app.Functional(a.DB, server) {
		return errors.New("Server is not functional")
	}
	parts := Parts(a.DB, r)
	for _, part := range parts {
		expectStop(a, part)
	}
	for i, cmd := range stopCommands(a.DB, server, r, parts) {
		if _, err := remote.Run(ctx, a.Remote, server, cmd); err != nil {
			for _, line := range strings.Split(err.Error(), "\n") {
				if !strings.Contains(line, "No such container:") {
					return err
				}
			}
		}
		if i == 0 {
			for _, part := range parts {
				stopped(a.DB, part)
			}
		}
	}
	return nil
}

func start(ctx context.Context, a *app.App, r, part *store.Row, latest, force, restart bool) error {
	var messages []string
	parsed, err := compose.ParseWithWarnings(a.DB, r, 0, "", func(w string) { messages = append(messages, "echo "+remote.Quote("Warning: "+w)) })
	if err != nil {
		return err
	}
	if parsed.Map("services").Len() == 0 {
		return errors.New("No services found in Docker Compose.")
	}
	parts := Parts(a.DB, r)
	if a.Jobs.Has("server_files_from_server") {
		for _, item := range parts {
			if a.DB.Exists("local_file_volumes", "resource_type = ? AND resource_id = ?", app.Class(item.T.Name), item.ID()) {
				a.Jobs.Push("server_files_from_server", map[string]any{"table": item.T.Name, "id": item.ID()})
			}
		}
	}
	dotenv, err := Dotenv(a.DB, r)
	if err != nil {
		return err
	}
	server := app.ServerOf(a.DB, r)
	dir := Workdir(a, r)
	q := remote.Quote
	setup := []string{"mkdir -p " + q(dir)}
	if server.Str("user") == "root" {
		setup = append([]string{"mkdir -p " + q(a.BasePath) + " && chmod 700 " + q(a.BasePath) + " || true"}, setup...)
	}
	if _, err := remote.Run(ctx, a.Remote, server, setup...); err != nil {
		return err
	}
	file := dir + "/docker-compose.yml"
	if err := remote.Write(ctx, a.Remote, server, file, r.Str("docker_compose")); err != nil {
		return err
	}
	tmp := dir + "/" + store.NewID() + ".env.tmp"
	if err := remote.Write(ctx, a.Remote, server, tmp, dotenv); err != nil {
		return err
	}
	if _, err := remote.Run(ctx, a.Remote, server, "mv "+q(tmp)+" "+q(dir+"/.env")); err != nil {
		return err
	}
	ConfigurationChanged(a, r, true)
	var files []*store.Row
	for _, item := range parts {
		if part != nil && item.UUID() != part.UUID() {
			continue
		}
		if part == nil && item.Has("restart_count") {
			a.DB.Update(item, map[string]any{"restart_count": 0, "restart_limit_reached": false})
		}
		files = append(files, a.DB.All("local_file_volumes", "resource_type = ? AND resource_id = ?", app.Class(item.T.Name), item.ID())...)
	}
	resource.EnsureContentFilesOnServer(ctx, a, server, files, func(message, stream string) {
		messages = append(messages, "echo "+q(message))
	})
	project := q(r.UUID())
	command := "docker compose --project-directory " + q(dir) + " -f " + q(file) + " --project-name " + project
	commands := []string{"set -e", "echo " + q("Saved configuration files to "+dir+"."), "touch " + q(dir+"/.env")}
	commands = append(commands, messages...)
	target := ""
	flags := " --remove-orphans --force-recreate --build"
	if part != nil {
		target = " " + q(part.Str("name"))
		flags = " --no-deps"
		if force {
			flags += " --build"
		}
	}
	if latest {
		commands = append(commands, "echo 'Pulling images.'", command+" pull"+target+" < /dev/null")
	}
	if TakeImagePins != nil {
		for tag, pull := range TakeImagePins(a, r) {
			commands = append(commands, "echo "+q("Pulling the scanned build of "+tag+"."), imagescan.PullPinned(server, tag, pull))
		}
	}
	if parsed.Map("networks").Len() > 0 {
		commands = append(commands, "echo 'Creating Docker network.'", "docker network inspect "+project+" >/dev/null 2>&1 || docker network create --attachable "+project)
	}
	if restart && !latest {
		commands = append(commands, "echo 'Checking that all images are on the server.'", command+" up --no-start --no-recreate < /dev/null", "echo 'Stopping service.'")
		for _, cmd := range stopCommands(a.DB, server, r, parts) {
			commands = append(commands, cmd+" || true")
		}
	} else {
		commands = append(commands, removedMountCommands(ctx, a, r, part, parsed.Map("services"))...)
	}
	commands = append(commands, composeUp(a, r, part, parsed, command, flags, target)...)
	commands = append(commands, "docker network connect --gw-priority -1 "+project+" coolify-proxy >/dev/null 2>&1 || docker network connect "+project+" coolify-proxy >/dev/null 2>&1 || true")
	if r.Bool("connect_to_docker_network") {
		settings := app.SettingsOf(a.DB, server)
		if settings.Bool("is_logdrain_axiom_enabled") || settings.Bool("is_logdrain_custom_enabled") || settings.Bool("is_logdrain_newrelic_enabled") || settings.Bool("is_logdrain_cloudwatch_enabled") {
			if network := app.Morph(a.DB, r, "destination").Str("network"); network != "" {
				commands = append(commands, "docker network connect "+q(network)+" coolify-log-drain >/dev/null 2>&1 || true")
			}
		}
	}
	for _, item := range parts {
		if part == nil || item.UUID() == part.UUID() {
			expectStop(a, item)
		}
	}
	key := "start-service:" + r.UUID()
	a.Limits.Hit(key, time.Hour)
	defer func() {
		a.Limits.Clear(key)
		if team, ok := a.TeamOf(a.DB, r); ok {
			a.Events.Send(app.Message{Team: team, Type: "service_status_changed", UUID: r.UUID()})
		}
	}()
	_, err = remote.Run(ctx, a.Remote, server, commands...)
	if err == nil {
		host.RefreshStarted(ctx, a, server, r, parts)
	}
	if err == nil && a.Jobs.Has("scan_resource_images") && app.SettingsOf(a.DB, server).Bool("is_image_scan_enabled") {
		a.Jobs.PushAt(store.Now().Add(30*time.Second), "", "scan_resource_images", map[string]any{"table": "services", "id": r.ID(), "after_start": true})
	}
	if err == nil && a.Jobs.Has("get_containers_status") {
		a.Jobs.PushOnce("get_containers_status:"+store.String(server.ID()), "get_containers_status", map[string]any{"server": server.ID()})
	}
	return err
}

// CleanupRemote removes the stack or one part selected by its owner labels.
func CleanupRemote(ctx context.Context, a *app.App, r, part *store.Row, volumes, networks, configs bool) error {
	server := app.ServerOf(a.DB, r)
	if server == nil || !app.Functional(a.DB, server) {
		return errors.New("Server is not functional.")
	}
	q := remote.Quote
	filter := "--filter " + q("label=coolify.serviceUuid="+r.UUID())
	if part != nil {
		filter += " --filter " + q("label=coolify.service.subUuid="+part.UUID())
	}
	cmds := []string{"sh -c " + q("container_ids=$(docker ps -aq "+filter+`); [ -z "$container_ids" ] || docker rm -f $container_ids`)}
	parts := Parts(a.DB, r)
	if part != nil {
		parts = []*store.Row{part}
	}
	for _, item := range parts {
		if item.T.Name == "service_databases" {
			cmds = append(cmds, "docker rm -f "+q(item.UUID()+"-proxy")+" >/dev/null 2>&1 || true")
		}
	}
	if _, err := remote.Run(ctx, a.Remote, server, cmds...); err != nil {
		return err
	}
	var failures []error
	run := func(cmd string) {
		if _, err := remote.Run(ctx, a.Remote, server, cmd); err != nil {
			failures = append(failures, err)
		}
	}
	if volumes {
		external := compose.ExternalNames(r)
		for _, item := range parts {
			for _, v := range a.DB.All("local_persistent_volumes", "resource_id = ? AND resource_type = ?", item.ID(), app.Class(item.T.Name)) {
				if !external[v.Str("name")] {
					run("docker volume rm -f " + q(v.Str("name")))
				}
			}
		}
	}
	if part == nil && networks {
		run("docker network disconnect -f " + q(r.UUID()) + " coolify-proxy || true")
		run("docker network rm " + q(r.UUID()))
	}
	if part == nil && configs {
		run("rm -rf -- " + q(Workdir(a, r)))
	}
	return errors.Join(failures...)
}

func composeUp(a *app.App, r, part *store.Row, parsed *doc.Map, command, flags, target string) []string {
	q := remote.Quote
	var commands []string
	connect := r.Bool("connect_to_docker_network")
	if connect {
		flags += " --no-start"
	}
	commands = append(commands, "echo Starting service.", command+" up -d"+flags+target+" < /dev/null")
	if connect {
		destination := app.Morph(a.DB, r, "destination")
		net := q(destination.Str("network"))
		for _, n := range parsed.Map("services").Keys() {
			if part != nil && n != part.Str("name") || parsed.Map("services").Map(n).Has("network_mode") {
				continue
			}
			cn := q(n + "-" + r.UUID())
			commands = append(commands, "docker container inspect --format '{{range $name, $_ := .NetworkSettings.Networks}}{{println $name}}{{end}}' "+cn+" | grep -qxF "+net+" || docker network connect --alias "+cn+" "+net+" "+cn+" || echo "+q("Warning: Could not connect "+n+" to the "+destination.Str("network")+" network."))
		}
		if part != nil {
			commands = append(commands, "docker start "+q(part.Str("name")+"-"+r.UUID())+" >/dev/null")
		} else {
			commands = append(commands, command+" start < /dev/null")
		}
	}
	return commands
}
