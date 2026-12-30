package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"jangada/internal/compose"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"jangada/internal/app"
	"jangada/internal/database"
	"jangada/internal/deploy"
	"jangada/internal/remote"
	"jangada/internal/resource"
	"jangada/internal/service"
	"jangada/internal/store"
	"jangada/internal/valid"
)

func (s *Server) resourceJobs() {
	s.Jobs.Register("start_application", app.Kind{Run: func(j app.Job) error {
		if r := s.DB.Find("applications", j.Int("id")); r != nil {
			q := deploy.Queue(s.App, s.DB, r, deploy.Options{NoQuestionsAsked: true, Commit: j.Str("commit")})
			if q.Status != "queued" {
				return errors.New(q.Message)
			}
		}
		return nil
	}})
	s.Jobs.Register("delete_resource", app.Kind{Run: func(j app.Job) error {
		r := resource.WithDeleted(s.DB, j.Str("table"), j.Int("id"))
		if r == nil || r.ID() == 0 {
			return nil
		}
		if !j.Bool("delete_from_coolify_only") {
			if err := s.removeRemote(j, r); err != nil {
				if r.T.Name == "application_previews" {
					return err
				}
				slog.Warn("remote cleanup failed", "table", r.T.Name, "id", r.ID(), "error", err)
				if team, ok := s.TeamOf(s.DB, r); ok && s.Jobs.Has("notify") && app.ServerOf(s.DB, r) != nil {
					s.Jobs.Push("notify", map[string]any{"team": team, "event": "general_notification", "resource_id": r.ID(), "table": r.T.Name, "message": "The resource was removed from Coolify, but Docker resources may still exist on the server."})
				}
			}
			if j.Bool("delete_backups") {
				if err := s.removeArchives(j.Context, r); err != nil {
					slog.Warn("backup cleanup failed", "id", r.ID(), "error", err)
					if team, ok := s.TeamOf(s.DB, r); ok && s.Jobs.Has("notify") {
						s.Jobs.Push("notify", map[string]any{"team": team, "event": "general_notification", "message": "Some backup files of " + r.Str("name") + " may still exist on the server or on S3."})
					}
				}
			}
		}
		resource.Purge(s.DB, r)
		return nil
	}})
	s.Jobs.Register("cleanup_stucked_resources", app.Kind{Run: func(j app.Job) error { resource.CleanupStuckedResources(s.App); return nil }})
	s.Jobs.Register("remove_container", app.Kind{Tries: 3, Timeout: 90 * time.Second, Backoff: 5 * time.Minute, Run: func(j app.Job) error {
		server := s.DB.Find("servers", j.Int("server_id"))
		if server == nil {
			return nil
		}
		name := j.Str("container_name")
		if !valid.ContainerPattern.MatchString(name) {
			return errors.New("Invalid container name.")
		}
		cmd := "timeout -k 10s 60s docker rm -f " + remote.Quote(name)
		_, err := remote.Run(j.Context, s.Remote, server, "bash -c "+remote.Quote(`output=$(`+cmd+` 2>&1); code=$?; if [ "$code" -eq 124 ]; then echo '__COOLIFY_CONTAINER_REMOVE_TIMEOUT__'; elif printf '%s' "$output" | grep -q 'No such container:'; then exit 0; else printf '%s\n' "$output"; fi; exit "$code"`))
		return err
	}})
}

func (s *Server) removeRemote(j app.Job, r *store.Row) error {
	flag := func(name string) bool { return j.Args[name] == nil || j.Bool(name) }
	volumes, networks, configs := flag("delete_volumes"), flag("delete_connected_networks"), flag("delete_configurations")
	ctx := j.Context
	var pr int64
	if r.T.Name == "application_previews" {
		pr = r.Int("pull_request_id")
		r = s.DB.Find("applications", r.Get("application_id"))
		if r == nil || pr < 1 {
			return nil
		}
	}
	server := app.ServerOf(s.DB, r)
	if server == nil {
		return errors.New("Server not found.")
	}
	if pr == 0 && r.T.Name != "applications" && flag("docker_cleanup") && s.Jobs.Has("docker_cleanup") {
		defer s.Jobs.Push("docker_cleanup", map[string]any{"server": server.ID()})
	}
	if r.T.Name == "services" {
		if err := service.Stop(ctx, s.App, r); err != nil {
			return err
		}
		return service.CleanupRemote(ctx, s.App, r, nil, volumes, networks, configs)
	}
	servers := []*store.Row{server}
	if r.T.Name == "applications" {
		where := "application_id = ? AND status IN ('queued','in_progress')"
		args := []any{r.ID()}
		if pr > 0 {
			where += " AND pull_request_id = ?"
			args = append(args, pr)
		} else {
			servers = append(servers, s.DB.All("servers", "id IN (SELECT server_id FROM additional_destinations WHERE application_id = ?)", r.ID())...)
		}
		for _, q := range s.DB.All("application_deployment_queues", where, args...) {
			s.DB.Update(q, map[string]any{"status": "cancelled-by-user"})
			if host := s.DB.Find("servers", q.Get("server_id")); host != nil && host.Int("team_id") == server.Int("team_id") && valid.ContainerPattern.MatchString(q.Str("deployment_uuid")) {
				remote.Try(ctx, s.Remote, host, "docker rm -f "+remote.Quote(q.Str("deployment_uuid")))
			}
		}
		deploy.NextAfterCancel(s.App, server, r)
	} else if err := database.Stop(ctx, s.App, r); err != nil {
		return err
	}
	var failures []error
	for _, host := range servers {
		if host.Int("team_id") != server.Int("team_id") || !app.Functional(s.DB, host) {
			if host.ID() == server.ID() {
				return errors.New("Server is not functional.")
			}
			failures = append(failures, errors.New("Server is not functional."))
			continue
		}
		if r.T.Name == "applications" {
			if pr == 0 && flag("docker_cleanup") && s.Jobs.Has("docker_cleanup") {
				defer s.Jobs.Push("docker_cleanup", map[string]any{"server": host.ID()})
			}
			if err := s.removeApplicationContainers(ctx, host, r, pr); err != nil {
				if host.ID() == server.ID() {
					return err
				}
				failures = append(failures, err)
				continue
			}
		}
		dir := resource.Directory(s.BasePath, s.DB, r)
		if dir == "" || !valid.ContainerPattern.MatchString(r.UUID()) {
			return errors.New("Invalid resource directory.")
		}
		var commands []string
		if pr > 0 {
			suffix := "-pr-" + strconv.FormatInt(pr, 10)
			if err := s.removePreviewStorage(ctx, host, r, pr, volumes, networks); err != nil {
				return err
			}
			for _, v := range s.DB.All(resource.Files, resource.Scope+" AND is_host_file = 0 AND is_preview_suffix_enabled = 1", app.Class("applications"), r.ID()) {
				if path, err := resource.Resolve(dir, v.Str("fs_path"), "storage path"); err == nil && strings.HasPrefix(path, dir+"/") {
					commands = append(commands, "rm -rf -- "+remote.Quote(path+suffix))
				}
			}
			commands = append(commands, "rm -rf -- "+remote.Quote(dir+suffix)+" "+remote.Quote(dir+"/docker-compose"+suffix+".yaml"))
		} else {
			if configs {
				paths := remote.Quote(dir)
				if r.T.Name == "applications" {
					for _, n := range s.DB.Ints("SELECT DISTINCT pull_request_id FROM application_previews WHERE application_id=? AND pull_request_id>0", r.ID()) {
						paths += " " + remote.Quote(dir+"-pr-"+strconv.FormatInt(n, 10))
					}
				}
				commands = append(commands, "rm -rf -- "+paths)
			}
			if volumes && len(resource.SQLiteUsers(s.App, s.DB, r)) == 0 {
				for _, v := range s.DB.All(resource.Volumes, resource.Scope, app.Class(r.T.Name), r.ID()) {
					if !v.Blank("host_path") || !v.Null("standalone_sqlite_id") || !valid.VolumeNamePattern.MatchString(v.Str("name")) || s.DB.Exists(resource.Volumes, "name = ? AND id != ?", v.Str("name"), v.ID()) {
						continue
					}
					commands = append(commands, "docker volume rm -f "+remote.Quote(v.Str("name")))
				}
			}
			if networks && r.T.Name == "applications" && r.Str("build_pack") == "dockercompose" {
				commands = append(commands, "docker network disconnect -f "+remote.Quote(r.UUID())+" coolify-proxy || true", "docker network rm "+remote.Quote(r.UUID()))
			}
		}
		if len(commands) > 0 {
			_, err := remote.Run(ctx, s.Remote, host, commands...)
			if err != nil {
				failures = append(failures, err)
			}
		}
	}

	return errors.Join(failures...)
}

func (s *Server) removeApplicationContainers(ctx context.Context, host, r *store.Row, pr int64) error {
	if app.SettingsOf(s.DB, host).Bool("is_swarm_manager") {
		name := r.UUID()
		if pr > 0 {
			name += fmt.Sprintf("-%d", pr)
		}
		_, err := remote.Run(ctx, s.Remote, host, "docker stack rm "+remote.Quote(name))
		return err
	}
	grace := int64(30)
	if pr == 0 {
		pr = -1 // Include previews even when their database rows have already gone.
		if settings := s.DB.One("application_settings", "application_id = ?", r.ID()); settings != nil {
			grace = app.StopGracePeriod(settings)
		}
	}
	items, err := appContainers(ctx, s.App, host, r, pr)
	if err != nil {
		return err
	}
	for _, x := range items {
		if !valid.ContainerPattern.MatchString(x.ID) {
			return errors.New("Invalid container id.")
		}
		if _, err = remote.Run(ctx, s.Remote, host, fmt.Sprintf("docker stop --time=%d ", grace)+remote.Quote(x.ID), "docker rm -f "+remote.Quote(x.ID)); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) removeArchives(ctx context.Context, r *store.Row) error {
	server := app.ServerOf(s.DB, r)
	owners := []*store.Row{r}
	if r.T.Name == "services" {
		owners = service.Parts(s.DB, r)
	}
	var failures []error
	for _, owner := range owners {
		typ := app.Class(owner.T.Name)
		backups := s.DB.All("scheduled_database_backups", "database_type = ? AND database_id = ?", typ, owner.ID())
		for _, table := range []string{resource.Files, resource.Volumes} {
			backups = append(backups, s.DB.All("scheduled_volume_backups", "backupable_type = ? AND backupable_id IN (SELECT id FROM "+table+" WHERE "+resource.Scope+")", app.Class(table), typ, owner.ID())...)
		}
		for _, b := range backups {
			if server == nil || b.Int("team_id") != server.Int("team_id") || !app.Functional(s.DB, server) {
				failures = append(failures, errors.New("backup server unavailable"))
				continue
			}
			key := strings.TrimSuffix(b.T.Name, "s")
			for _, x := range s.DB.All(key+"_executions", key+"_id = ?", b.ID()) {
				if err := database.DeleteArchive(ctx, s.App, server, b, x, true); err != nil {
					failures = append(failures, err)
				}
			}
		}
	}
	return errors.Join(failures...)
}

func (s *Server) removePreviewStorage(ctx context.Context, host, r *store.Row, pr int64, volumes, networks bool) error {
	suffix := "-pr-" + strconv.FormatInt(pr, 10)
	stack := r.Str("build_pack") == "dockercompose"
	if volumes {
		names := map[string]bool{}
		var rows []*store.Row
		if stack {
			for _, name := range compose.PreviewVolumes(r, pr) {
				names[name] = true
			}
		}
		for _, v := range s.DB.All(resource.Volumes, resource.Scope, app.Class("applications"), r.ID()) {
			if !v.Blank("host_path") || !v.Null("standalone_sqlite_id") {
				continue
			}
			name := v.Str("name")
			if stack {
				if strings.HasPrefix(name, r.UUID()+"_") && strings.HasSuffix(name, suffix) {
					names[name] = true
					rows = append(rows, v)
				}
			} else if v.Bool("is_preview_suffix_enabled") {
				names[name+suffix] = true
			}
		}
		for _, name := range slices.Sorted(maps.Keys(names)) {
			if !valid.VolumeNamePattern.MatchString(name) || s.DB.Exists(resource.Volumes, "name=? AND NOT (resource_type=? AND resource_id=?)", name, app.Class("applications"), r.ID()) {
				continue
			}
			if _, err := remote.Run(ctx, s.Remote, host, "docker volume rm -f "+remote.Quote(name)); err != nil && !strings.Contains(strings.ToLower(err.Error()), "no such volume") {
				return err
			}
		}
		for _, v := range rows {
			s.DB.Purge(v)
		}
	}
	if !stack || !networks {
		return nil
	}
	network := r.UUID() + "-" + strconv.FormatInt(pr, 10)
	if s.DB.Exists("standalone_dockers", "server_id=? AND network=?", host.ID(), network) || s.DB.Exists("swarm_dockers", "server_id=? AND network=?", host.ID(), network) {
		return nil
	}
	n := remote.Quote(network)
	out := remote.Try(ctx, s.Remote, host, "docker network inspect --format '{{json .Containers}}' "+n)
	var members map[string]struct{ Name string }
	if json.Unmarshal([]byte(out), &members) != nil || members == nil {
		return nil
	}
	for _, c := range members {
		if c.Name != "coolify-proxy" {
			return nil
		}
	}
	if len(members) > 0 {
		if _, err := remote.Run(ctx, s.Remote, host, "docker network disconnect "+n+" coolify-proxy"); err != nil {
			return err
		}
	}
	_, err := remote.Run(ctx, s.Remote, host, "docker network rm "+n)
	return err
}
