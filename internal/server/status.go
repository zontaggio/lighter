package server

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

func Register(a *app.App) {
	a.Jobs.Register("notify_resource_stopped", app.Kind{Run: func(j app.Job) error {
		r := a.DB.Find(j.Str("table"), j.Int("id"))
		if r == nil || !strings.HasPrefix(r.Str("status"), "exited") || r.Has("restart_limit_reached") && r.Bool("restart_limit_reached") || a.Limits.Left("expected-stop:"+r.UUID()) > 0 {
			return nil
		}
		if r.T.Name == "applications" && a.DB.Exists("application_deployment_queues", "application_id=? AND pull_request_id=0 AND status='in_progress'", r.ID()) {
			return nil
		}
		if team, ok := a.TeamOf(a.DB, r); ok {
			args := payload{"event": "status_changed", "team": team}
			if r.T.Name == "applications" {
				args["application"] = r.ID()
			} else {
				args["database_table"] = r.T.Name
				args["database_id"] = r.ID()
			}
			a.Jobs.Push("notify", args)
		}
		return nil
	}})
	a.DB.On("instance_settings", func(db *store.DB, event store.Event, r *store.Row) {
		if event != store.Updated || !r.Dirty("fqdn", "public_ipv4", "public_ipv6") {
			return
		}
		old := db.New("instance_settings", payload{"fqdn": r.Original("fqdn"), "public_ipv4": r.Original("public_ipv4"), "public_ipv6": r.Original("public_ipv6")})
		from, to := app.SentinelURL(old), app.SentinelURL(r)
		if from == nil || to == nil || from == to {
			return
		}
		for _, st := range db.All("server_settings", "server_id<>0 AND sentinel_custom_url=?", from) {
			db.Update(st, payload{"sentinel_custom_url": to})
			db.AfterCommit(func() { a.Jobs.Push("start_sentinel", payload{"server": st.Int("server_id")}) })
		}
	})
	a.DB.On("servers", func(db *store.DB, event store.Event, h *store.Row) {
		if event == store.Purging || event == store.Deleting {
			db.Exec("DELETE FROM key_rotations WHERE server_id=?", h.ID())
		}
		if event == store.Purging {
			db.Exec("DELETE FROM additional_destinations WHERE server_id=?", h.ID())
		}
		if event == store.Deleting || event == store.Updated && h.Dirty("ip", "private_key_id", "port", "user") {
			id := h.UUID()
			db.AfterCommit(func() {
				a.SentinelCache.Delete(id)
				if event == store.Deleting {

					a.ServerProgress.Delete("sentinel-lock:" + id)
					a.ServerProgress.Delete("sentinel-problem:" + id)
					a.ServerProgress.Delete("tunnel-conflict:" + id)
					for _, kind := range []string{"storage", "scan", "sentinel", "patch"} {
						a.ServerProgress.Delete("schedule:" + kind + ":" + id)
					}
					a.ServerProgress.Delete("validation:" + id)
				}
			})
		}
	})
	registerChecks(a)
	registerRotation(a)
	registerMaintenance(a)
	a.Jobs.Register("delete_server", app.Kind{Run: func(j app.Job) error { return deleteHost(a, j) }})
	for name, run := range map[string]func(app.Job, *store.Row) error{
		"server_cloud_provider_status_check": func(j app.Job, s *store.Row) error { return cloudStatus(j.Context, a, s) },
		"validate_new_cloud_server": func(j app.Job, s *store.Row) error {
			if s.Bool("is_validating") || app.Functional(a.DB, s) || Transferred(s) || app.SettingsOf(a.DB, s).Bool("force_disabled") {
				return nil
			}
			if err := cloudStatus(j.Context, a, s); err == nil && !pendingAddress(s.Str("ip")) {
				if provider, ok := providers[CloudProvider(s)]; ok {
					state := s.Str(provider.field + "_status")
					if (state == "running" || state == "active") && checkConnection(j.Context, a, s) == nil {
						a.Jobs.Push("validate_and_install_server", payload{"server": s.ID()})
						return nil
					}
				}
			}
			attempt := max(int64(1), j.Int("tries"))
			if attempt >= 40 {
				a.DB.Update(s, payload{"validation_logs": "The server did not start or accept SSH connections within 20 minutes after it was created. Validate it manually."})
				return nil
			}
			a.Jobs.PushAt(store.Now().Add(30*time.Second), "", "validate_new_cloud_server", payload{"server": s.ID(), "tries": attempt + 1})
			return nil
		},
		"check_transfer_finish_steps": func(j app.Job, s *store.Row) error {
			for _, raw := range list(FinishState(s)["items"]) {
				item := object(raw)
				if item["status"] == "done" || item["type"] == "previous_ssh_key" || item["type"] == "github_app_urls" {
					continue
				}
				if err := FinishStep(j.Context, a, s, store.String(item["key"]), "check", 0); err != nil {
					return err
				}
			}
			return nil
		},
		"start_log_drain":            func(j app.Job, s *store.Row) error { return syncDrain(j.Context, a, s) },
		"stop_log_drain":             func(j app.Job, s *store.Row) error { return syncDrain(j.Context, a, s) },
		"migrate_server_to_instance": func(j app.Job, h *store.Row) error { return migrateHost(a, j, h) },
		"install_sysbox":             func(j app.Job, s *store.Row) error { return InstallSysbox(j.Context, a, s) },
		"push_server_update":         func(j app.Job, s *store.Row) error { return pushServerUpdate(a, j, s) },
		"start_sentinel":             func(j app.Job, s *store.Row) error { return StartSentinel(j.Context, a, s, j.Str("version")) },
		"stop_sentinel":              func(j app.Job, s *store.Row) error { StopSentinel(j.Context, a, s); return nil },
		"server_connection_check": func(j app.Job, s *store.Row) error {
			err := probe(j.Context, a, s)
			if st := app.SettingsOf(a.DB, s); err == nil && j.Bool("manual") && s.ID() != 0 && st.Bool("is_usable") {
				gatherMetadata(j.Context, a, s, st.Str("docker_version"))
			}
			return err
		},
		"validate_server":             func(j app.Job, s *store.Row) error { return Validate(j.Context, a, s, false, 0) },
		"validate_and_install_server": func(j app.Job, s *store.Row) error { return Validate(j.Context, a, s, true, int(j.Int("tries"))) },
		"get_containers_status":       func(j app.Job, s *store.Row) error { return GetContainersStatus(j.Context, a, s) },
		"docker_cleanup":              func(j app.Job, s *store.Row) error { return cleanup(a, j, s) },
		"docker_cleanup_after_stop":   func(j app.Job, s *store.Row) error { return cleanupAfterStop(a, j, s) },
		"restart_proxy": func(j app.Job, s *store.Row) error {
			key := "restart-proxy:" + s.UUID()
			if _, busy := a.ServerProgress.LoadOrStore(key, true); busy {
				return nil
			}
			defer a.ServerProgress.Delete(key)
			return restartProxy(j.Context, a, s)
		},
		"start_missing_proxy": func(j app.Job, s *store.Row) error { return startMissingProxy(j.Context, a, s) },
		"start_proxy":         func(j app.Job, s *store.Row) error { return StartProxy(j.Context, a, s, j.Bool("force")) },
		"stop_proxy": func(j app.Job, s *store.Row) error {
			if j.Str("team") != s.Str("team_id") || j.Str("server") != s.Str("id") {
				return nil
			}
			return StopProxy(j.Context, a, s, true, 30)
		},
	} {
		kind := app.Kind{Run: func(j app.Job) error {
			if s := a.DB.Find("servers", j.Int("server")); s != nil && !Transferred(s) {
				return run(j, s)
			}
			return nil
		}}
		if name == "restart_proxy" {
			kind.Timeout = 2 * time.Minute
		}
		if name == "migrate_server_to_instance" {
			kind.Timeout = migrationTimeout
		}
		switch name {
		case "docker_cleanup":
			kind.Timeout = cleanupTimeout
		case "docker_cleanup_after_stop":
			kind.PendingBy, kind.Timeout = "server", cleanupTimeout
		}
		if name == "get_containers_status" {
			kind.PendingBy = "server"
			kind.Timeout = 2 * time.Minute
		}
		a.Jobs.Register(name, kind)
	}
}
func Resources(db *store.DB, s *store.Row, table string) []*store.Row {
	return serverResources(db, s, table, false)
}
func serverResources(db *store.DB, s *store.Row, table string, withDeleted bool) []*store.Row {
	scope := ""
	if withDeleted {
		scope = "(deleted_at IS NULL OR deleted_at IS NOT NULL) AND "
	}
	if table == "services" {
		return db.All(table, scope+"server_id=?", s.ID())
	}
	return db.All(table, scope+"((destination_type=? AND destination_id IN (SELECT id FROM standalone_dockers WHERE server_id=?)) OR (destination_type=? AND destination_id IN (SELECT id FROM swarm_dockers WHERE server_id=?)))", app.Class("standalone_dockers"), s.ID(), app.Class("swarm_dockers"), s.ID())
}

// additionalApplications returns the applications that run here too, besides their main server.
func additionalApplications(db *store.DB, s *store.Row) []*store.Row {
	return db.All("applications", "id IN (SELECT application_id FROM additional_destinations WHERE server_id=?)", s.ID())
}

type Container struct {
	Name         string
	RestartCount int64
	State        struct {
		Status string
		Health struct{ Status string }
	}
	Config struct{ Labels map[string]string }
	Spec   struct {
		Name   string
		Labels map[string]string
	}
}

func (c Container) status() string {
	if c.State.Status == "exited" {
		return "exited"
	}
	h := c.State.Health.Status
	if h == "" {
		h = "unknown"
	}
	return c.State.Status + ":" + h
}
func aggregate(statuses []string, preserve bool) string {
	states := map[string]bool{}
	for _, v := range statuses {
		k, h, ok := strings.Cut(v, ":")
		if !ok {
			k, h, _ = strings.Cut(v, " (")
			h = strings.TrimSuffix(h, ")")
		}
		states[k] = true
		if k == "running" {
			states["health:"+h] = true
		}
	}
	switch {
	case states["degraded"]:
		return "degraded:unhealthy"
	case states["restarting"]:
		if preserve {
			return "restarting:unknown"
		}
		return "degraded:unhealthy"
	case states["running"] && states["exited"]:
		return "degraded:unhealthy"
	case states["running"]:
		if states["created"] || states["starting"] {
			return "starting:unknown"
		}
		for _, h := range []string{"unhealthy", "starting", "unknown"} {
			if states["health:"+h] {
				return "running:" + h
			}
		}
		return "running:healthy"
	case states["dead"] || states["removing"]:
		return "degraded:unhealthy"
	case states["paused"]:
		return "paused:unknown"
	case states["created"] || states["starting"]:
		return "starting:unknown"
	}
	return "exited"
}

func composeStatus(cs []Container, raw string, complex bool) string {
	m, _ := doc.ParseMap(raw)
	var all, relevant []string
	for _, c := range cs {
		name := c.Config.Labels["com.docker.compose.service"]
		svc := m.Map("services").Map(name)
		all = append(all, c.status())
		if !store.ToBool(svc.Get("exclude_from_hc")) && svc.Str("restart") != "no" {
			relevant = append(relevant, c.status())
		}
	}
	if len(relevant) > 0 {
		return aggregate(relevant, !complex)
	}
	result := aggregate(all, false)
	if result == "exited" {
		return result
	}
	if !strings.HasPrefix(result, "running:") {
		result, _, _ = strings.Cut(result, ":")
	}
	return result + ":excluded"
}
func RestartCount(previous, observed, limit int64, generation bool) (count int64, reached bool) {
	count = previous
	if generation || observed > previous {
		count = observed
	}
	return count, limit > 0 && observed >= limit
}
func inspect(ctx context.Context, a *app.App, s *store.Row) ([]Container, error) {
	kind, arg := "container", "-aq"
	if swarm(app.SettingsOf(a.DB, s)) {
		kind, arg = "service", "-q"
	}
	prefix := ""
	if s.Str("user") != "" && s.Str("user") != "root" {
		prefix = "sudo "
	}
	command := "ids=$(" + prefix + "timeout -k 5s 10s docker " + kind + " ls " + arg + ") || exit $?; [ -z \"$ids\" ] || " + prefix + "timeout -k 5s 15s docker " + kind + " inspect $ids --format '{{json .}}'"
	out, e := remote.RunRaw(ctx, a.Remote, s, command)
	for range 3 { // a container can go away between the two commands
		if e == nil || !strings.Contains(e.Error(), "No such container") {
			break
		}
		out, e = remote.RunRaw(ctx, a.Remote, s, command)
	}
	if e != nil || out == "" {
		return nil, e
	}
	var cs []Container
	dec := json.NewDecoder(strings.NewReader(out))
	for dec.More() {
		var c Container
		if err := dec.Decode(&c); err != nil {
			return nil, err
		}
		cs = append(cs, c)
	}
	if kind == "service" {
		out, e = remote.RunRaw(ctx, a.Remote, s, prefix+"timeout -k 5s 10s docker service ls --format '{{json .}}'")
		if e != nil {
			return nil, e
		}
		dec = json.NewDecoder(strings.NewReader(out))
		for dec.More() {
			var r struct{ Name, Replicas string }
			if e = dec.Decode(&r); e != nil {
				return nil, e
			}
			n, total, _ := strings.Cut(r.Replicas, "/")
			for i := range cs {
				c := &cs[i]
				if c.Spec.Name == r.Name {
					c.Config.Labels = c.Spec.Labels
					c.State.Status, c.State.Health.Status = "starting", "unhealthy"
					if n == total {
						c.State.Status, c.State.Health.Status = "running", "healthy"
					}
				}
			}
		}
	}
	return cs, nil
}

// Owner finds the resource of a container. The numeric labels of old containers are not enough: another instance
// that manages the same server can have a resource with the same number.
func Owner(labels map[string]string, kind string, rows []*store.Row) *store.Row {
	uuid := labels["coolify."+kind+"Uuid"]
	legacy := uuid == "" && labels["coolify."+kind+"Id"] != ""
	if legacy {
		uuid = labels["com.docker.compose.project"]
		if uuid == "" {
			uuid = labels["com.docker.stack.namespace"]
		}
	}
	for _, r := range rows {
		if r.UUID() == uuid {
			return r
		}
	}
	if legacy && kind == "application" {
		for _, key := range []string{"com.docker.compose.service", "coolify.name"} {
			for _, r := range rows {
				if strings.Contains("-"+labels[key]+"-", "-"+r.UUID()+"-") {
					return r
				}
			}
		}
	}
	return nil
}

// ServicePart returns the application or database of a service that a container runs.
func ServicePart(parts []*store.Row, l map[string]string) *store.Row {
	table := "service_applications"
	if l["coolify.service.subType"] == "database" {
		table = "service_databases"
	}
	uuid := l["coolify.service.subUuid"]
	for _, r := range parts {
		if r.T.Name == table && r.UUID() == uuid {
			return r
		}
	}
	for _, r := range parts {
		if r.Str("name") == l["com.docker.compose.service"] {
			return r
		}
	}
	for _, r := range parts {
		if uuid == "" && r.T.Name == table && r.Str("id") == l["coolify.service.subId"] {
			return r
		}
	}
	return nil
}
func GetContainersStatus(ctx context.Context, a *app.App, s *store.Row) error {
	if !app.Functional(a.DB, s) {
		return nil
	}
	cs, err := inspect(ctx, a, s)
	if err != nil {
		return err
	}
	return applyContainers(ctx, a, s, cs, len(cs) > 0)
}
func applyContainers(ctx context.Context, a *app.App, s *store.Row, cs []Container, complete bool) error {
	db := a.DB
	apps, services := Resources(db, s, "applications"), Resources(db, s, "services")
	parts := map[int64][]*store.Row{}
	previews := map[int64]map[int64]*store.Row{}
	databases := map[string]*store.Row{}
	groups := map[*store.Row][]Container{}
	raw := map[*store.Row]string{}
	for _, r := range apps {
		groups[r] = nil
		raw[r] = r.Str("docker_compose_raw")
		previews[r.ID()] = map[int64]*store.Row{}
		for _, p := range db.All("application_previews", "application_id=?", r.ID()) {
			previews[r.ID()][p.Int("pull_request_id")] = p
			groups[p] = nil
		}
	}
	for _, r := range services {
		for _, t := range []string{"service_applications", "service_databases"} {
			for _, p := range db.All(t, "service_id=?", r.ID()) {
				parts[r.ID()] = append(parts[r.ID()], p)
				groups[p] = nil
				raw[p] = r.Str("docker_compose_raw")
			}
		}
	}
	for _, t := range access.DatabaseTables {
		for _, r := range Resources(db, s, t) {
			databases[r.UUID()] = r
			groups[r] = nil
		}
	}
	proxies := map[string]string{}
	for _, c := range cs {
		l := c.Config.Labels
		if id, ok := strings.CutSuffix(strings.TrimPrefix(c.Name, "/"), "-proxy"); ok && c.State.Status == "running" {
			proxies[id] = l["coolify.databaseProxyConfigVersion"]
			continue
		}
		if strings.TrimPrefix(c.Name, "/") == "coolify-log-drain" && c.State.Status == "running" && l["coolify.logDrainConfigVersion"] != drainVersion {
			if drain := DrainType(app.SettingsOf(db, s)); drain != "" && drain != "cloudwatch" && a.Limits.Once("refresh-log-drain:"+s.UUID(), 10*time.Minute) {
				queueCheck(a, s, "start_log_drain")
			}
		}
		if store.ToBool(l["com.docker.compose.oneoff"]) {
			continue
		}
		var row *store.Row
		if r := Owner(l, "application", apps); r != nil {
			row = r
			if pr := store.ToInt(l["coolify.pullRequestId"]); pr != 0 {
				row = previews[r.ID()][pr]
			}
		} else if service := Owner(l, "service", services); service != nil {
			row = ServicePart(parts[service.ID()], l)
		} else if id := l["coolify.databaseUuid"]; id != "" {
			row = databases[id]
		} else {
			row = databases[l["com.docker.compose.service"]]
		}
		if row != nil {
			groups[row] = append(groups[row], c)
		}
	}
	for r, group := range groups {
		if !complete && len(group) == 0 {
			continue
		}
		if r.T.Name == "applications" && db.Exists("additional_destinations", "application_id=?", r.ID()) {
			for _, id := range db.Ints("SELECT server_id FROM additional_destinations WHERE application_id=?", r.ID()) {
				other := db.Find("servers", id)
				status := "exited"
				if other != nil && app.Functional(db, other) {
					list, e := inspect(ctx, a, other)
					if e != nil {
						return e
					}
					var found []Container
					for _, c := range list {
						l := c.Config.Labels
						if Owner(l, "application", apps) == r && store.ToInt(l["coolify.pullRequestId"]) == 0 && !store.ToBool(l["com.docker.compose.oneoff"]) {
							found = append(found, c)
						}
					}
					status = composeStatus(found, raw[r], true)
				}
				db.Exec("UPDATE additional_destinations SET status=? WHERE application_id=? AND server_id=?", status, r.ID(), id)
			}
			if len(group) == 0 {
				before := r.Str("status")
				missing(db, r)
				stopped(a, r, before, r.Str("status"))
			} else {
				updateStatus(a, s, r, group, composeStatus(group, raw[r], true))
			}
			continue
		}
		if len(group) == 0 {
			if complete {
				before := r.Str("status")
				missing(db, r)
				stopped(a, r, before, r.Str("status"))
			}
			continue
		}
		status := group[len(group)-1].status()
		if r.T.Name == "applications" || strings.HasPrefix(r.T.Name, "service_") {
			status = composeStatus(group, raw[r], false)
		}
		if complete && strings.HasPrefix(status, "running") && r.Has("is_public") && (databases[r.UUID()] == r || r.T.Name == "service_databases") {
			version, found := proxies[r.UUID()]
			kind := ""
			if r.Bool("is_public") {
				if !found || version != app.DatabaseProxyVersion && a.Limits.Once("database-proxy-refresh:"+r.UUID(), 10*time.Minute) {
					kind = "start_database_proxy"
				}
			} else if found {
				kind = "stop_database_proxy"
			}
			if kind != "" && a.Jobs.Has(kind) {
				a.Jobs.PushOnce(kind+":"+r.UUID(), kind, payload{"id": r.ID(), "table": r.T.Name, "reconcile": true})
				if !found && a.Jobs.Has("notify") {
					a.Jobs.PushOnce("proxy-notice:"+r.UUID(), "notify", payload{"event": "container_restarted", "team": s.Int("team_id"), "server_id": s.ID(), "database_id": r.ID(), "message": "TCP Proxy for " + r.Str("name")})
				}
			}
		}
		updateStatus(a, s, r, group, status)
	}
	return nil
}
func stopped(a *app.App, r *store.Row, before, after string) {
	if !strings.HasPrefix(after, "exited") || before == "" || strings.HasPrefix(before, "exited") || (r.T.Name != "applications" && !strings.HasPrefix(r.T.Name, "standalone_")) {
		return
	}
	if a.Jobs.Has("notify_resource_stopped") && a.Jobs.Has("notify") && a.Limits.Left("expected-stop:"+r.UUID()) == 0 {
		a.Jobs.PushAt(store.Now().Add(2*time.Minute), "stopped:"+r.UUID(), "notify_resource_stopped", payload{"table": r.T.Name, "id": r.ID()})
	}
}

func missing(db *store.DB, r *store.Row) {
	values := map[string]any{"status": "exited"}
	if r.T.Name == "applications" {
		values["container_present"] = false
		if r.Bool("restart_limit_reached") && strings.HasPrefix(r.Str("status"), "exited") {
			db.Update(r, values)
			return
		}
		if r.Int("restart_count") > 0 && r.Time("last_restart_at").After(store.Now().Add(-30*time.Second)) && !strings.HasPrefix(r.Str("status"), "exited") {
			db.Update(r, map[string]any{"status": "degraded:unhealthy"})
			return
		}
	} else if strings.HasPrefix(r.Str("status"), "exited") || r.Has("restart_limit_reached") && r.Bool("restart_limit_reached") {
		return
	}
	if r.Has("restart_count") && r.T.Name != "application_previews" {
		values["restart_count"] = 0
		values["last_restart_at"] = nil
		values["last_restart_type"] = nil
	}
	if r.Has("restart_limit_reached") && r.T.Name != "application_previews" {
		values["restart_limit_reached"] = false
	}
	db.Update(r, values)
}
func updateStatus(a *app.App, s, r *store.Row, group []Container, status string) {
	if strings.HasPrefix(r.T.Name, "standalone_") && r.Str("status") == status {
		return
	}
	values := map[string]any{"status": status, "last_online_at": store.Now()}
	if r.Has("container_present") {
		values["container_present"] = true
	}
	var observed, limit int64
	running := false
	for _, c := range group {
		observed = max(observed, c.RestartCount)
		running = running || c.State.Status != "exited"
	}
	if r.Has("max_restart_count") {
		limit = r.Int("max_restart_count")
	}
	var claimed, reached bool
	var before string
	a.DB.Tx(func(db *store.DB) error {
		current := db.Find(r.T.Name, r.ID())
		if current == nil {
			return nil
		}
		if r.Has("restart_count") {
			prev := current.Int("restart_count")
			count, hit := RestartCount(prev, observed, limit, false)
			if count != prev {
				values["restart_count"] = count
				values["last_restart_at"] = store.Now()
				values["last_restart_type"] = "crash"
			}
			reached = hit
			if hit && !current.Bool("restart_limit_reached") {
				claimed = true
				values["restart_limit_reached"] = true
			}
		}
		before = current.Str("status")
		db.Update(current, values)
		return nil
	})
	stopped(a, r, before, status)
	if !reached {
		return
	}
	kind, key := "stop_application", "application"
	switch r.T.Name {
	case "application_previews":
		kind, key = "stop_application_preview", "preview"
	case "service_applications":
		kind, key = "stop_service_application", "service_application"
	}
	if claimed || running && key == "application" {
		a.Jobs.Push(kind, map[string]any{"id": r.ID(), "table": r.T.Name, "remove_container": false, key: r.ID(), "preview_deployments": false, "docker_cleanup": false, "reset_restart_count": false, "remove_containers": false})
	}
	if claimed {
		a.Jobs.Push("notify", map[string]any{"team": s.Int("team_id"), "event": "application_restart_limit_reached", key: r.ID()})
	}
}

// ResourceCounts includes additional placements, which are detached when a host is deleted.
func ResourceCounts(db *store.DB, team int64) map[int64]int64 {
	var resources []string
	for _, table := range access.ResourceTables {
		if table == "services" {
			continue
		}
		q := "SELECT destination_type,destination_id FROM " + table + " WHERE deleted_at IS NULL"
		if table == "standalone_postgresqls" {
			q += " AND id<>0"
		}
		resources = append(resources, q)
	}
	rows := db.Rows(`WITH destinations AS (
 SELECT server_id, ? AS kind, id FROM standalone_dockers
 UNION ALL SELECT server_id, ?, id FROM swarm_dockers
 ), placements AS (
 SELECT d.server_id FROM destinations d JOIN (`+strings.Join(resources, " UNION ALL ")+`) r ON r.destination_type=d.kind AND r.destination_id=d.id
 UNION ALL SELECT server_id FROM services WHERE deleted_at IS NULL
 UNION ALL SELECT d.server_id FROM additional_destinations d JOIN applications a ON a.id=d.application_id WHERE a.deleted_at IS NULL
 )
 SELECT s.id,count(p.server_id) FROM servers s LEFT JOIN placements p ON p.server_id=s.id
 WHERE s.team_id=? AND s.deleted_at IS NULL GROUP BY s.id`, app.Class("standalone_dockers"), app.Class("swarm_dockers"), team)
	counts := map[int64]int64{}
	for _, row := range rows {
		counts[store.ToInt(row[0])] = store.ToInt(row[1])
	}
	return counts
}

// RefreshStarted updates just the containers of a start before its completion
// event. Missing containers may still be starting, so retain their last status.
func RefreshStarted(ctx context.Context, a *app.App, h, r *store.Row, parts []*store.Row) {
	if h == nil || Transferred(h) {
		return
	}
	team, ok := a.TeamOf(a.DB, r)
	if !ok || team != h.Int("team_id") {
		return
	}
	service := r.T.Name == "services"
	cmd := "docker container inspect " + remote.Quote(r.UUID()) + " --format '{{json .}}'"
	if service {
		cmd = "sh -c " + remote.Quote("ids=$(docker ps -aq --filter "+remote.Quote("label=coolify.serviceUuid="+r.UUID())+"); [ -z \"$ids\" ] || docker container inspect $ids --format '{{json .}}'")
	}
	for attempt := 1; attempt <= 8 && ctx.Err() == nil; attempt++ {
		output := remote.Try(ctx, a.Remote, h, cmd)
		if output == "" {
			return
		}
		grouped := map[*store.Row][]string{}
		waiting := false
		for line := range strings.SplitSeq(output, "\n") {
			var c Container
			if json.Unmarshal([]byte(line), &c) != nil || c.State.Status == "" {
				continue
			}
			item := r
			if service {
				labels := c.Config.Labels
				if labels["coolify.serviceUuid"] != r.UUID() || labels["com.docker.compose.service"] == "" || store.ToBool(labels["com.docker.compose.oneoff"]) {
					continue
				}
				item = ServicePart(parts, labels)
				if item == nil || item.Int("service_id") != r.ID() {
					continue
				}
			} else if c.Name != "/"+r.UUID() {
				continue
			}
			grouped[item] = append(grouped[item], c.status())
			waiting = waiting || c.State.Health.Status == "starting"
		}
		for item, statuses := range grouped {
			values := map[string]any{"status": statuses[0]}
			if service {
				if len(statuses) > 1 {
					values["status"] = aggregate(statuses, true)
				}
			} else if attempt == 1 {
				values["started_at"] = store.Now()
			}
			a.DB.Update(item, values)
		}
		if !waiting || attempt == 8 {
			return
		}
		a.Remote.Sleep(2 * time.Second)
	}
}
