package resource

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/deploy"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

func children(d *store.DB, r *store.Row) []*store.Row {
	if r.T.Name != "services" {
		return []*store.Row{r}
	}
	return append(d.All("service_applications", "service_id = ?", r.ID()), d.All("service_databases", "service_id = ?", r.ID())...)
}

func registerTransfers(a *app.App) {
	a.Jobs.Register("host_path_clone", app.Kind{Run: func(j app.Job) error { return cloneHostPath(a, j) }})
	a.Jobs.Register("finalize_resource_migration", app.Kind{Run: func(j app.Job) error {
		return applyDestination(a, j)
	}})
	a.Jobs.Register("clone_volume_data_with_source_stopped", app.Kind{Run: func(j app.Job) (err error) {
		r := a.DB.Find(j.Str("table"), j.Int("id"))
		if r == nil {
			return nil
		}
		migration := j.Str("destination_table") != ""
		if !migration {
			defer func() {
				if err != nil && a.Jobs.Has("notify") {
					if team, ok := a.TeamOf(a.DB, r); ok {
						a.Jobs.Push("notify", map[string]any{"event": "general_notification", "team": team, "table": r.T.Name, "resource_id": r.ID(), "message": "Volume cloning failed for " + r.Str("name") + ". Check the source containers before retrying."})
					}
				}
			}()
		}
		if migration {
			if _, _, err := migrationPair(a, a.DB, j); err != nil {
				return err
			}
			if active, probe := runningContainers(j.Context, a, r); probe != nil || active != "" {
				return errors.Join(probe, errors.New("Cannot copy data while the source may be running."))
			}
		} else if running(a.DB, r) || j.Bool("was_running") {
			var before string
			var failed error
			if r.T.Name == "applications" {
				before, failed = runningContainers(j.Context, a, r)
			}
			err = stopSource(j.Context, a, r)
			active, probe := runningContainers(j.Context, a, r)
			args := map[string]any{"table": r.T.Name, "id": r.ID()}
			restart := active == "" || probe != nil
			if active != "" {
				err = errors.Join(err, fmt.Errorf("These containers still run: %s", active))
				switch r.T.Name {
				case "services":
					args["only_stopped"] = true
					restart = true
				case "applications":
					for _, name := range strings.Fields(before) {
						if !slices.Contains(strings.Fields(active), name) {
							restart = true
						}
					}
					restart = restart || failed != nil
					args["commit"] = a.DB.Value(`SELECT "commit" FROM application_deployment_queues WHERE application_id = ? AND status = 'finished' AND pull_request_id = 0 AND "commit" != 'HEAD' ORDER BY updated_at DESC,id DESC LIMIT 1`, r.ID())
				}
			}
			if restart {
				defer func() {
					err = errors.Join(err, a.Jobs.RunStep(context.WithoutCancel(j.Context), lifecycle(r, true), args))
				}()
			}
			if err != nil || probe != nil {
				return errors.Join(err, probe)
			}
		}
		copies, _ := j.Args["copies"].([]any)
		for _, value := range copies {
			args := value.(map[string]any)
			kind := "volume_clone"
			if store.ToBool(args["host_path"]) {
				kind = "host_path_clone"
			}
			if err = a.Jobs.RunStep(j.Context, kind, args); err != nil {
				return err
			}
		}
		if migration {
			return a.Jobs.RunStep(j.Context, "finalize_resource_migration", j.Args)
		}
		return nil
	}})
}

func running(d *store.DB, r *store.Row) bool {
	for _, child := range children(d, r) {
		if status := child.Str("status"); status != "" && !strings.HasPrefix(status, "exited") {
			return true
		}
	}
	return false
}

func lifecycle(r *store.Row, start bool) string {
	action := "stop"
	if start {
		action = "start"
	}
	switch r.T.Name {
	case "services":
		return action + "_service"
	case "applications":
		return action + "_application"
	default:
		return "database_" + action
	}
}

func runningContainers(ctx context.Context, a *app.App, r *store.Row) (string, error) {
	server := app.ServerOf(a.DB, r)
	if server == nil {
		return "", errors.New("Server not found.")
	}
	if app.SettingsOf(a.DB, server).Bool("is_swarm_manager") {
		return "", nil
	}
	kind, extra := "database", ""
	switch r.T.Name {
	case "applications":
		kind, extra = "application", " --filter 'label=coolify.pullRequestId=0'"
	case "services":
		kind = "service"
	}
	out, err := remote.Run(ctx, a.Remote, server, "docker ps --filter "+remote.Quote("label=coolify."+kind+"Uuid="+r.UUID())+extra+" --format '{{.Names}}'")
	return strings.TrimSpace(out), err
}

func stopSource(ctx context.Context, a *app.App, r *store.Row) error {
	return a.Jobs.RunStep(ctx, lifecycle(r, false), map[string]any{"table": r.T.Name, "id": r.ID(), "docker_cleanup": false})
}

// Migrate validates a development-mode transfer and returns the number of queued copies.
func Migrate(ctx context.Context, a *app.App, r, dest *store.Row, volumes bool) (int, error) {
	old := app.Morph(a.DB, r, "destination")
	if old == nil {
		return 0, errors.New("Resource has no destination to migrate from.")
	}
	if old.ID() == dest.ID() && old.T.Name == dest.T.Name {
		return 0, errors.New("Resource is already on the selected destination.")
	}
	source := app.ServerOf(a.DB, r)
	target := a.DB.Find("servers", dest.Int("server_id"))
	if target == nil {
		return 0, errors.New("Target destination has no server.")
	}
	if !CanHost(a.DB, target) {
		return 0, errors.New("The selected server cannot host resources.")
	}
	if !app.Functional(a.DB, target) {
		return 0, errors.New("Target server is not validated and reachable.")
	}
	if source == nil || source.ID() == target.ID() {
		return 0, errors.New("Migration requires a different server. Choose another server destination.")
	}
	if volumes && !app.Functional(a.DB, source) {
		return 0, errors.New("Source server is not functional. Cannot migrate volume data.")
	}
	if source.Int("team_id") != target.Int("team_id") {
		return 0, errors.New("Destination not found.")
	}
	var copies []map[string]any
	seen := map[string]bool{}
	for _, owner := range children(a.DB, r) {
		if owner.Has("fqdn") && len(app.Domains(owner)) > 0 && target.Map("proxy")["type"] != "NONE" && target.Map("proxy")["status"] != "running" {
			return 0, errors.New("The proxy of the target server is not running. Start it on the server page before you migrate a resource with domains.")
		}
		if !volumes {
			continue
		}
		for _, v := range a.DB.All(Volumes, Scope, app.Class(owner.T.Name), owner.ID()) {
			name, host := v.Str("name"), !v.Blank("host_path")
			if host {
				name = v.Str("host_path")
			}
			if name == "" || seen[name] {
				continue
			}
			seen[name] = true
			copies = append(copies, map[string]any{"host_path": host, "source_volume": name, "target_volume": name, "source_server_id": source.ID(), "target_server_id": target.ID(), "volume_id": v.ID()})
		}
	}
	if err := stopSource(ctx, a, r); err != nil {
		return 0, err
	}
	args := map[string]any{"table": r.T.Name, "id": r.ID(), "source_destination_id": old.ID(), "source_destination_type": app.Class(old.T.Name), "destination_table": dest.T.Name, "destination_id": dest.ID(), "copies": copies,
		"source_server_id": source.ID(), "target_server_id": target.ID(), "team_id": source.Int("team_id")}
	if len(copies) == 0 {
		return 0, applyDestination(a, app.Job{Args: args})
	}
	a.Jobs.Push("clone_volume_data_with_source_stopped", args)
	return len(copies), nil
}

// Check again after a worker restart and inside the transaction that commits the move.
// The destination or its server may have changed hands during a long copy.
func migrationPair(a *app.App, d *store.DB, j app.Job) (*store.Row, *store.Row, error) {
	r := d.Find(j.Str("table"), j.Int("id"))
	dest := d.Find(j.Str("destination_table"), j.Int("destination_id"))
	if r == nil || dest == nil {
		return nil, nil, errors.New("Resource or destination not found.")
	}
	if r.Int("destination_id") != j.Int("source_destination_id") || r.Str("destination_type") != j.Str("source_destination_type") {
		return nil, nil, errors.New("Source destination changed during migration.")
	}
	source, target := app.ServerOf(d, r), d.Find("servers", dest.Int("server_id"))
	team, ok := a.TeamOf(d, r)
	if !ok || source == nil || target == nil || source.ID() == target.ID() || source.Int("team_id") != team || target.Int("team_id") != team ||
		j.Args["team_id"] != nil && (team != j.Int("team_id") || source.ID() != j.Int("source_server_id") || target.ID() != j.Int("target_server_id")) {
		return nil, nil, errors.New("Server or ownership changed during migration.")
	}
	return r, dest, nil
}

func applyDestination(a *app.App, j app.Job) error {
	return a.DB.Tx(func(d *store.DB) error {
		r, dest, err := migrationPair(a, d, j)
		if err != nil {
			return err
		}
		data := map[string]any{"destination_id": dest.ID(), "destination_type": app.Class(dest.T.Name)}
		if r.T.Name == "services" {
			data["server_id"] = dest.Int("server_id")
		} else {
			data["status"] = "exited"
			if r.Has("started_at") {
				data["started_at"] = nil
			}
		}
		d.Update(r, data)
		if r.T.Name == "applications" {
			d.Exec("DELETE FROM additional_destinations WHERE application_id = ?", r.ID())
			if server := d.Find("servers", dest.Int("server_id")); server != nil && server.Map("proxy")["type"] != "NONE" && d.Exists("application_settings", "application_id=? AND is_container_label_readonly_enabled=1", r.ID()) {
				d.Update(r, map[string]any{"custom_labels": deploy.ApplicationLabels(d, r, dest)})
			}
		}
		for _, owner := range children(d, r) {
			if r.T.Name == "services" {
				d.Update(owner, map[string]any{"status": "exited"})
			}
			for _, v := range d.All(Files, Scope, app.Class(owner.T.Name), owner.ID()) {
				d.AfterCommit(func() { a.Jobs.Push("server_storage_save", map[string]any{"id": v.ID()}) })
			}
		}
		return nil
	})
}

var cloneDirectory = regexp.MustCompile(`^/var/tmp/lighter-clone\.[a-zA-Z0-9]{10}$`)

func CloneDirectory(ctx context.Context, a *app.App, s *store.Row) (string, error) {
	var err error
	dir := path.Join(a.BasePath, "clone", store.NewID())
	if user := s.Str("user"); user != "" && user != "root" {
		// Run as the SSH account so it can open the archive over SFTP.
		dir, err = remote.RunRaw(ctx, a.Remote, s, "mktemp -d /var/tmp/lighter-clone.XXXXXXXXXX")
		if err != nil {
			return "", err
		}
		if !cloneDirectory.MatchString(dir) {
			return "", errors.New("Invalid clone staging directory.")
		}
	} else if _, err = remote.Run(ctx, a.Remote, s, "mkdir -p "+remote.Quote(path.Dir(dir)), "mkdir -m 700 "+remote.Quote(dir)); err != nil {
		return "", err
	}
	return dir, nil
}

func cloneHostPath(a *app.App, j app.Job) error {
	source, target := a.DB.Find("servers", j.Int("source_server_id")), a.DB.Find("servers", j.Int("target_server_id"))
	if source == nil || target == nil || source.Int("team_id") != target.Int("team_id") {
		return errors.New("Server not found.")
	}
	src, tgt := j.Str("source_volume"), j.Str("target_volume")
	for _, p := range []string{src, tgt} {
		if !path.IsAbs(p) || path.Clean(p) != p || p == "/" || strings.ContainsAny(p, ":\x00\n") {
			return fmt.Errorf("invalid host path %q", p)
		}
	}
	ctx := j.Context
	q := remote.Quote
	if source.ID() == target.ID() {
		if src == tgt {
			return nil
		}
		_, err := remote.Run(ctx, a.Remote, source, "mkdir -p "+q(path.Dir(tgt)), "mkdir -p "+q(tgt), "docker run --rm -v "+q(src)+":/source:ro -v "+q(tgt)+":/target alpine sh -c 'cp -a /source/. /target/'")
		return err
	}
	tmp, err := os.MkdirTemp("", "hostpath-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	var dirs []string
	for _, s := range []*store.Row{source, target} {
		dir, err := CloneDirectory(ctx, a, s)
		if err != nil {
			return err
		}
		defer remote.Try(context.WithoutCancel(ctx), a.Remote, s, "rm -rf -- "+q(dir))
		dirs = append(dirs, dir)
	}
	const archive = "/hostpath-data.tar.gz"
	if _, err = remote.Run(ctx, a.Remote, source, "test -e "+q(src), "docker run --rm -v "+q(src)+":/source:ro -v "+q(dirs[0])+":/clone alpine sh -c 'cd /source && tar czf /clone/hostpath-data.tar.gz .'"); err != nil {
		return err
	}
	local := tmp + "/archive"
	if err = a.Remote.Download(ctx, source, dirs[0]+archive, local); err != nil {
		return err
	}
	if err = a.Remote.Upload(ctx, target, local, dirs[1]+archive); err != nil {
		return err
	}
	_, err = remote.Run(ctx, a.Remote, target, "mkdir -p "+q(tgt), "docker run --rm -v "+q(tgt)+":/target -v "+q(dirs[1])+":/clone:ro alpine sh -c 'cd /target && tar xzf /clone/hostpath-data.tar.gz'")
	return err
}
