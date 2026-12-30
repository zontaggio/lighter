package imagescan

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/doc"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/server"
	"github.com/zontaggio/jangada/internal/store"
)

const (
	attempts  = 10 // of a job that finds another scan running
	keepScans = 5  // per resource, besides the images that run and those for a rollback
)

func registerJobs(a *app.App) {
	for kind, run := range map[string]func(*app.App) func(app.Job) error{
		"prepare_image_scanner": prepareJob, "scan_resource_images": resourceJob, "image_rescan": rescanJob, "scan_host_packages": hostJob, "refresh_candidates": candidatesJob,
	} {
		a.Jobs.Register(kind, app.Kind{Run: run(a), Timeout: 12 * time.Hour})
	}
	a.DB.On("server_settings", func(d *store.DB, e store.Event, r *store.Row) {
		if e != store.Updated || !r.Dirty("is_image_scan_enabled") {
			return
		}
		s, on := d.Find("servers", r.Get("server_id")), r.Bool("is_image_scan_enabled")
		d.AfterCommit(func() {
			if !on {
				a.ImageScans.Delete(key("scanner", s))
			} else if app.Functional(a.DB, s) { // a new server gets the scanner with its first scan
				Prepare(a, s)
			}
		})
	})
}

// busy puts a job off while another scan runs, so that no worker waits for it.
func busy(j app.Job, args Fields) app.Later {
	return app.Later{After: []time.Duration{time.Minute, 2 * time.Minute, 5 * time.Minute}[min(j.Attempt, 3)-1], Args: args}
}

func isBusy(err error) bool {
	var f *Failure
	return errors.As(err, &f) && f.Code == "lock_busy"
}

func canScan(a *app.App, s *store.Row) bool {
	return s != nil && !server.Transferred(s) && app.Functional(a.DB, s) && app.SettingsOf(a.DB, s).Bool("is_image_scan_enabled")
}

// Scanner is what the scanner on a server is doing: pulling, updating_database, ready, or failed with the step.
type Scanner struct {
	State, Failed string
	Built         time.Time
	Disk          any // bytes
}

// ScannerOf returns the zero value while nothing is known. After a restart a finished scan shows that it works.
func ScannerOf(a *app.App, s *store.Row) Scanner {
	if v, ok := a.ImageScans.Load(key("scanner", s)); ok {
		return *v.(*Scanner)
	}
	if on := app.SettingsOf(a.DB, s); on == nil || !on.Bool("is_image_scan_enabled") {
		return Scanner{}
	}
	built := store.ParseTime(store.String(a.DB.Value("SELECT max(grype_db_built_at) FROM (SELECT grype_db_built_at FROM image_scans WHERE server_id = ?1 AND status = 'completed' UNION ALL SELECT grype_db_built_at FROM server_host_scans WHERE server_id = ?1)", s.ID())))
	if built.IsZero() {
		return Scanner{}
	}
	return Scanner{State: "ready", Built: built}
}

func setScanner(a *app.App, s *store.Row, state Scanner) {
	a.ImageScans.Store(key("scanner", s), &state)
	a.Events.Send(app.Message{Team: s.Int("team_id"), Type: "image_scanner_updated", UUID: s.UUID()})
}

// Prepare gets the scanner for a server. This happens by itself when scanning is turned on.
func Prepare(a *app.App, s *store.Row) {
	setScanner(a, s, Scanner{State: "pulling"})
	a.Jobs.PushOnce("prepare_image_scanner:"+s.UUID(), "prepare_image_scanner", Fields{"server": s.ID()})
}

// DeleteData removes everything that the scanner stored on a server, and turns scanning off. It fails while a scan runs.
func DeleteData(ctx context.Context, a *app.App, s *store.Row) error {
	release, ok := acquire(ctx, a, s, 0)
	if !ok {
		return errors.New("A scan or a scanner update is running on this server. Try again when it is complete.")
	}
	defer release()
	r := newScanner(ctx, a, s)
	if _, err := remote.Run(ctx, a.Remote, s, r.deleteData()...); err != nil {
		return err
	}
	a.DB.Tx(func(d *store.DB) error {
		d.Update(app.SettingsOf(d, s), Fields{"is_image_scan_enabled": false})
		d.Exec("UPDATE image_scans SET image_sbom_id = NULL WHERE image_sbom_id IN (SELECT id FROM image_sboms WHERE server_id = ?)", s.ID())
		d.Exec("DELETE FROM image_sboms WHERE server_id = ?", s.ID())
		d.Exec("DELETE FROM server_host_scans WHERE server_id = ?", s.ID())
		return nil
	})
	return nil
}

func prepareJob(a *app.App) func(app.Job) error {
	return func(j app.Job) error {
		on := func() *store.Row {
			s := a.DB.Find("servers", j.Int("server"))
			if s == nil || server.Transferred(s) {
				return nil
			}
			if !app.SettingsOf(a.DB, s).Bool("is_image_scan_enabled") {
				a.ImageScans.Delete(key("scanner", s))
				return nil
			}
			return s
		}
		s := on()
		if s == nil {
			return nil
		}
		release, ok := acquire(j.Context, a, s, 0)
		if !ok {
			if j.Attempt < attempts {
				return busy(j, j.Args)
			}
			setScanner(a, s, Scanner{State: "failed", Failed: "busy"})
			return nil
		}
		defer release()
		if on() == nil {
			return nil
		}
		r := newScanner(j.Context, a, s)
		setScanner(a, s, Scanner{State: "pulling"})
		o := r.try(1900, r.prepare())
		failed := ""
		if len(o.codes) == 0 {
			failed = "connection"
		} else if o.check("db-volume") != nil {
			failed = "setup"
		}
		for _, name := range []string{"pull-syft", "pull-grype", "pull-regctl", "pull-init"} {
			if len(o.codes) > 0 && o.check(name) != nil {
				failed = "pulling"
			}
		}
		if failed != "" {
			setScanner(a, s, Scanner{State: "failed", Failed: failed})
			return nil
		}
		if on() == nil {
			return nil
		}
		setScanner(a, s, Scanner{State: "updating_database"})
		if r.try(960, r.updateDatabase()).check("db-update") != nil {
			setScanner(a, s, Scanner{State: "failed", Failed: "updating_database"})
			return nil
		}
		if on() != nil {
			r.ready(true)
		}
		return nil
	}
}

// ready reads what the page of the server shows. A valid database and all images prove that the scanner works.
func (s *scanner) ready(prepared bool) {
	state := ScannerOf(s.a, s.server)
	built, err := s.built()
	state.Built, state.Disk = built, nil
	if prepared {
		state.State, state.Failed = "ready", ""
	}
	if err == nil && !built.IsZero() && state.State != "pulling" && state.State != "updating_database" && s.try(120, s.scannerImages()).check("scanner-images") == nil {
		state.State, state.Failed = "ready", ""
	}
	if usage := s.try(120, s.diskUsage()).sizes; len(usage) > 0 {
		state.Disk = usage["disk-db"] + usage["disk-sboms"]
	}
	setScanner(s.a, s.server, state)
}

// ScanNow queues a scan of the images that a resource runs.
func ScanNow(a *app.App, r *store.Row) error {
	on := app.ServerOf(a.DB, r)
	running, _ := ProgressOf(a, r)
	hits := func() int {
		n, _ := a.Limits.Hit(key("scan-now", r), time.Minute)
		return n
	}
	switch {
	case running != nil:
		return refuse("A scan is already running.")
	case on != nil && server.Transferred(on):
		return refuse("Another Jangada instance manages this server now.")
	case !Enabled(a.DB, r, on):
		return refuse("Image scanning is off for this resource.")
	case r.T.Name == "applications" && latestDeployment(a.DB, r) == 0 && len(Current(a.DB, r)) == 0:
		return refuse("Deploy the app first.")
	case hits() > 1:
		return refuse("A scan started less than a minute ago. Try again later.")
	}
	for _, owner := range Owners(a.DB, r) {
		forget(a.DB, key("error", owner))
	}
	a.Jobs.PushOnce(key("scan", r), "scan_resource_images", Fields{"table": r.T.Name, "id": r.ID(), "pull": true})
	return nil
}

// ScanHostNow queues a scan of the packages of a server.
func ScanHostNow(a *app.App, s *store.Row) error {
	if server.Transferred(s) {
		return refuse("This server is managed by another Jangada instance.")
	}
	if !canScan(a, s) {
		return refuse("Turn on image scanning for this server first.")
	}
	a.Jobs.PushOnce(hostKey(s), "scan_host_packages", Fields{"server": s.ID()})
	return nil
}

func hostKey(s *store.Row) string { return "scan_host_packages:" + s.UUID() }

// HostScanRuns tells whether a scan of the packages of a server waits or runs.
func HostScanRuns(a *app.App, s *store.Row) bool {
	return a.DB.Value("SELECT 1 FROM jobs WHERE kind = 'scan_host_packages' AND json_extract(args, '$.server') = ?", s.ID()) != nil
}

// ScanAfterStart queues the scan of a database that starts; a service does the same itself. The image is pulled first.
func ScanAfterStart(a *app.App, r *store.Row) {
	if a.Jobs.Has("scan_resource_images") && Enabled(a.DB, r, app.ServerOf(a.DB, r)) {
		a.Jobs.PushAt(store.Now().Add(30*time.Second), "", "scan_resource_images", Fields{"table": r.T.Name, "id": r.ID(), "after_start": true})
	}
}

// resourceJob scans the images of an application, a service, or a database. Its args keep what is done, so an image
// that is still being pulled or another scan only delays the rest.
func resourceJob(a *app.App) func(app.Job) error {
	return func(j app.Job) error {
		r := a.DB.Find(j.Str("table"), j.Int("id"))
		if r == nil {
			return nil
		}
		defer tell(a, r)
		w := work{server: app.ServerOf(a.DB, r), base: j.Str("base"), pull: j.Bool("pull")}
		if j.Args["deployment"] != nil {
			w.deployment = a.DB.One("application_deployment_queues", "id = ? AND application_id = ?", j.Int("deployment"), r.ID())
			if w.deployment != nil {
				w.server = a.DB.Find("servers", w.deployment.Get("server_id"))
			}
		}
		if w.server == nil {
			return nil
		}
		done, _ := j.Args["done"].([]any)
		waiting := false
		for _, t := range targets(j.Context, a, w, r, j.Args["images"]) {
			mark := t.owner.T.Name + ":" + t.owner.Str("id") + ":" + t.image
			if slices.Contains(done, any(mark)) {
				continue
			}
			w.targets, w.image = []target{{t.owner, t.ref}}, t.image
			rows, err := scan(j.Context, a, w)
			args := Fields{}
			for k, v := range j.Args {
				args[k] = v
			}
			args["done"] = done
			var f *Failure
			if isBusy(err) && j.Attempt < attempts {
				return busy(j, args)
			}
			if errors.As(err, &f) && f.Code == "lock_busy" {
				remember(a, t.owner, f)
			}
			if f != nil && f.Code == "image_missing" && j.Bool("after_start") && j.Attempt < 3 {
				forget(a.DB, key("error", t.owner))
				waiting = true
				continue
			}
			done = append(done, mark)
			for _, row := range rows {
				checkCandidates(a, row)
			}
		}
		if waiting {
			j.Args["done"] = done
			return app.Later{After: 2 * time.Minute, Args: j.Args}
		}
		return nil
	}
}

type runs struct {
	owner      *store.Row
	ref, image string
}

func targets(ctx context.Context, a *app.App, w work, r *store.Row, given any) (out []runs) {
	add := func(owner *store.Row, ref, image string) {
		if ref != "" && !slices.ContainsFunc(out, func(x runs) bool { return x.image == image && x.owner == owner }) {
			out = append(out, runs{owner, ref, image})
		}
	}
	refs := []string{}
	for _, v := range list(given) {
		refs = append(refs, store.String(v))
	}
	if r.T.Name != "applications" {
		for _, owner := range Owners(a.DB, r) {
			ref := configured(a.DB, owner)
			add(owner, ref, ref)
		}
		return out
	}
	// The containers decide: another build can have the same tag by now.
	pr := int64(0)
	if w.deployment != nil {
		pr = w.deployment.Int("pull_request_id")
	}
	q := func(filter string) string { return " --filter " + remote.Quote(filter) }
	ps, end := "docker ps -a", q(fmt.Sprintf("label=coolify.pullRequestId=%d", pr))+" --format '{{.ID}}'; "
	script := "container_ids=$({ " + ps + q("label=coolify.applicationUuid="+r.UUID()) + end +
		ps + q("label=coolify.applicationId") + q("label=com.docker.compose.project="+r.UUID()) + end +
		ps + q("label=coolify.applicationId") + q("name="+r.UUID()) + end +
		"} | sort -u); [ -z \"$container_ids\" ] || docker container inspect --format '{{.Image}} {{.Config.Image}}' $container_ids"
	running := map[string]string{}
	ids := []any{}
	for line := range strings.Lines(remote.Try(ctx, a.Remote, w.server, shell(script))) {
		id, ref, _ := strings.Cut(strings.TrimSpace(line), " ")
		if !imageID.MatchString(id) {
			continue
		}
		if ref == "" {
			ref = id
		}
		running[ref] = id
		ids = append(ids, id)
		if w.deployment == nil {
			add(r, ref, id)
		}
	}
	if w.deployment == nil && len(ids) > 0 {
		// Images that no container runs are history, not current results.
		if latest := latestDeployment(a.DB, r); latest != 0 {
			a.DB.Exec("UPDATE image_scans SET deployment_queue_id = NULL WHERE server_id = ? AND deployment_queue_id = ? AND resource_type = ? AND resource_id = ? AND image_id NOT IN (?"+strings.Repeat(",?", len(ids)-1)+")",
				append([]any{w.server.ID(), latest, app.Class(r.T.Name), r.ID()}, ids...)...)
		}
		return out
	}
	if len(refs) == 0 {
		for _, row := range a.DB.All("image_scans", "resource_type = ? AND resource_id = ? AND status = 'completed' ORDER BY scanned_at DESC, id DESC", app.Class(r.T.Name), r.ID()) {
			if !slices.Contains(refs, row.Str("image_ref")) && len(refs) < 5 {
				refs = append(refs, row.Str("image_ref"))
			}
		}
	}
	if len(refs) == 0 && r.Str("build_pack") == "dockerimage" {
		refs = append(refs, dockerImage(r))
	} else if q := a.DB.Find("application_deployment_queues", latestDeployment(a.DB, r)); len(refs) == 0 && q != nil && !isCompose(r) {
		tag := "latest"
		if commit := q.Str("commit"); r.Blank("dockerfile") {
			tag = commit[:min(128, len(commit))]
		}
		refs = append(refs, cmp.Or(r.Str("docker_registry_image_name"), r.UUID())+":"+tag)
	}
	for _, ref := range refs {
		if id := running[ref]; id != "" {
			add(r, ref, id)
		} else {
			add(r, ref, ref)
		}
	}
	return out
}

// dockerImage is the image of an application that runs a finished one.
func dockerImage(r *store.Row) string {
	return DockerImage(r.Str("docker_registry_image_name"), r.Str("docker_registry_image_tag"))
}

// DockerImage supports both stored digest formats, including records with both markers.
func DockerImage(name, tag string) string {
	if hash, ok := strings.CutPrefix(tag, "sha256-"); ok {
		return strings.TrimSuffix(name, "@sha256") + "@sha256:" + hash
	}
	if tag == "" {
		tag = "latest"
	}
	return name + ":" + tag
}

// rescanJob runs once a day for each server: new database, all running images, newer versions, old results, and the
// packages of the server itself.
func rescanJob(a *app.App) func(app.Job) error {
	return func(j app.Job) error {
		s := a.DB.Find("servers", j.Int("server"))
		if !canScan(a, s) {
			return nil
		}
		r := newScanner(j.Context, a, s)
		if !j.Bool("database") {
			release, ok := acquire(j.Context, a, s, 0)
			if !ok && j.Attempt < attempts {
				return busy(j, j.Args)
			}
			if ok {
				if r.try(960, r.updateDatabase()).check("db-update") == nil {
					r.ready(false)
				}
				release()
			}
			j.Args["database"] = true
		}
		defer a.Jobs.PushOnce(hostKey(s), "scan_host_packages", Fields{"server": s.ID()})
		o := r.try(120, r.running())
		if o.check("containers") != nil {
			recordRescan(a.DB, s, false)
			return errors.New("could not list the containers of " + s.Str("name"))
		}
		text, cut := o.text("containers")
		images, order := runningImages(a.DB, s, text)
		done, _ := j.Args["done"].([]any)
		for _, id := range order {
			if slices.Contains(done, any(id)) {
				continue
			}
			rows, err := scan(j.Context, a, work{server: s, image: id, targets: images[id]})
			if isBusy(err) && j.Attempt < attempts {
				j.Args["done"] = done
				return busy(j, j.Args)
			}
			done = append(done, id)
			if f := (*Failure)(nil); err == nil {
				j.Args["worked"] = true
			} else if !errors.As(err, &f) || f.Code != "scanning_off" {
				j.Args["failed"] = true
			}
			for _, row := range rows {
				checkCandidates(a, row)
			}
		}
		recordRescan(a.DB, s, j.Bool("worked") || !j.Bool("failed"))
		if release, ok := acquire(j.Context, a, s, 0); ok {
			defer release()
			if !cut { // a list that was cut makes images look stopped
				retain(a.DB, s, images)
				r.deleteUnused()
			}
		}
		return nil
	}
}

// runningImages returns the resources of each image. Containers of previews that are gone, of resources on other
// servers, and of nothing are left out.
func runningImages(db *store.DB, s *store.Row, text string) (images map[string][]target, order []string) {
	images = map[string][]target{}
	applications, services := server.Resources(db, s, "applications"), server.Resources(db, s, "services")
	var databases []*store.Row
	for _, t := range access.DatabaseTables {
		if strings.HasPrefix(t, "standalone_") && t != "standalone_dockers" {
			databases = append(databases, server.Resources(db, s, t)...)
		}
	}
	for line := range strings.Lines(text) {
		var c struct {
			ID, Ref string
			Labels  map[string]string
		}
		if json.Unmarshal([]byte(line), &c) != nil || !imageID.MatchString(c.ID) || store.ToBool(c.Labels["com.docker.compose.oneoff"]) {
			continue
		}
		owner := server.Owner(c.Labels, "application", applications)
		if owner != nil {
			if pr := store.ToInt(c.Labels["coolify.pullRequestId"]); pr != 0 && !db.Exists("application_previews", "application_id = ? AND pull_request_id = ?", owner.ID(), pr) {
				continue
			}
		} else if service := server.Owner(c.Labels, "service", services); service != nil {
			owner = server.ServicePart(Owners(db, service), c.Labels)
		} else {
			owner = server.Owner(c.Labels, "database", databases)
		}
		if owner == nil {
			continue
		}
		if c.Ref == "" {
			c.Ref = c.ID
		}
		if images[c.ID] == nil {
			order = append(order, c.ID)
		}
		if !slices.ContainsFunc(images[c.ID], func(t target) bool { return t.owner == owner || t.owner.T == owner.T && t.owner.ID() == owner.ID() }) {
			images[c.ID] = append(images[c.ID], target{owner, c.Ref})
		}
	}
	return images, order
}

// retain deletes old results of the server.
func retain(db *store.DB, s *store.Row, images map[string][]target) {
	running := map[string]bool{}
	refs := map[string][]string{}
	for id, list := range images {
		for _, t := range list {
			owner := app.Class(t.owner.T.Name) + ":" + t.owner.Str("id")
			running[owner+":"+id] = true
			refs[owner] = append(refs[owner], t.ref)
		}
	}
	seen := map[string]int{}
	kept := map[string]rollback{}
	for _, scan := range db.All("image_scans", "server_id = ? ORDER BY coalesce(scanned_at, updated_at) DESC, id DESC", s.ID()) {
		owner := scan.Str("resource_type") + ":" + scan.Str("resource_id")
		seen[owner]++
		gone, keep := false, seen[owner] <= keepScans
		if scan.Str("resource_type") == app.Class("applications") {
			k, ok := kept[owner]
			if !ok {
				k = rollbackOf(db, s, scan.Int("resource_id"), refs[owner])
				kept[owner] = k
			}
			keep = keep || slices.Contains(k.deployments, scan.Int("deployment_queue_id")) || slices.Contains(k.refs, scan.Str("image_ref"))
			gone = k.previewGone(db, scan)
		}
		if !running[owner+":"+scan.Str("image_id")] && (gone || !keep) {
			db.Delete(scan)
		}
	}
}

// rollback has the images that the Docker cleanup keeps for an application.
type rollback struct {
	application int64
	repository  string
	deployments []int64
	refs        []string
}

func rollbackOf(db *store.DB, s *store.Row, id int64, running []string) rollback {
	k := rollback{application: id}
	r := db.Find("applications", id)
	settings := db.One("application_settings", "application_id = ?", id)
	if r == nil {
		return k
	}
	if k.repository = r.Str("docker_registry_image_name"); k.repository == "" {
		k.repository = r.UUID()
	}
	n := int64(2)
	if settings != nil && !settings.Null("docker_images_to_keep") {
		n = settings.Int("docker_images_to_keep")
	}
	if app.SettingsOf(db, s).Bool("disable_application_image_retention") {
		n = 0
	}
	for _, q := range db.All("application_deployment_queues", "application_id = ? AND pull_request_id = 0 AND status = 'finished' ORDER BY created_at DESC, id DESC", id) {
		commit := q.Str("commit")
		ref := k.repository + ":" + commit[:min(128, len(commit))]
		if commit == "" || slices.Contains(running, ref) {
			continue
		}
		if !slices.Contains(k.refs, ref) {
			if int64(len(k.refs)) >= n {
				continue
			}
			k.refs = append(k.refs, ref)
		}
		k.deployments = append(k.deployments, q.ID())
	}
	return k
}

func (k rollback) previewGone(db *store.DB, scan *store.Row) bool {
	pr := int64(0)
	if q := db.Find("application_deployment_queues", scan.Get("deployment_queue_id")); q != nil {
		pr = q.Int("pull_request_id")
	}
	if rest, ok := strings.CutPrefix(scan.Str("image_ref"), k.repository+":pr-"); ok && pr == 0 {
		number, _, _ := strings.Cut(rest, "-")
		pr = store.ToInt(number)
	}
	return pr != 0 && !db.Exists("application_previews", "application_id = ? AND pull_request_id = ?", k.application, pr)
}

// deleteUnused removes package lists that no result has used for 30 days: the files first, then the rows.
func (s *scanner) deleteUnused() {
	rows := s.a.DB.All("image_sboms", "server_id = ? AND last_used_at < ? AND NOT EXISTS (SELECT 1 FROM image_scans WHERE image_sbom_id = image_sboms.id) ORDER BY id LIMIT 500", s.server.ID(), store.Now().AddDate(0, 0, -30))
	rows = slices.DeleteFunc(rows, func(r *store.Row) bool { return !imageID.MatchString(r.Str("image_id")) })
	if len(rows) == 0 {
		return
	}
	ids := []string{}
	for _, r := range rows {
		ids = append(ids, r.Str("image_id"))
	}
	if s.try(120, s.deleteSBOMs(ids)).check("sbom-delete") == nil {
		for _, r := range rows {
			s.a.DB.Delete(r)
		}
	}
}

// composeImages returns the image of each service of a Compose file that Coolify can name.
func composeImages(db *store.DB, r *store.Row, services *doc.Map, preview bool) map[string]string {
	out := map[string]string{}
	for _, name := range services.Keys() {
		if ref := resolved(db, r, services.Map(name).Str("image"), preview); ref != "" {
			out[name] = ref
		}
	}
	return out
}
