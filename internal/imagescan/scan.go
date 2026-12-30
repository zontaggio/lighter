package imagescan

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/doc"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/server"
	"github.com/zontaggio/jangada/internal/store"
)

const (
	maxFindings = 5000
	maxPackages = 10000
	gigabyte    = 1 << 30
	dbMaxAge    = 5 * 24 * time.Hour // Grype refuses an older database
)

// Failure says why a scan has no result. The API returns the code; Detail is for the log.
type Failure struct {
	Code    string
	Context Fields // values for the message
	Detail  string
}

func (f *Failure) Error() string { return Message(f.Code, f.Context) }

func because(code, detail string, args ...any) *Failure {
	return &Failure{Code: code, Context: Fields{}, Detail: fmt.Sprintf(detail, args...)}
}

// Message explains an error code of a scan.
func Message(code string, context Fields) string {
	host, n := "the server", "?"
	if v := store.String(context["server"]); v != "" {
		host = v
	}
	if v := store.String(context["n"]); v != "" {
		n = v
	}
	raise := " took too long and was stopped. Raise the %s time limit on the Vulnerabilities page of " + host + "."
	switch code {
	case "disk_space":
		return "Not enough disk space on " + host + ": " + n + " GB needed."
	case "db_too_old":
		return "The vulnerability database is " + n + " days old. " + host + " cannot reach grype.anchore.io."
	case "db_missing":
		return "The vulnerability database is not on " + host + " yet. Wait for the first update to finish or check that " + host + " can reach grype.anchore.io."
	case "timeout":
		switch context["step"] {
		case "db-status":
			return fmt.Sprintf("The check of the vulnerability database"+raise, "Grype")
		case "save":
			return fmt.Sprintf("Docker took too long to export the image and was stopped. Raise the Syft time limit on the Vulnerabilities page of %s.", host)
		case "sbom":
			return fmt.Sprintf("Syft"+raise, "Syft")
		case "grype":
			return fmt.Sprintf("Grype"+raise, "Grype")
		}
		return "The scan took too long and was stopped."
	case "out_of_memory":
		return "The scanner ran out of memory and was stopped. Raise the scanner memory limit on the Vulnerabilities page of " + host + ", and make sure that " + host + " has that much free memory."
	case "lock_busy":
		return "Another scan is still running on " + host + "."
	case "registry_auth":
		return "Jangada cannot read this image from its registry. Log in to the registry on " + host + "."
	case "build_server_off":
		return "Image scanning is off on the build server."
	case "scanning_off":
		return "Turn on image scanning on " + host + "."
	case "custom_command":
		return "Jangada cannot check the image because this application uses a custom build or start command."
	case "image_missing":
		return "The image is not on " + host + ". Click Scan now to pull and scan it. An image that Jangada builds needs a new deploy."
	case "pull_failed":
		return "Jangada could not pull the image to " + host + ". Check the image name, and log in to its registry on " + host + " if it is private."
	case "truncated":
		return "The scan result was too large to read completely."
	case "no_package_database":
		return "Jangada found no package database of a supported package manager (dpkg, rpm, apk, pacman) on " + host + "."
	}
	return "The scan could not run."
}

// Enabled tells whether images of the resource are scanned on the server.
func Enabled(db *store.DB, r, on *store.Row) bool {
	return on != nil && db.Exists("server_settings", "server_id = ? AND is_image_scan_enabled = 1", on.ID()) && allowed(db, r)
}

func allowed(db *store.DB, r *store.Row) bool {
	return r.T.Name != "applications" || db.Exists("application_settings", "application_id = ? AND is_image_scan_enabled = 1", r.ID())
}

// One scan at a time uses the database and the memory of a server. A deployment waits for its turn, and new scans in
// the background leave the turn to it.
type turn struct {
	held    chan struct{}
	waiting atomic.Int32
}

func acquire(ctx context.Context, a *app.App, on *store.Row, wait time.Duration) (release func(), ok bool) {
	v, _ := a.ImageScans.LoadOrStore(fmt.Sprintf("turn:%d", on.ID()), &turn{held: make(chan struct{}, 1)})
	t := v.(*turn)
	release = func() { <-t.held }
	if wait <= 0 && t.waiting.Load() > 0 {
		return nil, false
	}
	select {
	case t.held <- struct{}{}:
		return release, true
	default:
	}
	if wait <= 0 {
		return nil, false
	}
	t.waiting.Add(1)
	defer t.waiting.Add(-1)
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case t.held <- struct{}{}:
		return release, true
	case <-timer.C:
	case <-ctx.Done():
	}
	return nil, false
}

// longest is the time that one scan can take with the limits of the server.
func longest(l limits) time.Duration {
	return time.Duration(l.save+l.syft+4*l.grype+2700) * time.Second
}

// Progress is a scan of a resource that runs, or the reason why the last one failed.
type Progress struct {
	Stage, Code, Message string
	At                   time.Time
}

func key(kind string, r *store.Row) string { return kind + ":" + r.T.Name + ":" + r.Str("id") }

// ProgressOf returns the running scan of a resource and its last failure of this week; both can be nil. A restart ends
// the scan, but not the failure.
func ProgressOf(a *app.App, r *store.Row) (running, failed *Progress) {
	for _, owner := range Owners(a.DB, r) {
		if v, ok := a.ImageScans.Load(key("progress", owner)); ok && running == nil {
			running = v.(*Progress)
		}
		if failed == nil {
			loadState(a.DB, key("error", owner), &failed)
		}
	}
	if running == nil && a.DB.Value("SELECT 1 FROM jobs WHERE key = ?", key("scan", r)) != nil {
		running = &Progress{Stage: "queued", At: store.Now()}
	}
	return running, failed
}

func tell(a *app.App, r *store.Row) { send(a, r, "image_scan_updated") }

// send names the resource, so that a page of another one can ignore the steps of a scan.
func send(a *app.App, r *store.Row, event string) {
	team, ok := a.TeamOf(a.DB, r)
	if !ok {
		return
	}
	if r.Has("service_id") {
		r = a.DB.Find("services", r.Get("service_id"))
	}
	if r != nil {
		a.Events.Send(app.Message{Team: team, Type: event, UUID: r.UUID()})
	}
}

func remember(a *app.App, owner *store.Row, f *Failure) {
	saveState(a.DB, key("error", owner), Progress{Code: f.Code, Message: f.Error(), At: store.Now()}, store.Now().AddDate(0, 0, 7))
	tell(a, owner)
}

// scanner runs the commands of one scan.
type scanner struct {
	commands
	ctx    context.Context
	a      *app.App
	server *store.Row
	owners []*store.Row
}

func newScanner(ctx context.Context, a *app.App, on *store.Row) *scanner {
	return &scanner{commands: newCommands(a.DB, on, store.RandomString(24, "abcdefghijklmnopqrstuvwxyz0123456789")), ctx: ctx, a: a, server: on}
}

func (s *scanner) stage(name string) {
	for _, owner := range s.owners {
		s.a.ImageScans.Store(key("progress", owner), &Progress{Stage: name, At: store.Now()})
		send(s.a, owner, "image_scan_progress")
	}
}

func (s *scanner) end() {
	s.try(120, s.cleanup())
	for _, owner := range s.owners {
		s.a.ImageScans.Delete(key("progress", owner))
		tell(s.a, owner)
	}
}

// try runs lines whose failure shows in their output, also after a cancelled deployment.
func (s *scanner) try(seconds int, lines []string) output {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), time.Duration(seconds)*time.Second)
	defer cancel()
	return read(remote.Try(ctx, s.a.Remote, s.server, lines...))
}

// run returns the output of a list and the exit code of the step that it is about.
func (s *scanner) run(step string, seconds int, lines []string) (output, int, error) {
	ctx, cancel := context.WithTimeout(s.ctx, time.Duration(seconds)*time.Second)
	defer cancel()
	raw, err := remote.Run(ctx, s.a.Remote, s.server, lines...)
	o := read(raw)
	code, ran := o.codes[step]
	if err != nil || !ran {
		return o, -1, because("unknown", "step %s did not report an exit code: %v %.500s", step, err, raw)
	}
	return o, code, nil
}

// check tells why a step failed. Only Docker knows that the memory limit stopped a container; 137 alone is a timeout.
func (o output) check(step string) error {
	code, ran := o.codes[step]
	f := because("unknown", "step %s ended with %d, all steps: %v", step, code, o.codes)
	f.Context["step"] = step
	switch {
	case ran && code == 0:
		return nil
	case o.oom[step]:
		f.Code = "out_of_memory"
	case code == 124 || code == 137:
		f.Code = "timeout"
	}
	return f
}

func (s *scanner) must(step string, seconds int, lines []string) (output, error) {
	o, _, err := s.run(step, seconds, lines)
	if err == nil {
		err = o.check(step)
	}
	return o, err
}

// built returns the date of the vulnerability database, or zero without a valid one.
func (s *scanner) built() (time.Time, error) {
	o, code, err := s.run("db-status", s.grype+60, s.databaseStatus())
	if err != nil {
		return time.Time{}, err
	}
	var status struct {
		Built time.Time
		Valid bool
	}
	if code == 124 || code == 137 {
		return time.Time{}, o.check("db-status")
	}
	if code != 0 || json.Unmarshal([]byte(o.payload), &status) != nil || !status.Valid {
		return time.Time{}, nil
	}
	return status.Built, nil
}

// databaseDate makes sure that there is a database to scan with. The daily job updates it.
func (s *scanner) databaseDate() (time.Time, error) {
	built, err := s.built()
	if err == nil && built.IsZero() {
		s.try(960, s.updateDatabase())
		built, err = s.built()
	}
	if err != nil {
		return built, err
	}
	if built.IsZero() {
		return built, because("db_missing", "no valid vulnerability database after the update")
	}
	if age := store.Now().Sub(built); age > dbMaxAge {
		return built, &Failure{Code: "db_too_old", Context: Fields{"n": int(age.Hours() / 24)}}
	}
	return built, nil
}

type image struct {
	id, digest, platform string
	size                 int64
}

var imageLine = regexp.MustCompile(`^(sha256:[a-f0-9]{64})\|(?:[^|]*@(sha256:[a-f0-9]{64}))?[^|]*\|([a-z0-9]+/[a-z0-9_]+)\|(\d{1,18})$`)

func (s *scanner) image(ref string) (image, error) {
	o, code, err := s.run("inspect", 120, s.inspect(ref))
	if err != nil {
		return image{}, err
	}
	if code != 0 {
		return image{}, because("image_missing", "docker image inspect ended with %d", code)
	}
	m := imageLine.FindStringSubmatch(strings.TrimSpace(o.payload))
	if m == nil || imageID.MatchString(ref) && m[1] != ref {
		return image{}, because("unknown", "unexpected output of docker image inspect: %.500s", o.payload)
	}
	size, _ := strconv.ParseInt(m[4], 10, 64)
	return image{m[1], m[2], m[3], size}, nil
}

var freeBytes = regexp.MustCompile(`(\d+) +(\d+)\s*$`)

// room checks the free space for a copy of the image, its layers, and the tools.
func (s *scanner) room(size int64) error {
	ctx, cancel := context.WithTimeout(s.ctx, 2*time.Minute)
	defer cancel()
	raw := remote.Try(ctx, s.a.Remote, s.server, s.diskFree()...)
	m := freeBytes.FindStringSubmatch(raw)
	if m == nil {
		return because("unknown", "could not read the free disk space: %.500s", raw)
	}
	needed := size*2 + gigabyte
	docker, _ := strconv.ParseInt(m[1], 10, 64)
	scans, _ := strconv.ParseInt(m[2], 10, 64)
	if min(docker, scans) < needed {
		return &Failure{Code: "disk_space", Context: Fields{"n": int(math.Ceil(float64(needed) / gigabyte))}, Detail: fmt.Sprintf("needed %d bytes, free %d and %d", needed, docker, scans)}
	}
	return nil
}

// findings matches a stored SBOM. A missing file makes docker run fail with 125.
func (s *scanner) findings(name string, limit int) (Report, error) {
	o, err := s.must("grype", s.grype+60, s.match(name))
	if err != nil {
		return Report{}, err
	}
	text, cut := o.text("grype")
	r := Parse(text, limit)
	r.Truncated = r.Truncated || cut
	slices.SortStableFunc(r.Findings, func(a, b Fields) int { return cmp.Compare(number(b["risk"]), number(a["risk"])) })
	return r, nil
}

func missingFile(err error) bool {
	var f *Failure
	return errors.As(err, &f) && f.Code == "unknown" && strings.HasPrefix(f.Detail, "step grype ended with 125,")
}

// report returns the findings of an image with the SBOM that an earlier scan on this server left, or with a new one.
func (s *scanner) report(im image) (*store.Row, Report, error) {
	db := s.a.DB
	name := strings.TrimPrefix(im.id, "sha256:")
	sbom := db.One("image_sboms", "server_id = ? AND image_id = ?", s.server.ID(), im.id)
	if sbom != nil {
		s.stage("vulnerabilities")
		r, err := s.findings(name, maxFindings)
		if err == nil {
			db.Update(sbom, Fields{"last_used_at": store.Now()})
		}
		if !missingFile(err) {
			return sbom, r, err
		}
		s.stage("sbom")
	}
	if err := s.room(im.size); err != nil {
		return nil, Report{}, err
	}
	o, err := s.must("save", s.save+s.syft+60, s.sbomOfImage(im.id))
	if err == nil {
		err = o.check("sbom")
	}
	if err == nil {
		o, err = s.must("packages", 360, s.packages(name))
	}
	if err != nil {
		return nil, Report{}, err
	}
	text, cut := o.text("packages")
	packages, truncated := Packages(text, maxPackages)
	fields := Fields{"platform": im.platform, "packages": packages, "packages_truncated": truncated || cut, "last_used_at": store.Now()}
	if sbom == nil {
		sbom = db.New("image_sboms", Fields{"server_id": s.server.ID(), "image_id": im.id})
	}
	for k, v := range fields {
		sbom.Set(k, v)
	}
	db.Save(sbom)
	s.stage("vulnerabilities")
	r, err := s.findings(name, maxFindings)
	return sbom, r, err
}

// target is a resource with the image reference that it uses.
type target struct {
	owner *store.Row
	ref   string
}

// work is one image to scan on a server, for one or more resources.
type work struct {
	server     *store.Row
	image      string // the reference, or the ID that a container runs: a tag can point to another image by now
	targets    []target
	deployment *store.Row
	base       string        // the image that a Dockerfile builds on
	pull       bool          // get an image that is not on the server, unless Coolify builds it
	wait       time.Duration // a deployment waits for other scans
}

// scan stores the result for each target. After a failure a complete result of the same image stays. The error is
// always a *Failure; lock_busy means that nothing ran and nothing was recorded.
func scan(ctx context.Context, a *app.App, w work) (rows []*store.Row, err error) {
	host := w.server.Str("name")
	w.targets = slices.DeleteFunc(slices.Clone(w.targets), func(t target) bool { return !Enabled(a.DB, t.owner, w.server) })
	if len(w.targets) == 0 || server.Transferred(w.server) {
		return nil, &Failure{Code: "scanning_off", Context: Fields{"server": host}}
	}
	fail := func(err error, im image) error {
		var f *Failure
		if !errors.As(err, &f) {
			f = because("unknown", "%v", err)
		}
		f.Context["server"] = host
		slog.Warn("image scan failed", "image", w.image, "server", host, "code", f.Code, "detail", f.Detail)
		for _, t := range w.targets {
			if im.id != "" && !a.DB.Exists("image_scans", "resource_type = ? AND resource_id = ? AND image_id = ?", app.Class(t.owner.T.Name), t.owner.ID(), im.id) {
				a.DB.Create("image_scans", w.fields(a.DB, t, im, Fields{"status": "failed", "error_code": f.Code, "error_context": f.Context, "deployment_queue_id": w.queue()}))
			}
			remember(a, t.owner, f)
		}
		return f
	}
	if !imageID.MatchString(w.image) {
		ref, err := ParseRef(w.image)
		if err != nil {
			return nil, fail(because("unknown", "invalid image reference %q", w.image), image{})
		}
		w.image = ref.String()
	}
	release, ok := acquire(ctx, a, w.server, w.wait)
	if !ok {
		return nil, &Failure{Code: "lock_busy", Context: Fields{"server": host}}
	}
	defer release()
	s := newScanner(ctx, a, w.server)
	for _, t := range w.targets {
		s.owners = append(s.owners, t.owner)
	}
	defer s.end()
	var im image
	s.stage("database")
	built, err := s.databaseDate()
	if err != nil {
		return nil, fail(err, im)
	}
	s.stage("inspect")
	if im, err = s.image(w.image); err != nil && w.pull {
		im, err = s.pulled(w, err)
	}
	if err != nil {
		return nil, fail(err, im)
	}
	s.stage("sbom")
	sbom, report, err := s.report(im)
	if err != nil {
		return nil, fail(err, im)
	}
	for _, t := range w.targets {
		rows = append(rows, w.complete(a, t, im, sbom, report, built))
		forget(a.DB, key("error", t.owner))
	}
	return rows, nil
}

func (s *scanner) pulled(w work, missing error) (image, error) {
	var f *Failure
	ref, err := ParseRef(w.image)
	if !errors.As(missing, &f) || f.Code != "image_missing" || err != nil || imageID.MatchString(w.image) || builds(s.a.DB, w.targets[0].owner, w.image) {
		return image{}, missing
	}
	s.stage("pull")
	_, code, err := s.run("pull", 660, s.pull(ref))
	if err != nil {
		return image{}, err
	}
	if code == 124 || code == 137 {
		return image{}, because("timeout", "docker pull ended with %d", code)
	}
	if code != 0 {
		return image{}, because("pull_failed", "docker pull ended with %d", code)
	}
	s.stage("inspect")
	return s.image(w.image)
}

func (w work) queue() any {
	if w.deployment == nil {
		return nil
	}
	return w.deployment.ID()
}

func (w work) fields(db *store.DB, t target, im image, more Fields) Fields {
	f := Fields{"server_id": w.server.ID(), "resource_type": app.Class(t.owner.T.Name), "resource_id": t.owner.ID(), "image_id": im.id, "repo_digest": nil, "image_ref": clean(t.ref, 512), "builds_image": builds(db, t.owner, t.ref)}
	if im.digest != "" {
		f["repo_digest"] = im.digest
	}
	for k, v := range more {
		f[k] = v
	}
	return f
}

func (w work) complete(a *app.App, t target, im image, sbom *store.Row, report Report, built time.Time) (row *store.Row) {
	team, _ := a.TeamOf(a.DB, t.owner)
	rules := Resolve(a.DB, team, t.owner).Ignores
	ignored := 0
	for _, f := range report.Findings {
		if ignore(f, rules) != nil {
			ignored++
		}
	}
	a.DB.Tx(func(d *store.DB) error {
		class := app.Class(t.owner.T.Name)
		row = d.One("image_scans", "resource_type = ? AND resource_id = ? AND image_id = ?", class, t.owner.ID(), im.id)
		first := !d.Exists("image_scans", "resource_type = ? AND resource_id = ? AND status = 'completed'", class, t.owner.ID())
		f := w.fields(d, t, im, Fields{"image_sbom_id": sbom.ID(), "status": "completed", "error_code": nil, "error_context": nil, "findings": report.Findings, "grype_db_built_at": built, "scanned_at": store.Now(),
			"summary": Fields{"ignored": ignored, "eol_distro": report.EOL, "truncated": report.Truncated}, "is_baseline": first})
		if _, err := ParseRef(w.base); err == nil && len(w.base) <= 512 {
			f["base_image_ref"] = w.base
		}
		if q := w.link(d, t.owner, row); q != 0 {
			f["deployment_queue_id"] = q
		}
		if row == nil {
			row = d.Create("image_scans", f)
		} else {
			d.Update(row, f)
		}
		return nil
	})
	return row
}

// link returns the deployment that a result belongs to, or 0 to keep the one it has. The results of the latest
// deployment are the current ones, so a scan without a deployment joins it. A preview never takes a result away from
// the application.
func (w work) link(d *store.DB, owner, row *store.Row) int64 {
	var linked, pr int64
	if row != nil && !row.Null("deployment_queue_id") {
		linked = row.Int("deployment_queue_id")
		if q := d.Find("application_deployment_queues", linked); q != nil {
			pr = q.Int("pull_request_id")
		}
	}
	if w.deployment != nil {
		if w.deployment.Int("pull_request_id") != 0 && row != nil && pr == 0 {
			return 0
		}
		return w.deployment.ID()
	}
	if owner.T.Name != "applications" || pr != 0 {
		return 0
	}
	if latest := latestDeployment(d, owner); latest > linked {
		return latest
	}
	return 0
}

func latestDeployment(d *store.DB, r *store.Row) int64 {
	return store.ToInt(d.Value("SELECT max(id) FROM application_deployment_queues WHERE application_id = ? AND pull_request_id = 0 AND status = 'finished'", r.ID()))
}

// builds tells whether a new image needs a new build by the team: then an update of the tag cannot fix it.
func builds(db *store.DB, r *store.Row, ref string) bool {
	if r.T.Name != "applications" {
		return false
	}
	switch r.Str("build_pack") {
	case "dockercompose":
		name := imageName(ref)
		if strings.HasPrefix(name, strings.ToLower(r.UUID())+"_") {
			return true
		}
		services := composeServices(r)
		for _, k := range services.Keys() {
			if s := services.Map(k); s.Has("build") && s.Str("image") != "" && imageName(s.Str("image")) == name {
				return true
			}
		}
		return false
	case "dockerimage":
		if s := db.One("application_settings", "application_id = ?", r.ID()); s != nil && !s.Null("image_builds_by_team") {
			return s.Bool("image_builds_by_team")
		}
		image, err := ParseRef(ref)
		return err != nil || !image.Official()
	}
	return true
}

func composeServices(r *store.Row) *doc.Map {
	raw := r.Str("docker_compose")
	if raw == "" {
		raw = r.Str("docker_compose_raw")
	}
	m, err := doc.ParseMap(raw)
	if err != nil {
		return doc.New()
	}
	return m.Map("services")
}

// resolved fills in the variables of an image of a Compose file; it is "" when one has no value.
func resolved(db *store.DB, r *store.Row, image string, preview bool) string {
	values := map[string]string{}
	for _, name := range variableKeys(image) {
		for _, v := range db.All("environment_variables", "resourceable_type = ? AND resourceable_id = ? AND key = ? AND is_preview <= ? ORDER BY is_preview", app.Class(r.T.Name), r.ID(), name, preview) {
			values[name] = v.Str("value")
		}
	}
	if ref := strings.TrimSpace(interpolate(image, values)); !strings.Contains(ref, "$") {
		return ref
	}
	return ""
}

// configured returns the image of a database or of a part of a service, or "" when it is not scanned.
func configured(db *store.DB, owner *store.Row) string {
	image := strings.TrimSpace(owner.Str("image"))
	if owner.Has("exclude_from_status") && owner.Bool("exclude_from_status") {
		return ""
	}
	if strings.Contains(image, "$") && owner.Has("service_id") {
		if s := db.Find("services", owner.Get("service_id")); s != nil {
			if ref := resolved(db, s, image, false); ref != "" {
				return ref
			}
		}
	}
	return image
}
