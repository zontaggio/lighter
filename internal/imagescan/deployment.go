package imagescan

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

func storedReport(r *store.Row) *Report {
	if r == nil || r.Str("status") != "completed" {
		return nil
	}
	summary := r.Map("summary")
	eol, _ := summary["eol_distro"].(Fields)
	report := &Report{Truncated: store.ToBool(summary["truncated"]), EOL: eol}
	for _, raw := range r.List("findings") {
		if f, ok := raw.(Fields); ok {
			report.Findings = append(report.Findings, f)
		}
	}
	return report
}

func gateRows(rows []Fields) []Fields {
	out := []Fields{}
	for _, f := range rows[:min(5, len(rows))] {
		var fixed any
		if f["fixedIn"] != nil {
			fixed = clean(f["fixedIn"], 100)
		}
		out = append(out, Fields{"id": clean(f["id"], 128), "display_id": clean(f["displayId"], 128), "severity": clean(f["severity"], 16), "score": f["cvssScore"], "package": clean(f["package"], 200), "version": clean(f["version"], 100), "fixed_in": fixed, "kev": f["kev"] == true, "signal": map[int]string{1: "likely", 2: "exploited"}[signal(f)]})
	}
	return out
}

func (d Decision) stored(mode string) Fields {
	var code any
	if d.Error != "" {
		code = d.Error
	}
	count := len(d.New)
	if d.EOL != nil {
		count++
	}
	return Fields{"blocked": d.Blocked, "scan_ran": d.ScanRan, "error": code, "mode": mode, "count": count, "headline": d.Headline, "headline_plain": d.HeadlinePlain, "top": gateRows(d.New), "carried": gateRows(d.Carried), "carried_count": len(d.Carried), "baseline_missing": d.BaselineMissing}
}

// lines are what the log of the deployment shows.
func (d Decision) lines() (out []string) {
	if d.Error != "" {
		return []string{d.Headline}
	}
	if !d.ScanRan {
		return nil
	}
	rows := func(list []Fields, note string) {
		for i, f := range gateRows(list) {
			text := cmp.Or(note, use(list[i]))
			if text == "" && f["fixed_in"] != nil {
				text = "fixed in " + store.String(f["fixed_in"])
			}
			score := ""
			if f["score"] != nil {
				score = fmt.Sprintf("%.1f ", number(f["score"]))
			}
			out = append(out, strings.TrimRight(fmt.Sprintf("  %s  %s%s  %s %s  %s", f["display_id"], score, capital(store.String(f["severity"])), f["package"], f["version"], text), " "))
		}
		if more := len(list) - 5; more > 0 {
			out = append(out, fmt.Sprintf("  and %d more", more))
		}
	}
	if d.Blocked {
		out = append(out, d.Headline)
		rows(d.New, "")
		if d.EOL != nil {
			out = append(out, "  "+strings.TrimSpace("This image uses "+capital(store.String(d.EOL["name"]))+" "+store.String(d.EOL["version"]))+", which no longer gets security fixes.")
		}
		out = append(out, "See the Security page for all problems.")
	} else {
		out = append(out, "Image scan: passed.")
	}
	if d.BaselineMissing {
		out = append(out, "Lighter has no earlier scan of this app to compare with. This deploy becomes the baseline.")
	}
	if len(d.Carried) > 0 {
		intro, problems, use, note := "Already in the running image: ", "a security problem", "are likely to use", "already running"
		if d.BaselineMissing {
			intro, note = "This image has ", ""
		}
		if len(d.Carried) > 1 {
			problems = plural(len(d.Carried), "security problem")
		}
		if signal(d.Carried[0]) == 2 {
			use = "are using"
		}
		out = append(out, intro+problems+" that attackers "+use+".")
		rows(d.Carried, note)
	}
	return out
}

func capital(s string) string {
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// named says which of the images of a Compose file a line of the log is about.
func (g *Gate) named(line, ref string) string {
	if ref == "" || !isCompose(g.Row) {
		return line
	}
	text := strings.NewReplacer("this image", ref, "This image", ref, "Image scan:", "Image scan of "+ref+":").Replace(line)
	if text == line {
		text += " Image: " + ref + "."
	}
	return text
}

// Gate checks the images of one deployment before they start.
type Gate struct {
	App               *app.App
	Queue, Row        *store.Row // the deployment and its application
	Server            *store.Row // where the image is
	Built             bool       // Server is only the build server
	Pull              bool       // the image comes from a registry and is not on the server yet
	Base              string     // the image that the Dockerfile builds on
	Log               func(text, stream string)
	Local             bool            // the image is on the server, so the start needs no pull
	Scanned           map[string]bool // images with a complete result
	policy            Policy
	settled, prepared bool
	reused            []int64
	best              int
}

// Applies tells whether the rules can block this deployment. Without scanning on the server they still can, because
// then the scan cannot run.
func (g *Gate) Applies() bool {
	if !g.prepared {
		g.prepared, g.best, g.Scanned = true, -1, map[string]bool{}
		team, _ := g.App.TeamOf(g.App.DB, g.Row)
		g.policy = Resolve(g.App.DB, team, g.Row)
	}
	return allowed(g.App.DB, g.Row) && g.policy.Mode != "off"
}

func (g *Gate) finished(where string, args ...any) bool {
	return g.App.DB.Exists("application_deployment_queues", "application_id = ? AND status = 'finished' AND id != ? AND "+where, append([]any{g.Row.ID(), g.Queue.ID()}, args...)...)
}

// settle decides for the whole deployment: a user chose to deploy anyway, or the rollback runs a commit that ran before.
func (g *Gate) settle() bool {
	db, q := g.App.DB, g.Queue
	by := q.Get("scan_gate_bypassed_by")
	if by == nil && !q.Blank("parent_deployment_uuid") {
		by = db.Value("SELECT scan_gate_bypassed_by FROM application_deployment_queues WHERE deployment_uuid = ? AND application_id = ?", q.Str("parent_deployment_uuid"), g.Row.ID())
	}
	switch commit := q.Str("commit"); {
	case by != nil:
		name := "a deleted user"
		if u := db.Find("users", by); u != nil {
			name = u.Str("name")
		}
		g.Log("Deploy anyway by "+name+".", "stderr")
	case q.Bool("rollback") && commit != "" && commit != "HEAD" && g.finished("\"commit\" = ? AND pull_request_id = ?", commit, q.Int("pull_request_id")):
		g.Log("Rollback to an image that ran before. The image scan does not block it.", "stdout")
	default:
		return false
	}
	g.settled = true
	return true
}

// Skip decides without a scan: the code says why there is none, unless scanning is off. It returns an error when the rules block the deployment.
func (g *Gate) Skip(code string) error {
	if !g.Applies() || g.settled || g.settle() {
		return nil
	}
	g.settled = true
	if !Enabled(g.App.DB, g.Row, g.Server) {
		code = "scanning_off"
		if g.Built {
			code = "build_server_off"
		}
	}
	return g.apply(g.policy.skip(code, Message(code, Fields{"server": g.Server.Str("name")})), "", image{}, nil)
}

// Check scans an image unless this application has a result for it, and compares it with the image that runs now. It
// returns the exact image to start, with its digest when a registry has it, and an error when the deployment must stop.
func (g *Gate) Check(ctx context.Context, ref string) (start string, err error) {
	if !g.Applies() || g.settled || g.settle() {
		return "", nil
	}
	db := g.App.DB
	var pullError error
	if g.Pull {
		g.Log("Pulling image ("+ref+") to scan it before the start.", "stdout")
		_, pullError = remote.Run(ctx, g.App.Remote, g.Server, commands{user: g.Server.Str("user")}.dockerConfig()+"docker pull "+remote.Quote(ref))
	}
	im := g.inspect(ctx, ref)
	g.Local = im.id != ""
	if pullError != nil {
		if im.id == "" {
			return "", pullError
		}
		g.Log("Could not pull the image ("+ref+") from the registry. Scanning the image that is already on the server.", "stderr")
	}
	class := app.Class(g.Row.T.Name)
	const own = "resource_type = ? AND resource_id = ? AND "
	if im.id != "" && g.Queue.Bool("rollback") && db.Exists("image_scans", own+"image_id = ? AND deployment_queue_id IN (SELECT id FROM application_deployment_queues WHERE status = 'finished')", class, g.Row.ID(), im.id) {
		g.Log("Rollback to an image that ran before. The image scan does not block it.", "stdout")
		return "", nil
	}
	if !Enabled(db, g.Row, g.Server) {
		return im.digest, g.Skip("")
	}
	// Read first: a scan of the same image takes over the result of the running one.
	running, missing := g.baseline(ref, im.id)
	row := db.One("image_scans", own+"status = 'completed' AND image_id = ?", class, g.Row.ID(), im.id)
	if row == nil { // from this deployment, before a restart of Lighter
		row = db.One("image_scans", own+"status = 'completed' AND deployment_queue_id = ? AND image_ref = ? ORDER BY id DESC", class, g.Row.ID(), g.Queue.ID(), ref)
	}
	if row != nil {
		g.reused = append(g.reused, row.ID())
	} else {
		row, err = g.scan(ctx, ref)
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
	}
	var d Decision
	var f *Failure
	if errors.As(err, &f) {
		d = g.policy.skip(f.Code, f.Error())
	} else {
		checkCandidates(g.App, row)
		d = g.policy.Evaluate(storedReport(row), running, missing)
		g.Scanned[ref] = d.ScanRan
	}
	return im.digest, g.apply(d, ref, im, row)
}

func (g *Gate) scan(ctx context.Context, ref string) (*store.Row, error) {
	w := work{server: g.Server, image: ref, targets: []target{{g.Row, ref}}, deployment: g.Queue, base: g.Base}
	rows, err := scan(ctx, g.App, w)
	if isBusy(err) {
		w.wait = longest(limitsOf(g.Server, app.SettingsOf(g.App.DB, g.Server)))
		g.Log(fmt.Sprintf("Another image scan is running on %s. Waiting up to %d more minutes for it to finish.", g.Server.Str("name"), int(w.wait.Minutes())), "stdout")
		rows, err = scan(ctx, g.App, w)
	}
	if err != nil {
		return nil, err
	}
	return rows[0], nil
}

// inspect returns the local ID of an image and its full reference with the digest of its registry.
func (g *Gate) inspect(ctx context.Context, name string) (im image) {
	ref, err := ParseRef(name)
	if err != nil {
		return im
	}
	fields := strings.Fields(remote.Try(ctx, g.App.Remote, g.Server, "docker image inspect --format '{{.Id}} {{range .RepoDigests}}{{.}} {{end}}' "+remote.Quote(name)+" 2>/dev/null"))
	if len(fields) == 0 || !imageID.MatchString(fields[0]) {
		return im
	}
	im.id = fields[0]
	for _, v := range fields[1:] {
		if r, err := ParseRef(v); err == nil && r.Digest != "" && r.Name() == ref.Name() {
			im.digest = r.String()
			break
		}
	}
	return im
}

// baseline returns the report of the image that runs now, or else of the last one before. It is missing when the
// application ran before but no result tells what it had. A blocked image is never its own baseline.
func (g *Gate) baseline(ref, id string) (report *Report, missing bool) {
	db := g.App.DB
	find := func(where string, args ...any) *store.Row {
		for _, row := range db.All("image_scans", "resource_type = ? AND resource_id = ? AND status = 'completed' AND "+where, append([]any{app.Class(g.Row.T.Name), g.Row.ID()}, args...)...) {
			if !isCompose(g.Row) || imageName(row.Str("image_ref")) == imageName(ref) {
				return row
			}
		}
		return nil
	}
	if row := find("deployment_queue_id IN (SELECT id FROM application_deployment_queues WHERE pull_request_id = 0 AND status = 'finished') ORDER BY deployment_queue_id DESC, scanned_at DESC, id DESC"); row != nil {
		return storedReport(row), false
	}
	if !g.finished("pull_request_id = 0") {
		return nil, false
	}
	const blocked = "SELECT id FROM application_deployment_queues WHERE application_id = ?2 AND pull_request_id = 0 AND id != ?3 AND json_extract(scan_gate_result, '$.blocked') = 1"
	tried := map[string]bool{}
	for _, row := range db.Rows("SELECT json_extract(scan_gate_result, '$.image_id') FROM application_deployment_queues WHERE id IN ("+blocked+") UNION SELECT image_id FROM image_scans WHERE resource_type = ?1 AND resource_id = ?2 AND deployment_queue_id IN ("+blocked+")", app.Class(g.Row.T.Name), g.Row.ID(), g.Queue.ID()) {
		tried[store.String(row[0])] = true
	}
	for _, row := range db.All("image_scans", "resource_type = ? AND resource_id = ? AND status = 'completed' AND image_id != ? AND (deployment_queue_id IS NULL OR deployment_queue_id IN (SELECT id FROM application_deployment_queues WHERE pull_request_id = 0 AND id != ?)) ORDER BY scanned_at DESC, id DESC LIMIT 50", app.Class(g.Row.T.Name), g.Row.ID(), id, g.Queue.ID()) {
		if !tried[row.Str("image_id")] && (!isCompose(g.Row) || imageName(row.Str("image_ref")) == imageName(ref)) {
			return storedReport(row), false
		}
	}
	return nil, id == "" || !tried[id]
}

// apply logs and stores a decision. Of several images the worst result stays.
func (g *Gate) apply(d Decision, ref string, im image, row *store.Row) error {
	db := g.App.DB
	result := d.stored(g.policy.Mode)
	rank := 0
	if d.Error != "" {
		rank = 1
	}
	if d.Blocked {
		rank = 2
		if row != nil {
			one := inspect(db, row, g.Row, g.policy)
			sortActions(one.actions)
			if len(one.actions) > 0 {
				result["action"] = Fields{"sentence": one.actions[0].Sentence, "button": one.actions[0].Button}
			}
		}
	}
	if im.id == "" && row != nil {
		im.id = row.Str("image_id")
	}
	if im.id != "" {
		result["image_id"] = im.id
	}
	if im.digest != "" { // so that "Deploy anyway" starts this image
		result["repo_digest"] = im.digest
	}
	if rank >= g.best {
		g.best = rank
		db.Update(g.Queue, Fields{"scan_gate_result": result})
	}
	for i, line := range d.lines() {
		if i == 0 || strings.Contains(line, "This image") {
			line = g.named(line, ref)
		}
		stream := "stdout"
		if rank > 0 || i > 0 {
			stream = "stderr"
		}
		g.Log(line, stream)
	}
	if d.Blocked {
		return errors.New(g.named(d.Headline, ref))
	}
	return nil
}

// Images returns the image that each service of a Compose file starts. A service whose image Coolify cannot tell is
// left out.
func (g *Gate) Images(services *doc.Map) map[string]string {
	return composeImages(g.App.DB, g.Row, services, g.Queue.Int("pull_request_id") != 0)
}

// Finish gives the results that this deployment reused to it, so that they are the current ones, and queues a scan of
// the images without one. Call it in the transaction that finishes the deployment, before the status changes.
func (g *Gate) Finish(d *store.DB, on *store.Row, images []string) {
	if g.Queue.Int("pull_request_id") == 0 {
		for _, id := range g.reused {
			d.Exec("UPDATE image_scans SET deployment_queue_id = ? WHERE id = ?", g.Queue.ID(), id)
		}
	}
	images = slices.DeleteFunc(slices.Compact(slices.Sorted(slices.Values(images))), func(ref string) bool { return g.Scanned[ref] })
	if len(images) > 0 && g.App.Jobs.Has("scan_resource_images") && Enabled(d, g.Row, on) {
		g.App.Jobs.Enqueue(d, store.Now(), "", "scan_resource_images", Fields{"table": g.Row.T.Name, "id": g.Row.ID(), "deployment": g.Queue.ID(), "images": images, "base": g.Base})
	}
}
