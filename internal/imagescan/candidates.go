package imagescan

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/store"
)

const (
	dailyScans   = 20 // of images from registries, per server
	majorReserve = 5  // of them stay for checks that can lead to an update
	freshCheck   = 20 * time.Hour
)

var errBusy = errors.New("another scan runs")

// filter returns the findings that count by the rules. With all, each medium problem counts.
func (p Policy) filter(findings []Fields, all bool) []Fields {
	out := []Fields{}
	for _, f := range findings {
		if relevant(f, p.CountMedium || all) && ignore(f, p.Ignores) == nil {
			out = append(out, f)
		}
	}
	return out
}

// without returns the findings that the other list does not have under any of their ids.
func without(findings, other []Fields) []Fields {
	known := map[string]bool{}
	for _, f := range other {
		for _, id := range keys(f) {
			known[id] = true
		}
	}
	return slices.DeleteFunc(slices.Clone(findings), func(f Fields) bool {
		return slices.ContainsFunc(keys(f), func(id string) bool { return known[id] })
	})
}

// better tells whether an image can replace another: it brings no problem that attackers use, and it fixes such a
// problem, leaves a distribution without updates, or has fewer problems.
func (p Policy) better(now, next Report) bool {
	if next.Truncated {
		return false
	}
	all := slices.DeleteFunc(slices.Clone(now.Findings), func(f Fields) bool { return ignore(f, p.Ignores) != nil })
	signalled := func(f Fields) bool { return signal(f) > 0 }
	old, left := p.filter(now.Findings, false), p.filter(next.Findings, false)
	if slices.ContainsFunc(without(left, all), signalled) {
		return false
	}
	count := func(rows []Fields, r Report) int {
		if r.EOL != nil {
			return len(rows) + 1
		}
		return len(rows)
	}
	return slices.ContainsFunc(without(old, next.Findings), signalled) || now.EOL != nil && next.EOL == nil || count(left, next) < count(old, now)
}

func severe(findings []Fields) Fields {
	out := Fields{"critical": 0, "high": 0, "medium": 0}
	for _, f := range findings {
		if n, ok := out[store.String(f["severity"])].(int); ok {
			out[store.String(f["severity"])] = n + 1
		}
	}
	return out
}

func ids(findings []Fields, aliases bool) []string {
	out := []string{}
	for _, f := range findings {
		names := []any{f["id"]}
		if aliases {
			names = append(names, list(f["aliases"])...)
		}
		for _, v := range names {
			if id := store.String(v); id != "" && !slices.Contains(out, id) {
				out = append(out, id)
			}
		}
	}
	return out
}

// entry describes a version that was scanned. The findings that it is compared with are all of the image, or those that
// come from its base image.
func (p Policy) entry(ref Ref, digest, kind string, better bool, findings, base []Fields, next Report) Fields {
	added := map[string]bool{}
	for _, f := range without(p.filter(next.Findings, false), p.filter(base, false)) {
		if slices.Contains([]string{"critical", "high", "medium"}, store.String(f["severity"])) {
			added[keys(f)[0]] = true
		}
	}
	var eol any
	if next.EOL != nil {
		eol = next.EOL
	}
	return Fields{"ref": ref.String(), "digest": digest, "kind": kind, "better": better, "fixed_ids": ids(without(p.filter(findings, true), next.Findings), true), "fixes": severe(without(p.filter(findings, false), next.Findings)),
		"added": len(added), "left": severe(p.filter(next.Findings, false)), "eol": eol, "scanned_at": store.Now().Format(time.RFC3339)}
}

// checks tells which images of a scan need a look for newer versions: the image itself unless Coolify builds it, and
// the base image of a Dockerfile.
func checks(db *store.DB, scan *store.Row) (own, base bool) {
	r := app.Morph(db, scan, "resource")
	if r == nil || scan.Str("status") != "completed" {
		return false, false
	}
	report := storedReport(scan)
	if report.EOL == nil && len(policyOf(db, r).filter(report.Findings, false)) == 0 {
		return false, false
	}
	if r.T.Name != "applications" {
		return true, false
	}
	pack := r.Str("build_pack")
	own = pack == "dockerimage" || pack == "dockercompose" && !scan.Null("builds_image") && !scan.Bool("builds_image")
	return own, pack == "dockerfile" && !scan.Blank("base_image_ref")
}

func policyOf(db *store.DB, r *store.Row) Policy {
	a, _ := db.Owner.(*app.App)
	team, _ := a.TeamOf(db, r)
	return Resolve(db, team, r)
}

// fresh tells whether the last check is young and needs no other try.
func fresh(scan *store.Row, base bool) bool {
	c := candidateResult(scan)
	final := func(c Fields) bool {
		return slices.Contains([]string{"ok", "no_better", "cannot_compare", "skipped"}, store.String(c["status"]))
	}
	of, _ := c["base"].(Fields)
	at, err := time.Parse(time.RFC3339, store.String(c["checked_at"]))
	return err == nil && store.Now().Sub(at) < freshCheck && final(c) && (!base || final(of))
}

func needsCheck(db *store.DB, scan *store.Row) bool {
	own, base := checks(db, scan)
	return (own || base) && !fresh(scan, base)
}

// checkCandidates queues the look for newer versions, so that neither a deployment nor a scan waits for it.
func checkCandidates(a *app.App, scan *store.Row) {
	if needsCheck(a.DB, scan) {
		a.Jobs.PushOnce(key("versions", scan), "refresh_candidates", Fields{"scan": scan.ID()})
	}
}

func candidatesJob(a *app.App) func(app.Job) error {
	return func(j app.Job) error {
		scan := a.DB.Find("image_scans", j.Int("scan"))
		if scan == nil || !needsCheck(a.DB, scan) {
			return nil
		}
		if refreshCandidates(j.Context, a, scan, j.Attempt >= attempts) != nil {
			return busy(j, j.Args)
		}
		return nil
	}
}

// look is a search for newer versions of one image.
type look struct {
	*scanner
	policy   Policy
	ref      Ref
	platform string
	current  string // the ID of the image that runs
	size     int64
	last     bool // no other try when another scan runs

	login                       string
	asked, needsLogin, readable bool
	cut                         bool
	problem                     string
}

func (l *look) failed(problem string) {
	if l.problem == "" {
		l.problem = problem
	}
}

func (l *look) result(status string, entries []Fields) Fields {
	if status == "" {
		status = "failed"
		l.failed("registry")
		if l.needsLogin {
			status, l.problem = "auth_required", "registry_auth"
		}
	}
	var problem any
	if l.problem != "" && status != "cannot_compare" {
		problem = l.problem
	}
	return Fields{"status": status, "error": problem, "entries": entries, "tags_truncated": l.cut, "checked_at": store.Now().Format(time.RFC3339)}
}

// refreshCandidates looks for newer versions that fix problems of a scanned image: a newer build of its tag, the newest
// patch, the newest version of its line, and for information the next major version. It returns errBusy when another
// scan runs and there is another try.
func refreshCandidates(ctx context.Context, a *app.App, scan *store.Row, last bool) error {
	on, r := a.DB.Find("servers", scan.Get("server_id")), app.Morph(a.DB, scan, "resource")
	if r == nil || !canScan(a, on) || !Enabled(a.DB, r, on) {
		return nil
	}
	s := newScanner(ctx, a, on)
	defer s.end()
	arch := ""
	if sbom := a.DB.Find("image_sboms", scan.Get("image_sbom_id")); sbom != nil {
		arch = sbom.Str("platform")
	}
	search := func(image string, run func(*look) (Fields, error)) (Fields, error) {
		l := &look{scanner: s, policy: policyOf(a.DB, r), platform: arch, current: scan.Str("image_id"), size: -1, last: last}
		ref, err := ParseRef(image)
		if err != nil {
			return l.result("cannot_compare", []Fields{}), nil
		}
		if arch == "" {
			l.failed("unknown")
			return l.result("failed", []Fields{}), nil
		}
		l.ref = ref
		return run(l)
	}
	own, base := checks(a.DB, scan)
	found := Fields{"status": "skipped", "error": nil, "entries": []Fields{}, "tags_truncated": false, "checked_at": store.Now().Format(time.RFC3339)}
	var err error
	if own {
		if found, err = search(scan.Str("image_ref"), func(l *look) (Fields, error) { return l.image(scan) }); err != nil {
			return err
		}
	}
	if base {
		of, err := search(scan.Str("base_image_ref"), func(l *look) (Fields, error) { return l.base(scan) })
		if err != nil {
			return err
		}
		of["image"] = scan.Str("base_image_ref")
		found["base"] = of
	}
	a.DB.Tx(func(d *store.DB) error {
		if row := d.Find("image_scans", scan.ID()); row != nil && row.Time("scanned_at").Equal(scan.Time("scanned_at")) {
			d.Update(row, Fields{"candidates": found})
		}
		return nil
	})
	tell(a, r)
	return nil
}

func (l *look) image(scan *store.Row) (Fields, error) {
	if l.ref.Digest != "" {
		return l.result("cannot_compare", []Fields{}), nil
	}
	tag := l.ref.Tag
	if tag == "" {
		tag = "latest"
	}
	now := *storedReport(scan)
	mine := scan.Str("repo_digest")
	_, version := versionOf(tag)
	var newest newer
	if version != nil {
		tags, ok := l.tags()
		if !ok {
			return l.result("", []Fields{}), nil
		}
		newest = newerTags(tag, tags)
	}
	entries, seen, scans, better := []Fields{}, []string{mine}, 0, false
	try := func(kind, tag, digest string) (bool, error) {
		seen = append(seen, digest)
		next, err := l.scan(digest)
		if err != nil || next == nil {
			return false, err
		}
		good := l.policy.better(now, *next)
		entries = append(entries, l.policy.entry(l.ref.WithTag(tag), digest, kind, good, now.Findings, now.Findings, *next))
		better = better || good
		return good, nil
	}
	if mine != "" {
		digest := l.newest(tag)
		if digest == "" && (l.needsLogin || version == nil) {
			return l.result("", []Fields{}), nil
		}
		if digest != "" && digest != mine {
			if _, err := try("same_tag", tag, digest); err != nil {
				return nil, err
			}
		}
	}
	scanned := len(entries)
	for _, next := range []string{newest.patch, newest.line} {
		if next == "" || next == tag {
			continue
		}
		digest := l.newest(next)
		if digest == "" {
			l.failed("registry")
		}
		if digest == "" || slices.Contains(seen, digest) {
			continue
		}
		scans++
		good, err := try("line", next, digest)
		if err != nil {
			return nil, err
		}
		scanned = len(entries)
		if good {
			break
		}
	}
	if newest.major != "" {
		entry := Fields{"ref": l.ref.WithTag(newest.major).String(), "digest": nil, "kind": "major", "better": false, "fixed_ids": []string{}, "fixes": nil, "added": nil, "left": nil, "eol": nil, "scanned_at": nil}
		if !better && scans < 2 && l.scansLeft() >= majorReserve {
			// It is only information, so its problems do not change the result.
			problem, needsLogin := l.problem, l.needsLogin
			if digest := l.newest(newest.major); digest != "" {
				if next, err := l.scan(digest); err == nil && next != nil {
					entry = l.policy.entry(l.ref.WithTag(newest.major), digest, "major", false, now.Findings, now.Findings, *next)
					entry["fixes_problems"] = l.policy.better(now, *next)
				}
			}
			l.problem, l.needsLogin = problem, needsLogin
		}
		entries = append(entries, entry)
	}
	status := "no_better"
	switch {
	case better:
		status = "ok"
	case l.needsLogin:
		status = "auth_required"
	case l.problem != "":
		status = "failed"
	case version == nil && scanned == 0:
		status = "cannot_compare"
	}
	return l.result(status, entries), nil
}

// base finds out which problems of a build come from its base image, and whether a newer one fixes them.
func (l *look) base(scan *store.Row) (Fields, error) {
	var from []Fields // nil: not known
	digest := l.ref.Digest
	done := func(status string, entries ...Fields) (Fields, error) {
		out := l.result(status, append([]Fields{}, entries...))
		out["attributable"], out["attributable_ids"], out["current_digest"] = nil, []string{}, nil
		if from != nil {
			out["attributable"], out["attributable_ids"] = len(from), ids(from, false)
		}
		if digest != "" {
			out["current_digest"] = digest
		}
		return out, nil
	}
	tag := l.ref.Tag
	if tag == "" {
		tag = "latest"
	}
	line, _ := versionOf(tag)
	_, version := versionOf(tag)
	comparable := digest == "" && version != nil
	if comparable {
		tags, ok := l.tags()
		if !ok {
			return done("")
		}
		line = newerTags(tag, tags).line
	}
	if digest == "" {
		digest = l.newest(tag)
	}
	next := digest
	if comparable && line != "" && line != tag && digest != "" {
		next = l.newest(line)
	}
	if digest == "" || next == "" {
		return done("")
	}
	now, err := l.scan(digest)
	if err != nil {
		return nil, err
	}
	if now == nil {
		return done("")
	}
	if !now.Truncated {
		mine := l.policy.filter(storedReport(scan).Findings, true)
		other := without(mine, now.Findings)
		from = slices.DeleteFunc(slices.Clone(mine), func(f Fields) bool {
			return slices.ContainsFunc(other, func(o Fields) bool {
				return keys(o)[0] == keys(f)[0] && o["package"] == f["package"] && o["version"] == f["version"]
			})
		})
	}
	if !comparable {
		return done("cannot_compare")
	}
	if next == digest {
		return done("no_better")
	}
	newest, err := l.scan(next)
	if err != nil {
		return nil, err
	}
	if newest == nil {
		return done("")
	}
	better := !now.Truncated && l.policy.better(*now, *newest)
	status := "no_better"
	if better {
		status = "ok"
	}
	return done(status, l.policy.entry(l.ref.WithTag(line), next, "line", better, from, now.Findings, *newest))
}

// scan matches an image from its registry. It returns nil and sets the problem when that fails.
func (l *look) scan(digest string) (*Report, error) {
	release, ok := acquire(l.ctx, l.a, l.server, 0)
	if !ok {
		if !l.last {
			return nil, errBusy
		}
		l.failed("lock_busy")
		return nil, nil
	}
	defer release()
	db, name := l.a.DB, strings.TrimPrefix(digest, "sha256:")
	sbom := db.One("image_sboms", "server_id = ? AND image_id = ?", l.server.ID(), digest)
	if sbom != nil {
		r, err := l.findings(name, maxFindings)
		if err == nil {
			db.Update(sbom, Fields{"last_used_at": store.Now()})
			return &r, nil
		}
		if !missingFile(err) {
			l.failed("scan")
			return nil, nil
		}
	}
	if l.size < 0 { // of the image that runs: the new one has about the same
		l.size = 0
		if imageID.MatchString(l.current) {
			if im, err := l.scanner.image(l.current); err == nil {
				l.size = im.size
			}
		}
	}
	if l.room(l.size) != nil {
		l.failed("disk")
		return nil, nil
	}
	if l.scansLeft() == 0 {
		l.failed("daily_limit")
		return nil, nil
	}
	db.Exec("UPDATE server_settings SET image_candidate_scans_today = image_candidate_scans_today + 1 WHERE server_id = ?", l.server.ID())
	ref := l.ref
	ref.Tag, ref.Digest = "", digest
	lines, err := l.sbomOfRegistry(ref, l.platform, name, l.login)
	if err == nil {
		_, err = l.must("sbom", l.syft+60, lines)
	}
	var o output
	if err == nil {
		o, err = l.must("packages", 360, l.packages(name))
	}
	if err != nil {
		l.failed("scan")
		return nil, nil
	}
	text, cut := o.text("packages")
	packages, truncated := Packages(text, maxPackages)
	if sbom == nil {
		sbom = db.New("image_sboms", Fields{"server_id": l.server.ID(), "image_id": digest})
	}
	for k, v := range (Fields{"platform": l.platform, "packages": packages, "packages_truncated": truncated || cut, "last_used_at": store.Now()}) {
		sbom.Set(k, v)
	}
	db.Save(sbom)
	r, err := l.findings(name, maxFindings)
	if err != nil {
		l.failed("scan")
		return nil, nil
	}
	return &r, nil
}

// scansLeft counts the images that the server may still get from registries today.
func (l *look) scansLeft() int64 {
	today := store.Now().Format(time.DateOnly)
	l.a.DB.Exec("UPDATE server_settings SET image_candidate_scans_today = 0, image_candidate_scans_date = ? WHERE server_id = ? AND (image_candidate_scans_date IS NULL OR substr(image_candidate_scans_date, 1, 10) < ?)", today, l.server.ID(), today)
	return max(0, dailyScans-store.ToInt(l.a.DB.Value("SELECT image_candidate_scans_today FROM server_settings WHERE server_id = ?", l.server.ID())))
}

func (l *look) tags() ([]string, bool) {
	var text string
	var ok bool
	if hub, proxy := l.ref.hub(); proxy {
		lines, _ := l.commands.tags(hub, "")
		o, code, err := l.run("tags", 90, lines)
		if text, _ = o.text("tags"); err != nil || code != 0 {
			l.failed("registry")
			return nil, false
		}
	} else if text, ok = l.ask("tags", func() ([]string, error) { return l.commands.tags(l.ref, l.login) }); !ok {
		return nil, false
	}
	tags := strings.Fields(text)
	l.cut = len(tags) > maxTags
	return tags, true
}

// newest returns the digest that the registry has for a tag now, or "".
func (l *look) newest(tag string) string {
	text, _ := l.ask("digest", func() ([]string, error) { return l.commands.digest(l.ref.WithTag(tag), "", l.login) })
	if text = strings.TrimSpace(text); imageID.MatchString(text) {
		return text
	}
	return ""
}

// ask sends a request without a login first. Only when that fails it reads the login of the server for this registry,
// which stays in memory for this search.
func (l *look) ask(step string, build func() ([]string, error)) (string, bool) {
	for {
		lines, err := build()
		if err != nil {
			l.failed("registry")
			return "", false
		}
		o, code, err := l.run(step, 90, lines)
		if err == nil && code == 0 {
			l.readable = l.readable || l.login == ""
			text, _ := o.text(step)
			return text, true
		}
		switch {
		case err != nil || code == 124 || code == 137:
		case o.tls[step]:
			l.failed("registry_tls")
		case l.asked || l.readable: // a login that did not help, or a problem of the registry
			l.needsLogin = l.needsLogin || l.login != "" && !l.readable
		default:
			l.asked = true
			config, _ := remote.RunRaw(l.ctx, l.a.Remote, l.server, `cat "$HOME/.docker/config.json" 2>/dev/null || true`)
			status, login := SingleRegistryConfig(config, l.ref.Registry)
			if status == "ok" {
				l.login = login
				continue
			}
			l.needsLogin = status == "helper" || !l.ref.Official()
		}
		l.failed("registry")
		return "", false
	}
}

// CandidateNote explains a check that found no better version.
func CandidateNote(image, server string, result Fields) string {
	ref, err := ParseRef(image)
	if err != nil {
		return ""
	}
	name := ref
	name.Tag, name.Digest = "", ""
	switch result["status"] {
	case "no_better":
		return "No newer version of " + name.String() + " is better yet. Jangada checks again every day."
	case "cannot_compare":
		return "Jangada cannot compare versions of this image. Check the image page for a newer version."
	case "auth_required":
		return "Cannot read the tags of " + name.String() + ". Log in to " + ref.Registry + " on " + server + "."
	case "failed":
		switch result["error"] {
		case "daily_limit":
			return "Daily limit of version checks reached on " + server + ". Jangada checks again tomorrow."
		case "registry_tls":
			return "Untrusted certificate on " + ref.Registry + ". Install its CA on " + server + "."
		}
		return "Jangada could not check for newer versions of " + name.String() + ". It tries again tomorrow."
	}
	return ""
}
