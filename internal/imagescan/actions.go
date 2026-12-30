package imagescan

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"jangada/internal/app"
	"jangada/internal/store"
)

// Action fixes problems of a scanned image. Its type is one of actionTypes.
type Action struct {
	Type, Sentence string
	Target, Copy   string
	Image, Ref     string // the scanned image, and the version that replaces it
	Button         bool   // Coolify can do it
	Parts          []Part // the images that it updates

	pkg, fixedIn                             string
	versions                                 []string
	signal, critical, high, medium, relevant int
	eol                                      bool
}

// Part is one image of an update: a newer tag, or with a digest the newer build of the same tag.
type Part struct {
	Owner            *store.Row
	Image, Ref, Name string
	Digest           string
}

// Key identifies an action until another scan or check changes it.
func (x *Action) Key() string {
	text := x.Type + "|" + x.Image + "|" + x.Target
	for _, p := range x.Parts {
		text += "|" + p.Owner.UUID() + "|" + p.Ref + "|" + p.Digest
	}
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:8])
}

var actionTypes = []string{"update_image", "pull_latest", "change_base", "rebuild", "upgrade_in_dockerfile", "upgrade_package", "rebuild_in_ci"}

const (
	ownText     = "Update Jangada to get a newer version."
	builderText = "A fix exists, but it reaches this app only with a builder update in a Jangada release. To choose the base image yourself, use the Dockerfile build pack."
)

var osPackages = []string{"apk", "deb", "rpm"}
var languagePackages = []string{"npm", "python", "go-module", "java-archive", "gem", "php-composer", "rust-crate", "dotnet"}

func set(ids []string) map[string]bool {
	out := map[string]bool{}
	for _, id := range ids {
		out[strings.ToLower(id)] = true
	}
	return out
}

func texts(v any) (out []string) {
	for _, item := range list(v) {
		out = append(out, store.String(item))
	}
	return out
}

func hits(f Fields, ids map[string]bool) bool {
	return slices.ContainsFunc(keys(f), func(id string) bool { return ids[id] })
}

func fixable(f Fields) bool { return store.String(f["fixedIn"]) != "" }

// kindOf tells who can change an image: pulled by Coolify, or built by the team, by a Dockerfile, a Compose file or a
// builder.
func kindOf(scan, owner *store.Row) string {
	if owner.T.Name != "applications" || !scan.Bool("builds_image") {
		return "pulled"
	}
	switch pack := owner.Str("build_pack"); pack {
	case "dockerimage", "dockerfile", "dockercompose":
		return pack
	}
	return "builder"
}

func entries(check Fields) (out []Fields) {
	for _, v := range list(check["entries"]) {
		if e, ok := v.(Fields); ok {
			out = append(out, e)
		}
	}
	return out
}

// updates returns the better version of the same line and the better build of the same tag. A major version is never one.
func updates(scan *store.Row) (line, build Fields) {
	now, err := ParseRef(scan.Str("image_ref"))
	if err != nil || now.Digest != "" {
		return nil, nil
	}
	for _, e := range entries(scan.Map("candidates")) {
		ref, err := ParseRef(store.String(e["ref"]))
		if err != nil || e["better"] != true || ref.Name() != now.Name() || ref.Tag == "" {
			continue
		}
		same := ref.Tag == cmp.Or(now.Tag, "latest")
		if e["kind"] == "line" && !same && line == nil {
			line = e
		}
		if e["kind"] == "same_tag" && same && build == nil {
			build = e
		}
	}
	return line, build
}

// betterBase returns a newer base image with the name as the Dockerfile writes it.
func betterBase(scan *store.Row) (string, Fields) {
	from := scan.Str("base_image_ref")
	base, _ := scan.Map("candidates")["base"].(Fields)
	now, err := ParseRef(from)
	if err != nil || base["status"] != "ok" || base["image"] != from || now.Tag == "" {
		return "", nil
	}
	for _, e := range entries(base) {
		ref, err := ParseRef(store.String(e["ref"]))
		if err == nil && e["kind"] == "line" && e["better"] == true && ref.Tag != "" && ref.Tag != now.Tag && ref.Name() == now.Name() {
			return withoutTag(from) + ":" + ref.Tag, e
		}
	}
	return "", nil
}

// survivors are the problems that the latest build without cache did not remove, so another one does not help.
func survivors(db *store.DB, scan, owner *store.Row) map[string]bool {
	const where = "resource_type = ? AND resource_id = ? AND status = 'completed' AND "
	class := app.Class(owner.T.Name)
	rebuilt := db.One("image_scans", where+"id <= ? AND deployment_queue_id IN (SELECT id FROM application_deployment_queues WHERE pull_request_id = 0 AND force_rebuild = 1) ORDER BY id DESC", class, owner.ID(), scan.ID())
	if rebuilt == nil {
		return nil
	}
	before := db.One("image_scans", where+"id < ? AND (deployment_queue_id IS NULL OR deployment_queue_id IN (SELECT id FROM application_deployment_queues WHERE pull_request_id = 0)) ORDER BY id DESC", class, owner.ID(), rebuilt.ID())
	if before == nil {
		return nil
	}
	old := set(ids(storedReport(before).Findings, true))
	left := map[string]bool{}
	for _, f := range storedReport(rebuilt).Findings {
		if hits(f, old) {
			for _, id := range keys(f) {
				left[id] = true
			}
		}
	}
	return left
}

// state is what one image needs, or all images of a resource together.
type state struct {
	actions                  []*Action
	fixed                    map[string]bool // the problems that an action fixes
	signalled, known         int             // problems that attackers use or probably use, and that they use, with a fix
	open, openKnown          int             // the same without a fix
	builder                  int             // of these, fixed by a newer builder
	relevant                 int
	critical, high, medium   int
	eol                      Fields
	reasons                  []string
	checked                  time.Time
	images, scanned, unknown int
}

func inspect(db *store.DB, scan, owner *store.Row, p Policy) *state {
	report := storedReport(scan)
	s := &state{fixed: map[string]bool{}, checked: scan.Time("scanned_at"), images: 1, scanned: 1}
	kind := kindOf(scan, owner)
	var line, build, base Fields
	newBase := ""
	fromBase, known := map[string]bool{}, true
	switch kind {
	case "pulled", "dockerimage":
		line, build = updates(scan)
	case "dockerfile":
		newBase, base = betterBase(scan)
		if image := scan.Str("base_image_ref"); image != "" {
			check, _ := scan.Map("candidates")["base"].(Fields)
			known = check["image"] == image && check["attributable"] != nil
			fromBase = set(texts(check["attributable_ids"]))
		}
	}
	lineFixes, buildFixes, baseFixes := set(texts(line["fixed_ids"])), set(texts(build["fixed_ids"])), set(texts(base["fixed_ids"]))
	var survived map[string]bool
	plans := map[string]*Action{}
	plan := func(typ, pkg string) *Action {
		x := plans[typ+":"+pkg]
		if x == nil {
			x = &Action{Type: typ, pkg: pkg, Image: scan.Str("image_ref")}
			plans[typ+":"+pkg] = x
			s.actions = append(s.actions, x)
		}
		return x
	}
	seen := map[string]bool{}
	relevantAny := false
	for _, f := range p.filter(report.Findings, false) {
		relevantAny = true
		id, typ := keys(f)[0], strings.ToLower(store.String(f["type"]))
		inBase, system := hits(f, fromBase), slices.Contains(osPackages, typ)
		name := ""
		switch {
		case hits(f, lineFixes):
			name = "update_image"
		case hits(f, buildFixes):
			name = "pull_latest"
		case inBase && hits(f, baseFixes):
			name = "change_base"
		case kind == "dockerfile" && system && fixable(f) && known && !inBase:
			if survived == nil {
				if survived = survivors(db, scan, owner); survived == nil {
					survived = map[string]bool{}
				}
			}
			name = "rebuild"
			if hits(f, survived) {
				name = "upgrade_in_dockerfile"
			}
		case kind != "pulled" && fixable(f) && known && !inBase && slices.Contains(languagePackages, typ):
			name = "upgrade_package"
		case kind == "dockerimage" && system && fixable(f):
			name = "rebuild_in_ci"
		}
		exploited := signal(f)
		if name == "" {
			if !seen[id] && exploited > 0 {
				s.open++
				if exploited == 2 {
					s.openKnown++
				}
				if kind == "builder" && system && fixable(f) {
					s.builder++
				}
			}
			seen[id] = true
			continue
		}
		pkg := ""
		if strings.HasPrefix(name, "upgrade_") {
			pkg = store.String(f["package"])
		}
		x := plan(name, pkg)
		s.fixed[id] = true
		if pkg != "" {
			x.fixedIn = higher(x.fixedIn, store.String(f["fixedIn"]))
			x.versions = append(x.versions, store.String(f["version"]))
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		x.relevant++
		s.relevant++
		if exploited > 0 {
			x.signal++
			s.signalled++
		}
		if exploited == 2 {
			s.known++
		}
		switch f["severity"] {
		case "critical":
			x.critical++
			s.critical++
		case "high":
			x.high++
			s.high++
		case "medium":
			x.medium++
			s.medium++
		}
	}
	if report.EOL != nil {
		s.eol = Fields{"name": store.String(report.EOL["name"]), "version": store.String(report.EOL["version"]), "fixed": false}
		for _, option := range []struct {
			name  string
			entry Fields
		}{{"update_image", line}, {"pull_latest", build}, {"change_base", base}} {
			if option.entry != nil && option.entry["eol"] == nil { // counts as one critical problem
				x := plan(option.name, "")
				x.eol, s.eol["fixed"] = true, true
				x.critical++
				x.relevant++
				s.critical++
				s.relevant++
				break
			}
		}
	}
	own := owner.ID() == 0 || owner.Has("service_id") && owner.Int("service_id") == 0
	compose := owner.T.Name == "applications" && owner.Str("build_pack") == "dockercompose"
	blocked := (line != nil || build != nil) && blockedReason(db, scan, owner) != ""
	name := owner.Str("name")
	if owner.Has("human_name") && !owner.Blank("human_name") {
		name = owner.Str("human_name")
	}
	for _, x := range s.actions {
		entry := line
		if x.Type == "pull_latest" {
			entry = build
		}
		switch x.Type {
		case "update_image", "pull_latest":
			ref, _ := ParseRef(store.String(entry["ref"]))
			x.Ref, x.Target, x.Button = store.String(entry["ref"]), ref.Tag, !own && !blocked
			part := Part{Owner: owner, Image: x.Image, Ref: x.Ref, Name: name}
			if x.Type == "pull_latest" {
				part.Digest = store.String(entry["digest"])
			}
			x.Parts = []Part{part}
		case "change_base":
			x.Target, x.Copy = newBase, "FROM "+newBase
		case "rebuild":
			x.Button = !own
		case "upgrade_package", "upgrade_in_dockerfile":
			x.Target = x.pkg
		}
		x.Sentence = map[string]string{
			"update_image": "Update to " + x.Target + ".", "pull_latest": "Pull the newer build of " + x.Ref + " and restart.", "change_base": "Change the base image to " + newBase + " in your Dockerfile, then redeploy.",
			"rebuild": "Rebuild without cache to get the fixed system packages.", "upgrade_in_dockerfile": "Upgrade " + x.pkg + " to " + x.fixedIn + " or later in your Dockerfile.",
			"upgrade_package": "Upgrade " + x.pkg + " to " + x.fixedIn + " or later, then redeploy.", "rebuild_in_ci": "Rebuild the image in your CI, then redeploy.",
		}[x.Type]
		switch {
		case x.Ref != "" && own:
			x.Sentence = ownText
		case x.Type == "update_image" && compose && blocked:
			x.Sentence = "Change the version to " + x.Target + " in the compose file of this app, then redeploy."
		case x.Type == "pull_latest" && compose && blocked:
			x.Sentence = "A newer build of this image fixes it. Redeploy this app to pull it."
		case x.Type == "pull_latest" && compose:
			x.Sentence = strings.TrimSuffix(x.Sentence, "restart.") + "redeploy."
		case x.Type == "upgrade_package":
			x.Copy = x.pkg + " " + x.fixedIn
			if to := majorOf(x.fixedIn); slices.ContainsFunc(x.versions, func(v string) bool { from := majorOf(v); return to != "" && from != "" && from != to }) {
				x.Sentence += " This is a major version change. Check for breaking changes."
			}
		}
	}
	for reason, found := range map[string]bool{
		"truncated":          report.Truncated,
		"db_outdated":        !scan.Null("grype_db_built_at") && scan.Time("grype_db_built_at").Before(s.checked.AddDate(0, 0, -5)),
		"image_changed":      runsOther(db, scan, owner),
		"versions_unchecked": (relevantAny || s.eol != nil) && !versionsChecked(scan, owner),
	} {
		if found {
			s.reasons = append(s.reasons, reason)
		}
	}
	return s
}

var leadingNumber = regexp.MustCompile(`^[vV]?(\d+)`)

func majorOf(v string) string {
	if m := leadingNumber.FindStringSubmatch(v); m != nil {
		return m[1]
	}
	return ""
}

var versionParts = regexp.MustCompile(`\d+|[A-Za-z]+`)

// higher returns the later of two versions of a package. A value that is no version loses.
func higher(a, b string) string {
	if a == "" || majorOf(a) == "" && majorOf(b) != "" {
		return b
	}
	if majorOf(b) == "" {
		return a
	}
	x, y := versionParts.FindAllString(strings.TrimLeft(a, "vV"), -1), versionParts.FindAllString(strings.TrimLeft(b, "vV"), -1)
	at := func(parts []string, i int) (rank, number int, text string) {
		if i >= len(parts) {
			return 1, 0, "" // after a pre-release such as rc1 and before another number
		}
		if n, err := strconv.Atoi(parts[i]); err == nil {
			return 2, n, ""
		}
		return 0, 0, parts[i]
	}
	for i := range max(len(x), len(y)) {
		r1, n1, t1 := at(x, i)
		r2, n2, t2 := at(y, i)
		if c := cmp.Or(r2-r1, n2-n1, strings.Compare(t2, t1)); c != 0 {
			if c > 0 {
				return b
			}
			return a
		}
	}
	return a
}

// runsOther tells from the configuration whether the resource now runs another image than the scanned one.
func runsOther(db *store.DB, scan, owner *store.Row) bool {
	image := ""
	if owner.T.Name == "applications" {
		switch owner.Str("build_pack") {
		case "dockercompose":
			return false
		case "dockerimage":
			if !owner.Blank("docker_registry_image_name") {
				image = dockerImage(owner)
			}
		default:
			commit := func(v string) string {
				if v = strings.TrimSpace(v); v == "HEAD" || v == "latest" {
					return ""
				}
				return v
			}
			running := commit(store.String(db.Value("SELECT \"commit\" FROM application_deployment_queues WHERE id = ?", latestDeployment(db, owner))))
			scanned := commit(store.String(db.Value("SELECT \"commit\" FROM application_deployment_queues WHERE id = ?", scan.Get("deployment_queue_id"))))
			if ref, err := ParseRef(scan.Str("image_ref")); scanned == "" && err == nil {
				scanned = commit(ref.Tag)
			}
			return running != "" && scanned != "" && !strings.HasPrefix(running, scanned) && !strings.HasPrefix(scanned, running)
		}
	} else {
		image = configured(db, owner)
	}
	old := strings.TrimSpace(scan.Str("image_ref"))
	if image == "" || old == "" {
		return false
	}
	now, err := ParseRef(image)
	was, err2 := ParseRef(old)
	switch {
	case err != nil || err2 != nil:
		return image != old
	case now.Name() != was.Name():
		return true
	case was.Digest != "":
		return now.Digest != "" && now.Digest != was.Digest
	}
	return now.Digest != "" || cmp.Or(now.Tag, "latest") != cmp.Or(was.Tag, "latest")
}

// versionsChecked tells whether the look for newer versions has a result. One that only the user can unblock counts.
func versionsChecked(scan, owner *store.Row) bool {
	settled := func(c Fields) bool {
		switch c["status"] {
		case "ok", "no_better", "cannot_compare", "auth_required":
			return true
		}
		return c["status"] == "failed" && (c["error"] == "daily_limit" || c["error"] == "registry_tls")
	}
	check, pack := scan.Map("candidates"), ""
	if owner.T.Name == "applications" {
		pack = owner.Str("build_pack")
	}
	if (pack == "" || pack == "dockerimage" || pack == "dockercompose" && !scan.Null("builds_image") && !scan.Bool("builds_image")) && !settled(check) {
		return false
	}
	if image := scan.Str("base_image_ref"); pack == "dockerfile" && image != "" {
		base, _ := check["base"].(Fields)
		return base["image"] == image && settled(base) && base["attributable"] != nil
	}
	return true
}

func (s *state) add(o *state) {
	s.actions = append(s.actions, o.actions...)
	s.signalled, s.known, s.open, s.openKnown = s.signalled+o.signalled, s.known+o.known, s.open+o.open, s.openKnown+o.openKnown
	s.builder, s.relevant, s.critical, s.high, s.medium = s.builder+o.builder, s.relevant+o.relevant, s.critical+o.critical, s.high+o.high, s.medium+o.medium
	s.images, s.scanned = s.images+o.images, s.scanned+o.scanned
	if o.eol != nil && (s.eol == nil || s.eol["fixed"] == true && o.eol["fixed"] != true) {
		s.eol = o.eol
	}
	s.reasons = append(s.reasons, o.reasons...)
	if o.scanned > 0 && (s.checked.IsZero() || o.checked.Before(s.checked)) {
		s.checked = o.checked
	}
}

// merge joins the updates of a service whose images have the same tag now and get the same new one.
func merge(actions []*Action) (out []*Action) {
	groups := map[string]*Action{}
	for _, x := range actions {
		from, err := ParseRef(x.Image)
		key := cmp.Or(from.Tag, "latest") + "|" + x.Target
		first := groups[key]
		if x.Type != "update_image" || x.Sentence == ownText || err != nil || from.Digest != "" {
			out = append(out, x)
			continue
		}
		if first == nil {
			joined := *x
			groups[key] = &joined
			out = append(out, &joined)
			continue
		}
		first.Parts = append(first.Parts, x.Parts...)
		first.Button = first.Button && x.Button
		first.eol = first.eol || x.eol
		first.signal, first.critical, first.high, first.medium, first.relevant = first.signal+x.signal, first.critical+x.critical, first.high+x.high, first.medium+x.medium, first.relevant+x.relevant
		var names []string
		for _, p := range first.Parts {
			if !slices.Contains(names, p.Name) {
				names = append(names, p.Name)
			}
		}
		if last := len(names) - 1; last > 0 {
			first.Sentence = "Update " + strings.Join(names[:last], ", ") + " and " + names[last] + " to " + x.Target + "."
		}
	}
	return out
}

// sortActions puts the action that fixes the most first.
func sortActions(actions []*Action) {
	slices.SortStableFunc(actions, func(a, b *Action) int {
		return cmp.Or(b.signal-a.signal, b.critical+b.high-a.critical-a.high, b.medium-a.medium, slices.Index(actionTypes, a.Type)-slices.Index(actionTypes, b.Type))
	})
}

var reasonOrder = []string{"images_unchecked", "truncated", "stale", "db_outdated", "image_changed", "versions_unchecked"}

// status returns what to do, and the reason when a new check must come first.
func (s *state) status() (status, reason string) {
	if s.scanned == 0 {
		return "not_checked", "not_scanned"
	}
	reasons := s.reasons
	if s.checked.Before(store.Now().AddDate(0, 0, -2)) {
		reasons = append(reasons, "stale")
	}
	if s.scanned < s.images {
		reasons = append(reasons, "images_unchecked")
	}
	for _, r := range reasonOrder {
		if slices.Contains(reasons, r) {
			return "check_needed", r
		}
	}
	return s.advice(), ""
}

func (s *state) advice() string {
	switch {
	case s.signalled > 0:
		return "update_now"
	case s.relevant > 0:
		return "update_available"
	case s.open > 0:
		return "no_fix"
	}
	return "ok"
}

func ago(t time.Time) string {
	n, unit := int(store.Now().Sub(t).Hours()), "hour"
	for _, step := range []struct {
		size int
		unit string
	}{{24, "day"}, {7, "week"}} {
		if n < step.size {
			break
		}
		n, unit = n/step.size, step.unit
	}
	return plural(n, unit) + " ago"
}

func plural(n int, unit string) string {
	if n != 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s", n, unit)
}

func (s *state) why(reason string) string {
	switch reason {
	case "images_unchecked":
		return fmt.Sprintf("%d of %d images were checked", s.scanned, s.images)
	case "stale":
		return "the last check was " + ago(s.checked)
	}
	return map[string]string{"truncated": "the scan result was too large to read completely", "db_outdated": "the vulnerability database is out of date", "image_changed": "the running image is not the checked image", "versions_unchecked": "Jangada has not checked for newer versions yet"}[reason]
}

// headline explains the status in one or two sentences.
func (s *state) headline() string {
	status, reason := s.status()
	n := s.signalled
	if status == "no_fix" {
		n = s.open
	}
	problems, it, use := "a security problem", "it", "are likely to use"
	if n > 1 {
		problems, it = fmt.Sprintf("%d security problems", n), "them"
	}
	if status == "update_now" && s.known > 0 || status == "no_fix" && s.openKnown > 0 {
		use = "are using"
	}
	has := "This image has " + problems + " that attackers " + use
	var first *Action
	if len(s.actions) > 0 {
		first = s.actions[0]
	}
	switch status {
	case "ok":
		return "No action needed."
	case "check_needed":
		return "Jangada needs to check this image again: " + s.why(reason) + "."
	case "no_fix":
		if s.builder == s.open {
			return has + ". " + builderText
		}
		ignore := "ignore the problem if the affected part is not used"
		if n > 1 {
			ignore = "ignore the problems if the affected parts are not used"
		}
		return has + ", and no fixed version exists yet. Jangada checks every day and tells you when a fix is out. Until then, limit who can reach this app, or " + ignore + "."
	case "update_now":
		what := it
		if first.signal > 0 && first.signal < n {
			what = fmt.Sprintf("%d of them", first.signal)
		}
		if text, ok := strings.CutSuffix(first.Sentence, "."); ok && first.Type == "update_image" && first.Sentence != ownText && strings.HasPrefix(text, "Update ") {
			return has + ". " + text + " to fix " + what + "."
		}
		return has + ". " + first.Sentence
	case "update_available":
		var parts []string
		for _, c := range []struct {
			n    int
			name string
		}{{first.critical, "critical"}, {first.high, "high"}, {first.medium, "medium"}} {
			if c.n > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", c.n, c.name))
			}
		}
		n := first.critical + first.high + first.medium
		text := first.Sentence + " This fixes " + plural(n, "problem") + " (" + strings.Join(parts, ", ") + ")."
		if s.open == 0 {
			if it = "them"; n == 1 {
				it = "it"
			}
			text += " Attackers are not known to use " + it + "."
		}
		return text
	}
	return "This image has not been scanned yet."
}

// security is the answer of the API for a resource.
func (s *state) security(off any) Fields {
	status, reason := s.status()
	var action, why, checked, eol any
	if s.eol != nil {
		eol = s.eol
	}
	if reason != "" {
		why = reason
	}
	if off != nil {
		status, why = "not_checked", off
	}
	if status != "not_checked" {
		checked = s.checked.Format(time.RFC3339)
	}
	switch status {
	case "update_now", "update_available":
		action = s.actions[0].Sentence
	case "no_fix":
		if action = "No fix released yet. Jangada checks daily."; s.builder == s.open {
			action = "Needs a builder update in a Jangada release."
		}
	case "check_needed":
		action = "Check again: " + s.why(reason) + "."
	case "not_checked":
		if action = "This image has not been scanned yet."; off != nil {
			action = map[any]string{"server": "Image scanning is off for this server.", "application": "Image scanning is off for this app."}[off]
		}
	}
	problems, exploited := 0, false
	switch s.advice() {
	case "update_now":
		problems, exploited = s.signalled, s.known > 0
	case "update_available":
		problems = s.critical + s.high + s.medium
	case "no_fix":
		problems, exploited = s.open, s.openKnown > 0
	}
	actions := []any{}
	optional := func(v string) any {
		if v == "" {
			return nil
		}
		return v
	}
	for _, x := range s.actions {
		actions = append(actions, Fields{"type": x.Type, "sentence": x.Sentence, "target": optional(x.Target), "copy": optional(x.Copy), "image": optional(x.Image), "ref": optional(x.Ref)})
	}
	label := map[string]string{"ok": "No action needed", "not_checked": "Not checked", "update_now": "Update now", "update_available": "Security update", "no_fix": "No fix yet", "check_needed": "Check needed"}[status]
	return Fields{"status": status, "label": label, "action": action, "check_reason": why, "problem_count": problems, "exploited_count": s.signalled + s.open, "any_exploited": exploited,
		"critical_count": s.critical, "high_count": s.high, "medium_count": s.medium, "eol": eol, "checked_at": checked, "actions": actions}
}

// uncheckedImages counts the images of a Compose application whose current deployment has no result for them.
func uncheckedImages(db *store.DB, owner *store.Row, current []*store.Row) (n int) {
	if owner.T.Name != "applications" || owner.Str("build_pack") != "dockercompose" || len(current) == 0 {
		return 0
	}
	rows := current
	if !current[0].Null("deployment_queue_id") {
		rows = db.All("image_scans", "deployment_queue_id = ? AND resource_type = ? AND resource_id = ?", current[0].Get("deployment_queue_id"), app.Class(owner.T.Name), owner.ID())
	}
	seen := map[string]bool{}
	for _, row := range rows {
		seen[imageName(row.Str("image_ref"))] = true
		if row.Str("status") != "completed" {
			n++
		}
	}
	for _, ref := range composeImages(db, owner, composeServices(owner), false) {
		if name := imageName(ref); !seen[name] {
			seen[name] = true
			n++
		}
	}
	return n
}
