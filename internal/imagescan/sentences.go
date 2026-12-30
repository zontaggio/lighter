package imagescan

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/jangada/internal/store"
)

// Card is what the security page says about one image of a resource.
type Card struct {
	Name, Ref, Digest string // the name is that of a service in a Compose file, or of a part of a service
	Status, Label     string
	Lines             []string
	Problems          []Fields // the most important ones that the action fixes, or that have no fix
	More, Source      string   // how many problems follow, and how Jangada knows all this
	Action            *Action
	With              string // the image whose update also updates this one
	Others            []*Action
	Scan              *store.Row
}

const majorNote = " This is a major version change. Check for breaking changes."

// Cards returns a card for each image, the worst first, and a line about all of them.
func (r Result) Cards(db *store.DB) (header string, cards []Card) {
	noun := "this app"
	for _, x := range r.rows {
		status, reason := x.status()
		c := Card{Name: serviceOf(db, x.owner, x.ref), Ref: x.ref, Scan: x.scan, Status: status, Label: Labels[status]}
		if x.scan != nil {
			c.Digest = shortDigest(cmp.Or(x.scan.Str("repo_digest"), x.scan.Str("image_id")))
		}
		switch {
		case strings.HasPrefix(x.owner.T.Name, "service_"):
			noun = "this service"
		case x.owner.T.Name != "applications":
			noun = "this database"
		}
		if reason == "versions_unchecked" && db.Value("SELECT 1 FROM jobs WHERE key = ?", key("versions", x.scan)) != nil {
			c.Label, c.Lines = "Checking", []string{"Jangada is checking for newer versions of " + strings.Replace(x.subject(), "This", "this", 1) + "."}
		} else if len(r.rows) == 1 {
			c.Lines = append([]string{x.headline(noun)}, x.lines()...)
		} else {
			c.Lines = append([]string{x.sentence()}, append(x.advices(noun), x.lines()...)...)
		}
		var first *Action
		if strings.HasPrefix(status, "update_") {
			first, c.Action, c.Others = x.actions[0], x.actions[0], x.actions[1:]
		}
		if first != nil || status == "no_fix" {
			more := 0
			var top []Fields
			top, more = x.listed()
			for _, f := range top {
				row := finding(f, x, Policy{}, x.ref, x.owner.UUID())
				row["use"] = use(f)
				c.Problems = append(c.Problems, row)
			}
			c.More, c.Source = whyMore(more), x.provenance(first)
		}
		cards = append(cards, c)
	}
	slices.SortStableFunc(cards, func(a, b Card) int {
		return cmp.Or(slices.Index(Statuses, a.Status)-slices.Index(Statuses, b.Status), strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), strings.Compare(a.Ref, b.Ref))
	})
	// An update of several images has its button at the first of them.
	leads := map[*Action]string{}
	for i := range cards {
		c := &cards[i]
		for _, x := range r.Actions {
			if c.Action == nil || len(x.Parts) < 2 || !slices.ContainsFunc(x.Parts, func(p Part) bool {
				return len(c.Action.Parts) == 1 && p.Owner == c.Action.Parts[0].Owner && p.Ref == c.Action.Ref
			}) {
				continue
			}
			if c.With = leads[x]; c.With != "" {
				c.Action = nil
			} else {
				c.Action, leads[x] = x, c.Name
			}
			break
		}
	}
	if len(cards) > 1 {
		header = needingUpdate(int(r.Updates), len(cards))
	}
	return header, cards
}

// Labels name the statuses.
var Labels = map[string]string{"ok": "No action needed", "not_checked": "Not checked", "update_now": "Update now", "update_available": "Security update", "no_fix": "No fix yet", "check_needed": "Check needed"}

func needingUpdate(n, total int) string {
	switch n {
	case 0:
		return ""
	case 1:
		return fmt.Sprintf("1 of %d images needs an update", total)
	}
	return fmt.Sprintf("%d of %d images need an update", n, total)
}

// use says how likely attackers use a problem.
func use(f Fields) string {
	return []string{"", "likely to be exploited", "used by attackers"}[signal(f)]
}

func whyMore(n int) string {
	if n < 1 {
		return ""
	}
	return "and " + plural(n, "more problem") + " that this update fixes"
}

// shortDigest is the part of a digest that people compare.
func shortDigest(digest string) string {
	if at := strings.Index(digest, "sha256:"); at >= 0 {
		digest = digest[at+len("sha256:"):]
	}
	return digest[:min(12, len(digest))]
}

// ago says how long a time is past, in the largest unit that fits.
func ago(t time.Time) string {
	if t.IsZero() {
		return "a while ago"
	}
	past := int(store.Now().Sub(t).Seconds())
	for _, step := range []struct {
		size int
		unit string
	}{{365 * 86400, "year"}, {30 * 86400, "month"}, {7 * 86400, "week"}, {86400, "day"}, {3600, "hour"}, {60, "minute"}} {
		if n := past / step.size; n > 0 {
			return plural(n, step.unit) + " ago"
		}
	}
	return plural(max(past, 1), "second") + " ago"
}

func plural(n int, unit string) string {
	if n != 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s", n, unit)
}

// andList joins names: "a", "a and b", "a, b, and c".
func andList(names []string) string {
	if len(names) < 3 {
		return strings.Join(names, " and ")
	}
	return strings.Join(names[:len(names)-1], ", ") + ", and " + names[len(names)-1]
}

// why completes the sentence that asks for another check.
func (s *state) why(reason string) string {
	switch reason {
	case "images_unchecked":
		return fmt.Sprintf("%d of %d images were checked", s.scanned, s.images)
	case "stale":
		return "the last check was " + ago(s.checked)
	}
	return cmp.Or(map[string]string{"truncated": "the scan result was too large to read completely", "db_outdated": "the vulnerability database is out of date", "image_changed": "the running image is not the checked image",
		"versions_unchecked": "Jangada has not checked for newer versions yet"}[reason], "the last check is incomplete")
}

// problems counts what attackers use: "3 security problems that attackers are using".
func (s *state) problems() (n int, text string) {
	n, known, text := s.signalled, s.known, "a security problem"
	if s.advice() == "no_fix" {
		n, known = s.open, s.openKnown
	}
	if n > 1 {
		text = plural(n, "security problem")
	}
	if known > 0 {
		return n, text + " that attackers are using"
	}
	return n, text + " that attackers are likely to use"
}

func themOrIt(n int) string {
	if n == 1 {
		return "it"
	}
	return "them"
}

// headline explains the status of the only image of a resource.
func (s *state) headline(noun string) string {
	switch status, reason := s.status(); status {
	case "ok":
		return "No action needed."
	case "check_needed":
		return "Jangada needs to check this image again: " + s.why(reason) + "."
	case "update_now":
		return s.updateNow("This image", "A newer build of this image")
	case "update_available":
		return s.updateAvailable()
	case "no_fix":
		n, has := s.problems()
		if s.builder == s.open {
			return "This image has " + has + ". " + builderText
		}
		if state := s.fixState(); state != noFixYet {
			return "This image has " + has + ". " + state + " " + strings.Join(s.advices(noun), " ")
		}
		ignore := "ignore the problem if the affected part is not used"
		if n > 1 {
			ignore = "ignore the problems if the affected parts are not used"
		}
		return "This image has " + has + ", and no fixed version exists yet. Jangada checks every day and tells you when a fix is out. Until then, limit who can reach " + noun + ", or " + ignore + "."
	}
	return "This image has not been scanned yet."
}

func (s *state) updateNow(subject, build string) string {
	n, has := s.problems()
	x := s.actions[0]
	what, text := themOrIt(n), x.Sentence
	if x.signal > 0 && x.signal < n {
		what = fmt.Sprintf("%d of them", x.signal)
	}
	switch {
	case text == ownText:
	case x.Type == "update_image" && strings.HasPrefix(text, "Update "):
		text = strings.TrimSuffix(text, ".") + " to fix " + what + "."
	case x.Type == "pull_latest":
		text = build + " fixes " + what + ". " + pullIt(text)
	}
	return strings.TrimSpace(subject + " has " + has + ". " + text + " " + s.leavesEOL())
}

// pullIt is the half of a sentence about a newer build that says what to do.
func pullIt(text string) string {
	switch {
	case strings.Contains(text, "Redeploy this app to pull it."):
		return "Redeploy this app to pull it."
	case strings.HasSuffix(text, " and redeploy."):
		return "Pull it and redeploy."
	}
	return "Pull it and restart."
}

func (s *state) updateAvailable() string {
	x := s.actions[0]
	n, parts := x.severities()
	noun := "serious problem"
	if x.medium > 0 {
		noun = "problem"
	}
	text, major := strings.CutSuffix(x.Sentence, majorNote)
	if x.Type == "pull_latest" && text != ownText {
		text = "A newer build of this image is available. " + pullIt(text)
	}
	text += " This fixes " + plural(n, noun) + " (" + parts + ")."
	if major {
		text += majorNote
	}
	if eol := s.leavesEOL(); eol != "" {
		text += " " + eol
	}
	if s.open == 0 {
		text += " Attackers are not known to use " + themOrIt(n) + "."
	}
	return text
}

// severities counts what an action fixes: "1 critical, 2 high".
func (x *Action) severities() (n int, text string) {
	var parts []string
	for i, count := range []int{x.critical, x.high, x.medium} {
		if n += count; count > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", count, []string{"critical", "high", "medium"}[i]))
		}
	}
	return n, strings.Join(parts, ", ")
}

// leavesEOL is said when the first action moves the image to a system that still gets fixes.
func (s *state) leavesEOL() string {
	if s.eol == nil || !s.actions[0].eol {
		return ""
	}
	return "It moves off " + s.system() + ", which no longer gets security fixes."
}

func (s *state) system() string {
	return strings.TrimSpace(capital(store.String(s.eol["name"])) + " " + store.String(s.eol["version"]))
}

// subject names an image in a list. The tag of an image that Jangada builds is only a long commit.
func (s *state) subject() string {
	if s.scan != nil && !slices.Contains([]string{"pulled", "dockerimage"}, kindOf(s.scan, s.owner)) {
		return "This app"
	}
	return s.ref
}

// sentence explains the status of one image of several.
func (s *state) sentence() string {
	subject := s.subject()
	switch status, reason := s.status(); status {
	case "ok":
		return subject + " needs no action."
	case "check_needed":
		return subject + " needs another check: " + s.why(reason) + "."
	case "update_now":
		return s.updateNow(subject, "A newer build")
	case "update_available":
		return s.imageUpdate(subject)
	case "no_fix":
		_, has := s.problems()
		if s.builder == s.open {
			return subject + " has " + has + ". " + builderText
		}
		return subject + " has " + has + ". " + s.fixState()
	}
	return subject + " has not been checked yet."
}

func (s *state) imageUpdate(subject string) string {
	x := s.actions[0]
	n, parts := x.severities()
	only := ""
	if !strings.Contains(parts, ",") {
		only = strings.TrimLeft(parts, "0123456789 ")
	}
	problems := ""
	switch {
	case n == 1:
		problems = "a " + only + " problem"
		if only == "high" {
			problems = "a serious problem"
		}
	case only == "critical" || only == "medium":
		problems = fmt.Sprintf("%d %s problems", n, only)
	case x.medium > 0:
		problems = fmt.Sprintf("%d problems (%s)", n, parts)
	default:
		problems = fmt.Sprintf("%d serious problems (%s)", n, parts)
	}
	text, major := strings.CutSuffix(x.Sentence, majorNote)
	switch {
	case x.Type == "pull_latest" && text != ownText:
		out := subject + " has a newer build that fixes " + problems + "."
		if again := "Redeploy this app to pull it."; strings.Contains(text, again) {
			out += " " + again
		}
		text = out
	case x.Type == "update_image" && strings.HasPrefix(text, "Update to "):
		text = subject + " has " + problems + ". " + strings.TrimSuffix(text, ".") + " to fix " + themOrIt(n) + "."
	default:
		text = subject + " has " + problems + ". " + text
	}
	if major {
		text += majorNote
	}
	return strings.TrimSpace(text + " " + s.leavesEOL())
}

// advices follow the sentence of an image in a list: how urgent an update is, or what to do until a fix exists.
func (s *state) advices(noun string) []string {
	switch s.advice() {
	case "update_available":
		if n, _ := s.actions[0].severities(); s.open == 0 && n == 1 {
			return []string{"No known attacks on this problem."}
		} else if s.open == 0 {
			return []string{"No known attacks on these problems."}
		}
	case "no_fix":
		if s.builder == s.open {
			return nil
		}
		if s.open > 1 {
			return []string{"Until then, limit access to " + noun + ", or ignore problems in unused parts."}
		}
		return []string{"Until then, limit access to " + noun + ", or ignore the problem if the part is not used."}
	}
	return nil
}

// lines say what an update leaves.
func (s *state) lines() (out []string) {
	update := strings.HasPrefix(s.advice(), "update_")
	if s.open > 0 && update {
		use := "are likely to use"
		if s.openKnown > 0 {
			use = "are using"
		}
		if s.open == 1 {
			out = append(out, "One more problem that attackers "+use+" has no fix yet.")
		} else {
			out = append(out, fmt.Sprintf("%d more problems that attackers %s have no fix yet.", s.open, use))
		}
	}
	if s.eol != nil && !(update && s.actions[0].eol) {
		out = append(out, s.system()+" no longer gets security fixes.")
	}
	return out
}

// listed returns the problems that the card names, and how many more the first action fixes.
func (s *state) listed() (top []Fields, more int) {
	all := s.unfixed
	if strings.HasPrefix(s.advice(), "update_") {
		all = s.actions[0].findings
	}
	top = slices.SortedStableFunc(slices.Values(all), func(a, b Fields) int {
		score := func(f Fields) float64 {
			if f["cvssScore"] == nil {
				return -1
			}
			return number(f["cvssScore"])
		}
		return cmp.Or(signal(b)-signal(a), cmp.Compare(score(b), score(a)), slices.Index(Severities, store.String(a["severity"]))-slices.Index(Severities, store.String(b["severity"])), strings.Compare(store.String(a["displayId"]), store.String(b["displayId"])))
	})
	top = top[:min(3, len(top))]
	if s.advice() != "no_fix" {
		more = len(all) - len(top)
	}
	return top, more
}

const noFixYet = "No fixed version exists yet."

// upstream counts the packages of the named problems, and those with a fixed version that the image does not include.
func (s *state) upstream() (all, fixed int, ids map[string]bool) {
	top, _ := s.listed()
	ids = map[string]bool{}
	for _, f := range top {
		for _, id := range keys(f) {
			ids[id] = true
		}
	}
	for _, f := range storedReport(s.scan).Findings {
		if hits(f, ids) {
			all++
			if f["fixState"] == "fixed" && fixable(f) {
				fixed++
			}
		}
	}
	return all, fixed, ids
}

// fixState says what is known about a fix of an image without a better version.
func (s *state) fixState() string {
	all, fixed, ids := s.upstream()
	fixes, are := "the fix", "The fix is"
	if s.open > 1 {
		fixes, are = "the fixes", "The fixes are"
	}
	switch {
	case fixed == 0:
		return noFixYet
	case fixed < all:
		return "The image does not include some of the fixes yet."
	}
	check := candidateResult(s.scan)
	now, err := ParseRef(s.scan.Str("image_ref"))
	line := releaseLine(now.Tag, now.Tag)
	if err != nil || line == "" || check["status"] != "ok" && check["status"] != "no_better" {
		return "The image does not include " + fixes + " yet."
	}
	for _, e := range entries(check) {
		if e["kind"] != "major" && slices.ContainsFunc(texts(e["fixed_ids"]), func(id string) bool { return ids[strings.ToLower(id)] }) {
			return "The image does not include " + fixes + " yet."
		}
	}
	return are + " not in the newest " + now.WithTag("").String() + " " + line + " image yet."
}

var numbers = regexp.MustCompile(`^[^0-9]*(\d+(?:\.\d+)*)`)

// releaseLine is "8.x", or "8.0.x" when both tags are releases of the same minor version. A tag without a version has none.
func releaseLine(from, to string) string {
	parts := func(tag string) []string {
		if m := numbers.FindStringSubmatch(tag); m != nil {
			return strings.Split(m[1], ".")
		}
		return nil
	}
	a, b := parts(from), parts(to)
	switch {
	case len(b) == 0:
		return ""
	case len(a) > 2 && len(b) > 2 && a[0] == b[0] && a[1] == b[1] && from != to:
		return b[0] + "." + b[1] + ".x"
	}
	return b[0] + ".x"
}

func registryName(image string) string {
	ref, err := ParseRef(image)
	if err != nil {
		return "the registry"
	}
	return cmp.Or(map[string]string{"docker.io": "Docker Hub", "ghcr.io": "GitHub Container Registry", "quay.io": "Quay"}[ref.Registry], ref.Registry)
}

func agoText(v any) string {
	if t := store.ParseTime(store.String(v)); !t.IsZero() {
		return " " + ago(t)
	}
	return ""
}

// scannedNews is what the scan of a better version found. A better one never adds a problem that attackers use.
func scannedNews(e Fields) string {
	text := " Jangada scanned it" + agoText(e["scanned_at"]) + ": it fixes these problems and adds none that attackers use."
	switch n := store.ToInt(e["added"]); {
	case n == 1:
		text += " It has 1 other problem that attackers are not known to use."
	case n > 1:
		text += fmt.Sprintf(" It has %d other problems that attackers are not known to use.", n)
	}
	return text
}

// provenance says how Jangada knows that an action fixes the problems or, without one, that no fix exists. It only
// tells what the stored checks found.
func (s *state) provenance(x *Action) string {
	if x == nil {
		return s.noFixProvenance()
	}
	image, base := s.scan.Str("image_ref"), s.scan.Str("base_image_ref")
	switch x.Type {
	case "update_image", "pull_latest":
		line, entry := updates(s.scan)
		if x.Type == "update_image" {
			entry = line
		}
		if entry == nil {
			return ""
		}
		old, _ := ParseRef(image)
		intro := registryName(image) + " has a newer build of " + x.Target + "."
		if release := releaseLine(old.Tag, x.Target); x.Type == "update_image" {
			intro = x.Target + " is the newest " + release + " release on " + registryName(image) + "."
			if release == "" {
				intro = x.Target + " is the newest release of this line on " + registryName(image) + "."
			}
		}
		return intro + scannedNews(entry)
	case "change_base":
		if _, entry := betterBase(s.scan); entry != nil {
			return x.Target + " is the newest release of your base image." + scannedNews(entry)
		}
	case "upgrade_package", "upgrade_in_dockerfile":
		if x.fixedIn != "" {
			return "The advisory lists " + x.Target + " " + x.fixedIn + " as the first fixed version."
		}
	case "rebuild":
		return "The current " + strings.TrimSpace(cmp.Or(base, "base")+" image") + " already has the fixed system packages."
	}
	return ""
}

func (s *state) noFixProvenance() string {
	check, image := candidateResult(s.scan), s.scan.Str("image_ref")
	when := agoText(check["checked_at"])
	if s.builder == s.open || when == "" || check["status"] != "ok" && check["status"] != "no_better" {
		return ""
	}
	ref, _ := ParseRef(image)
	tag := cmp.Or(ref.Tag, "latest")
	var newer []string
	var major Fields
	for _, e := range entries(check) {
		name := ""
		switch to, _ := ParseRef(store.String(e["ref"])); e["kind"] {
		case "same_tag":
			name = "a newer build of " + tag
		case "line":
			name = to.Tag
		case "major":
			if _, scanned := e["fixes_problems"]; scanned && major == nil {
				major = e
			}
		}
		if name != "" && !slices.Contains(newer, name) {
			newer = append(newer, name)
		}
	}
	text := "Jangada checked " + registryName(image) + when + ": "
	switch line := releaseLine(tag, tag); {
	case len(newer) > 1:
		text += andList(newer) + " are newer, but not better."
	case len(newer) == 1:
		text += newer[0] + " is newer, but not better."
	case line == "":
		text += "you already run the newest build of " + tag + "."
	default:
		text += "you already run the newest " + line + " version."
	}
	return text + s.packages() + s.majorVersion(major)
}

// packages says where the problems are, and whether a fixed version of these packages exists.
func (s *state) packages() string {
	top, _ := s.listed()
	var names []string
	for _, f := range top {
		if name := store.String(f["package"]); name != "" && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return ""
	}
	text := " The problems are in "
	if s.open > len(top) {
		text = " The listed problems are in "
	} else if s.open == 1 {
		text = " The problem is in "
	}
	text += andList(names)
	switch all, fixed, _ := s.upstream(); {
	case all == 0:
		return text + "."
	case fixed == 0:
		return text + ", and no fixed version of " + themOrIt(len(names)) + " exists yet."
	case fixed == all:
		return text + ". Fixed versions exist, but the image does not include them yet."
	}
	return text + ". Some of them have a fixed version that the image does not include yet."
}

// majorVersion tells about a new major version. Jangada never offers one.
func (s *state) majorVersion(e Fields) string {
	if e == nil {
		return ""
	}
	top, _ := s.listed()
	ids, fixed := set(texts(e["fixed_ids"])), 0
	for _, f := range top {
		if hits(f, ids) {
			fixed++
		}
	}
	ref := store.String(e["ref"])
	if e["fixes_problems"] != true || fixed == 0 {
		return " The newest major version, " + ref + ", is not better either."
	}
	what := themOrIt(s.open)
	if fixed < len(top) {
		what = "some of them"
	}
	return " " + ref + ", a new major version, fixes " + what + ". Jangada does not change major versions for you, because they can need a data migration or code changes: read its upgrade notes first."
}

var databaseNames = map[string]string{"standalone_postgresqls": "PostgreSQL", "standalone_redis": "Redis", "standalone_mongodbs": "MongoDB", "standalone_mysqls": "MySQL", "standalone_mariadbs": "MariaDB", "standalone_keydbs": "KeyDB", "standalone_dragonflies": "Dragonfly", "standalone_clickhouses": "ClickHouse"}

// Warning is what a user must know before an update of a resource.
func (x *Action) Warning(r *store.Row) string {
	switch {
	case x.Type == "pull_latest":
		return "Jangada pulls exactly the build that it scanned, not a build pushed after the check. The settings keep " + x.Image + ", so later restarts pull its newest build as usual."
	case r.T.Name == "services":
		return "One-click services pin versions that work together. Check the service template before you update."
	case r.T.Name == "applications" && r.Str("build_pack") == "dockercompose":
		return "Jangada redeploys the app with the new image. Your compose file in Git does not change: Jangada keeps using the new image until the file names another one."
	case r.T.Name == "applications":
		return "Jangada redeploys the app with the new image."
	}
	from, _ := ParseRef(x.Image)
	if name, major := databaseNames[r.T.Name], majorOf(x.Target); name != "" && major != "" && major == majorOf(from.Tag) {
		return patchRelease(name, major)
	}
	return "Check the release notes. Some updates need a data migration."
}

func patchRelease(name, major string) string {
	return "This is a patch release of " + name + " " + major + ". Your data stays as it is. The database restarts and is unavailable for a few seconds."
}
