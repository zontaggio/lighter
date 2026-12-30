package imagescan

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"jangada/internal/store"
)

func matchesFinding(ids []any, f Fields) bool {
	for _, v := range ids {
		id := store.String(v)
		if id != "" && (strings.EqualFold(id, store.String(f["id"])) || slices.ContainsFunc(list(f["aliases"]), func(a any) bool { return strings.EqualFold(id, store.String(a)) })) {
			return true
		}
	}
	return false
}

// Only candidates from the same release line or a rebuild of the current
// tag can be recommended. Prefer a new tag if both resolve this finding.
func candidate(entries []any, f Fields) Fields {
	for _, kind := range []string{"line", "same_tag"} {
		for _, v := range entries {
			entry, _ := v.(Fields)
			if entry["kind"] != kind || entry["better"] != true || store.String(entry["ref"]) == "" {
				continue
			}
			if f == nil && entry["eol"] == nil || f != nil && matchesFinding(list(entry["fixed_ids"]), f) {
				return entry
			}
			break
		}
	}
	return nil
}

func recommendation(owner, scan *store.Row, f Fields, survived []any) Fields {
	pack := ""
	if scan.Bool("builds_image") && owner.T.Name == "applications" {
		pack = owner.Str("build_pack")
	}
	choices := scan.Map("candidates")
	action := Fields{"image": scan.Str("image_ref"), "parts": []any{}, "fixed_ids": []any{}, "button": false, "target": nil, "copy": nil, "ref": nil}
	if f != nil {
		action["fixed_ids"] = []any{f["id"]}
	}
	if pack == "" || pack == "dockerimage" {
		if entry := candidate(list(choices["entries"]), f); entry != nil {
			ref := store.String(entry["ref"])
			tag := ref[strings.LastIndex(ref, ":")+1:]
			action["target"], action["ref"], action["button"] = tag, ref, true
			action["type"], action["sentence"] = "update_image", "Update to "+tag+"."
			if entry["kind"] == "same_tag" {
				action["type"], action["sentence"] = "pull_latest", "Pull the newer build of "+ref+" and restart."
			}
			if owner.ID() == 0 || owner.Has("service_id") && owner.Int("service_id") == 0 {
				action["button"], action["sentence"] = false, "Update Coolify to get a newer version."
			} else if owner.Str("build_pack") == "dockercompose" {
				action["button"] = false
				if entry["kind"] == "line" {
					action["sentence"] = "Change the version to " + tag + " in the compose file of this app, then redeploy."
				} else {
					action["sentence"] = "Pull the newer build of " + ref + " and redeploy."
				}
			}
			return action
		}
	}
	if pack == "" {
		return nil
	}
	if pack == "dockerfile" && !scan.Blank("base_image_ref") {
		base, _ := choices["base"].(Fields)
		if base["image"] != scan.Str("base_image_ref") || base["attributable"] == nil {
			return nil
		}
		if f == nil || matchesFinding(list(base["attributable_ids"]), f) {
			entry := candidate(list(base["entries"]), f)
			if entry == nil || entry["kind"] != "line" || base["status"] != "ok" {
				return nil
			}
			ref := store.String(entry["ref"])
			from := scan.Str("base_image_ref")
			i, j := strings.LastIndexByte(from, ':'), strings.LastIndexByte(ref, ':')
			if i <= strings.LastIndexByte(from, '/') || j <= strings.LastIndexByte(ref, '/') || strings.Contains(from+ref, "@") || strings.TrimPrefix(from[:i], "docker.io/library/") != strings.TrimPrefix(ref[:j], "docker.io/library/") || from[i:] == ref[j:] {
				return nil
			}
			ref = from[:i] + ref[j:]
			action["target"], action["copy"] = ref, "FROM "+ref
			action["type"], action["sentence"] = "change_base", "Change the base image to "+ref+" in your Dockerfile, then redeploy."
			return action
		}
	}
	fixed := store.String(f["fixedIn"])
	if fixed == "" || f["fixState"] != "fixed" {
		return nil
	}
	switch strings.ToLower(store.String(f["type"])) {
	case "apk", "deb", "rpm":
		switch pack {
		case "dockerfile":
			if matchesFinding(survived, f) {
				pkg := store.String(f["package"])
				action["type"], action["sentence"], action["target"] = "upgrade_in_dockerfile", "Upgrade "+pkg+" to "+fixed+" or later in your Dockerfile.", pkg
				return action
			}
			action["type"], action["sentence"], action["button"] = "rebuild", "Rebuild without cache to get the fixed system packages.", owner.ID() != 0
		case "dockerimage":
			action["type"], action["sentence"] = "rebuild_in_ci", "Rebuild the image in your CI, then redeploy."
		default:
			return nil
		}
	case "npm", "python", "go-module", "java-archive", "gem", "php-composer", "rust-crate", "dotnet":
		pkg := store.String(f["package"])
		sentence := "Upgrade " + pkg + " to " + fixed + " or later, then redeploy."
		old, next := major.FindString(store.String(f["version"])), major.FindString(fixed)
		if old != "" && next != "" && strings.TrimLeft(old, "vV") != strings.TrimLeft(next, "vV") {
			sentence += " This is a major version change. Check for breaking changes."
		}
		action["type"], action["sentence"], action["target"], action["copy"] = "upgrade_package", sentence, pkg, pkg+" "+fixed
	default:
		return nil
	}
	return action
}

var major = regexp.MustCompile("^[vV]?[0-9]+")
var digits = regexp.MustCompile("[0-9]+")

func higher(a, b string) bool {
	if major.FindString(a) == "" {
		return false
	}
	if major.FindString(b) == "" {
		return true
	}
	parts := func(v string) []int64 {
		var out []int64
		for _, part := range digits.FindAllString(v, -1) {
			n, _ := strconv.ParseInt(part, 10, 64)
			out = append(out, n)
		}
		return out
	}
	return slices.Compare(parts(a), parts(b)) > 0
}

type plan struct {
	action                         Fields
	kind, version                  string
	signal, critical, high, medium int
	eol                            string
}

func addAction(plans []*plan, action, f Fields, eol Fields) []*plan {
	kind, version := "", store.String(f["fixedIn"])
	if action["type"] == "upgrade_package" || action["type"] == "upgrade_in_dockerfile" {
		kind = strings.ToLower(store.String(f["type"]))
	}
	var current *plan
	for _, p := range plans {
		old := p.action
		if old["type"] == action["type"] && old["target"] == action["target"] && old["image"] == action["image"] && p.kind == kind {
			current = p
			break
		}
	}
	if current == nil {
		current = &plan{action: action, kind: kind, version: version}
		plans = append(plans, current)
	} else {
		ids := list(current.action["fixed_ids"])
		for _, id := range list(action["fixed_ids"]) {
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
		if kind != "" && higher(version, current.version) {
			current.action, current.version = action, version
		}
		current.action["fixed_ids"] = ids
	}
	if signal(f) > 0 {
		current.signal++
	}
	switch f["severity"] {
	case "critical":
		current.critical++
	case "high":
		current.high++
	case "medium":
		current.medium++
	}
	if eol != nil {
		current.critical++
		if name := store.String(eol["name"]); name != "" {
			current.eol = " It moves off " + strings.TrimSpace(strings.ToUpper(name[:1])+name[1:]+" "+store.String(eol["version"])) + ", which no longer gets security fixes."
		}
	}
	return plans
}

func rank(a, b *plan) int {
	order := []any{"update_image", "pull_latest", "change_base", "rebuild", "upgrade_in_dockerfile", "upgrade_package", "rebuild_in_ci"}
	return cmp.Or(b.signal-a.signal, b.critical+b.high-a.critical-a.high, b.medium-a.medium, slices.Index(order, a.action["type"])-slices.Index(order, b.action["type"]))
}

func headline(status string, action Fields, total, fixed, exploits, critical, high, medium int) string {
	text := store.String(action["sentence"])
	pull := "Pull it and restart."
	if strings.HasSuffix(text, " and redeploy.") {
		pull = "Pull it and redeploy."
	}
	if strings.HasSuffix(text, "Redeploy this app to pull it.") {
		pull = "Redeploy this app to pull it."
	}
	pronoun := "it"
	if total > 1 {
		pronoun = "them"
	}
	if status == "update_now" || status == "no_fix" {
		problems := "a security problem"
		if total > 1 {
			problems = fmt.Sprintf("%d security problems", total)
		}
		verb := "are likely to use"
		if exploits > 0 {
			verb = "are using"
		}
		start := "This image has " + problems + " that attackers " + verb
		if status == "no_fix" {
			if action["builder"] == true {
				return start + ". A fix exists, but it reaches this app only with a builder update in a Coolify release. To choose the base image yourself, use the Dockerfile build pack."
			}
			ignore := "ignore the problem if the affected part is not used"
			if total > 1 {
				ignore = "ignore the problems if the affected parts are not used"
			}
			return start + ", and no fixed version exists yet. Coolify checks every day and tells you when a fix is out. Until then, limit who can reach this app, or " + ignore + "."
		}
		if fixed > 0 && fixed < total {
			pronoun = fmt.Sprintf("%d of them", fixed)
		}
		if action["type"] == "update_image" && strings.HasPrefix(text, "Update to ") {
			text = strings.TrimSuffix(text, ".") + " to fix " + pronoun + "."
		}
		if action["type"] == "pull_latest" && strings.HasPrefix(text, "Pull the newer build of ") {
			text = "A newer build of this image fixes " + pronoun + ". " + pull
		}
		return start + ". " + text
	}
	if status != "update_available" || text == "" {
		return text
	}
	var counts []string
	for i, n := range []int{critical, high, medium} {
		if n > 0 {
			counts = append(counts, fmt.Sprintf("%d %s", n, []string{"critical", "high", "medium"}[i]))
		}
	}
	noun := "problem"
	if total > 1 {
		noun += "s"
	}
	if medium == 0 {
		noun = "serious " + noun
	}
	if action["type"] == "pull_latest" && !strings.HasPrefix(text, "Update Coolify") {
		text = "A newer build of this image is available. " + pull
	}
	const note = " This is a major version change. Check for breaking changes."
	suffix := ""
	if strings.HasSuffix(text, note) {
		text = strings.TrimSuffix(text, note)
		suffix = note
	}
	text += fmt.Sprintf(" This fixes %d %s", total, noun)
	if len(counts) > 0 {
		text += " (" + strings.Join(counts, ", ") + ")"
	}
	text += "." + suffix
	if exploits == 0 {
		text += " Attackers are not known to use " + pronoun + "."
	}
	return text
}

// A rebuild is useful only until the same finding survives a build without cache.
// Compare the most recent such scan with its previous non-preview scan.
func survivedRebuild(db *store.DB, scan *store.Row) []any {
	const scope = "resource_type=? AND resource_id=? AND status='completed' AND "
	rebuilt := db.One("image_scans", scope+"id<=? AND deployment_queue_id IN (SELECT id FROM application_deployment_queues WHERE pull_request_id=0 AND force_rebuild=1) ORDER BY id DESC", scan.Str("resource_type"), scan.Int("resource_id"), scan.ID())
	if rebuilt == nil {
		return nil
	}
	prev := db.One("image_scans", scope+"id<? AND (deployment_queue_id IS NULL OR deployment_queue_id IN (SELECT id FROM application_deployment_queues WHERE pull_request_id=0)) ORDER BY id DESC", scan.Str("resource_type"), scan.Int("resource_id"), rebuilt.ID())
	if prev == nil {
		return nil
	}
	before := map[string]bool{}
	for _, item := range prev.List("findings") {
		f, _ := item.(Fields)
		for _, id := range append(list(f["aliases"]), f["id"]) {
			if key := strings.ToLower(store.String(id)); key != "" {
				before[key] = true
			}
		}
	}
	var ids []any
	for _, item := range rebuilt.List("findings") {
		f, _ := item.(Fields)
		keys := append(list(f["aliases"]), f["id"])
		for _, id := range keys {
			if before[strings.ToLower(store.String(id))] {
				ids = append(ids, keys...)
				break
			}
		}
	}
	return ids
}

func versionsChecked(owner, scan *store.Row) bool {
	settled := func(c Fields) bool {
		switch c["status"] {
		case "ok", "no_better", "cannot_compare", "auth_required":
			return true
		case "failed":
			return c["error"] == "daily_limit" || c["error"] == "registry_tls"
		}
		return false
	}
	candidates := scan.Map("candidates")
	if owner.T.Name != "applications" || owner.Str("build_pack") == "dockerimage" || owner.Str("build_pack") == "dockercompose" && !scan.Bool("builds_image") {
		return settled(candidates)
	}
	if owner.Str("build_pack") == "dockerfile" && !scan.Blank("base_image_ref") {
		base, _ := candidates["base"].(Fields)
		return base["image"] == scan.Str("base_image_ref") && base["attributable"] != nil && settled(base)
	}
	return true
}
