package imagescan

import (
	"fmt"
	"go/version"
	"slices"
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

func recommendation(owner, scan *store.Row, f Fields) Fields {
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
	if pack == "" || f == nil {
		return nil
	}
	if pack == "dockerfile" && !scan.Blank("base_image_ref") {
		base, _ := choices["base"].(Fields)
		if base["image"] != scan.Str("base_image_ref") || base["attributable"] == nil {
			return nil
		}
		if matchesFinding(list(base["attributable_ids"]), f) {
			entry := candidate(list(base["entries"]), f)
			if entry == nil {
				return nil
			}
			ref := store.String(entry["ref"])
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
			action["type"], action["sentence"], action["button"] = "rebuild", "Rebuild without cache to get the fixed system packages.", owner.ID() != 0
		case "dockerimage":
			action["type"], action["sentence"] = "rebuild_in_ci", "Rebuild the image in your CI, then redeploy."
		default:
			return nil
		}
	case "npm", "python", "go-module", "java-archive", "gem", "php-composer", "rust-crate", "dotnet":
		pkg := store.String(f["package"])
		major := func(v string) string { return version.Lang("go" + strings.TrimPrefix(v, "v")) }
		sentence := "Upgrade " + pkg + " to " + fixed + " or later, then redeploy."
		old, next := major(store.String(f["version"])), major(fixed)
		if old != "" && next != "" && strings.Split(old, ".")[0] != strings.Split(next, ".")[0] {
			sentence += " This is a major version change. Check for breaking changes."
		}
		action["type"], action["sentence"], action["target"], action["copy"] = "upgrade_package", sentence, pkg, pkg+" "+fixed
	default:
		return nil
	}
	return action
}

func addAction(actions []any, action Fields) []any {
	for i, v := range actions {
		old := v.(Fields)
		if old["type"] != action["type"] || old["target"] != action["target"] || old["image"] != action["image"] {
			continue
		}
		ids := list(old["fixed_ids"])
		for _, id := range list(action["fixed_ids"]) {
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
		if old["type"] == "upgrade_package" {
			_, a, _ := strings.Cut(store.String(action["copy"]), " ")
			_, b, _ := strings.Cut(store.String(old["copy"]), " ")
			if version.Compare("go"+strings.TrimPrefix(a, "v"), "go"+strings.TrimPrefix(b, "v")) > 0 {
				actions[i] = action
				old = action
			}
		}
		old["fixed_ids"] = ids
		return actions
	}
	return append(actions, action)
}

func headline(status string, action Fields, total, exploits, critical, high, medium int) string {
	text := store.String(action["sentence"])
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
			return start + ", and no fixed version exists yet."
		}
		if n := len(list(action["fixed_ids"])); n > 0 && n < total {
			pronoun = fmt.Sprintf("%d of them", n)
		}
		if action["type"] == "update_image" && strings.HasPrefix(text, "Update to ") {
			text = strings.TrimSuffix(text, ".") + " to fix " + pronoun + "."
		}
		if action["type"] == "pull_latest" && strings.HasPrefix(text, "Pull the newer build of ") {
			text = "A newer build of this image fixes " + pronoun + ". Pull it and restart."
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
	if action["type"] == "pull_latest" {
		text = "A newer build of this image is available. Pull it and restart."
	}
	text += fmt.Sprintf(" This fixes %d %s (%s).", total, noun, strings.Join(counts, ", "))
	if exploits == 0 {
		text += " Attackers are not known to use " + pronoun + "."
	}
	return text
}
