package deploy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/env"
	"github.com/zontaggio/jangada/internal/store"
)

var sectionNames = map[string]string{"source": "Source", "build": "Build", "runtime": "Runtime", "domains": "Domains & Proxy", "environment": "Environment Variables", "shared_variables": "Shared Variables", "storage": "Storage"}

func sensitive(a *app.App, v any) string {
	raw := phpJSON(v)
	h := hmac.New(sha256.New, []byte(a.AppKey))
	h.Write(raw)
	return fmt.Sprintf("%x", h.Sum(nil))
}

// Snapshot returns the current application configuration for Diff.
func Snapshot(a *app.App, db *store.DB, r *store.Row) map[string]any {
	settings := db.One("application_settings", "application_id=?", r.ID())
	sections := map[string]any{}
	for key, label := range sectionNames {
		sections[key] = map[string]any{"label": label, "items": []any{}}
	}
	out := map[string]any{"schema_version": 1, "resource_type": app.Class("applications"), "resource_id": r.ID(), "sections": sections}
	preview := []any{}
	add := func(section, key, label, impact string, value any, hidden bool) map[string]any {
		if value == "" {
			value = nil
		}
		display := store.String(value)
		var full any
		switch {
		case hidden:
			display = "Hidden"
			if value == nil {
				display = "-"
			}
			value = sensitive(a, value)
		case value == nil:
			display = "-"
		case value == true:
			display = "Enabled"
		case value == false:
			display = "Disabled"
		default:
			switch value.(type) {
			case []any, map[string]any:
				display = string(phpJSON(value))
			}

		}
		item := map[string]any{"key": key, "label": label, "impact": impact, "sensitive": hidden, "compare_value": value, "display_value": display, "display_full": full, "diff_mode": "default"}
		group := sections[section].(map[string]any)
		group["items"] = append(group["items"].([]any), item)
		if !hidden {
			full = expandable(display)
			item["display_value"] = summary(display)
			item["display_full"] = full
		}
		if key == "docker_compose_raw" || key == "docker_compose_domains" || key == "custom_labels" {
			item["diff_mode"] = "lines"
		}
		return item
	}
	for _, f := range snapshotFields {
		row := r
		if !row.Has(f.key) {
			row = settings
		}
		if !row.Has(f.key) {
			continue
		}
		v := row.Get(f.key)
		if f.key == "stop_grace_period" && row.Int(f.key) == 30 {
			v = nil
		}
		if f.key == "docker_compose_domains" {
			if raw, ok := v.(string); ok {
				v = nil
				json.Unmarshal([]byte(raw), &v)
			}
		}
		if f.key == "domain_port_overrides" && v == nil {
			v = []any{}
		}
		if f.key == "noindex_domains" {
			list := slices.Clone(row.List(f.key))
			if list == nil {
				list = []any{}
			}
			slices.SortFunc(list, func(a, b any) int { return strings.Compare(store.String(a), store.String(b)) })
			v = list
		}
		item := add(f.section, f.key, f.label, f.impact, v, f.key == "http_basic_auth_password")
		if f.key == "custom_labels" {
			if decoded, err := base64.StdEncoding.DecodeString(row.Str(f.key)); err == nil {
				item["display_full"] = expandable(string(decoded))
				item["display_value"] = summary(string(decoded))
			}
		}
		if f.key == "docker_compose_domains" {
			if domains, ok := v.(map[string]any); ok {
				var lines []string
				for _, key := range slices.Sorted(maps.Keys(domains)) {
					m, _ := domains[key].(map[string]any)
					domain := store.String(m["domain"])
					if domain == "" {
						domain = "-"
					}
					lines = append(lines, key+": "+domain)
				}
				text := strings.Join(lines, "\n")
				item["display_full"] = expandable(text)
				item["display_value"] = summary(text)
			}
		}
	}
	e := env.New(db, r)
	for _, v := range db.All("environment_variables", "resourceable_type=? AND resourceable_id=? ORDER BY key,id", app.Class("applications"), r.ID()) {
		k := v.Str("key")
		value, _ := e.Local(v)
		flags := fields(v, "is_multiline is_literal is_buildtime is_runtime")
		flags["value_hash"] = sensitive(a, v.Get("value"))
		control := strings.HasPrefix(k, "NIXPACKS") || strings.HasPrefix(k, "RAILPACK")
		if v.Bool("is_preview") {
			if k != "NIXPACKS_PHP_FALLBACK_PATH" && k != "NIXPACKS_PHP_ROOT_DIR" && (v.Bool("is_buildtime") || control) {
				preview = append(preview, []any{k, sensitive(a, flags), value})
			}
			continue
		}
		impact := "redeploy"
		if v.Bool("is_buildtime") {
			impact = "build"
		}
		item := add("environment", k, k, impact, flags, true)
		item["variable_uuid"] = v.UUID()
		var labels, lines []string
		if strings.TrimSpace(v.Str("value")) != "" {
			lines = append(lines, v.Str("value"))
		}
		for i, key := range []string{"is_buildtime", "is_runtime", "is_multiline", "is_literal"} {
			state := "disabled"
			if v.Bool(key) {
				state = "enabled"
				labels = append(labels, []string{"build-time", "runtime", "multiline", "literal"}[i])
			}
			lines = append(lines, []string{"Available at build", "Available at runtime", "Multiline", "Literal"}[i]+": "+state)
		}
		if !v.Bool("is_shown_once") {
			item["sensitive"] = false
			item["display_value"] = summary(v.Str("value"))
			item["diff_mode"] = "lines"
			item["display_full"] = strings.Join(lines, "\n")
		} else if len(labels) > 0 {
			item["display_value"] = "Hidden (" + strings.Join(labels, ", ") + ")"
		}
		if len(env.Refs(v.Str("value"))) > 0 {
			add("shared_variables", "shared:"+k, k, impact, value, true)
		}

	}
	previewVolume := regexp.MustCompile("^" + regexp.QuoteMeta(r.UUID()) + `[_-].+-pr-[0-9]+$`)
	for _, table := range []string{"local_persistent_volumes", "local_file_volumes"} {
		for _, v := range db.All(table, "resource_type=? AND resource_id=? ORDER BY id", app.Class("applications"), r.ID()) {
			var key, label, src string
			if table == "local_file_volumes" {
				key, label, src = "file_", "File mount", v.Str("fs_path")
				if v.Bool("is_directory") {
					label = "Directory mount"
				}
			} else {
				key, label, src = "volume_", "Volume mount", v.Str("name")
				if !v.Blank("host_path") {
					label, src = "Directory mount", v.Str("host_path")
				} else if previewVolume.MatchString(src) {
					continue
				}
			}
			item := add("storage", key+v.Str("id"), label, "redeploy", map[string]any{"source": src, "destination": v.Str("mount_path")}, false)
			item["display_value"] = src + " → " + v.Str("mount_path")
		}
	}
	out["preview_build_hash"] = sensitive(a, preview)
	return out
}

func items(snapshot map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	sections, _ := snapshot["sections"].(map[string]any)
	for name, group := range sections {
		data, _ := group.(map[string]any)
		list, _ := data["items"].([]any)
		for _, v := range list {
			if item, ok := v.(map[string]any); ok {
				out[name+"."+store.String(item["key"])] = item
			}
		}
	}
	return out
}

func Diff(previous, current map[string]any) map[string]any {
	before, after := items(previous), items(current)
	all := maps.Clone(before)
	maps.Copy(all, after)
	changes := []any{}
	reasons := []string{}
	for _, key := range slices.Sorted(maps.Keys(all)) {
		old, now, item := before[key], after[key], all[key]
		section, _, _ := strings.Cut(key, ".")
		if key == "build.docker_compose" || old == nil && len(before) != 0 && section != "environment" && section != "storage" {
			continue
		}
		if digest(old["compare_value"]) == digest(now["compare_value"]) {
			continue
		}
		kind := "changed"
		if old == nil {
			kind = "added"
		} else if now == nil {
			kind = "removed"
		}
		hidden := old["sensitive"] == true || now["sensitive"] == true || section == "environment" && old != nil && (now == nil || old["variable_uuid"] == nil || old["variable_uuid"] != now["variable_uuid"])
		display := func(x map[string]any) any {
			if x == nil {
				return "-"
			}
			if hidden {
				return "••••••••"
			}
			return x["display_value"]
		}
		impact := item["impact"]
		if (section == "environment" || section == "shared_variables") && old["impact"] == "build" {
			impact = "build"
		}
		if impact == "build" {
			reason := store.String(item["label"])
			if section == "environment" {
				reason += " (build-time variable)"
			}
			reasons = append(reasons, reason)
		}
		change := map[string]any{"key": key, "section": section, "section_label": sectionNames[section], "label": item["label"], "type": kind, "impact": impact, "sensitive": hidden, "display_summary": nil, "old_display_value": display(old), "new_display_value": display(now), "old_full_value": nil, "new_full_value": nil, "expandable": false}
		if !hidden && item["diff_mode"] == "lines" && kind == "changed" {
			a, b := store.String(old["display_full"]), store.String(now["display_full"])
			x, y := changedLines(a, b), changedLines(b, a)
			if x == "-" && y == "-" {
				x = store.String(old["display_value"])
				y = store.String(now["display_value"])
			}
			change["old_display_value"], change["new_display_value"] = x, y
			change["old_full_value"], change["new_full_value"] = expandable(x), expandable(y)
			change["expandable"] = expandable(x) != nil || expandable(y) != nil
		} else if !hidden {
			change["old_full_value"] = old["display_full"]
			change["new_full_value"] = now["display_full"]
			change["expandable"] = old["display_full"] != nil || now["display_full"] != nil
		} else if kind == "changed" {
			change["display_summary"] = "Changed"
		}
		changes = append(changes, change)
	}
	return map[string]any{"changed": len(changes) > 0, "count": len(changes), "requires_build": len(reasons) > 0, "build_reasons": reasons, "requires_redeploy": len(changes) > 0, "legacy_fallback": false, "changes": changes}
}

func saveConfiguration(db *store.DB, r, q *store.Row, current map[string]any) {
	hash := snapshotHash(current)
	var changes any
	if previous := db.One(queues, "application_id=? AND pull_request_id=? AND status='finished' AND id!=? AND configuration_snapshot IS NOT NULL ORDER BY created_at DESC,id DESC", r.ID(), q.Int("pull_request_id"), q.ID()); previous != nil {
		changes = Diff(previous.Map("configuration_snapshot"), current)
	}
	db.Update(q, map[string]any{"configuration_hash": hash, "configuration_snapshot": current, "configuration_diff": changes})
	db.Update(r, map[string]any{"config_hash": hash})
}

// RestartReasons describes the build changes used by cached to decide image reuse.
func RestartReasons(a *app.App, db *store.DB, r *store.Row) []string {
	if r.Str("build_pack") == "dockerimage" {
		return nil
	}
	last := db.One(queues, "application_id=? AND status='finished' AND pull_request_id=0 ORDER BY id DESC", r.ID())
	if last == nil || last.Map("configuration_snapshot") == nil {
		return []string{"no previous build configuration"}
	}
	changes := Diff(last.Map("configuration_snapshot"), Snapshot(a, db, r))
	return changes["build_reasons"].([]string)
}
