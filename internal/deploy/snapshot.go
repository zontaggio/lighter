package deploy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"jangada/internal/app"
	"jangada/internal/env"
	"jangada/internal/store"
)

var sectionNames = map[string]string{"source": "Source", "build": "Build", "runtime": "Runtime", "domains": "Domains & Proxy", "environment": "Environment Variables", "shared_variables": "Shared Variables", "storage": "Storage"}

func sensitive(a *app.App, v any) string {
	raw, _ := json.Marshal(v)
	h := hmac.New(sha256.New, []byte(a.AppKey))
	h.Write(raw)
	return fmt.Sprintf("%x", h.Sum(nil))
}

func snapshot(a *app.App, db *store.DB, r *store.Row) map[string]any {
	settings := db.One("application_settings", "application_id=?", r.ID())
	sections := map[string]any{}
	for key, label := range sectionNames {
		sections[key] = map[string]any{"label": label, "items": []any{}}
	}
	out := map[string]any{"schema_version": 1, "resource_type": app.Class("applications"), "resource_id": r.ID(), "sections": sections, "source": source(r)}
	build, preview := map[string]any{}, map[string]any{}
	add := func(section, key, label, impact string, value any, hidden bool) map[string]any {
		if value == "" {
			value = nil
		}
		display := store.String(value)
		var full any
		switch {
		case hidden:
			value = sensitive(a, value)
			display = "Hidden"
		case value == nil:
			display = "-"
		case value == true:
			display = "Enabled"
		case value == false:
			display = "Disabled"
		default:
			switch value.(type) {
			case []any, map[string]any:
				raw, _ := json.Marshal(value)
				display = string(raw)
			}
			if runes := []rune(display); len(runes) > 120 || strings.Contains(display, "\n") {
				full = display
				display = string(runes[:min(len(runes), 120)])
			}
		}
		item := map[string]any{"key": key, "label": label, "impact": impact, "sensitive": hidden, "compare_value": value, "display_value": display, "display_full": full, "diff_mode": "default"}
		group := sections[section].(map[string]any)
		group["items"] = append(group["items"].([]any), item)
		if impact == "build" {
			build[section+"."+key] = value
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
		add(f.section, f.key, f.label, f.impact, row.Get(f.key), f.key == "http_basic_auth_password")
	}
	e := env.New(db, r)
	for _, v := range db.All("environment_variables", "resourceable_type=? AND resourceable_id=? ORDER BY key COLLATE NOCASE,id", app.Class("applications"), r.ID()) {
		k := v.Str("key")
		value, _ := e.Local(v)
		flags := fields(v, "is_multiline is_literal is_buildtime is_runtime")
		flags["value_hash"] = sensitive(a, v.Get("value"))
		control := strings.HasPrefix(k, "NIXPACKS_") || strings.HasPrefix(k, "RAILPACK_")
		if v.Bool("is_preview") {
			if v.Bool("is_buildtime") || control {
				preview[k] = []any{flags, value}
			}
			continue
		}
		impact := "redeploy"
		if v.Bool("is_buildtime") {
			impact = "build"
		}
		item := add("environment", k, k, impact, flags, true)
		item["variable_uuid"] = v.UUID()
		if !v.Bool("is_shown_once") {
			item["sensitive"] = false
			item["display_value"] = v.Str("value")
			item["diff_mode"] = "lines"
			item["display_full"] = fmt.Sprintf("Value: %s\nMultiline: %t\nLiteral: %t\nBuild time: %t\nRuntime: %t", v.Str("value"), v.Bool("is_multiline"), v.Bool("is_literal"), v.Bool("is_buildtime"), v.Bool("is_runtime"))
		}
		if len(env.Refs(v.Str("value"))) > 0 {
			add("shared_variables", "shared:"+k, k, impact, value, true)
		}
		if control {
			build["control."+k] = sensitive(a, value)
		}
	}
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
				}
			}
			add("storage", key+v.Str("id"), label, "redeploy", map[string]any{"source": src, "destination": v.Str("mount_path")}, false)
		}
	}
	out["preview_build_hash"] = sensitive(a, preview)
	out["image"] = digest(build)
	out["build"] = digest([]any{build, out["preview_build_hash"], r.Get("start_command"), r.Get("docker_registry_image_name"), r.Get("docker_registry_image_tag")})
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

func snapshotHash(snapshot map[string]any) string {
	values := map[string]any{}
	for key, item := range items(snapshot) {
		values[key] = []any{item["compare_value"], item["impact"]}
	}
	return digest([]any{snapshot["schema_version"], values})
}

func diff(previous, current map[string]any) map[string]any {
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
		hidden := old["sensitive"] == true || now["sensitive"] == true || section == "environment" && old != nil && (now == nil || old["variable_uuid"] != now["variable_uuid"])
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
		if section == "environment" && old["impact"] == "build" {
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
		if !hidden {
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
		changes = diff(previous.Map("configuration_snapshot"), current)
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
	changes := diff(last.Map("configuration_snapshot"), snapshot(a, db, r))
	return changes["build_reasons"].([]string)
}
