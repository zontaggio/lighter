package deploy

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/zontaggio/jangada/internal/store"
)

// PHP escapes slashes and non-ASCII UTF-16 code units in json_encode.
func phpJSON(value any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		panic(err)
	}
	var out strings.Builder
	for _, c := range strings.TrimSuffix(buf.String(), "\n") {
		switch {
		case c == '/':
			out.WriteString("\\/")
		case c >= 128:
			for _, u := range utf16.Encode([]rune{c}) {
				fmt.Fprintf(&out, "\\u%04x", u)
			}
		default:
			out.WriteRune(c)
		}
	}
	return []byte(out.String())
}

func snapshotHash(snapshot map[string]any) string {
	sections, _ := snapshot["sections"].(map[string]any)
	values := map[string]any{}
	for key, group := range sections {
		data, _ := group.(map[string]any)
		list, _ := data["items"].([]any)
		items := map[string]any{}
		for _, v := range list {
			item := v.(map[string]any)
			items[store.String(item["key"])] = map[string]any{"compare_value": item["compare_value"], "impact": item["impact"]}
		}
		if len(items) == 0 {
			values[key] = []any{}
		} else {
			values[key] = items
		}
	}
	raw := phpJSON(map[string]any{"schema_version": snapshot["schema_version"], "sections": values})
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

func expandable(text string) any {
	text = strings.TrimSpace(text)
	if strings.Contains(text, "\n") || len([]rune(text)) > 40 {
		return text
	}
	return nil
}
func summary(text string) string {
	text = strings.TrimSpace(text)
	if text == "" {
		return "-"
	}
	n, suffix := 40, ""
	if count := strings.Count(text, "\n"); count > 0 {
		n = 80
		suffix = fmt.Sprintf(" (%d lines)", count+1)
	}
	if chars := []rune(text); len(chars) > n {
		text = strings.TrimRight(string(chars[:n]), " ") + "..."
	}
	return text + suffix
}
func changedLines(a, b string) string {
	lines := func(s string) []string {
		var out []string
		for line := range strings.SplitSeq(strings.ReplaceAll(s, "\r", "\n"), "\n") {
			if strings.TrimSpace(line) != "" {
				out = append(out, strings.TrimRight(line, " \t"))
			}
		}
		return out
	}
	other := lines(b)
	left := slices.DeleteFunc(lines(a), func(line string) bool { return slices.Contains(other, line) })
	if len(left) == 0 {
		return "-"
	}
	return strings.Join(left, "\n")
}
func reachesBuilder(old, now map[string]any) bool {
	if old == nil || old["preview_build_hash"] != now["preview_build_hash"] {
		return true
	}
	for _, entry := range Diff(old, now)["changes"].([]any) {
		change := entry.(map[string]any)
		key := store.String(change["key"])
		if change["impact"] == "build" || key == "runtime.start_command" || strings.HasPrefix(key, "runtime.docker_registry_image_") {
			return true
		}
		for _, prefix := range []string{"environment.", "shared_variables.shared:"} {
			if strings.HasPrefix(key, prefix+"NIXPACKS") || strings.HasPrefix(key, prefix+"RAILPACK") {
				return true
			}
		}
	}
	return false
}
