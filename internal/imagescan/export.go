package imagescan

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/zontaggio/lighter/internal/store"
)

// Export is a list of a page as text to copy or as a file.
type Export struct {
	Title   string
	File    string     // name without the extension
	Head    []string   // of the Markdown table
	Rows    [][]string // Markdown
	Columns []string   // of the CSV file
	Entries []Fields
	Name    string // of the entries in the JSON file
	Meta    Fields // what the JSON file says besides them
}

func cell(v any) string {
	return strings.NewReplacer(`\`, `\\`, "|", `\|`, "\r", " ", "\n", " ").Replace(strings.TrimSpace(store.String(v)))
}

func link(text, url any) string {
	if store.String(url) == "" {
		return cell(text)
	}
	return "[" + strings.NewReplacer("[", `\[`, "]", `\]`).Replace(cell(text)) + "](" + strings.NewReplacer(" ", "%20", ")", "%29").Replace(store.String(url)) + ")"
}

func (e Export) Markdown() string {
	lines := []string{"**" + cell(e.Title) + "**", "", "| " + strings.Join(e.Head, " | ") + " |", "|" + strings.Repeat(" --- |", len(e.Head))}
	for _, row := range e.Rows {
		lines = append(lines, "| "+strings.Join(row, " | ")+" |")
	}
	return strings.Join(lines, "\n") + "\n"
}

// IDs lists each finding once.
func (e Export) IDs() string {
	out, seen := "", map[any]bool{}
	for _, x := range e.Entries {
		if !seen[x["id"]] {
			seen[x["id"]] = true
			out += store.String(x["id"]) + "\n"
		}
	}
	return out
}

func (e Export) CSV() string {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	w.Write(e.Columns)
	for _, x := range e.Entries {
		row := []string{}
		for _, name := range e.Columns {
			row = append(row, csvCell(x, name))
		}
		w.Write(row)
	}
	w.Flush()
	return b.String()
}

func csvCell(x Fields, name string) string {
	v := x[name]
	if part, ok := strings.CutPrefix(name, "ignored_"); ok {
		why, _ := x["ignored"].(Fields)
		v = why[part]
	}
	text := store.String(v)
	switch v := v.(type) {
	case bool:
		text = map[bool]string{true: "yes", false: "no"}[v]
	case []string:
		text = strings.Join(v, " ")
	}
	if text != "" && strings.ContainsRune("=+-@\t\r", rune(text[0])) { // a spreadsheet would run it as a formula
		return "'" + text
	}
	return text
}

func (e Export) JSON() string {
	out := Fields{"exported_at": store.Now().Format("2006-01-02T15:04:05-07:00"), "count": len(e.Entries), e.Name: e.Entries}
	for k, v := range e.Meta {
		out[k] = v
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "    ")
	enc.Encode(out)
	return b.String()
}

// ExportFindings takes the findings that a page shows. Images and ignored add a column to the Markdown table.
func ExportFindings(title string, resource Fields, findings []Fields, images, ignored bool) Export {
	e := Export{Title: title, Name: "findings", Meta: Fields{"resource": resource}, Entries: []Fields{}, Head: []string{"ID", "Severity", "Package", "Version", "Fixed in"},
		Columns: strings.Fields("id severity known_exploited package version fixed_in package_type image fix_state epss cvss aliases ignored_reason ignored_until url summary")}
	if images {
		e.Head = append(e.Head, "Image")
	}
	if ignored {
		e.Head = append(e.Head, "Ignored because")
	}
	for _, f := range findings {
		id, severity, state := store.String(f["display_id"]), capital(store.String(f["severity"])), "No fix yet"
		if f["state"] == "fixed" || store.String(f["fixed_in"]) != "" {
			state = "Fix available upstream"
		}
		aliases := []string{}
		for _, v := range append([]any{f["id"]}, list(f["aliases"])...) {
			if s := store.String(v); s != id {
				aliases = append(aliases, s)
			}
		}
		var why any
		reason := ""
		if m, ok := f["ignore"].(Fields); ok {
			reason = store.String(m["reason"])
			until := m["expires_at"]
			if until != nil {
				until = store.String(until)[:10]
			}
			why = Fields{"reason": reason, "until": until}
		}
		e.Entries = append(e.Entries, Fields{"id": id, "aliases": aliases, "severity": severity, "known_exploited": f["kev"] == true, "package": f["package"], "version": f["version"], "fixed_in": f["fixed_in"],
			"package_type": f["package_type"], "image": f["image_ref"], "fix_state": state, "epss": f["epss"], "cvss": f["cvss_score"], "url": f["advisory_url"], "summary": f["summary"], "ignored": why})
		if f["kev"] == true {
			severity += ", known exploited"
		}
		row := []string{link(id, f["advisory_url"]), severity, cell(f["package"]), cell(f["version"]), cell(f["fixed_in"])}
		if images {
			row = append(row, cell(f["image_ref"]))
		}
		if ignored {
			row = append(row, cell(reason))
		}
		e.Rows = append(e.Rows, row)
	}
	return e
}

// ExportFleet takes the resources that the page of a team shows; after a search each one has its match.
func ExportFleet(title string, meta Fields, resources []Fields) Export {
	e := Export{Title: title, Name: "resources", Meta: meta, Entries: resources, Head: []string{"Resource", "Project / Environment", "Server", "Status", "Action"},
		Columns: strings.Fields("resource type project environment server status action images checked_at url")}
	if meta["search"] != nil {
		e.Head[3], e.Head[4] = "Match", "State"
		e.Columns = strings.Fields("resource type project environment server status match_id severity package version state fixed_in other_matches checked_at url")
	}
	for _, x := range resources {
		row := []string{link(x["resource"], x["url"]), cell(store.String(x["project"]) + " / " + store.String(x["environment"])), cell(x["server"]), cell(x["status"]), cell(x["action"])}
		if meta["search"] != nil {
			match, state := fmt.Sprintf("%s (%s) %s %s", x["match_id"], x["severity"], x["package"], x["version"]), store.String(x["state"])
			if n := store.ToInt(x["other_matches"]); n > 0 {
				match += fmt.Sprintf(", +%d more", n)
			}
			if x["fixed_in"] != nil {
				state += " → " + store.String(x["fixed_in"])
			}
			row[3], row[4] = cell(match), cell(state)
		}
		e.Rows = append(e.Rows, row)
	}
	return e
}
