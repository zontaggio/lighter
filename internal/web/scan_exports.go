package web

import (
	"cmp"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"jangada/internal/api"
	"jangada/internal/imagescan"
	"jangada/internal/store"
)

func scanMenu(c *api.Ctx, count int, what string) []any {
	if count == 0 {
		return nil
	}
	name := what
	if count != 1 {
		name += "s"
	}
	id := "export-" + what
	path := c.R.URL.Path + "/export/"
	link := func(format string) string { return path + format + "?" + c.R.URL.Query().Encode() }
	copyButton := func(format, label string) HTML {
		return HTML(fmt.Sprintf(`<button type="button" data-copy-report="%s" data-count="%d %s">%s</button>`, html.EscapeString(link(format)), count, name, label))
	}
	items := []any{Text(fmt.Sprintf("The %d %s in this list, from all pages.", count, name)), copyButton("md", "Copy as Markdown table")}
	if what == "finding" {
		items = append(items, copyButton("txt", "Copy IDs"))
	}
	items = append(items, Button{Label: "Download CSV", URL: link("csv")}, Button{Label: "Download JSON", URL: link("json")})
	return []any{Button{Label: "Export", Opens: id}, Dialog{ID: id, Title: "Export " + name, Body: items}}
}

func (s *Server) scanExports() {
	for _, kind := range []string{"application", "database", "service"} {
		s.page("/project/{project}/environment/{environment}/"+kind+"/{uuid}/vulnerabilities/export/{reportFormat}", func(c *api.Ctx) *Page {
			x := s.placeOf(c, kind)
			if x.E.UUID() != c.Param("environment") || x.P.UUID() != c.Param("project") {
				c.Fail(404, "Report not found.")
			}
			result := imagescan.Load(c.DB, c.Team, x.Row)
			return sendReport(c, body{"type": kind, "name": x.Row.Str("name"), "uuid": x.Row.UUID()}, result.Findings)
		})
	}
	for _, path := range []string{"/vulnerabilities", "/server/{uuid}/security/vulnerabilities", "/server/{uuid}/security/host-vulnerabilities"} {
		s.page(path+"/export/{reportFormat}", func(c *api.Ctx) *Page {
			if c.Param("uuid") != "" {
				x := s.placeOf(c, "server")
				if !serverAdmin(x) {
					c.Fail(404, "Report not found.")
				}
				if strings.HasSuffix(path, "host-vulnerabilities") {
					_, rows := hostReport(x)
					return sendReport(c, body{"type": "server", "name": x.Row.Str("name"), "uuid": x.Row.UUID()}, rows)
				}
			}
			return sendReport(c, nil, fleetRows(c, c.Param("uuid")))
		})
	}
}

func sendReport(c *api.Ctx, resource body, rows []body) *Page {
	format := c.Param("reportFormat")
	mime := map[string]string{"csv": "text/csv", "json": "application/json", "md": "text/markdown", "txt": "text/plain"}[format]
	if mime == "" || resource == nil && format == "txt" {
		c.Fail(404, "Report not found.")
	}
	h := c.W.Header()
	h.Set("Content-Type", mime+"; charset=utf-8")
	h.Set("Content-Disposition", `attachment; filename="security.`+format+`"`)
	h.Set("Cache-Control", "private, no-store")
	if err := writeReport(c.W, format, resource, rows); err != nil {
		panic(http.ErrAbortHandler)
	}
	return nil
}

func findingEntry(f body, host bool) body {
	get := func(a, b string) any {
		if v := f[a]; v != nil {
			return v
		}
		return f[b]
	}
	id := text(f["id"])
	if host {
		id = cmp.Or(text(f["displayId"]), id)
	}
	link := imagescan.AdvisoryURL(id)
	aliases := []string{}
	list, _ := f["aliases"].([]any)
	for _, v := range append([]any{f["id"]}, list...) {
		if s := text(v); s != "" && s != id && !slices.Contains(aliases, s) {
			aliases = append(aliases, s)
		}
	}
	var ignored body
	if rule, ok := f["ignore"].(body); ok {
		until, _, _ := strings.Cut(text(rule["expires_at"]), "T")
		ignored = body{"reason": rule["reason"], "until": until}
	}
	state := text(f["state"])
	label := map[string]string{"fixed": "Fix available upstream", "no_fix": "No fix released", "ignored": "Ignored"}[state]
	fixed := get("fixed_in", "fixedIn")
	if fixed == "" {
		fixed = nil
	}
	return body{"id": id, "aliases": aliases, "severity": headline(text(f["severity"])), "known_exploited": f["kev"] == true, "package": f["package"], "version": f["version"], "fixed_in": fixed, "package_type": get("package_type", "type"), "image": f["image_ref"], "fix_state": cmp.Or(label, state), "epss": f["epss"], "cvss": get("cvss_score", "cvssScore"), "url": link, "summary": get("summary", "title"), "ignored": ignored}
}

func writeReport(w io.Writer, format string, resource body, rows []body) error {
	group, title := "findings", text(resource["name"])
	keys := strings.Fields("id severity known_exploited package version fixed_in package_type image fix_state epss cvss aliases ignored_reason ignored_until url summary")
	md := strings.Fields("id severity package version fixed_in")
	data := make([]body, 0, len(rows))
	images, ignored := false, false
	if resource == nil {
		group, title = "resources", "Security"
		keys = strings.Fields("name type status critical high medium last_checked")
		md = keys
	}
	for _, r := range rows {
		if resource == nil {
			info, _ := r["security"].(body)
			data = append(data, body{"name": r["name"], "type": r["type"], "status": info["label"], "critical": info["critical_count"], "high": info["high_count"], "medium": info["medium_count"], "last_checked": info["checked_at"]})
			continue
		}
		row := findingEntry(r, resource["type"] == "server")
		images = images || text(row["image"]) != ""
		ignored = ignored || r["ignore"] != nil
		data = append(data, row)
	}
	if format == "json" {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "    ")
		return enc.Encode(body{"resource": resource, "exported_at": store.Now().Format(time.RFC3339), "count": len(data), group: data})
	}
	if format == "txt" {
		seen := map[string]bool{}
		for _, f := range data {
			if id := text(f["id"]); !seen[id] {
				seen[id] = true
				if _, err := fmt.Fprintln(w, id); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if images {
		md = append(md, "image")
	}
	if ignored {
		md = append(md, "ignored_reason")
	}
	csvOut := csv.NewWriter(w)
	escape := strings.NewReplacer("\\", "\\\\", "|", "\\|", "\n", " ", "\r", " ")
	if format == "md" {
		keys = md
		labels := make([]string, len(keys))
		for i, key := range keys {
			labels[i] = cmp.Or(map[string]string{"id": "ID", "fixed_in": "Fixed in", "ignored_reason": "Ignored because"}[key], headline(key))
		}
		if _, err := fmt.Fprintf(w, "**%s**\n\n| %s |\n|%s\n", escape.Replace(title), strings.Join(labels, " | "), strings.Repeat(" --- |", len(keys))); err != nil {
			return err
		}
	} else if err := csvOut.Write(keys); err != nil {
		return err
	}
	for _, row := range data {
		cells := make([]string, len(keys))
		for i, k := range keys {
			value := text(row[k])
			switch k {
			case "aliases":
				value = strings.Join(row[k].([]string), " ")
			case "known_exploited":
				value = "no"
				if row[k] == true {
					value = "yes"
				}
			case "ignored_reason", "ignored_until":
				v, _ := row["ignored"].(body)
				value = text(v[strings.TrimPrefix(k, "ignored_")])
			}
			if format == "md" {
				value = escape.Replace(strings.TrimSpace(value))
				if k == "id" && row["url"] != nil {
					value = "[" + value + "](" + text(row["url"]) + ")"
				}
				if k == "severity" && row["known_exploited"] == true {
					value += ", known exploited"
				}
			} else if strings.ContainsAny(value[:min(1, len(value))], "=+-@\t\r\n") {
				value = "'" + value
			}
			cells[i] = value
		}
		if format == "md" {
			if _, err := fmt.Fprintln(w, "| "+strings.Join(cells, " | ")+" |"); err != nil {
				return err
			}
		} else if err := csvOut.Write(cells); err != nil {
			return err
		}
	}
	csvOut.Flush()
	return csvOut.Error()
}
