package web

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/imagescan"
	"github.com/zontaggio/lighter/internal/server"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

func (s *Server) scanPages() {
	s.page("/vulnerabilities", func(c *api.Ctx) *Page {
		return &Page{Title: "Security", Live: true, Body: append(serversNotScanning(c), fleetOf(c, nil).parts(c)...)}
	})
	s.page("/settings/image-scanning", func(c *api.Ctx) *Page {
		needInstanceAdmin(c)
		return s.settingsTabs(c, &Page{Title: "Image scanning", Body: scanSettings(c, nil, true)})
	})
	s.page("/team/image-scanning", func(c *api.Ctx) *Page {
		wholeTeam(c)
		return s.teamTabs(c, &Page{Body: scanSettings(c, c.DB.Find("teams", c.Team), c.Actor.CanTeam(access.Write, c.Team))})
	})
	s.page("/vulnerabilities/export/{as}", func(c *api.Ctx) *Page { return export(c, fleetOf(c, nil).export(c)) })
	s.page("/server/{uuid}/security/vulnerabilities/export/{as}", func(c *api.Ctx) *Page {
		x := s.placeOf(c, "server")
		if !serverAdmin(x) {
			c.Fail(404, "Report not found.")
		}
		return export(c, fleetOf(c, x.Row).export(c))
	})
	s.page("/server/{uuid}/security/host-vulnerabilities/export/{as}", func(c *api.Ctx) *Page {
		x := s.placeOf(c, "server")
		if !serverAdmin(x) {
			c.Fail(403, "This action is unauthorized.")
		}
		return export(c, exportHost(x))
	})
	s.tab("server", "Security", "Vulnerabilities", "security/vulnerabilities", func(x *place) bool { return x.can("update") }, func(x *place) []any {
		return append(fleetOf(x.Ctx, x.Row).parts(x.Ctx), scanSettings(x.Ctx, x.Row, true)...)
	})
	s.tab("application database service", "", "Vulnerabilities", "vulnerabilities", nil, scanReport)
	for _, kind := range []string{"application", "database", "service"} {
		s.page("/project/{project}/environment/{environment}/"+kind+"/{uuid}/vulnerabilities/export/{as}", func(c *api.Ctx) *Page {
			x := s.placeOf(c, kind)
			if x.E.UUID() != c.Param("environment") || x.P.UUID() != c.Param("project") {
				c.Fail(404, "Report not found.")
			}
			return export(c, exportFindings(x))
		})
		s.page("/project/{project}/environment/{environment}/"+kind+"/{uuid}/vulnerabilities/sbom/{scan}/{format}", func(c *api.Ctx) *Page {
			x := s.placeOf(c, kind)
			format := c.Param("format")
			if x.E.UUID() != c.Param("environment") || x.P.UUID() != c.Param("project") || (format != "cyclonedx" && format != "spdx") {
				c.Fail(404, "Report not found.")
			}
			for _, owner := range imagescan.Owners(c.DB, x.Row) {
				for _, scan := range imagescan.Current(c.DB, owner) {
					if scan.UUID() != c.Param("scan") {
						continue
					}
					sbom := storedPackages(c.DB, scan)
					if sbom == nil {
						break
					}
					ext := "spdx"
					if format == "cyclonedx" {
						ext = "cdx"
					}
					name := slug(x.Row.Str("name"), "-", scan.Str("image_ref"))
					if name == "" {
						name = "image"
					}
					attach(c, name+"-sbom."+ext+".json", "application/json")
					enc := json.NewEncoder(c.W)
					enc.SetIndent("", "    ")
					enc.Encode(imagescan.SBOM(format, scan.Str("image_ref"), sbom.List("packages")))
					return nil
				}
			}
			c.Fail(404, "Report not found.")
			return nil
		})
	}
	const path = "/image-scanning/{scope}/{uuid}"
	s.scanActions(path)
	s.api.UI("PATCH "+path, api.Ready, saveScanSettings)
	s.api.UI("POST "+path+"/waivers", api.Ready, saveWaiver)
	s.api.UI("DELETE "+path+"/waivers/{waiver}", api.Ready, saveWaiver)
}

func attach(c *api.Ctx, name, kind string) {
	h := c.W.Header()
	h.Set("Content-Type", kind)
	h.Set("Cache-Control", "private, no-store")
	if name != "" {
		h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	}
}

// export answers with a list as text to copy or as a file.
func export(c *api.Ctx, e imagescan.Export) *Page {
	text, kind, name := "", "text/plain; charset=UTF-8", ""
	switch as := c.Param("as"); {
	case as == "markdown":
		text = e.Markdown()
	case as == "ids" && e.Name == "findings":
		text = e.IDs()
	case as == "csv":
		text, kind, name = e.CSV(), "text/csv; charset=UTF-8", e.File+".csv"
	case as == "json":
		text, kind, name = e.JSON(), "application/json", e.File+".json"
	default:
		c.Fail(404, "Unknown format.")
	}
	attach(c, name, kind)
	io.WriteString(c.W, text)
	return nil
}

// exportMenu exports the list that the page shows with its filters.
func exportMenu(c *api.Ctx, path string, n int, word string) any {
	url := func(as string) string { return path + "/export/" + as + "?" + c.R.URL.RawQuery }
	count := plural(int64(n), word)
	m := Menu{Label: "Export", Name: "Export the " + count + " in this list", Items: []Button{{Label: "Copy as Markdown table", Copy: url("markdown"), Done: "Copied " + count + " as Markdown."}}}
	if word == "finding" {
		m.Items = append(m.Items, Button{Label: "Copy IDs", Copy: url("ids"), Done: "Copied the IDs of " + count + "."})
	}
	m.Items = append(m.Items, Button{Label: "Download CSV", URL: url("csv")}, Button{Label: "Download JSON", URL: url("json")})
	return m
}

func fileName(name, rest string) string {
	return strings.Trim(slug(name)+"-"+rest, "-") + "-" + store.Now().Format("2006-01-02")
}

// foundRows returns the findings that the filters of the page leave.
func foundRows(x *place, result imagescan.Result) []body {
	q := x.R.URL.Query()
	return matching(slices.DeleteFunc(result.Findings, func(f body) bool {
		return q.Get("state") != "" && f["state"] != q.Get("state") || q.Get("severity") != "" && f["severity"] != q.Get("severity")
	}), q.Get("search"))
}

func matching(findings []body, search string) []body {
	search = strings.ToLower(strings.TrimSpace(search))
	return slices.DeleteFunc(findings, func(f body) bool {
		return !strings.Contains(strings.ToLower(fmt.Sprint(f["display_id"], " ", f["id"], " ", f["aliases"], " ", f["package"], " ", f["title"])), search)
	})
}

func exportFindings(x *place) imagescan.Export {
	result := imagescan.Load(x.DB, x.Team, x.Row)
	rows, name := foundRows(x, result), x.Row.Str("name")
	count, state := plural(int64(len(rows)), "finding"), x.R.URL.Query().Get("state")
	if label := map[string]string{"fixed": "Fix available upstream", "no_fix": "No fix yet", "ignored": "ignored"}[state]; label != "" {
		count += ", " + label
	}
	images := map[any]bool{}
	for _, im := range result.Images {
		images[im["image_ref"]] = true
	}
	e := imagescan.ExportFindings("Vulnerabilities of "+name+" ("+count+")", body{"type": x.Kind, "name": name, "uuid": x.Row.UUID()}, rows, len(images) > 1, state == "ignored")
	e.File = fileName(name, "vulnerabilities")
	return e
}

func scanReport(x *place) []any {
	result := imagescan.Load(x.DB, x.Team, x.Row)
	parts := securityCard(x, result)
	reports := Table{Head: []string{"Image", "Status", "Last checked"}, Empty: "No reports yet."}
	packages := Table{Head: []string{"Package", "Version", "Type", "Image", "Package URL"}, Search: "Search packages", Empty: "No packages recorded."}
	for _, im := range result.Images {
		reports.Rows = append(reports.Rows, Row{Cells: []any{store.String(im["image_ref"]), store.String(im["scan_status"]), store.String(im["scanned_at"])}})
		scan := x.DB.ByUUID("image_scans", im["scan_uuid"])
		sbom := storedPackages(x.DB, scan)
		if sbom == nil {
			continue
		}
		base := x.URL + "/vulnerabilities/sbom/" + scan.UUID() + "/"
		parts = append(parts, Button{Label: scan.Str("image_ref") + " · CycloneDX", URL: base + "cyclonedx"}, Button{Label: scan.Str("image_ref") + " · SPDX", URL: base + "spdx"})
		if sbom.Bool("packages_truncated") {
			parts = append(parts, Alert{Kind: "warn", Text: "Package list truncated for " + scan.Str("image_ref")})
		}
		for _, item := range sbom.List("packages") {
			pkg, _ := item.(body)
			packages.Rows = append(packages.Rows, Row{Cells: []any{store.String(pkg["name"]), store.String(pkg["version"]), store.String(pkg["type"]), scan.Str("image_ref"), store.String(pkg["purl"])}})
		}
	}
	q := x.R.URL.Query()
	state := Field{Name: "state", Label: "State", Type: "select", Value: q.Get("state"), Options: []Option{{Label: "All"}, {Label: "Fix available upstream", Value: "fixed"}, {Label: "No fix yet", Value: "no_fix"}, {Label: "Ignored", Value: "ignored"}}}
	severity := Field{Name: "severity", Label: "Severity", Type: "select", Value: q.Get("severity"), Options: []Option{{Label: "All"}}}
	for _, v := range imagescan.Severities {
		severity.Options = append(severity.Options, Option{Label: settingLabel(v), Value: v})
	}
	issues := Table{Head: []string{"Advisory", "Severity", "Package", "Installed", "Fixed in", "Image", "State"}, Empty: "No matching findings."}
	rows := foundRows(x, result)
	for _, f := range rows {
		issues.Rows = append(issues.Rows, Row{Cells: []any{store.String(f["display_id"]), store.String(f["severity"]), store.String(f["package"]), store.String(f["version"]), store.String(f["fixed_in"]), store.String(f["image_ref"]), store.String(f["state"])}})
	}
	list := []any{Query{Fields: []any{Field{Name: "search", Label: "Search findings", Value: q.Get("search")}, state, severity}}, issues}
	if len(rows) > 0 {
		list = append(list, exportMenu(x.Ctx, x.URL+"/vulnerabilities", len(rows), "finding"))
	}
	parts = append(parts, Section{Title: "Reports", Body: []any{reports}}, Section{Title: "Findings", Body: list}, Section{Title: "Packages", Body: []any{packages}})
	return append(parts, scanSettings(x.Ctx, x.Row, x.can("update"))...)
}

func scanScope(c *api.Ctx) *store.Row {
	uuid := c.Param("uuid")
	var r *store.Row
	switch c.Param("scope") {
	case "instance":
		needInstanceAdmin(c)
		return nil
	case "team":
		wholeTeam(c)
		if !c.Actor.CanTeam(access.Write, c.Team) {
			c.Fail(403, "Team write access required.")
		}
		return c.DB.Find("teams", c.Team)
	case "server":
		wholeTeam(c)
		r = c.Server(uuid)
	case "application":
		r = c.Application(uuid)
	case "database":
		r = c.Database(uuid)
	case "service":
		r = c.Service(uuid)
	default:
		c.Fail(404, "Unknown scope.")
	}
	c.Authorize("update", r)
	return r
}
func scanPolicy(db *store.DB, r *store.Row) *store.Row {
	var typ, id any
	if r != nil {
		typ, id = app.Class(r.T.Name), r.ID()
	}
	p := db.One("image_scan_policies", "scope_type IS ? AND scope_id IS ?", typ, id)
	if p == nil {
		p = db.New("image_scan_policies", body{"scope_type": typ, "scope_id": id})
		if r == nil {
			p.Fill(body{"gate_mode": "off", "on_scan_error": "deploy", "count_medium": false})
		}
	}
	return p
}
func scanOptions(db *store.DB, r *store.Row) (string, *store.Row, string) {
	switch {
	case r == nil:
		return "instance/default", nil, ""
	case r.T.Name == "teams":
		return "team/current", r, "scan_images_on_new_servers"
	case r.T.Name == "servers":
		return "server/" + r.UUID(), app.SettingsOf(db, r), "is_image_scan_enabled"
	case r.T.Name == "applications":
		return "application/" + r.UUID(), db.One("application_settings", "application_id=?", r.ID()), "is_image_scan_enabled"
	default:
		return kinds[r.T.Name][0] + "/" + r.UUID(), nil, ""
	}
}
func scanSettings(c *api.Ctx, r *store.Row, edit bool) []any {
	if !edit {
		return nil
	}
	scope, settings, key := scanOptions(c.DB, r)
	path := "/ui/image-scanning/" + scope
	parts := []any{}
	if r == nil || settings != nil {
		form := Form{Title: "Image scanning", Submit: "Save", Action: "PATCH " + path, Done: "Image scan settings saved."}
		if settings != nil {
			form.Fields = append(form.Fields, Field{Name: key, Type: "check", Value: settings.Bool(key)})
		}
		policy := scanPolicy(c.DB, r)
		for _, k := range []string{"gate_mode", "on_scan_error", "count_medium"} {
			f := Field{Name: k, Label: settingLabel(k), Type: "select", Value: policy.Get(k), Options: []Option{{Label: "Inherit"}}}
			if r == nil {
				f.Options = nil
			}
			values := []string{"off", "on", "strict"}
			if k == "on_scan_error" {
				values = []string{"deploy", "block"}
			}
			if k == "count_medium" {
				values = []string{"true", "false"}
				if !policy.Null(k) {
					f.Value = strconv.FormatBool(policy.Bool(k))
				}
			}
			for _, opt := range values {
				f.Options = append(f.Options, Option{Label: settingLabel(opt), Value: opt})
			}
			form.Fields = append(form.Fields, f)
		}
		parts = append(parts, form)
	}
	if r == nil || r.T.Name == "servers" {
		return parts
	}
	path += "/waivers"
	table := Table{Head: []string{"Advisory", "Package", "Reason", "Expires", ""}, Empty: "No waivers."}
	typ, id := waiverOwner(r)
	for _, w := range c.DB.All("image_scan_ignores", "team_id=? AND resource_type IS ? AND resource_id IS ?", c.Team, typ, id) {
		table.Rows = append(table.Rows, Row{Cells: []any{w.Str("vulnerability_id"), w.Str("package"), w.Str("reason"), w.Str("expires_at"), Button{Label: "Remove", Action: "DELETE " + path + "/" + w.UUID(), Confirm: &Confirm{Title: "Remove waiver?"}}}})
	}
	return append(parts, Section{Title: "Waivers", Body: []any{table, Fold{Label: "Add waiver", Fields: []any{Form{Action: "POST " + path, Submit: "Add waiver", Fields: []any{
		Field{Name: "vulnerability_id", Label: "Advisory ID"}, Field{Name: "package", Label: "Package"}, Field{Name: "reason", Label: "Reason", Required: true}, Field{Name: "days", Label: "Expire after days", Type: "number"},
	}}}}}})
}
func waiverOwner(r *store.Row) (any, any) {
	if r.T.Name == "teams" {
		return nil, nil
	}
	return app.Class(r.T.Name), r.ID()
}
func saveWaiver(c *api.Ctx) (int, any) {
	r := scanScope(c)
	if r == nil || r.T.Name == "servers" {
		c.Fail(404, "Unknown scope.")
	}
	typ, id := waiverOwner(r)
	if c.R.Method == "DELETE" {
		w := c.DB.One("image_scan_ignores", "uuid=? AND team_id=? AND resource_type IS ? AND resource_id IS ?", c.Param("waiver"), c.Team, typ, id)
		if w == nil {
			c.Fail(404, "Waiver not found.")
		}
		c.DB.Delete(w)
		c.Audit("ui.image_scan.waiver_removed", body{"team_id": c.Team, "uuid": w.UUID()})
	} else {
		c.Check(nil, valid.Rules{"vulnerability_id": {"nullable", "string", "max:255"}, "package": {"nullable", "string", "max:255"}, "reason": {"required", "string", "max:1000"}, "days": {"nullable", "integer", "min:1", "max:3650"}})
		if !c.Filled("vulnerability_id") && !c.Filled("package") {
			panic(app.Invalid("vulnerability_id", "Choose an advisory or package."))
		}
		if r.T.Name != "teams" {
			found, risky := imagescan.WaiverTarget(c.DB, r, c.Str("vulnerability_id"), c.Str("package"))
			if !found {
				panic(app.Invalid("vulnerability_id", "Choose an advisory or package in the current scan."))
			}
			if risky && (!c.Filled("days") || store.ToInt(c.In["days"]) > 90) {
				panic(app.Invalid("days", "This finding requires a waiver that expires within 90 days."))
			}
		}
		m := c.Only("vulnerability_id", "package", "reason")
		m["team_id"], m["resource_type"], m["resource_id"], m["created_by"] = c.Team, typ, id, c.Actor.User.ID()
		if c.Filled("days") {
			m["expires_at"] = store.Now().Add(time.Duration(store.ToInt(c.In["days"])) * 24 * time.Hour)
		}
		w := c.DB.Create("image_scan_ignores", m)
		c.Audit("ui.image_scan.waiver_added", body{"team_id": c.Team, "uuid": w.UUID()})
	}
	return 200, body{}
}
func saveScanSettings(c *api.Ctx) (int, any) {
	r := scanScope(c)
	scope, settings, key := scanOptions(c.DB, r)
	if r != nil && settings == nil {
		c.Fail(404, "Unknown scope.")
	}
	rules := valid.Rules{"gate_mode": {"nullable", "string", "in:off,on,strict"}, "on_scan_error": {"nullable", "string", "in:deploy,block"}, "count_medium": {"nullable", "boolean"}}
	if r == nil {
		for _, rule := range rules {
			rule[0] = "required"
		}
	} else if r.T.Name == "servers" && server.Transferred(r) {
		c.Fail(409, "This server is managed by another Lighter instance.")
	}
	if key != "" {
		rules[key] = []any{"boolean"}
	}
	changes := checkSent(c, rules)
	c.DB.Tx(func(d *store.DB) error {
		if key != "" && c.Has(key) {
			d.Update(settings, body{key: changes[key]})
			delete(changes, key)
		}
		if len(changes) > 0 {
			p := scanPolicy(d, r)
			p.Fill(changes)
			d.Save(p)
		}
		return nil
	})
	c.Audit("ui.image_scan.settings_updated", body{"team_id": c.Team, "scope": scope})
	return 200, body{}
}

func storedPackages(db *store.DB, scan *store.Row) *store.Row {
	if scan == nil || scan.Null("image_sbom_id") {
		return nil
	}
	return db.One("image_sboms", "id=? AND server_id=? AND image_id=?", scan.Int("image_sbom_id"), scan.Int("server_id"), scan.Str("image_id"))
}
