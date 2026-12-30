package web

import (
	"slices"
	"strings"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/imagescan"
	"github.com/zontaggio/jangada/internal/server"
	"github.com/zontaggio/jangada/internal/store"
)

func hostFindings(x *place) []any {
	var out []any
	if imagescan.HostScanRuns(x.App, x.Row) {
		out = append(out, Alert{Text: "A scan is running."})
	} else if x.can("update") {
		out = append(out, Button{Label: "Scan now", Action: "POST /ui/image-scanning/server/" + x.Row.UUID() + "/scan", Done: "Scan started"})
	}
	scan := x.DB.One("server_host_scans", "server_id=?", x.Row.ID())
	if scan == nil {
		return append(out, Text("No host scan is available."))
	}
	kernel, rows := hostRows(x, scan)
	q := x.R.URL.Query()
	out = append(out, Facts{{"Last scan", scan.Str("scanned_at")}, {"Running kernel", kernel}, {"Scanner database", scan.Str("grype_db_built_at")}}, Query{Fields: []any{
		Field{Name: "search", Label: "Search findings", Value: q.Get("search")},
		Field{Name: "sort", Label: "Sort by", Type: "select", Value: q.Get("sort"), Options: []Option{{Value: "severity", Label: "Severity"}, {Value: "package", Label: "Package"}, {Value: "id", Label: "ID"}}},
		Field{Name: "other", Label: "Show other kernels", Type: "check", Value: store.ToBool(q.Get("other"))}}})
	if !scan.Blank("error_code") {
		out = append(out, Alert{Kind: "warn", Text: imagescan.Message(scan.Str("error_code"), scan.Map("error_context"))})
	}
	if scan.Bool("findings_truncated") {
		out = append(out, Alert{Kind: "warn", Text: "The scanner returned a partial list."})
	}
	table := Table{Head: []string{"ID", "Severity", "Package", "Installed", "Fixed in", "Title", ""}, Empty: "No matching findings."}
	data := app.SettingsOf(x.DB, x.Row).Map("patch_check_result")
	rebootFixes := 0
	for _, r := range rows {
		name, version := store.String(r["package"]), store.String(r["version"])
		fixed := []any{r["fixed_in"]}
		state := server.KernelStatus(name, version, store.String(r["fixed_in"]), data)
		other := imagescan.OtherKernel(name, version, kernel)
		switch {
		case state == server.FixedAfterReboot:
			rebootFixes++
			fixed = append(fixed, Badge{"Fix installed, reboot needed", "warn"})
		case state == server.RunsAfterReboot:
			fixed = append(fixed, Badge{"Runs after the reboot", ""})
		case other:
			fixed = append(fixed, Badge{"Kernel not running", ""})
		}
		var update any
		if fixes := server.FixingUpdates(name, data); len(fixes) > 0 && !other {
			label, title := "Update available: "+store.String(fixes[0]["new_version"]), "Update "+name+"?"
			if len(fixes) > 1 || fixes[0]["package"] != name {
				label, title = "Kernel update available", "Update the kernel?"
			}
			points := []string{}
			for _, fix := range fixes {
				points = append(points, "Jangada updates "+store.String(fix["package"])+" to "+store.String(fix["new_version"])+".")
				if risk := server.RiskLabels[store.String(fix["risk"])]; risk != "" && !slices.Contains(points, risk+".") {
					points = append(points, risk+".")
				}
			}
			if x.can("update") {
				update = Button{Label: label, Action: "POST /ui" + x.URL + "/jobs/update_packages", Body: body{"vulnerable": name}, Confirm: &Confirm{Title: title, Text: "Jangada cannot roll back a package update.", Points: points, Button: "Update"}}
			} else {
				update = Badge{label, "ok"}
			}
		}
		table.Rows = append(table.Rows, Row{Cells: []any{r["display_id"], r["severity"], name, version, fixed, r["title"], update}})
	}
	if boot := server.BootKernel(data); rebootFixes > 0 {
		out = append(out, Alert{Kind: "warn", Text: "The server runs kernel " + kernel + ", which has " + plural(int64(rebootFixes), "finding") + " of this list. The fixed kernel " + boot + " is installed and starts at the next reboot."})
	} else if boot != "" && kernel != "" && boot != kernel {
		out = append(out, Alert{Text: "Kernel " + boot + " is installed and starts after a reboot. The server now runs " + kernel + "."})
	}
	if len(rows) > 0 {
		out = append(out, exportMenu(x.Ctx, x.URL+"/security/host-vulnerabilities", len(rows), "finding"))
	}
	return append(out, table)
}

// hostRows returns the kernel that ran during the scan and the findings that the filters of the page leave.
func hostRows(x *place, scan *store.Row) (kernel string, rows []body) {
	kernel = store.String(scan.Map("summary")["running_kernel"])
	if kernel == "" {
		kernels, _ := app.SettingsOf(x.DB, x.Row).Map("patch_check_result")["kernels"].(map[string]any)
		kernel = store.String(kernels["running"])
	}
	q := x.R.URL.Query()
	rows = matching(slices.DeleteFunc(imagescan.HostFindings(scan), func(f body) bool {
		return !store.ToBool(q.Get("other")) && imagescan.OtherKernel(store.String(f["package"]), store.String(f["version"]), kernel)
	}), q.Get("search"))
	slices.SortStableFunc(rows, func(a, b body) int {
		if order := q.Get("sort"); order == "id" || order == "package" {
			return strings.Compare(store.String(a[order]), store.String(b[order]))
		}
		return slices.Index(imagescan.Severities, store.String(a["severity"])) - slices.Index(imagescan.Severities, store.String(b["severity"]))
	})
	return kernel, rows
}

func exportHost(x *place) imagescan.Export {
	var rows []body
	if scan := x.DB.One("server_host_scans", "server_id=?", x.Row.ID()); scan != nil {
		_, rows = hostRows(x, scan)
	}
	name := x.Row.Str("name")
	e := imagescan.ExportFindings("Vulnerabilities of the server "+name+" ("+plural(int64(len(rows)), "finding")+")", body{"type": "server", "name": name, "uuid": x.Row.UUID()}, rows, false, false)
	e.File = fileName(name, "host-vulnerabilities")
	return e
}
