package web

import (
	"slices"
	"strings"

	"jangada/internal/app"
	"jangada/internal/imagescan"
	"jangada/internal/server"
	"jangada/internal/store"
)

func hostFindings(x *place) []any {
	var out []any
	if imagescan.HostScanRuns(x.App, x.Row) {
		out = append(out, Alert{"info", "A scan is running."})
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
		out = append(out, Alert{"warn", imagescan.Message(scan.Str("error_code"), scan.Map("error_context"))})
	}
	if scan.Bool("findings_truncated") {
		out = append(out, Alert{"warn", "The scanner returned a partial list."})
	}
	table := Table{Head: []string{"ID", "Severity", "Package", "Installed", "Fixed in", "Title", ""}, Empty: "No matching findings."}
	data := app.SettingsOf(x.DB, x.Row).Map("patch_check_result")
	for _, r := range rows {
		var update any
		if next, ok := server.PackageUpdate(data, store.String(r["package"])); ok {
			b := hostButton(x, "Update available: "+next, "update_packages")
			b.Body = body{"package": r["package"]}
			update = b
		}
		table.Rows = append(table.Rows, Row{Cells: []any{r["display_id"], r["severity"], r["package"], r["version"], r["fixed_in"], r["title"], update}})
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
