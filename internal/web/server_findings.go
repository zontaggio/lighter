package web

import (
	"cmp"
	"fmt"
	"jangada/internal/app"
	"jangada/internal/store"
	"regexp"
	"slices"
	"strings"
)

var debKernel = regexp.MustCompile(`^linux-.*?-(\d+\.\d+(?:\.\d+)?-\d+)(?:-|$)`)
var releaseNumber = regexp.MustCompile(`^\d+\.\d+(?:\.\d+)?-\d+`)
var rpmKernel = regexp.MustCompile(`^kernel(?:-core|-modules(?:-core|-extra)?|-default|-debug|-rt)?$`)

func otherKernel(pkg, version, running string) bool {
	if running == "" {
		return false
	}
	if m := debKernel.FindStringSubmatch(pkg); m != nil {
		active := releaseNumber.FindString(running)
		return active != "" && active != m[1]
	}
	if !rpmKernel.MatchString(pkg) {
		return false
	}
	if _, v, ok := strings.Cut(version, ":"); ok {
		version = v
	}
	if base, _, ok := strings.Cut(running, "-default"); ok {
		return !strings.HasPrefix(version, base+".") && version != base
	}
	if n := strings.LastIndexByte(running, '.'); n >= 0 {
		return running[:n] != version
	}
	return false
}

func hostReport(x *place) ([]any, []body) {
	scan := x.DB.One("server_host_scans", "server_id=?", x.Row.ID())
	if scan == nil {
		return []any{Text("No host scan is available.")}, nil
	}
	kernel := store.String(scan.Map("summary")["running_kernel"])
	if kernel == "" {
		kernels, _ := app.SettingsOf(x.DB, x.Row).Map("patch_check_result")["kernels"].(map[string]any)
		kernel = store.String(kernels["running"])
	}
	q := x.R.URL.Query()
	search := strings.ToLower(strings.TrimSpace(q.Get("search")))
	include := q.Get("other") == "1" || q.Get("other") == "true" || q.Get("other") == "on"
	order := q.Get("sort")
	out := []any{Facts{{"Last scan", scan.Str("scanned_at")}, {"Running kernel", kernel}, {"Scanner database", scan.Str("grype_db_built_at")}}, Query{Fields: []any{
		Field{Name: "search", Label: "Search findings", Value: q.Get("search")},
		Field{Name: "sort", Label: "Sort by", Type: "select", Value: order, Options: []Option{{Value: "severity", Label: "Severity"}, {Value: "package", Label: "Package"}, {Value: "id", Label: "ID"}}},
		Field{Name: "other", Label: "Show other kernels", Type: "check", Value: include}}}}
	if !scan.Blank("error_code") {
		out = append(out, Alert{"warn", scan.Str("error_code")})
	}
	if scan.Bool("findings_truncated") {
		out = append(out, Alert{"warn", "The scanner returned a partial list."})
	}
	rows := []body{}
	for _, v := range scan.List("findings") {
		r, ok := v.(map[string]any)
		if !ok {
			continue
		}
		if !include && otherKernel(store.String(r["package"]), store.String(r["version"]), kernel) {
			continue
		}
		if search != "" && !strings.Contains(strings.ToLower(fmt.Sprint(r["displayId"], " ", r["id"], " ", r["aliases"], " ", r["package"], " ", r["title"])), search) {
			continue
		}
		rows = append(rows, r)
	}
	severity := map[string]int{"critical": 5, "high": 4, "medium": 3, "low": 2, "negligible": 1}
	slices.SortStableFunc(rows, func(a, b map[string]any) int {
		if order == "id" || order == "package" {
			return strings.Compare(store.String(a[order]), store.String(b[order]))
		}
		return cmp.Compare(severity[strings.ToLower(store.String(b["severity"]))], severity[strings.ToLower(store.String(a["severity"]))])
	})
	return out, rows
}
func hostFindings(x *place) []any {
	out, rows := hostReport(x)
	if rows == nil {
		return out
	}
	out = append(out, scanMenu(x.Ctx, len(rows), "finding")...)
	table := Table{Head: []string{"ID", "Severity", "Package", "Installed", "Fixed in", "Title"}, Empty: "No matching findings."}
	for _, r := range rows {
		id := cmp.Or(store.String(r["displayId"]), store.String(r["id"]))
		table.Rows = append(table.Rows, Row{Cells: []any{id, r["severity"], r["package"], r["version"], r["fixedIn"], r["title"]}})
	}
	return append(out, table)
}
