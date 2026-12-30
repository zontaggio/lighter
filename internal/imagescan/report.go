// Package imagescan reads scanner reports and the current results of deployed images.
package imagescan

import (
	"cmp"
	"encoding/json"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/store"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

type Fields = map[string]any

var Severities = []string{"critical", "high", "medium", "low", "unknown"}
var Statuses = []string{"update_now", "update_available", "no_fix", "check_needed", "ok", "not_checked"}
var advisory = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
var cve = regexp.MustCompile(`(?i)^CVE-\d{4}-\d{4,}$`)
var control = regexp.MustCompile(`[\p{Cc}\p{Cf}]`)

func clean(v any, n int) string {
	switch v.(type) {
	case string, float64, int64:
	default:
		return ""
	}
	s := []rune(control.ReplaceAllString(store.String(v), ""))
	return string(s[:min(n, len(s))])
}
func number(v any) float64 { f, _ := strconv.ParseFloat(store.String(v), 64); return f }
func list(v any) []any     { a, _ := v.([]any); return a }
func display(id string, aliases []any) string {
	if cve.MatchString(id) {
		return id
	}
	for _, v := range aliases {
		if s := store.String(v); cve.MatchString(s) {
			return s
		}
	}
	return id
}
func score(row Fields) any {
	var best any
	rank := 0.0
	bestNVD, bestOwn := false, false
	for _, k := range []string{"cvss", "rcvss"} {
		for i, item := range list(row[k]) {
			if i >= 32 {
				break
			}
			m, _ := item.(Fields)
			v, s := number(m["version"]), number(m["score"])
			if math.IsNaN(v) || math.IsInf(v, 0) || math.IsNaN(s) || v < 3 || s <= 0 || s > 10 {
				continue
			}
			nvd := strings.Contains(strings.ToLower(clean(m["source"], 128)), "nvd")
			own := k == "cvss" && (!nvd || strings.HasPrefix(strings.ToLower(clean(row["ns"], 128)), "nvd"))
			if !own && (!nvd || bestOwn) {
				continue
			}
			if own && !bestOwn || v > rank || v == rank && nvd && !bestNVD {
				bestNVD, bestOwn = nvd, own
				rank, best = v, s
			}
		}
	}
	return best
}
func signal(f Fields) int {
	if f["kev"] == true {
		return 2
	}
	severe := number(f["cvssScore"]) >= 7 || f["cvssScore"] == nil && (f["severity"] == "high" || f["severity"] == "critical")
	if severe && number(f["epss"]) >= .1 {
		return 1
	}
	return 0
}

type Report struct {
	Findings  []Fields
	Truncated bool
	EOL       Fields
}

// Match the scanner decoder's eight-level JSON limit, including the root.
func tooDeep(value any, depth int) bool {
	switch x := value.(type) {
	case Fields:
		if depth >= 8 {
			return true
		}
		for _, v := range x {
			if tooDeep(v, depth+1) {
				return true
			}
		}
	case []any:
		if depth >= 8 {
			return true
		}
		for _, v := range x {
			if tooDeep(v, depth+1) {
				return true
			}
		}
	}
	return false
}

func Parse(raw string, limit int) Report {
	out := Report{Findings: []Fields{}}
	if len(raw) > 10<<20 {
		out.Truncated = true
		return out
	}
	for line := range strings.SplitSeq(raw, "\n") {
		var row Fields
		if json.Unmarshal([]byte(line), &row) != nil || tooDeep(row, 1) {
			continue
		}
		_, hasID := row["id"]
		if raw, ok := row["eol"]; ok && !hasID {
			out.EOL = nil
			if m, ok := raw.(Fields); ok && clean(m["name"], 64) != "" {
				out.EOL = Fields{"name": clean(m["name"], 64), "version": clean(m["version"], 64)}
			}
			continue
		}
		id := clean(row["id"], 256)
		if !advisory.MatchString(id) {
			continue
		}
		aliases := []any{}
		for _, v := range list(row["rel"]) {
			s := clean(v, 64)
			if s != "" && s != id && !slices.Contains(aliases, any(s)) {
				aliases = append(aliases, s)
			}
		}
		sev := strings.ToLower(clean(row["sev"], 16))
		if sev == "negligible" {
			sev = "low"
		}
		if !slices.Contains(Severities, sev) {
			sev = "unknown"
		}
		fixed := clean(row["sugg"], 128)
		if fix := list(row["fixv"]); fixed == "" && row["fix"] == "fixed" && len(fix) > 0 {
			fixed = clean(fix[0], 128)
		}
		pkg, version := clean(row["pkg"], 214), clean(row["ver"], 128)
		title := reportTitle(row, pkg, version, sev)
		f := Fields{"id": id, "aliases": aliases, "displayId": display(id, aliases), "title": title, "severity": sev, "package": pkg, "version": version, "type": clean(row["type"], 32), "artifactId": clean(row["art"], 64), "fixState": clean(row["fix"], 32), "fixedIn": nil, "kev": row["kev"] == true, "epss": nil, "risk": nil, "cvssScore": score(row), "namespace": clean(row["ns"], 128), "matchType": clean(row["mt"], 64), "summary": clean(row["desc"], 300), "layer": "app"}
		if fixed != "" {
			f["fixedIn"] = fixed
		}
		for _, k := range []string{"epss", "risk"} {
			if v, e := strconv.ParseFloat(store.String(row[k]), 64); e == nil && !math.IsInf(v, 0) && !math.IsNaN(v) {
				f[k] = v
			}
		}
		out.Findings = append(out.Findings, f)
	}
	if len(out.Findings) > max(limit, 0) {
		out.Truncated = true
		slices.SortStableFunc(out.Findings, func(a, b Fields) int {
			return cmp.Or(signal(b)-signal(a), cmp.Compare(number(b["risk"]), number(a["risk"])))
		})
		out.Findings = out.Findings[:max(limit, 0)]
	}
	return out
}

func ignore(f Fields, rules []*store.Row) any {
	osMatch := strings.HasPrefix(strings.ToLower(store.String(f["namespace"])), "nvd:cpe") && slices.Contains([]string{"apk", "deb", "rpm"}, store.String(f["type"]))
	for _, r := range rules {
		if !r.Null("expires_at") && !r.Time("expires_at").After(store.Now()) {
			continue
		}
		if !r.Blank("package") && r.Str("package") != f["package"] {
			continue
		}
		id := strings.TrimSpace(r.Str("vulnerability_id"))
		if id == "" && r.Blank("package") {
			continue
		}
		if id != "" && !strings.EqualFold(id, store.String(f["id"])) && !slices.ContainsFunc(list(f["aliases"]), func(v any) bool { return strings.EqualFold(id, store.String(v)) }) {
			continue
		}
		if !osMatch && signal(f) > 0 && !r.Null("created_at") && r.Time("created_at").Before(store.Now().AddDate(0, 0, -90)) {
			continue
		}
		return Fields{"reason": r.Get("reason"), "team_wide": r.Null("resource_type"), "expires_at": iso(r, "expires_at")}
	}
	return nil
}
func iso(r *store.Row, k string) any {
	if r.Null(k) {
		return nil
	}
	return r.Time(k).Format("2006-01-02T15:04:05-07:00")
}

func Current(db *store.DB, r *store.Row) []*store.Row {
	scans := db.All("image_scans", "resource_type = ? AND resource_id = ? AND status = 'completed' AND (deployment_queue_id IS NULL OR deployment_queue_id IN (SELECT id FROM application_deployment_queues WHERE pull_request_id = 0 AND status = 'finished')) ORDER BY scanned_at DESC,id DESC", app.Class(r.T.Name), r.ID())
	if len(scans) < 2 {
		return scans
	}
	if scans[0].Null("deployment_queue_id") {
		return scans[:1]
	}
	id := scans[0].Int("deployment_queue_id")
	return slices.DeleteFunc(scans, func(s *store.Row) bool { return s.Int("deployment_queue_id") != id })
}

type Result struct {
	Off              any
	Images, Findings []Fields
	Security         Fields
	Actions          []*Action
	Total, Updates   int
	rows             []*state
}

// Owners returns records whose current images belong to this resource.
func Owners(db *store.DB, r *store.Row) []*store.Row {
	if r.T.Name == "services" {
		return append(db.All("service_applications", "service_id = ?", r.ID()), db.All("service_databases", "service_id = ?", r.ID())...)
	}
	return []*store.Row{r}
}

func Load(db *store.DB, team int64, r *store.Row) Result {
	result := Result{Images: []Fields{}, Findings: []Fields{}}
	server := app.ServerOf(db, r)
	if server == nil || !db.Exists("server_settings", "server_id = ? AND is_image_scan_enabled = 1", server.ID()) {
		result.Off = "server"
	} else if r.T.Name == "applications" && !db.Exists("application_settings", "application_id = ? AND is_image_scan_enabled = 1", r.ID()) {
		result.Off = "application"
	}
	all := &state{}
	for _, owner := range Owners(db, r) {
		service := owner.T.Name == "service_applications" || owner.T.Name == "service_databases"
		if result.Off != nil || service && configured(db, owner) == "" {
			continue
		}
		scans := Current(db, owner)
		policy := Resolve(db, team, owner)
		if len(scans) == 0 {
			all.images++
			if service {
				result.rows = append(result.rows, &state{owner: owner, ref: configured(db, owner)})
			}
		}
		for _, ref := range unchecked(db, owner, scans) {
			all.images++
			result.rows = append(result.rows, &state{owner: owner, ref: ref})
		}
		for _, s := range scans {
			one := inspect(db, s, owner, policy)
			sortActions(one.actions)
			result.rows = append(result.rows, one)
			state, _ := one.status()
			if strings.HasPrefix(state, "update_") {
				result.Updates++
			}
			all.add(one)
			result.Images = append(result.Images, Fields{"scan_uuid": s.UUID(), "owner_uuid": owner.UUID(), "image_ref": s.Str("image_ref"), "scan_status": s.Str("status"), "error_code": s.Get("error_code"), "scanned_at": iso(s, "scanned_at"), "truncated": s.Map("summary")["truncated"] == true, "security_status": state})
			for _, f := range storedReport(s).Findings {
				result.Findings = append(result.Findings, finding(f, one, policy, s.Str("image_ref"), owner.UUID()))
			}
		}
	}
	result.Total = all.images
	if r.T.Name == "services" {
		all.actions = merge(all.actions)
	}
	sortActions(all.actions)
	result.Security, result.Actions = all.security(result.Off), all.actions
	slices.SortStableFunc(result.Findings, func(x, y Fields) int {
		if x["kev"] != y["kev"] {
			if x["kev"] == true {
				return -1
			}
			return 1
		}
		return cmp.Or(slices.Index(Severities, store.String(x["severity"]))-slices.Index(Severities, store.String(y["severity"])), cmp.Compare(number(y["risk"]), number(x["risk"])))
	})
	return result
}

// Marker is what lists say about a resource with a problem that attackers use or probably use; nil for others. The text
// of the results tells first whether there is one, so that a list does not read every result.
func Marker(db *store.DB, team int64, r *store.Row) Fields {
	const used = `SELECT 1 FROM (SELECT replace(findings, '": ', '":') AS f FROM image_scans WHERE resource_type = ? AND resource_id = ? AND status = 'completed')
		WHERE f GLOB '*"kev":true*' OR f GLOB '*"epss":0.[1-9]*' OR f GLOB '*"epss":1[,.}]*' LIMIT 1`
	if !slices.ContainsFunc(Owners(db, r), func(owner *store.Row) bool {
		return db.Value(used, app.Class(owner.T.Name), owner.ID()) != nil
	}) {
		return nil
	}
	security := Load(db, team, r).Security
	status, label := security["status"], store.String(security["label"])
	if status != "update_now" && status != "no_fix" {
		return nil
	}
	marker := Fields{"status": status, "text": label, "label": "Security: " + strings.ToLower(label), "tooltip": nil}
	if status == "update_now" {
		marker["label"], marker["tooltip"] = store.String(marker["label"])+". "+store.String(security["action"]), security["action"]
	}
	return marker
}

func advisoryURL(id string) any {
	switch {
	case !advisory.MatchString(id):
	case strings.HasPrefix(id, "CVE-"):
		return "https://nvd.nist.gov/vuln/detail/" + id
	case strings.HasPrefix(id, "GHSA-"):
		return "https://github.com/advisories/" + id
	}
	return nil
}

// HostFindings returns the stored findings of a server like those of a resource.
func HostFindings(scan *store.Row) (out []Fields) {
	for _, v := range scan.List("findings") {
		if f, ok := v.(Fields); ok {
			out = append(out, finding(f, &state{}, Policy{}, "", ""))
		}
	}
	return out
}

func finding(f Fields, s *state, policy Policy, image, owner string) Fields {
	aliases := list(f["aliases"])
	if aliases == nil {
		aliases = []any{}
	}
	id := display(store.String(f["id"]), aliases)
	state := "no_fix"
	if fixable(f) || s.fixed[keys(f)[0]] {
		state = "fixed"
	}
	ignored := ignore(f, policy.Ignores)
	if ignored != nil {
		state = "ignored"
	}
	return Fields{"id": f["id"], "display_id": id, "aliases": aliases, "title": storedTitle(f), "severity": f["severity"], "package": f["package"], "version": f["version"], "package_type": f["type"], "fixed_in": f["fixedIn"], "state": state, "ignore": ignored, "kev": f["kev"] == true, "epss": f["epss"], "risk": f["risk"], "cvss_score": f["cvssScore"], "advisory_url": advisoryURL(id), "image_ref": image, "owner_uuid": owner, "summary": f["summary"]}
}
