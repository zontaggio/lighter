// Package imagescan reads scanner reports and the current results of deployed images.
package imagescan

import (
	"cmp"
	"encoding/json"
	"jangada/internal/app"
	servers "jangada/internal/server"
	"jangada/internal/store"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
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
	for _, k := range []string{"cvss", "rcvss"} {
		for i, item := range list(row[k]) {
			if i >= 32 {
				break
			}
			m, _ := item.(Fields)
			v, s := number(m["version"]), number(m["score"])
			if v < 3 || s <= 0 || s > 10 {
				continue
			}
			nvd := strings.Contains(strings.ToLower(clean(m["source"], 128)), "nvd")
			if k == "cvss" && (!nvd || strings.HasPrefix(strings.ToLower(clean(row["ns"], 128)), "nvd")) {
				v += 100
			} else if !nvd {
				continue
			}
			if v > rank || v == rank && nvd {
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

func Parse(raw string, limit int) Report {
	out := Report{Findings: []Fields{}}
	if len(raw) > 10<<20 {
		out.Truncated = true
		return out
	}
	for line := range strings.SplitSeq(raw, "\n") {
		var row Fields
		if json.Unmarshal([]byte(line), &row) != nil {
			continue
		}
		if m, ok := row["eol"].(Fields); ok && row["id"] == nil && clean(m["name"], 64) != "" {
			out.EOL = Fields{"name": clean(m["name"], 64), "version": clean(m["version"], 64)}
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
		title := clean(row["desc"], 160)
		if title == "" {
			title = clean(row["rdesc"], 160)
		}
		if title == "" {
			title = sev + " vulnerability"
			if prefix := strings.TrimSpace(pkg + " " + version); prefix != "" {
				title = prefix + ": " + title
			}
		}
		f := Fields{"id": id, "aliases": aliases, "displayId": display(id, aliases), "title": title, "severity": sev, "package": pkg, "version": version, "type": clean(row["type"], 32), "artifactId": clean(row["art"], 64), "fixState": clean(row["fix"], 32), "fixedIn": nil, "kev": row["kev"] == true, "epss": nil, "risk": nil, "cvssScore": score(row), "namespace": clean(row["ns"], 128), "matchType": clean(row["mt"], 64), "summary": clean(row["desc"], 300), "layer": "app"}
		if fixed != "" {
			f["fixedIn"] = fixed
		}
		for _, k := range []string{"epss", "risk"} {
			if v, e := strconv.ParseFloat(store.String(row[k]), 64); e == nil {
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
		if !r.Blank("package") && r.Str("package") != f["package"] {
			continue
		}
		id := r.Str("vulnerability_id")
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
	Total, Updates   int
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
	owners := Owners(db, r)
	status := "not_checked"
	var reason, action, checked, eol any
	actions := []any{}
	var plans []*plan
	var fixedSignals, unfixedSignals, fixedKEV, unfixedKEV, builder, critical, high, medium int
	var oldest time.Time
	var checkReason string
	reasons := []string{"truncated", "stale", "db_outdated", "versions_unchecked"}
	for _, owner := range owners {
		if result.Off != nil {
			continue
		}
		scans := Current(db, owner)
		result.Total += len(scans)
		policy := Resolve(db, team, owner)
		for _, s := range scans {
			summary := s.Map("summary")
			state := "ok"
			if summary["eol_distro"] != nil {
				eol = summary["eol_distro"]
			} else if summary["eol"] != nil {
				eol = summary["eol"]
			}
			if checked == nil || s.Time("scanned_at").Before(oldest) {
				oldest = s.Time("scanned_at")
				checked = iso(s, "scanned_at")
			}
			seen := map[string]bool{}
			var survived []any
			loaded := false
			distro, _ := summary["eol_distro"].(Fields)
			if distro != nil {
				candidate := recommendation(owner, s, nil, nil)
				eol = Fields{"name": distro["name"], "version": distro["version"], "fixed": candidate != nil}
				if candidate != nil {
					plans = addAction(plans, candidate, nil, distro)
					state = "update_available"
					critical++
				}
			}
			for _, item := range s.List("findings") {
				f, ok := item.(Fields)
				if !ok {
					continue
				}
				aliases := list(f["aliases"])
				if aliases == nil {
					aliases = []any{}
				}
				id := display(store.String(f["id"]), aliases)
				link := AdvisoryURL(id)
				ignored := ignore(f, policy.Ignores)
				fix := "no_fix"
				if f["fixedIn"] != nil && f["fixedIn"] != "" {
					fix = "fixed"
				}
				if ignored != nil {
					fix = "ignored"
				} else if relevant(f, policy.CountMedium) && !seen[strings.ToLower(store.String(f["id"]))] {
					seen[strings.ToLower(store.String(f["id"]))] = true
					candidate := recommendation(owner, s, f, survived)
					if candidate["type"] == "rebuild" && !loaded {
						survived = survivedRebuild(db, s)
						loaded = true
						candidate = recommendation(owner, s, f, survived)
					}
					if candidate != nil {
						plans = addAction(plans, candidate, f, nil)
						fix = "fixed"
						switch f["severity"] {
						case "critical":
							critical++
						case "high":
							high++
						case "medium":
							medium++
						}
						if signal(f) > 0 {
							fixedSignals++
							if f["kev"] == true {
								fixedKEV++
							}
							state = "update_now"
						} else if state != "update_now" {
							state = "update_available"
						}
					} else if signal(f) > 0 {
						unfixedSignals++
						if f["kev"] == true {
							unfixedKEV++
						}
						if s.Bool("builds_image") && slices.Contains([]string{"nixpacks", "railpack", "static"}, owner.Str("build_pack")) && slices.Contains([]string{"apk", "deb", "rpm"}, strings.ToLower(store.String(f["type"]))) && f["fixState"] == "fixed" && store.String(f["fixedIn"]) != "" {
							builder++
						}
						if state == "ok" {
							state = "no_fix"
						}
					}
				}
				result.Findings = append(result.Findings, Fields{"id": f["id"], "display_id": id, "aliases": aliases, "title": f["title"], "severity": f["severity"], "package": f["package"], "version": f["version"], "package_type": f["type"], "fixed_in": f["fixedIn"], "state": fix, "ignore": ignored, "kev": f["kev"] == true, "epss": f["epss"], "risk": f["risk"], "cvss_score": f["cvssScore"], "advisory_url": link, "image_ref": s.Str("image_ref"), "owner_uuid": owner.UUID()})
			}
			why := ""
			switch {
			case summary["truncated"] == true:
				why = "truncated"
			case s.Time("scanned_at").Before(store.Now().Add(-48 * time.Hour)):
				why = "stale"
			case !s.Null("grype_db_built_at") && s.Time("grype_db_built_at").Before(s.Time("scanned_at").AddDate(0, 0, -5)):
				why = "db_outdated"
			case (len(seen) > 0 || distro != nil) && !versionsChecked(owner, s):
				why = "versions_unchecked"
			}
			if why != "" {
				state = "check_needed"
				if checkReason == "" || slices.Index(reasons, why) < slices.Index(reasons, checkReason) {
					checkReason = why
				}
			}
			if strings.HasPrefix(state, "update_") {
				result.Updates++
			}
			if slices.Index(Statuses, state) < slices.Index(Statuses, status) {
				status = state
			}
			result.Images = append(result.Images, Fields{"scan_uuid": s.UUID(), "owner_uuid": owner.UUID(), "image_ref": s.Str("image_ref"), "scan_status": s.Str("status"), "error_code": s.Get("error_code"), "scanned_at": checked, "truncated": summary["truncated"] == true, "security_status": state})
		}
	}
	if status == "not_checked" {
		reason = "not_scanned"
		action = "This image has not been scanned yet."
		if result.Off != nil {
			reason = result.Off
			action = map[any]string{"server": "Image scanning is off for this server.", "application": "Image scanning is off for this app."}[reason]
		}
	}
	slices.SortStableFunc(plans, rank)
	for _, p := range plans {
		if server != nil && servers.Transferred(server) {
			p.action["button"] = false
		}
		actions = append(actions, p.action)
	}
	problems, exploits := 0, 0
	switch {
	case fixedSignals > 0:
		problems, exploits = fixedSignals, fixedKEV
		first := plans[0]
		action = headline("update_now", first.action, problems, first.signal, exploits, critical, high, medium) + first.eol
	case len(plans) > 0:
		problems = critical + high + medium
		first := plans[0]
		action = headline("update_available", first.action, first.critical+first.high+first.medium, 0, unfixedSignals, first.critical, first.high, first.medium) + first.eol
	case unfixedSignals > 0:
		problems, exploits = unfixedSignals, unfixedKEV
		action = headline("no_fix", Fields{"builder": builder == unfixedSignals}, problems, 0, exploits, 0, 0, 0)
	case status == "ok":
		action = "No action needed."
	}
	if checkReason != "" {
		status, reason = "check_needed", checkReason
		ago := "a while ago"
		if !oldest.IsZero() {
			ago = strconv.Itoa(int(store.Now().Sub(oldest).Hours()/24)) + " days ago"
		}
		action = "Coolify needs to check this image again: " + map[string]string{"truncated": "the scan result was too large to read completely", "stale": "the last check was " + ago, "db_outdated": "the vulnerability database is out of date", "versions_unchecked": "Coolify has not checked for newer versions yet"}[checkReason] + "."
	}
	label := map[string]string{"ok": "No action needed", "not_checked": "Not checked", "update_now": "Update now", "update_available": "Security update", "no_fix": "No fix yet", "check_needed": "Check needed"}[status]
	result.Security = Fields{"status": status, "label": label, "action": action, "check_reason": reason, "problem_count": problems, "exploited_count": fixedSignals + unfixedSignals, "any_exploited": exploits > 0, "critical_count": critical, "high_count": high, "medium_count": medium, "eol": eol, "checked_at": checked, "actions": actions}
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

func AdvisoryURL(id string) any {
	if advisory.MatchString(id) {
		if strings.HasPrefix(id, "CVE-") {
			return "https://nvd.nist.gov/vuln/detail/" + id
		}
		if strings.HasPrefix(id, "GHSA-") {
			return "https://github.com/advisories/" + id
		}
	}
	return nil
}
