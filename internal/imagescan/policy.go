package imagescan

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/store"
)

// Packages reads Syft's line-oriented package inventory. A trailer or a malformed
// row doesn't consume a slot. Never report a partial inventory as complete.
func Packages(raw string, limit int) ([]Fields, bool) {
	rows := []Fields{}
	if len(raw) > 10<<20 {
		return rows, true
	}
	for line := range strings.SplitSeq(raw, "\n") {
		var p Fields
		if json.Unmarshal([]byte(line), &p) != nil {
			continue
		}
		id, name := clean(p["id"], 64), clean(p["name"], 214)
		if id == "" || name == "" {
			continue
		}
		if len(rows) >= limit {
			return rows, true
		}
		licenses := []string{}
		for _, v := range list(p["licenses"]) {
			if l := clean(v, 128); l != "" {
				licenses = append(licenses, l)
				if len(licenses) == 32 {
					break
				}
			}
		}
		rows = append(rows, Fields{"id": id, "name": name, "licenses": licenses, "version": clean(p["version"], 128), "type": clean(p["type"], 32), "purl": clean(p["purl"], 512), "layerId": clean(p["layer"], 80)})
	}
	return rows, false
}

type Policy struct {
	Mode, OnError string
	CountMedium   bool
	Sources       map[string]string
	Ignores       []*store.Row
}

func Resolve(db *store.DB, team int64, r *store.Row) Policy {
	p := Policy{Mode: "off", OnError: "deploy", Sources: map[string]string{"gate_mode": "instance", "on_scan_error": "instance", "count_medium": "instance"}}
	apply := func(level string, row *store.Row) {
		if row == nil {
			return
		}
		if !row.Null("gate_mode") {
			p.Mode = row.Str("gate_mode")
			p.Sources["gate_mode"] = level
		}
		if !row.Null("on_scan_error") {
			p.OnError = row.Str("on_scan_error")
			p.Sources["on_scan_error"] = level
		}
		if !row.Null("count_medium") {
			p.CountMedium = row.Bool("count_medium")
			p.Sources["count_medium"] = level
		}
	}
	scope := func(level, table string, id int64) {
		apply(level, db.One("image_scan_policies", "scope_type = ? AND scope_id = ?", app.Class(table), id))
	}
	apply("instance", db.One("image_scan_policies", "scope_type IS NULL ORDER BY id"))
	scope("team", "teams", team)
	if server := app.ServerOf(db, r); server != nil {
		scope("server", "servers", server.ID())
	}
	if r.T.Name == "applications" {
		scope("app", r.T.Name, r.ID())
	} else {
		p.Mode = "off"
	}
	a, _ := db.Owner.(*app.App)
	if owner, ok := a.TeamOf(db, r); !ok || owner != team {
		return p
	}
	p.Ignores = db.All("image_scan_ignores", "team_id = ? AND (resource_type IS NULL OR (resource_type = ? AND resource_id = ?)) AND (expires_at IS NULL OR expires_at > ?) ORDER BY vulnerability_id IS NULL", team, app.Class(r.T.Name), r.ID(), store.Now())
	return p
}

func relevant(f Fields, medium bool) bool {
	if strings.HasPrefix(strings.ToLower(store.String(f["namespace"])), "nvd:cpe") && slices.Contains([]string{"apk", "deb", "rpm"}, strings.ToLower(store.String(f["type"]))) {
		return false
	}
	severity := strings.ToLower(store.String(f["severity"]))
	return signal(f) > 0 || severity == "critical" || severity == "high" || severity == "medium" && (medium || number(f["epss"]) >= .1)
}

// keys are the names of a problem in lower case, its own first.
func keys(f Fields) []string {
	out := []string{strings.ToLower(store.String(f["id"]))}
	for _, alias := range list(f["aliases"]) {
		if id := strings.ToLower(store.String(alias)); id != "" {
			out = append(out, id)
		}
	}
	return out
}

type Decision struct {
	Blocked, ScanRan, BaselineMissing bool
	Error, Headline, HeadlinePlain    string
	New, Carried                      []Fields
	EOL                               Fields
}

// skip is the decision without a result: the rules tell whether the deployment goes on.
func (p Policy) skip(code, message string) Decision {
	d := Decision{Error: code, Blocked: p.OnError == "block", New: []Fields{}, Carried: []Fields{}, Headline: "Scan skipped: " + message}
	if d.Blocked {
		d.Headline = "Deploy blocked: " + message
	}
	d.HeadlinePlain = d.Headline
	return d
}

// Evaluate compares the complete report with the last running image. Missing
// history during a migration makes the first complete report the baseline.
func (p Policy) Evaluate(next, running *Report, baselineMissing bool) Decision {
	d := Decision{ScanRan: next != nil, New: []Fields{}, Carried: []Fields{}}
	if p.Mode != "strict" && p.Mode != "on" {
		return d
	}
	if next == nil {
		return p.skip("unknown", Message("unknown", nil))
	}
	if next.Truncated {
		return p.skip("truncated", Message("truncated", nil))
	}
	existing, seen := map[string]bool{}, map[string]bool{}
	if running != nil {
		for _, f := range running.Findings {
			for _, id := range keys(f) {
				existing[id] = true
			}
		}
	}
	d.BaselineMissing = baselineMissing && p.Mode == "on"
	for _, f := range next.Findings {
		names := keys(f)
		if seen[names[0]] || !relevant(f, p.CountMedium) || ignore(f, p.Ignores) != nil {
			continue
		}
		seen[names[0]] = true
		sig := signal(f)
		if sig == 0 && (p.Mode != "strict" || f["fixState"] != "fixed" || store.String(f["fixedIn"]) == "") {
			continue
		}
		if p.Mode == "on" && (baselineMissing || slices.ContainsFunc(names, func(id string) bool { return existing[id] })) {
			d.Carried = append(d.Carried, f)
		} else {
			d.New = append(d.New, f)
		}
	}
	if p.Mode == "strict" && next.EOL != nil {
		d.EOL = Fields{"name": clean(next.EOL["name"], 64), "version": clean(next.EOL["version"], 32)}
	}
	for _, rows := range [][]Fields{d.New, d.Carried} {
		slices.SortStableFunc(rows, func(a, b Fields) int {
			return cmp.Or(signal(b)-signal(a), cmp.Compare(number(b["cvssScore"]), number(a["cvssScore"])))
		})
	}
	d.Blocked = len(d.New) > 0 || d.EOL != nil
	if !d.Blocked {
		return d
	}
	count := 0
	for _, f := range d.New {
		if signal(f) > 0 {
			count++
		}
	}
	problems := "a security problem"
	if count > 0 {
		if count > 1 {
			problems = fmt.Sprintf("%d security problems", count)
		}
		use := "are likely to use"
		if signal(d.New[0]) == 2 {
			use = "are using"
		}
		d.Headline = "Deploy blocked: this image has " + problems + " that attackers " + use + "."
		d.HeadlinePlain = "Deploy blocked: this image has security problems that attackers " + use + "."
	} else {
		count = len(d.New)
		if d.EOL != nil {
			count++
		}
		verb := "needs"
		if count > 1 {
			problems = fmt.Sprintf("%d security problems", count)
			verb = "need"
		}
		d.Headline = "Deploy blocked: this image has " + problems + " that " + verb + " a security update."
		d.HeadlinePlain = "Deploy blocked: this image needs a security update."
	}
	return d
}

// WaiverTarget checks every matching package, including when several advisories
// share the same package or a single advisory has multiple names.
func WaiverTarget(db *store.DB, r *store.Row, id, pkg string) (found, risky bool) {
	for _, owner := range Owners(db, r) {
		for _, scan := range Current(db, owner) {
			for _, raw := range scan.List("findings") {
				f, ok := raw.(Fields)
				if !ok || pkg != "" && pkg != f["package"] || id != "" && !slices.Contains(keys(f), strings.ToLower(id)) {
					continue
				}
				found = true
				if signal(f) > 0 && relevant(f, true) {
					return true, true
				}
			}
		}
	}
	return found, false
}
