package imagescan

import (
	"context"
	"errors"
	"strings"

	"jangada/internal/app"
	"jangada/internal/store"
)

func storedReport(r *store.Row) *Report {
	if r == nil || r.Str("status") != "completed" {
		return nil
	}
	summary := r.Map("summary")
	eol, _ := summary["eol_distro"].(Fields)
	report := &Report{Truncated: store.ToBool(summary["truncated"]), EOL: eol}
	for _, raw := range r.List("findings") {
		if f, ok := raw.(Fields); ok {
			report.Findings = append(report.Findings, f)
		}
	}
	return report
}

func gateRows(rows []Fields) []Fields {
	out := []Fields{}
	for _, f := range rows[:min(5, len(rows))] {
		var fixed any
		if f["fixedIn"] != nil {
			fixed = clean(f["fixedIn"], 100)
		}
		out = append(out, Fields{"id": clean(f["id"], 128), "display_id": clean(f["displayId"], 128), "severity": clean(f["severity"], 16), "score": f["cvssScore"], "package": clean(f["package"], 200), "version": clean(f["version"], 100), "fixed_in": fixed, "kev": f["kev"] == true, "signal": map[int]string{1: "likely", 2: "exploited"}[signal(f)]})
	}
	return out
}

func (d Decision) stored(mode string) Fields {
	var code any
	if d.Error != "" {
		code = d.Error
	}
	count := len(d.New)
	if d.EOL != nil {
		count++
	}
	return Fields{"blocked": d.Blocked, "scan_ran": d.ScanRan, "error": code, "mode": mode, "count": count, "headline": d.Headline, "headline_plain": d.HeadlinePlain, "top": gateRows(d.New), "carried": gateRows(d.Carried), "carried_count": len(d.Carried), "baseline_missing": d.BaselineMissing}
}

// CheckImageGate evaluates reports supplied for this deployment. Mutable tags
// cannot reuse an earlier deployment's result. An absent report follows OnError.
func CheckImageGate(ctx context.Context, a *app.App, q *store.Row, images []string) error {
	db := a.DB
	r := db.Find("applications", q.Int("application_id"))
	team, ok := a.TeamOf(db, r)
	if !ok {
		return errors.New("application not found")
	}
	if !db.Exists("application_settings", "application_id = ? AND is_image_scan_enabled = 1", r.ID()) {
		return nil
	}
	p := Resolve(db, team, r)
	if p.Mode == "off" {
		return nil
	}
	server := app.ServerOf(db, r)
	enabled := server != nil && db.Exists("server_settings", "server_id = ? AND is_image_scan_enabled = 1", server.ID())
	prior := db.Exists("application_deployment_queues", "application_id = ? AND id != ? AND pull_request_id = 0 AND status = 'finished'", r.ID(), q.ID())
	best := -1
	var result Fields
	if len(images) == 0 {
		images = []string{""}
	}
	for _, image := range images {
		if err := ctx.Err(); err != nil {
			return err
		}
		var next, old *store.Row
		if enabled && image != "" {
			next = db.One("image_scans", "resource_type = ? AND resource_id = ? AND deployment_queue_id = ? AND image_ref = ? ORDER BY id DESC", app.Class("applications"), r.ID(), q.ID(), image)
			if next == nil && strings.Contains(image, "@sha256:") {
				next = db.One("image_scans", "server_id = ? AND resource_type = ? AND resource_id = ? AND repo_digest = ? AND status = 'completed' ORDER BY scanned_at DESC", server.ID(), app.Class("applications"), r.ID(), image)
			}
			if prior {
				old = db.One("image_scans", "resource_type = ? AND resource_id = ? AND status = 'completed' AND deployment_queue_id IN (SELECT id FROM application_deployment_queues WHERE application_id = ? AND id != ? AND pull_request_id = 0 AND status = 'finished') ORDER BY (image_ref = ?) DESC, scanned_at DESC,id DESC", app.Class("applications"), r.ID(), r.ID(), q.ID(), image)
			}
		}
		d := p.Evaluate(storedReport(next), storedReport(old), prior && old == nil)
		rank := 0
		if d.Error != "" {
			rank = 1
		}
		if d.Blocked {
			rank = 2
		}
		if rank < best {
			continue
		}
		best = rank
		result = d.stored(p.Mode)
		if next != nil {
			result["image_id"] = next.Str("image_id")
			if !next.Null("repo_digest") {
				result["repo_digest"] = next.Str("repo_digest")
			}
		}
	}
	db.Update(q, Fields{"scan_gate_result": result})
	if result["blocked"] == true {
		return errors.New(store.String(result["headline"]))
	}
	return nil
}
