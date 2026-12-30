package imagescan

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"jangada/internal/app"
	"jangada/internal/store"
)

func Register(a *app.App) {
	a.Jobs.Register("image_scan_alert_check", app.Kind{Run: func(j app.Job) error {
		return a.DB.Tx(func(d *store.DB) error {
			scan := d.Find("image_scans", j.Int("id"))
			if scan != nil && scan.Str("status") == "completed" {
				if r := app.Morph(d, scan, "resource"); r != nil {
					updateAlerts(a, d, r, scan, false)
				}
			}
			return nil
		})
	}})
	a.Jobs.Register("image_scan_digest", app.Kind{Run: func(j app.Job) error { return digest(a, j.Int("team")) }})
	a.DB.On("image_scans", func(d *store.DB, e store.Event, r *store.Row) {
		if (e == store.Created || e == store.Updated && r.Dirty("status", "findings", "candidates", "scanned_at")) && r.Str("status") == "completed" {
			a.Jobs.Enqueue(d, store.Now(), fmt.Sprintf("scan-alert:%d", r.ID()), "image_scan_alert_check", Fields{"id": r.ID()})
		}
	})
	a.DB.On("application_deployment_queues", func(d *store.DB, e store.Event, r *store.Row) {
		if e == store.Updated && r.Dirty("status") && r.Str("status") == "finished" && r.Int("pull_request_id") == 0 {
			for _, id := range d.Ints("SELECT id FROM image_scans WHERE deployment_queue_id = ?", r.ID()) {
				a.Jobs.Enqueue(d, store.Now(), fmt.Sprintf("scan-finished:%d", id), "image_scan_alert_check", Fields{"id": id})
			}
		}
	})
}

func digest(a *app.App, team int64) error {
	return a.DB.Tx(func(d *store.DB) error {
		items := []Fields{}
		for _, state := range d.All("image_scan_notification_states", "team_id = ?", team) {
			r := app.Morph(d, state, "resource")
			id, ok := a.TeamOf(d, r)
			if !ok || id != team {
				continue
			}
			if item := updateAlerts(a, d, r, nil, true); item != nil {
				items = append(items, item)
			}
		}
		if len(items) > 0 {
			a.Jobs.Enqueue(d, store.Now(), "", "notify", Fields{"team": team, "event": "vulnerability_digest", "resources": items})
		}
		return nil
	})
}

// The first complete report is the baseline. Keep both ids and aliases, so a
// change of advisory namespace alone never generates another notification.
func updateAlerts(a *app.App, d *store.DB, r, scan *store.Row, daily bool) Fields {
	team, ok := a.TeamOf(d, r)
	if !ok {
		return nil
	}
	server := app.ServerOf(d, r)
	if server == nil || !d.Exists("server_settings", "server_id = ? AND is_image_scan_enabled = 1", server.ID()) {
		return nil
	}
	if r.T.Name == "applications" && !d.Exists("application_settings", "application_id = ? AND is_image_scan_enabled = 1", r.ID()) {
		return nil
	}
	current := Current(d, r)
	if len(current) == 0 || scan != nil && !slices.ContainsFunc(current, func(x *store.Row) bool { return x.ID() == scan.ID() }) {
		return nil
	}
	class := app.Class(r.T.Name)
	state := d.One("image_scan_notification_states", "resource_type = ? AND resource_id = ?", class, r.ID())
	p := Resolve(d, team, r)
	baseline := state == nil
	notified, reported := map[string]bool{}, map[string]bool{}
	if state != nil {
		if state.Int("team_id") != team {
			return nil
		}
		for _, id := range state.List("notified_ids") {
			notified[store.String(id)] = true
		}
		for _, id := range state.List("digest_ids") {
			reported[store.String(id)] = true
		}
		baseline = state.Bool("is_baseline") && (daily || scan != nil && !scan.Null("deployment_queue_id") && scan.Int("deployment_queue_id") == state.Int("baseline_deployment_queue_id") && state.Time("created_at").After(store.Now().Add(-2*time.Hour)))
	}
	signals, fixes := []string{}, []string{}
	var reasons []Fields
	count := 0
	exploited, fixable, newFix := false, false, false
	for _, row := range current {
		for _, f := range storedReport(row).Findings {
			if !relevant(f, p.CountMedium) || ignore(f, p.Ignores) != nil {
				continue
			}
			ids := []string{strings.ToLower(store.String(f["id"]))}
			for _, alias := range list(f["aliases"]) {
				ids = append(ids, strings.ToLower(store.String(alias)))
			}
			fixed := f["fixState"] == "fixed" && store.String(f["fixedIn"]) != ""
			if fixed {
				if !slices.ContainsFunc(ids, func(id string) bool { return reported[id] }) {
					newFix = true
				}
				fixes = append(fixes, ids...)
			}
			if signal(f) == 0 {
				continue
			}
			if !slices.ContainsFunc(ids, func(id string) bool { return notified[id] }) {
				count++
				if len(reasons) < 5 {
					reasons = append(reasons, Fields{"package": f["package"], "version": f["version"], "severity": f["severity"], "displayId": f["displayId"], "kev": signal(f) == 2})
				}
				exploited = exploited || signal(f) == 2
				fixable = fixable || fixed
			}
			for _, id := range ids {
				notified[id] = true
			}
			signals = append(signals, ids...)
		}
	}
	if state == nil {
		d.Create("image_scan_notification_states", Fields{"team_id": team, "resource_type": class, "resource_id": r.ID(), "is_baseline": true, "baseline_deployment_queue_id": current[0].Get("deployment_queue_id"), "notified_ids": signals, "digest_ids": fixes})
		return nil
	}
	item := Fields{"resource_type": class, "resource_id": r.ID(), "name": r.Str("name"), "uuid": r.UUID()}
	if daily {
		if r.T.Name == "applications" && d.Exists("application_deployment_queues", "application_id = ? AND status IN ('queued','in_progress')", r.ID()) {
			return nil
		}
		d.Update(state, Fields{"is_baseline": false, "digest_ids": fixes, "notified_ids": signals})
		if !baseline && newFix {
			item["status"] = "update_available"
			return item
		}
		return nil
	}
	patch := Fields{"is_baseline": baseline, "notified_ids": signals}
	if baseline {
		patch["digest_ids"] = fixes
	}
	d.Update(state, patch)
	if !baseline && count > 0 {
		item["team"] = team
		item["event"] = "exploited_problem_found"
		item["why"] = reasons
		item["count"] = count
		item["exploited"] = exploited
		item["fixable"] = fixable
		a.Jobs.Enqueue(d, store.Now(), "", "notify", item)
	}
	return nil
}
