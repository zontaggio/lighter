package imagescan

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/server"
	"github.com/zontaggio/jangada/internal/store"
)

func Register(a *app.App) {
	registerJobs(a)
	a.Jobs.Register("image_scan_alert_check", app.Kind{Tries: 3, Backoff: time.Minute, Run: func(j app.Job) error {
		return a.DB.Tx(func(d *store.DB) error {
			scan := d.Find("image_scans", j.Int("id"))
			if scan != nil && scan.Str("status") == "completed" && (!j.Bool("waiting") || j.Int("at") == scan.Time("scanned_at").UnixMilli()) {
				if r := app.Morph(d, scan, "resource"); r != nil {
					updateAlerts(a, d, r, scan, false)
				}
			}
			return nil
		})
	}})
	a.Jobs.Register("image_scan_digest", app.Kind{Tries: 3, Backoff: time.Minute, Run: func(j app.Job) error { return digest(a, j.Int("team")) }})
	a.DB.On("image_scans", func(d *store.DB, e store.Event, r *store.Row) {
		if (e == store.Created || e == store.Updated && r.Dirty("status", "findings", "candidates", "scanned_at")) && r.Str("status") == "completed" {
			key := fmt.Sprintf("scan-alert:%d", r.ID())
			if e == store.Updated && r.Dirty("candidates") {
				key += "/versions"
			}
			a.Jobs.Enqueue(d, store.Now(), key, "image_scan_alert_check", Fields{"id": r.ID()})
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
		delivery := fmt.Sprintf("scan-digest-notify:%d", team)
		if d.Value("SELECT 1 FROM jobs WHERE key=?", delivery) != nil {
			return nil
		}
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
		ignores, servers := endingIgnores(a, d, team), failingServers(d, team)
		if len(items)+len(ignores)+len(servers) > 0 {
			a.Jobs.Enqueue(d, store.Now(), delivery, "notify", Fields{"team": team, "event": "vulnerability_digest", "resources": items, "ignores": ignores, "servers": servers})
		}
		return nil
	})
}

// endingIgnores returns the ignores that end within 7 days, each end date once.
func endingIgnores(a *app.App, d *store.DB, team int64) []Fields {
	out := []Fields{}
	for _, r := range d.All("image_scan_ignores", "team_id = ? AND expires_at > ? AND expires_at <= ? ORDER BY expires_at", team, store.Now(), store.Now().AddDate(0, 0, 7)) {
		named, end := "", r.Str("expires_at")
		if loadState(d, key("ignore", r), &named) && named == end {
			continue
		}
		saveState(d, key("ignore", r), end, r.Time("expires_at").AddDate(0, 0, 1))
		x := Fields{"id": r.Get("vulnerability_id"), "package": r.Get("package"), "expires_at": r.Time("expires_at").Format(time.DateOnly), "resource": nil}
		if owner := app.Morph(d, r, "resource"); owner != nil {
			x["resource"] = owner.Str("name")
		}
		out = append(out, x)
	}
	return out
}

// failingServers returns the servers whose rescans failed 2 days in a row, once until a rescan works again.
func failingServers(d *store.DB, team int64) []int64 {
	out := []int64{}
	for _, on := range d.All("servers", "team_id = ? AND id IN (SELECT server_id FROM server_settings WHERE is_image_scan_enabled = 1) ORDER BY id", team) {
		f := failuresOf(d, on)
		if f.Days < 2 || f.Named || server.Transferred(on) {
			continue
		}
		f.Named = true
		saveState(d, key("rescan", on), f, store.Now().AddDate(0, 0, 7))
		out = append(out, on.ID())
	}
	return out
}

// The first complete report is the baseline. Keep both ids and aliases, so a
// change of advisory namespace alone never generates another notification.
func updateAlerts(a *app.App, d *store.DB, r, scan *store.Row, daily bool) Fields {
	team, ok := a.TeamOf(d, r)
	if !ok {
		return nil
	}
	if !Enabled(d, r, app.ServerOf(d, r)) {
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
			notified[strings.ToLower(store.String(id))] = true
		}
		for _, id := range state.List("digest_ids") {
			reported[strings.ToLower(store.String(id))] = true
		}
		baseline = state.Bool("is_baseline") && (daily || scan != nil && !scan.Null("deployment_queue_id") && scan.Int("deployment_queue_id") == state.Int("baseline_deployment_queue_id") && state.Time("created_at").After(store.Now().Add(-2*time.Hour)))
	}
	if daily && r.T.Name == "applications" && d.Exists("application_deployment_queues", "application_id=? AND status IN ('queued','in_progress')", r.ID()) {
		return nil
	}
	signals, fixes, versions := []string{}, []string{}, []string{}
	var reasons, changes []Fields
	count := 0
	exploited, fixable, newFix, uncertain := false, false, false, false
	action, digestAction := "", ""
	pending, stale, urgent := false, false, false
	now := store.Now()
	for _, row := range current {
		view := inspect(d, row, r, p)
		sortActions(view.actions)
		c := row.Map("candidates")
		failed := c["status"] == "failed" || c["status"] == "auth_required"
		wait := !versionsChecked(row, r) && !failed && (view.relevant > 0 || view.open > 0 || view.eol != nil)
		pending = pending || wait
		if row.Time("scanned_at").Before(now.Add(-48*time.Hour)) || failed || wait && row.Time("created_at").Before(now.Add(-24*time.Hour)) {
			stale = true
		}
		line, build := updates(row)
		candidateKeys := map[string]string{}
		for _, candidate := range []Fields{build, line} {
			for id := range set(texts(candidate["fixed_ids"])) {
				candidateKeys[id] = store.String(candidate["ref"]) + "@" + store.String(candidate["digest"])
			}
		}
		adviceByID := map[string]string{}
		for _, x := range view.actions {
			for _, f := range x.findings {
				adviceByID[keys(f)[0]] = x.Sentence
			}
		}
		needsFollowup := false
		for _, f := range storedReport(row).Findings {
			ids := keys(f)
			known := hits(f, notified)
			if ignore(f, p.Ignores) != nil {
				continue
			}
			if known {
				signals = append(signals, ids...)
			}
			if !relevant(f, p.CountMedium) {
				continue
			}
			fixed := view.fixed[ids[0]] || f["fixState"] == "fixed" && store.String(f["fixedIn"]) != ""
			advice := adviceByID[ids[0]]
			changed := fixed && !hits(f, reported)
			for _, id := range ids {
				key := candidateKeys[id]
				if key == "" {
					continue
				}
				if !slices.Contains(versions, key) {
					versions = append(versions, key)
				}
				if state != nil && !slices.Contains(texts(state.Get("notified_candidates")), key) {
					changed = true
				}
				break
			}
			why := Fields{"package": f["package"], "version": f["version"], "severity": f["severity"], "displayId": f["displayId"], "title": storedTitle(f), "kev": signal(f) == 2}
			if fixed {
				fixes = append(fixes, ids...)
			}
			if changed {
				newFix = true
				if len(changes) < 10 {
					changes = append(changes, why)
				}
				if digestAction == "" || signal(f) > 0 {
					digestAction = advice
				}
				urgent = urgent || signal(f) > 0
			}
			if signal(f) == 0 || known || daily {
				continue
			}
			if !baseline && !fixed && wait && row.Time("scanned_at").Add(time.Hour).After(now) {
				needsFollowup = true
				continue
			}
			signals = append(signals, ids...)
			for _, id := range ids {
				notified[id] = true
			}
			count++
			if len(reasons) < 5 {
				reasons = append(reasons, why)
			}
			exploited = exploited || signal(f) == 2
			fixable = fixable || fixed
			uncertain = uncertain || failed || wait
			if action == "" {
				action = advice
			}
		}
		if needsFollowup {
			at := row.Time("scanned_at")
			// Persist any immediately actionable alerts before asking the queue to check back.
			d.AfterCommit(func() {
				a.Jobs.PushAt(at.Add(time.Hour), fmt.Sprintf("scan-wait:%d:%d", row.ID(), at.UnixMilli()), "image_scan_alert_check", Fields{"id": row.ID(), "waiting": true, "at": at.UnixMilli()})
			})
		}
	}
	incomplete := len(unchecked(d, r, current)) > 0
	if state != nil {
		if incomplete {
			signals = append(signals, texts(state.Get("notified_ids"))...)
			fixes = append(fixes, texts(state.Get("digest_ids"))...)
		}
		if pending || incomplete {
			versions = append(versions, texts(state.Get("notified_candidates"))...)
		}
	}
	for _, v := range []*[]string{&signals, &fixes, &versions} {
		slices.Sort(*v)
		*v = slices.Compact(*v)
	}
	if state == nil {
		d.Create("image_scan_notification_states", Fields{"team_id": team, "resource_type": class, "resource_id": r.ID(), "is_baseline": true, "baseline_deployment_queue_id": current[0].Get("deployment_queue_id"), "notified_ids": signals, "digest_ids": fixes, "notified_candidates": versions})
		return nil
	}
	item := Fields{"resource_type": class, "resource_id": r.ID(), "name": r.Str("name"), "uuid": r.UUID()}
	if daily {
		patch := Fields{"digest_ids": fixes, "notified_candidates": versions, "held_digests": 0, "check_reported": stale}
		if baseline {
			patch["is_baseline"] = false
			d.Update(state, patch)
			return nil
		}
		if pending && !stale && !urgent {
			return nil
		}
		if stale && !urgent && newFix && state.Int("held_digests") < 3 {
			patch["held_digests"] = state.Int("held_digests") + 1
			delete(patch, "digest_ids")
			delete(patch, "notified_candidates")
			newFix = false
		}
		if !newFix && (!stale || state.Bool("check_reported")) {
			d.Update(state, patch)
			return nil
		}
		status := "update_available"
		if urgent {
			status = "update_now"
		}
		if stale {
			status = "check_needed"
			if !newFix {
				digestAction = "Check again: the last check is incomplete."
				if pending {
					digestAction = "Check again: Jangada has not checked for newer versions yet."
				}
				changes = nil
			}
		}
		item["status"], item["badge"], item["why"] = status, Labels[status], changes
		if digestAction != "" {
			item["action"] = digestAction
		}
		item["state_id"], item["state_patch"] = state.ID(), patch
		return item
	}
	patch := Fields{"is_baseline": baseline, "notified_ids": signals}
	if baseline {
		patch["digest_ids"], patch["notified_candidates"] = fixes, versions
	}
	d.Update(state, patch)
	if !baseline && count > 0 {
		item["team"], item["event"], item["why"] = team, "exploited_problem_found", reasons
		item["count"], item["exploited"], item["fixable"] = count, exploited, fixable
		item["check_needed"] = uncertain && !fixable
		if action != "" {
			item["action"] = action
		}
		a.Jobs.Enqueue(d, store.Now(), "", "notify", item)
	}
	return nil
}
