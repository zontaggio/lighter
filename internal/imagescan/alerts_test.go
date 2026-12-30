package imagescan

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/notify"
	"github.com/zontaggio/jangada/internal/store"
)

const openFinding = `{"id":"CVE-2026-1234","pkg":"lib","type":"apk","kev":true,"sev":"critical"}`
const fixedFinding = `{"id":"CVE-2026-1235","pkg":"lib","type":"apk","fix":"fixed","sugg":"3","sev":"critical"}`

func TestAlertWait(t *testing.T) {
	for _, mode := range []string{"candidate", "failed", "timeout", "mixed", "late", "preview", "epss"} {
		t.Run(mode, func(t *testing.T) {
			k := newKit(t)
			r := k.application("dockerimage", Fields{"docker_registry_image_name": "nginx", "docker_registry_image_tag": "1.21"})
			q := k.deployment(r, "finished", nil)
			state := k.DB.Create("image_scan_notification_states", Fields{"team_id": 0, "resource_type": app.Class(r.T.Name), "resource_id": r.ID(), "is_baseline": false})
			raw := openFinding
			now := store.Now()
			if mode == "mixed" {
				raw += "\n" + strings.Replace(fixedFinding, `"pkg"`, `"kev":true,"pkg"`, 1)
			}
			if mode == "late" {
				k.DB.Update(state, Fields{"is_baseline": true, "baseline_deployment_queue_id": q.ID(), "created_at": now.Add(-3 * time.Hour)})
			}
			if mode == "preview" {
				k.DB.Update(q, Fields{"pull_request_id": 42})
			}
			scan := k.scanOf(r, 1, raw, Fields{"deployment_queue_id": q.ID(), "builds_image": true, "scanned_at": now})
			job := k.Jobs.Kind("image_scan_alert_check")
			run := func(args Fields) {
				t.Helper()
				if err := job.Run(app.Job{Context: t.Context(), Args: args, Attempt: 1}); err != nil {
					t.Fatal(err)
				}
			}
			check := func() { run(Fields{"id": scan.ID()}) }
			check()
			if mode == "preview" {
				k.same("preview", k.queued("notify"), 0)
				return
			}
			if job.Tries != 3 || job.Backoff != time.Minute {
				t.Fatal("no retry")
			}
			if mode == "mixed" {
				k.same("immediate", k.queued("notify"), 1)
			} else {
				k.same("waiting", k.queued("notify"), 0)
			}
			if k.DB.Value("SELECT count(*) FROM jobs WHERE key LIKE 'scan-wait:%'") != int64(1) {
				t.Fatal("missing follow-up")
			}
			switch mode {
			case "timeout":
				old := scan.Time("scanned_at").UnixMilli()
				k.DB.Update(scan, Fields{"scanned_at": now.Add(-30 * time.Minute)})
				check()
				k.same("new wait", k.DB.Value("SELECT count(*) FROM jobs WHERE key LIKE 'scan-wait:%'"), 2)
				k.DB.Update(scan, Fields{"scanned_at": now.Add(-61 * time.Minute)})
				run(Fields{"id": scan.ID(), "waiting": true, "at": old})
				k.same("obsolete follow-up", k.queued("notify"), 0)
			case "failed":
				k.DB.Update(scan, Fields{"candidates": found("failed")})
			default:
				k.DB.Update(scan, Fields{"candidates": found("ok", better("line", "nginx:1.28", id(2), "CVE-2026-1234"))})
			}
			check()
			check()
			want := 1
			if mode == "mixed" {
				want = 2
			}
			k.same("deduplicated", k.queued("notify"), want)
			last := store.String(k.DB.Value("SELECT args FROM jobs WHERE kind='notify' ORDER BY id DESC LIMIT 1"))
			if mode == "failed" || mode == "timeout" {
				if !strings.Contains(last, `"check_needed":true`) {
					t.Fatal(last)
				}
			} else if !strings.Contains(last, "Update to 1.28.") {
				t.Fatal(last)
			}
			if mode == "epss" {
				for _, value := range []string{"0.01", "0.7"} {
					k.DB.Update(scan, Fields{"findings": Parse(strings.Replace(openFinding, `"kev":true`, `"epss":`+value, 1), 10).Findings})
					check()
				}
				k.same("no repeat after score drops", k.queued("notify"), 1)
			}
		})
	}
}

func TestDigestDelivery(t *testing.T) {
	k := newKit(t)
	notify.Register(k.App)
	d := k.DB
	r := k.application("dockerimage", Fields{"docker_registry_image_name": "nginx", "docker_registry_image_tag": "1.21"})
	s := d.Create("image_scan_notification_states", Fields{"team_id": 0, "resource_type": app.Class(r.T.Name), "resource_id": r.ID(), "is_baseline": false})
	scan := k.scanOf(r, 1, fixedFinding, Fields{"builds_image": true})
	d.Update(d.One("webhook_notification_settings", "team_id=0"), Fields{"webhook_enabled": true, "webhook_url": "https://hook.example.com", "image_vulnerabilities_webhook_notifications": true})
	d.Update(d.One("discord_notification_settings", "team_id=0"), Fields{"discord_enabled": true, "discord_webhook_url": "https://discord.com/api/webhooks/1/abc", "image_vulnerabilities_discord_notifications": true})
	calls, discord := 0, 0
	k.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
		if req.URL.Host == "discord.com" {
			discord++
			return 200, "{}"
		}
		calls++
		if calls <= 2 {
			return 400, ""
		}
		return 200, "{}"
	})
	plan := func() Fields {
		t.Helper()
		if err := digest(k.App, 0); err != nil {
			t.Fatal(err)
		}
		var args Fields
		json.Unmarshal([]byte(store.String(d.Value("SELECT args FROM jobs WHERE kind='notify'"))), &args)
		return args
	}
	if plan() != nil {
		t.Fatal("digest before check")
	}
	d.Update(scan, Fields{"candidates": found("no_better")})
	args := plan()
	item := list(args["resources"])[0].(Fields)
	if item["action"] != "Rebuild the image in your CI, then redeploy." || item["status"] != "update_available" {
		t.Fatal(item)
	}
	plan()
	k.same("one pending digest", k.queued("notify"), 1)
	deliver := func(args Fields, attempt int) error {
		return k.Jobs.Kind("notify").Run(app.Job{Context: t.Context(), Args: args, Attempt: attempt})
	}
	for i, delay := range []time.Duration{time.Minute, 5 * time.Minute} {
		var later app.Later
		if err := deliver(args, i+1); !errors.As(err, &later) || later.After != delay {
			t.Fatal(err)
		}
		if len(d.Find(s.T.Name, s.ID()).List("digest_ids")) != 0 {
			t.Fatal("failed delivery was recorded")
		}
	}
	d.Update(s, Fields{"notified_ids": []string{"during-delivery"}})
	if err := deliver(args, 3); err != nil {
		t.Fatal(err)
	}
	d.Exec("DELETE FROM jobs WHERE kind='notify'")
	updated := d.Find(s.T.Name, s.ID())
	if len(updated.List("digest_ids")) != 1 || len(updated.List("notified_ids")) != 1 || calls != 3 || discord != 1 || plan() != nil {
		t.Fatal("digest not committed exactly once", calls)
	}
	d.Update(scan, Fields{"candidates": found("ok", better("line", "nginx:1.28", id(2), "CVE-2026-1235"))})
	args = plan()
	if list(args["resources"])[0].(Fields)["action"] != "Update to 1.28." {
		t.Fatal(args)
	}
	if err := deliver(args, 1); err != nil {
		t.Fatal(err)
	}
	d.Exec("DELETE FROM jobs WHERE kind='notify'")
	if plan() != nil || len(d.Find(s.T.Name, s.ID()).List("notified_candidates")) != 1 {
		t.Fatal("candidate repeat")
	}
}

func TestHeldDigest(t *testing.T) {
	k := newKit(t)
	notify.Register(k.App)
	d := k.DB
	r := k.application("dockerimage", Fields{"docker_registry_image_name": "nginx", "docker_registry_image_tag": "1.21"})
	state := d.Create("image_scan_notification_states", Fields{"team_id": 0, "resource_type": app.Class(r.T.Name), "resource_id": r.ID(), "is_baseline": false})
	scan := k.scanOf(r, 1, fixedFinding, Fields{"builds_image": true, "scanned_at": store.Now().Add(-72 * time.Hour), "candidates": found("no_better")})
	for run := 1; run <= 5; run++ {
		if err := digest(k.App, 0); err != nil {
			t.Fatal(err)
		}
		raw := d.Value("SELECT args FROM jobs WHERE kind='notify'")
		if (raw != nil) != (run == 1 || run == 4) {
			t.Fatal("unexpected delivery", run, raw)
		}
		if raw != nil {
			var args Fields
			if err := json.Unmarshal([]byte(store.String(raw)), &args); err != nil {
				t.Fatal(err)
			}
			line := list(args["resources"])[0].(Fields)
			if line["status"] != "check_needed" || strings.Contains(store.String(line["action"]), "Rebuild") != (run == 4) {
				t.Fatal(run, line)
			}
			if err := k.Jobs.Kind("notify").Run(app.Job{Args: args, Context: t.Context(), Attempt: 1}); err != nil {
				t.Fatal(err)
			}
			d.Exec("DELETE FROM jobs WHERE kind='notify'")
		}
		got := d.Find(state.T.Name, state.ID())
		if !got.Bool("check_reported") || run <= 3 && (got.Int("held_digests") != int64(run) || len(got.List("digest_ids")) != 0) || run >= 4 && (got.Int("held_digests") != 0 || len(got.List("digest_ids")) != 1) {
			t.Fatal("bad held digest", run)
		}
	}
	d.Update(scan, Fields{"scanned_at": store.Now()})
	if err := digest(k.App, 0); err != nil || d.Find(state.T.Name, state.ID()).Bool("check_reported") {
		t.Fatal("fresh scan still stale", err)
	}
}

func TestComposeAlerts(t *testing.T) {
	k := newKit(t)
	d := k.DB
	r := k.application("dockercompose", nil)
	q := k.deployment(r, "finished", nil)
	scan := func(n int, raw string) *store.Row {
		return k.scanOf(r, n, raw, Fields{"deployment_queue_id": q.ID(), "builds_image": false, "candidates": found("no_better")})
	}
	first := scan(1, fixedFinding)
	check := func(row *store.Row) {
		t.Helper()
		if err := k.Jobs.Kind("image_scan_alert_check").Run(app.Job{Context: t.Context(), Args: Fields{"id": row.ID()}}); err != nil {
			t.Fatal(err)
		}
	}
	check(first)
	second := scan(2, openFinding)
	check(second)
	if err := digest(k.App, 0); err != nil || k.queued("notify") != 0 {
		t.Fatal("baseline notified", err)
	}
	state := func() *store.Row { return d.One("image_scan_notification_states", "resource_id=?", r.ID()) }
	if state().Bool("is_baseline") || len(state().List("notified_ids")) != 1 || len(state().List("digest_ids")) != 1 {
		t.Fatal("incomplete baseline")
	}
	d.Update(second, Fields{"status": "failed"})
	check(first)
	if len(state().List("notified_ids")) != 1 {
		t.Fatal("failed scan discarded known IDs")
	}
	d.Update(second, Fields{"status": "completed"})
	check(second)
	k.same("restored image", k.queued("notify"), 0)
	d.Update(first, Fields{"findings": Parse(strings.Replace(openFinding, "1234", "9999", 1), 10).Findings})
	check(first)
	k.same("new issue", k.queued("notify"), 1)
}
