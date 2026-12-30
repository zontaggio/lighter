package server

import (
	"context"
	"errors"
	"fmt"
	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/schedule"
	"github.com/zontaggio/jangada/internal/store"
	"hash/crc32"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func registerChecks(a *app.App) {
	a.Jobs.Register("server_manager", app.Kind{Run: func(j app.Job) error {
		now := store.Now()
		for _, s := range a.DB.All("servers", "1") {
			if !Transferred(s) {
				if now.Minute()%5 == 0 && !s.Null("cloud_provider_token_id") && (!s.Null("hetzner_server_id") || !s.Null("vultr_instance_id") || !s.Null("digitalocean_droplet_id") || !s.Null("hostinger_virtual_machine_id")) {
					queueCheck(a, s, "server_cloud_provider_status_check")
				}
				scheduleServer(a, s, now)
			}
		}
		return nil
	}})
	a.Jobs.Register("cleanup_unreachable_servers", app.Kind{Run: func(j app.Job) error {
		for _, s := range a.DB.All("servers", "id<>0 AND unreachable_count>=3 AND updated_at<? AND id IN (SELECT notifiable_id FROM notification_throttles WHERE notifiable_type=? AND notification=?)", store.Now().AddDate(0, 0, -7), app.Class("servers"), `App\Notifications\Server\Unreachable`) {
			a.DB.Update(app.SettingsOf(a.DB, s), map[string]any{"force_disabled": true, "is_reachable": false, "is_usable": false})
		}
		return nil
	}})
	a.Jobs.Register("cleanup_unused_ssh_keys", app.Kind{Run: func(j app.Job) error {
		paths, e := filepath.Glob(a.KeyPath("*"))
		if e != nil {
			return e
		}
		used := map[string]bool{}
		for _, row := range a.DB.Rows(`SELECT uuid FROM private_keys WHERE id IN (
 SELECT private_key_id FROM servers WHERE deleted_at IS NULL
 UNION SELECT private_key_id FROM applications WHERE deleted_at IS NULL
 UNION SELECT private_key_id FROM s3_storages
 UNION SELECT private_key_id FROM github_apps
 UNION SELECT private_key_id FROM gitlab_apps
 UNION SELECT private_key_id FROM gitea_apps
 UNION SELECT json_extract(args,'$.old_private_key_id') FROM jobs WHERE kind='rotate_private_key'
 UNION SELECT json_extract(args,'$.new_private_key_id') FROM jobs WHERE kind='rotate_private_key')`) {
			used[store.String(row[0])] = true
		}
		cutoff := store.Now().Add(-24 * time.Hour)
		for _, path := range paths {
			id := strings.TrimPrefix(filepath.Base(path), "ssh_key@")
			if used[id] || !networkName.MatchString(id) || strings.Contains(id, ".") || !a.KeyFiles.TryLock() {
				continue
			}
			info, err := os.Lstat(path)
			if err == nil && info.Mode().IsRegular() && info.ModTime().Before(cutoff) {
				err = os.Remove(path)
			}
			a.KeyFiles.Unlock()
			if err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		return nil
	}})
	for name, run := range map[string]func(app.Job, *store.Row) error{
		"server_check": func(j app.Job, s *store.Row) error {
			st := app.SettingsOf(a.DB, s)
			if !app.Functional(a.DB, s) || app.BuildOnly(st) || st.Bool("is_swarm_worker") {
				return nil
			}
			cs, err := inspect(j.Context, a, s)
			if err != nil {
				return err
			}
			if err = applyContainers(j.Context, a, s, cs, len(cs) > 0); err != nil {
				return err
			}
			if SentinelEnabled(s, st) {
				queueCheck(a, s, "check_and_start_sentinel")
			}
			if proxyDisabled(s, st) {
				return nil
			}
			for _, c := range cs {
				if c.Name == "/coolify-proxy" || c.Spec.Name == "coolify-proxy_traefik" {
					SetProxy(a.DB, s, map[string]any{"status": c.State.Status})
					return nil
				}
			}
			return startMissingProxy(j.Context, a, s)
		},
		"check_and_start_sentinel": func(j app.Job, s *store.Row) error {
			return checkSentinel(j.Context, a, s)
		},
		"server_storage_check": func(j app.Job, s *store.Row) error {
			if !app.Functional(a.DB, s) {
				return nil
			}
			percent := j.Int("percentage")
			if j.Args["percentage"] == nil {
				out, e := remote.Run(j.Context, a.Remote, s, `df -P / | awk 'NR==2 {gsub(/%/,"",$5); print $5}'`)
				if e != nil || out == "" {
					return e
				}
				percent = store.ToInt(out)
			}
			storageCheck(a, s, percent)
			return nil
		},
		"update_packages": func(j app.Job, s *store.Row) error { return updatePackages(a, j, s) },
		"server_patch_check": func(j app.Job, s *store.Row) error {
			if _, busy := a.ServerProgress.LoadOrStore("patch-check:"+s.UUID(), true); busy {
				return nil
			}
			defer a.ServerProgress.Delete("patch-check:" + s.UUID())
			defer a.Events.Send(app.Message{Team: s.Int("team_id"), Type: "server_patch_check_finished", UUID: s.UUID()})
			st := app.SettingsOf(a.DB, s)
			if !app.Functional(a.DB, s) {
				if j.Bool("manual") {
					a.DB.Update(st, payload{"patch_check_error": "Server is not reachable or not ready.", "patch_checked_at": store.Now()})
				}
				return nil
			}
			err := CheckUpdates(j.Context, a, s)
			current := app.SettingsOf(a.DB, s)
			data := current.Map("patch_check_result")
			if (err != nil && st.Blank("patch_check_error") || err == nil && !j.Bool("manual") && store.ToInt(data["total_updates"]) > 0) && a.Jobs.Has("notify") {
				a.Jobs.Push("notify", payload{"event": "server_patch_check", "server": s.ID(), "team": s.Int("team_id"), "patch_data": data, "message": current.Str("patch_check_error")})
			}
			return err
		},
		"reboot_server": func(j app.Job, s *store.Row) error {
			if !app.Functional(a.DB, s) {
				return errors.New("Server is not reachable or not ready.")
			}
			out, e := remote.Run(j.Context, a.Remote, s, `sh -c 'if command -v systemd-run >/dev/null 2>&1; then systemd-run --on-active=5 --timer-property=AccuracySec=1s systemctl reboot >/dev/null 2>&1; else nohup sh -c "sleep 5; reboot" >/dev/null 2>&1 </dev/null & fi; echo REBOOT_SCHEDULED'`)
			if e != nil || !strings.Contains(out, "REBOOT_SCHEDULED") {
				a.Audit(a.DB, "ui.server.reboot_requested", payload{"team_id": s.Int("team_id"), "server_uuid": s.UUID(), "server_name": s.Str("name"), "result": "failed"}, "error")
				return errors.New("The reboot could not be started.")
			}
			a.Jobs.PushAt(store.Now().Add(5*time.Minute), "", "server_patch_check", map[string]any{"server": s.ID(), "manual": true})
			return nil
		},
	} {
		a.Jobs.Register(name, app.Kind{Run: func(j app.Job) error {
			s := a.DB.Find("servers", j.Int("server"))
			if s == nil || Transferred(s) {
				return nil
			}
			return run(j, s)
		}})
	}
}
func KeyInUse(db *store.DB, k *store.Row) bool {
	if k == nil || k.Null("id") {
		return false
	}
	for _, table := range []string{"servers", "applications", "s3_storages", "github_apps", "gitlab_apps", "gitea_apps"} {
		if db.Exists(table, "private_key_id=?", k.ID()) {
			return true
		}
	}
	return false
}
func queueCheck(a *app.App, s *store.Row, kind string) {
	a.Jobs.PushOnce(kind+":"+s.UUID(), kind, map[string]any{"server": s.ID()})
}
func backoff(count int64) int {
	switch {
	case count <= 2:
		return 1
	case count <= 5:
		return 3
	case count <= 11:
		return 6
	}
	return 12
}

func pendingAddress(ip string) bool {
	addr, err := netip.ParseAddr(strings.Trim(ip, "[]"))
	return ip == "" || ip == "1.2.3.4" || err == nil && addr.Unmap().IsUnspecified()
}

// Seed the cursor on the first evaluation, then catch up one missed run
// even when the scheduler resumes after midnight.
func cronDue(a *app.App, key, expr string, now time.Time) bool {
	cron, err := schedule.Parse(expr)
	if err != nil {
		return false
	}
	now = now.Truncate(time.Minute)
	previous, loaded := a.ServerProgress.Swap(key, now)
	if !loaded {
		return cron.Due(now)
	}
	last := previous.(time.Time)
	if !last.Before(now) {
		return false
	}
	if now.Sub(last) == time.Minute {
		return cron.Due(now)
	}
	next := cron.Next(last.In(now.Location()))
	return !next.IsZero() && !next.After(now)
}

func scheduleServer(a *app.App, s *store.Row, now time.Time) {
	st := app.SettingsOf(a.DB, s)
	if st == nil || st.Bool("force_disabled") || pendingAddress(s.Str("ip")) {
		return
	}
	zone := st.Str("server_timezone")
	if zone == "" {
		zone = a.Settings().Str("instance_timezone")
	}
	if loc, e := time.LoadLocation(zone); e == nil {
		now = now.In(loc)
	}
	stale := s.Time("sentinel_updated_at").Before(now.Add(-time.Duration(max(120, 3*st.Int("sentinel_push_interval_seconds"))) * time.Second))
	if (now.Minute()+int(crc32.ChecksumIEEE([]byte(s.Str("id")))))%backoff(s.Int("unreachable_count")) == 0 {
		if stale || !SentinelEnabled(s, st) || !app.Functional(a.DB, s) {
			queueCheck(a, s, "server_connection_check")
		}
		if stale && !app.BuildOnly(st) && !st.Bool("is_swarm_worker") {
			queueCheck(a, s, "server_check")
		}
	}
	due := func(name, expr string) bool { return cronDue(a, "schedule:"+name+":"+s.UUID(), expr, now) }
	if due("storage", st.Str("server_disk_usage_check_frequency")) && stale {
		queueCheck(a, s, "server_storage_check")
	}
	if a.Jobs.Has("image_rescan") && st.Bool("is_image_scan_enabled") && app.Functional(a.DB, s) && due("scan", fmt.Sprintf("%d %d * * *", s.ID()%60, 2+s.ID()%180/60)) {
		queueCheck(a, s, "image_rescan")
	}
	slot := int(s.ID() % 1200)
	reported, _ := a.ServerProgress.Load("sentinel-reported:" + s.UUID())
	until, _ := reported.(time.Time)
	if !now.Before(until) && SentinelEnabled(s, st) && app.Functional(a.DB, s) && due("sentinel", fmt.Sprintf("%d * * * *", slot%60)) {
		queueCheck(a, s, "check_and_start_sentinel")
	}
	freq := st.Str("patch_check_frequency")
	if freq == "" {
		freq = fmt.Sprintf("%d %d * * 0", slot%60, 4+slot/60)
	}
	if due("patch", freq) {
		queueCheck(a, s, "server_patch_check")
	}
}
func storageCheck(a *app.App, s *store.Row, percent int64) {
	st := app.SettingsOf(a.DB, s)
	threshold := st.Int("server_disk_usage_notification_threshold")
	key := "storage-high:" + s.UUID()
	if percent > threshold && a.Limits.Once(key, time.Duration(max(1, st.Int("server_disk_usage_notification_interval_hours")))*time.Hour) {
		a.Jobs.Push("notify", map[string]any{"team": s.Int("team_id"), "server": s.ID(), "event": "high_disk_usage", "disk_usage": percent, "server_disk_usage_notification_threshold": threshold})
	} else if percent <= threshold-5 {
		a.Limits.Clear(key)
		a.DB.Exec("DELETE FROM notification_throttles WHERE notifiable_type=? AND notifiable_id=? AND notification=?", app.Class("servers"), s.ID(), `App\Notifications\Server\HighDiskUsage`)
	}
}

// FunctionalNow checks an unreachable server again, so a deployment needs not wait for the next scheduled check.
func FunctionalNow(ctx context.Context, a *app.App, s *store.Row) bool {
	if app.Functional(a.DB, s) {
		return true
	}
	if app.SettingsOf(a.DB, s).Bool("is_reachable") || probe(ctx, a, s) != nil {
		return false
	}
	return app.Functional(a.DB, s)
}

func probe(ctx context.Context, a *app.App, s *store.Row) error {
	st := app.SettingsOf(a.DB, s)
	if Transferred(s) || st.Bool("force_disabled") || pendingAddress(s.Str("ip")) {
		return nil
	}
	const command = "cat /data/coolify/transfer/owner.json 2>/dev/null || true; ls -la / > /dev/null"
	marker, e := remote.Run(ctx, a.Remote, s, command)
	var failure *remote.Error
	if errors.As(e, &failure) && failure.Code == 255 && ctx.Err() == nil {
		marker, e = remote.Run(ctx, a.Remote, s, command)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if pending := app.SettingsOf(a.DB, s).Str("ssh_host_key_pending"); pending != "" && a.Jobs.Has("notify") && a.Limits.Once("host-key:"+s.UUID(), 24*time.Hour) {
		a.Jobs.Push("notify", payload{"event": "host_key_changed", "server": s.ID(), "team": s.Int("team_id")})
	}
	if e != nil {
		if err := a.DB.Tx(func(d *store.DB) error {
			n := store.ToInt(d.Value("SELECT unreachable_count FROM servers WHERE id=?", s.ID())) + 1
			d.Update(s, payload{"unreachable_count": n})
			if n >= 2 {
				d.Update(st, payload{"is_reachable": false, "is_usable": false})
				markOffline(d, s)
				// Delivery owns the notification claim and releases it if sending fails.
				if a.Jobs.Has("notify") && !UnreachableSent(d, s) {
					a.Jobs.Enqueue(d, time.Now(), "notify-unreachable:"+s.UUID(), "notify", payload{"team": s.Int("team_id"), "server": s.ID(), "event": "unreachable", "from_probe": true})
				}
			}
			return nil
		}); err != nil {
			return err
		}
		return e
	}
	if marker != "" && released(a, s, marker) {
		return nil
	}
	docker := app.DockerVersion(remote.Try(ctx, a.Remote, s, "docker version --format json"))
	values := map[string]any{"is_reachable": true, "is_usable": docker != ""}
	if docker != "" {
		if s.ID() == 0 {
			gatherMetadata(ctx, a, s, docker)
		}
		values["docker_version"] = docker
		values["docker_version_checked_at"] = store.Now()
		if compose := remote.Try(ctx, a.Remote, s, "docker compose version --short"); compose != "" {
			values["compose_version"] = strings.TrimPrefix(compose, "v")
			values["compose_version_checked_at"] = store.Now()
		}
	}
	return a.DB.Tx(func(d *store.DB) error {
		if d.Exec("DELETE FROM notification_throttles WHERE notifiable_type=? AND notifiable_id=? AND notification=?", app.Class("servers"), s.ID(), unreachableNotice) > 0 && a.Jobs.Has("notify") {
			a.Jobs.Enqueue(d, time.Now(), "", "notify", payload{"team": s.Int("team_id"), "server": s.ID(), "event": "reachable"})
		}
		d.Update(st, values)
		if s.Int("unreachable_count") != 0 {
			d.Update(s, payload{"unreachable_count": 0})
		}
		return nil
	})
}

const unreachableNotice = `App\Notifications\Server\Unreachable`

func UnreachableSent(d *store.DB, s *store.Row) bool {
	return d.Exists("notification_throttles", "notifiable_type=? AND notifiable_id=? AND notification=?", app.Class("servers"), s.ID(), unreachableNotice)
}

func markOffline(d *store.DB, s *store.Row) {
	d.Exec("UPDATE additional_destinations SET status='exited' WHERE server_id=?", s.ID())
	for _, table := range access.ResourceTables {
		for _, r := range Resources(d, s, table) {
			switch table {
			case "applications":
				d.Exec("UPDATE application_previews SET status='exited' WHERE application_id=?", r.ID())
			case "services":
				for _, part := range []string{"service_applications", "service_databases"} {
					d.Exec("UPDATE "+part+" SET status='exited' WHERE service_id=?", r.ID())
				}
				continue
			}
			if r.Str("status") != "exited" {
				d.Update(r, payload{"status": "exited"})
			}
		}
	}
}
