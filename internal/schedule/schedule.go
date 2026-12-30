package schedule

import (
	"context"
	"fmt"
	"strings"
	"time"

	"jangada/internal/app"
	"jangada/internal/notify"
	"jangada/internal/store"
)

type args = map[string]any
type entry struct {
	key, kind string
	id        int64
	cron      Cron
	loc       *time.Location
	next      time.Time
}

func Register(a *app.App) {
	registerCleanup(a)
	registerUpdates(a)
	a.Jobs.Register("scheduled_task", app.Kind{Run: func(j app.Job) error { return task(a, j) }, Tries: 3, Backoff: 30 * time.Second})
	a.Jobs.Register("api_token_expiration_warning", app.Kind{Run: func(j app.Job) error { warn(a); return nil }})
	a.Jobs.Register("prune_expired_tokens", app.Kind{Run: func(j app.Job) error {
		a.DB.Exec("DELETE FROM personal_access_tokens WHERE expires_at < ?", store.Now().Add(-time.Hour))
		return nil
	}})
	a.Jobs.Register("prune_audit", app.Kind{Run: func(j app.Job) error { app.PruneAudit(a.DB); pruneDeliveries(a.DB, store.Now()); return nil }})
}

// Start installs the wakeups before the HTTP server and workers start.
func Start(ctx context.Context, a *app.App) func() {
	installDeliveries(a)
	ctx, cancel := context.WithCancel(ctx)
	wake := make(chan struct{}, 1)
	done := make(chan struct{})
	for _, table := range []string{"scheduled_tasks", "scheduled_volume_backups", "scheduled_database_backups", "servers", "server_settings", "instance_settings"} {
		a.DB.On(table, func(d *store.DB, e store.Event, r *store.Row) {
			if e == store.Saving || e == store.Purging {
				return
			}
			if e == store.Updated && table == "server_settings" && !r.Dirty("server_timezone", "docker_cleanup_frequency", "is_image_scan_enabled") {
				return
			}
			if e == store.Updated && table == "servers" {
				return
			}
			d.AfterCommit(func() {
				select {
				case wake <- struct{}{}:
				default:
				}
			})
		})
	}
	app.Go("scheduler", func() {
		defer close(done)
		var list []entry
		for {
			now := store.Now()
			if list == nil {
				list = entries(a, now)
			}
			var next time.Time
			for i := range list {
				e := &list[i]
				if !e.next.IsZero() && !e.next.After(now) {
					func() { defer app.Recover("scheduled " + e.kind); e.run(a, now) }()
					e.next = e.cron.Next(now.In(e.loc))
				}
				if !e.next.IsZero() && (next.IsZero() || e.next.Before(next)) {
					next = e.next
				}
			}
			var timer *time.Timer
			var tick <-chan time.Time
			if !next.IsZero() {
				timer = time.NewTimer(next.Sub(store.Now()))
				tick = timer.C
			}
			select {
			case <-ctx.Done():
				if timer != nil {
					timer.Stop()
				}
				return
			case <-wake:
				list = nil
			case <-tick:
			}
			if timer != nil {
				timer.Stop()
			}
		}
	})
	return func() { cancel(); <-done }
}

func entries(a *app.App, now time.Time) []entry {
	list := []entry{}
	add := func(kind, key, expr, zone string, id int64) {
		if !a.Jobs.Has(kind) {
			return
		}
		c, err := Parse(expr)
		if err != nil {
			return
		}
		loc, err := time.LoadLocation(zone)
		if err != nil {
			loc = time.UTC
		}
		from := now.In(loc).Truncate(time.Minute)
		if id >= 0 {
			from = from.Add(-10 * time.Minute)
		}
		list = append(list, entry{key, kind, id, c, loc, c.Next(from.Add(-time.Minute))})
	}
	s := a.Settings()
	add("volume_backup_recovery", "kernel:volume_backup_recovery", "*/5 * * * *", "UTC", -1)
	for expr, kinds := range map[string]string{"every_minute": "server_manager reconcile_github_runners", "*/30 * * * *": "enforce_backup_retention", "*/2 * * * *": "cleanup_instance_stuffs", "hourly": "api_token_expiration_warning check_missing_database_backups check_missing_volume_backups revalidate_unusable_s3_storages prune_expired_tokens refresh_versions_file release_orphaned_records cleanup_database_import_uploads cleanup_unused_ssh_keys", "daily": "cleanup_unreachable_servers cleanup_database cleanup_orphaned_preview_containers prune_audit", "17 3 * * *": "cleanup_stucked_resources", "0 0,12 * * *": "regenerate_ssl_cert"} {
		for _, kind := range strings.Fields(kinds) {
			add(kind, "kernel:"+kind, expr, "UTC", -1)
		}
	}
	for _, kind := range []string{"pull_templates_from_cdn", "pull_changelog", "check_for_updates"} {
		add(kind, "kernel:"+kind, s.Str("update_check_frequency"), s.Str("instance_timezone"), -1)
	}
	if s.Bool("is_auto_update_enabled") {
		add("update_coolify", "kernel:update_coolify", s.Str("auto_update_frequency"), s.Str("instance_timezone"), -1)
	}
	db := a.DB
	for _, team := range db.Ints("SELECT DISTINCT team_id FROM servers WHERE id IN (SELECT server_id FROM server_settings WHERE is_image_scan_enabled=1)") {
		slot := team % 120
		add("image_scan_digest", fmt.Sprintf("image-scan-digest:%d", team), fmt.Sprintf("%d %d * * *", slot%60, 6+slot/60), s.Str("instance_timezone"), team)
	}
	for _, row := range db.Rows(`SELECT h.id,s.docker_cleanup_frequency,s.server_timezone FROM servers h JOIN server_settings s ON s.server_id=h.id WHERE h.deleted_at IS NULL AND h.ip NOT IN ('','1.2.3.4')`) {
		id := store.ToInt(row[0])
		freq := store.String(row[1])
		if freq == "" {
			freq = "hourly"
		}
		add("docker_cleanup", fmt.Sprintf("docker-cleanup:%d", id), freq, store.String(row[2]), id)
	}
	// Only the due occurrence needs the task command and resource configuration.
	for _, row := range db.Rows(`SELECT t.id,t.frequency,s.server_timezone FROM scheduled_tasks t
 LEFT JOIN applications a ON a.id=t.application_id AND a.deleted_at IS NULL
 LEFT JOIN services v ON v.id=t.service_id AND v.deleted_at IS NULL
 LEFT JOIN standalone_dockers d ON d.id=coalesce(a.destination_id,v.destination_id) AND coalesce(a.destination_type,v.destination_type)=?
 LEFT JOIN swarm_dockers w ON w.id=coalesce(a.destination_id,v.destination_id) AND coalesce(a.destination_type,v.destination_type)=?
 JOIN server_settings s ON s.server_id=coalesce(v.server_id,d.server_id,w.server_id)
 WHERE t.enabled=1`, app.Class("standalone_dockers"), app.Class("swarm_dockers")) {
		id := store.ToInt(row[0])
		add("scheduled_task", fmt.Sprintf("scheduled-task:%d", id), store.String(row[1]), store.String(row[2]), id)
	}
	for _, kind := range []string{"database_backup", "volume_backup"} {
		for _, r := range db.All(table(kind), "enabled = 1") {
			if kind == "database_backup" && r.Str("database_type") == "instance" && r.Int("team_id") == 0 {
				add(kind, fmt.Sprintf("scheduled-backup:%d", r.ID()), r.Str("frequency"), s.Str("instance_timezone"), r.ID())
				continue
			}
			parent := resource(db, r)
			if parent == nil {
				continue
			}
			server := app.ServerOf(db, parent)
			if server == nil {
				continue
			}
			settings := app.SettingsOf(db, server)
			if settings == nil {
				continue
			}
			key := map[string]string{"database_backup": "scheduled-backup", "volume_backup": "scheduled-volume-backup"}[kind]
			add(kind, fmt.Sprintf("%s:%d", key, r.ID()), r.Str("frequency"), settings.Str("server_timezone"), r.ID())
		}
	}
	return list
}

func table(kind string) string {
	return map[string]string{"scheduled_task": "scheduled_tasks", "database_backup": "scheduled_database_backups", "volume_backup": "scheduled_volume_backups", "docker_cleanup": "servers"}[kind]
}
func resource(d *store.DB, r *store.Row) *store.Row {
	switch r.T.Name {
	case "servers":
		return r
	case "scheduled_database_backups":
		return app.Morph(d, r, "database")
	case "scheduled_volume_backups":
		return app.Morph(d, app.Morph(d, r, "backupable"), "resource")
	}
	if !r.Null("application_id") {
		return d.Find("applications", r.Int("application_id"))
	}
	return d.Find("services", r.Get("service_id"))
}
func (e entry) run(a *app.App, now time.Time) {
	when := now.In(e.loc).Truncate(time.Minute)
	for !e.cron.Due(when) {
		when = when.Add(-time.Minute)
		if e.id < 0 || now.Sub(when) > 10*time.Minute {
			return
		}
	}
	a.DB.Tx(func(d *store.DB) error {
		state := d.One("scheduled_job_states", "schedule_key = ?", e.key)
		if state == nil {
			state = d.Create("scheduled_job_states", args{"schedule_key": e.key})
		} else {
			last := state.Time("last_scheduled_for")
			if !last.Before(when) || e.cron.fixedHour && last.In(e.loc).Format("200601021504") == when.Format("200601021504") {
				return nil
			}
		}
		d.Update(state, args{"last_scheduled_for": when.UTC()})
		payload := args{}
		if e.kind == "image_scan_digest" {
			payload["team"] = e.id
		} else if e.id >= 0 {
			r := d.Find(table(e.kind), e.id)
			if r == nil || r.Has("enabled") && !r.Bool("enabled") {
				return nil
			}
			if e.kind == "database_backup" && r.Str("database_type") == "instance" && r.Int("team_id") == 0 {
				a.Jobs.Enqueue(d, now, e.key, e.kind, args{"id": r.ID(), "scheduled": true})
				return nil
			}
			p := resource(d, r)
			if p == nil {
				return nil
			}
			server := app.ServerOf(d, p)
			if server == nil || !app.Functional(d, server) {
				return nil
			}
			if e.kind == "volume_backup" && d.Exists("scheduled_volume_backup_executions", "scheduled_volume_backup_id = ? AND stop_recovery_pending = 1", r.ID()) {
				return nil
			}
			if e.kind == "scheduled_task" && !running(d, p) {
				return nil
			}
			payload["id"] = e.id
			if e.kind == "volume_backup" || e.kind == "database_backup" {
				payload["scheduled"] = true
			}
			if e.kind == "docker_cleanup" {
				settings := app.SettingsOf(d, server)
				payload["server"] = e.id
				for _, k := range []string{"delete_unused_volumes", "delete_unused_networks"} {
					payload[k] = settings.Bool(k)
				}
			}
		}
		if table(e.kind) != "" {
			delivery := d.Create(deliveries, args{"schedule_key": e.key, "job_type": strings.ReplaceAll(e.kind, "_", "-"), "resource_id": e.id, "scheduled_for": when.UTC(), "payload": payload, "status": "enqueued", "enqueued_at": now})
			if d.Value("SELECT 1 FROM jobs WHERE key=?", e.key) != nil {
				d.Update(delivery, args{"status": "skipped"})
				return nil
			}
			payload["occurrence"] = delivery.UUID()
		}
		a.Jobs.Enqueue(d, now, e.key, e.kind, payload)
		return nil
	})
}

func warn(a *app.App) {
	now := store.Now()
	a.DB.Tx(func(d *store.DB) error {
		for _, t := range d.All("personal_access_tokens", "tokenable_type = ? AND expires_at > ? AND expires_at <= ? AND api_token_expiration_warning_sent_at IS NULL AND team_id IS NOT NULL", app.Class("users"), now, now.Add(7*24*time.Hour)) {
			expires := t.Time("expires_at")
			team := t.Int("team_id")
			if expires.Sub(t.Time("created_at")) <= 7*24*time.Hour && expires.Sub(now) > 24*time.Hour || !d.Exists("team_user", "team_id = ? AND user_id = ?", team, t.Int("tokenable_id")) || !notify.Enabled(d, team, "api_token_expiring") {
				continue
			}
			a.Jobs.Enqueue(d, now, "", "notify", args{"team": team, "event": "api_token_expiring_notification", "token_name": t.Str("name"), "expires_at": expires.Format(time.DateTime)})
			d.Update(t, args{"api_token_expiration_warning_sent_at": now})
		}
		return nil
	})
}

func running(d *store.DB, p *store.Row) bool {
	if p.T.Name != "services" {
		return strings.Contains(p.Str("status"), "running")
	}
	for _, table := range []string{"service_applications", "service_databases"} {
		if d.Exists(table, "service_id = ? AND status LIKE '%running%'", p.ID()) {
			return true
		}
	}
	return false
}
