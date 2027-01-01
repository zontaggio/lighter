package database

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/env"
	"github.com/zontaggio/lighter/internal/notify"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

const mongoTLS = "--ssl --sslCAFile=/etc/mongo/certs/ca.pem --sslPEMKeyFile=/etc/mongo/certs/server.pem"
const postgresUser = `"${POSTGRES_USER:-${PGUSER:-${POSTGRESQL_USERNAME:-postgres}}}"`
const schedules = "scheduled_database_backups"
const volumes = "scheduled_volume_backups"

func registerBackups(a *app.App) {
	a.DB.On("s3_storages", detachStorage)
	// Retention can remove the last execution before the next missing-backup check.
	a.DB.On("scheduled_database_backup_executions", func(d *store.DB, e store.Event, x *store.Row) {
		if e == store.Created {
			d.Exec("UPDATE scheduled_database_backups SET last_execution_at=? WHERE id=? AND (last_execution_at IS NULL OR last_execution_at<?)", x.Get("created_at"), x.Int("scheduled_database_backup_id"), x.Get("created_at"))
		}
	})
	a.Jobs.Register("enforce_backup_retention", app.Kind{Run: func(j app.Job) error {
		var failures []error
		for _, b := range a.DB.All(schedules, "enabled=1") {
			r := backupResource(a.DB, b)
			if r == nil {
				continue
			}
			server := app.ServerOf(a.DB, r)
			if server == nil || transferred(server) || server.Int("team_id") != b.Int("team_id") || !app.Functional(a.DB, server) {
				continue
			}
			w := backup{App: a, ctx: j.Context, schedule: b, resource: r, server: server}
			w.kind, w.container = Target(a.DB, r)
			if err := w.retention(); err != nil {
				failures = append(failures, err)
			}
		}
		return errors.Join(failures...)
	}})
	for kind, table := range map[string]string{"database_backup": schedules, "volume_backup": volumes} {
		a.Jobs.Register(kind, app.Kind{Once: true, Timeout: 11 * time.Hour, Run: func(j app.Job) error {
			b := a.DB.Find(table, j.Int("id"))
			if b == nil || (j.Bool("scheduled") || j.Str("occurrence") != "") && !b.Bool("enabled") {
				if j.Str("occurrence") != "" {
					j.Args["task_result"] = "skipped"
				}
				return nil
			}
			release := ClaimBackup(a, b)
			if release == nil {
				if j.Str("occurrence") != "" {
					j.Args["task_result"] = "skipped"
				}
				return nil
			}
			defer release()
			return runBackup(j.Context, a, b, j.Str("execution_uuid"))
		}})
		a.Jobs.Register("check_missing_"+kind+"s", app.Kind{Run: func(j app.Job) error { checkMissing(a, table); return nil }})
	}

	a.Jobs.Register("revalidate_unusable_s3_storages", app.Kind{Timeout: 30 * time.Minute, Run: func(j app.Job) error {
		return revalidate(j.Context, a, time.Now().Add(20*time.Minute))
	}})
	a.Jobs.Register("delete_orphan_volume_backup", app.Kind{Tries: 3, Backoff: time.Minute, Run: func(j app.Job) error {
		b := a.DB.Find(volumes, j.Int("id"))
		if b == nil || app.Morph(a.DB, b, "backupable") != nil {
			return nil
		}
		return DeleteVolumeSchedule(j.Context, a, nil, b, false, true)
	}})
	registerInterrupted(a)
	a.Jobs.Register("volume_backup_recovery", app.Kind{Run: func(j app.Job) error { return recoverVolumes(j.Context, a, j.Int("id")) }})
	a.Jobs.Register("volume_clone", app.Kind{Run: func(j app.Job) error { return cloneVolume(a, j) }})
}

// Resume with the next storage when slow endpoints exhaust the run budget.
func revalidate(ctx context.Context, a *app.App, deadline time.Time) error {
	file := filepath.Join(a.DataDir, "storage-validation.cursor")
	raw, err := os.ReadFile(file)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	cursor := int64(-1)
	if len(raw) > 0 {
		cursor = store.ToInt(string(raw))
	}
	for {
		rows := a.DB.All("s3_storages", "is_usable=0 AND id>? ORDER BY id LIMIT 100", cursor)
		for _, s := range rows {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !time.Now().Before(deadline) {
				return nil
			}
			_ = validateStorage(ctx, a, s, false)
			cursor = s.ID()
			if err := os.WriteFile(file, []byte(s.Str("id")), 0600); err != nil {
				return err
			}
		}
		if len(rows) < 100 {
			if err := os.Remove(file); err != nil && !os.IsNotExist(err) {
				return err
			}
			return nil
		}
	}
}
func executionTable(b *store.Row) string { return strings.TrimSuffix(b.T.Name, "s") + "_executions" }
func scheduleKey(b *store.Row) string    { return strings.TrimSuffix(b.T.Name, "s") + "_id" }
func checkMissing(a *app.App, table string) {
	event := "backup_missing"
	if table == volumes {
		event = "volume_backup_missing"
	}
	for _, b := range a.DB.All(table, "enabled = 1 AND missing_backup_notification_days > 0") {
		last := b.Time("created_at")
		if b.Has("last_execution_at") && !b.Null("last_execution_at") {
			last = b.Time("last_execution_at")
		} else if x := a.DB.One(executionTable(b), scheduleKey(b)+" = ? ORDER BY created_at DESC", b.ID()); x != nil {
			last = x.Time("created_at")
		}
		if last.IsZero() || last.After(store.Now().AddDate(0, 0, -int(b.Int("missing_backup_notification_days")))) || !notify.Enabled(a.DB, b.Int("team_id"), "backup_failure") {
			continue
		}
		r := backupResource(a.DB, b)
		if r == nil || !a.Jobs.Has("notify") {
			continue
		}
		if server := app.ServerOf(a.DB, r); server != nil && transferred(server) {
			continue
		}
		if err := a.DB.Tx(func(d *store.DB) error {
			claimed := store.Now()
			if d.Exec("INSERT INTO notification_throttles(notifiable_type,notifiable_id,notification,sent_at) VALUES (?,?,?,?) ON CONFLICT(notifiable_type,notifiable_id,notification) DO UPDATE SET sent_at=excluded.sent_at WHERE sent_at < ?", table, b.ID(), event, claimed, last) > 0 {
				a.Jobs.Enqueue(d, store.Now(), "", "notify", map[string]any{"team": b.Int("team_id"), "event": event, "claimed_at": claimed, "backup_id": b.ID(), "frequency": b.Str("frequency"), "database_uuid": r.UUID(), "database_name": r.Str("name")})
			}
			return nil
		}); err != nil {
			panic(err)
		}

	}
}

func transferred(server *store.Row) bool {
	transfer, _ := server.Map("server_metadata")["transfer"].(map[string]any)
	return transfer["status"] == "transferred"
}

func backupResource(d *store.DB, b *store.Row) *store.Row {
	if b.T.Name == volumes {
		return app.Morph(d, app.Morph(d, b, "backupable"), "resource")
	}
	return app.Morph(d, b, "database")
}

type backup struct {
	*app.App
	ctx                                context.Context
	schedule, resource, server, target *store.Row
	kind, container, dir               string
}

// One worker pool owns an instance. Running and recovering a schedule are
// mutually exclusive, including manual jobs submitted under a different key.
var backupLocks sync.Map

// ClaimBackup serializes execution, recovery and deletion for one schedule.
// A nil release function means another operation is already in progress.
func ClaimBackup(a *app.App, b *store.Row) func() {
	key := struct {
		a     *app.App
		table string
		id    int64
	}{a, b.T.Name, b.ID()}
	if _, busy := backupLocks.LoadOrStore(key, true); busy {
		return nil
	}
	return func() { backupLocks.Delete(key) }
}
func heartbeat(d *store.DB, x *store.Row) func() {
	stop, done := make(chan struct{}), make(chan struct{})
	table, id := x.T.Name, x.ID()
	go func() {
		defer close(done)
		tick := time.NewTicker(time.Minute)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
				func() {
					defer app.Recover("backup heartbeat")
					d.Exec("UPDATE "+table+" SET updated_at=? WHERE id=? AND status='running'", store.Now(), id)
				}()
			}
		}
	}()
	return func() { close(stop); <-done }
}
func Backup(ctx context.Context, a *app.App, b *store.Row, execution string) error {
	release := ClaimBackup(a, b)
	if release == nil {
		return nil
	}
	defer release()
	return runBackup(ctx, a, b, execution)
}

var errBackupBusy = errors.New("Skipped: a database operation is in progress.")

func runBackup(ctx context.Context, a *app.App, b *store.Row, execution string) error {
	if b.T.Name == volumes && a.DB.Exists(executionTable(b), scheduleKey(b)+"=? AND stop_recovery_pending=1", b.ID()) {
		return errors.New("Stopped containers still await recovery.")
	}

	if b.T.Name == schedules && b.Str("database_type") == "instance" && b.Int("team_id") == 0 {
		return instanceBackup(ctx, a, b)
	}
	team := a.DB.Find("teams", b.Int("team_id"))
	if team == nil {
		return errors.New("Backup team no longer exists.")
	}
	timeout := time.Duration(b.Int("timeout")) * time.Second
	if timeout <= 0 {
		timeout = time.Hour
	}
	if b.T.Name == schedules {
		now := store.Now()
		a.DB.Exec("UPDATE scheduled_database_backup_executions SET status='failed', message=?, finished_at=?, updated_at=? WHERE scheduled_database_backup_id=? AND status='running' AND created_at<?", "Marked as failed - backup execution exceeded maximum allowed time", now, now, b.ID(), now.Add(-2*timeout))
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	w := &backup{App: a, ctx: ctx, schedule: b, resource: backupResource(a.DB, b)}
	folder := fmt.Sprintf("%s-%d/", slug(team.Str("name")), team.ID())
	if b.T.Name == volumes {
		w.target = app.Morph(a.DB, b, "backupable")

		if w.target != nil {
			w.dir = a.BasePath + "/backups/volumes/" + folder + w.target.UUID()
		}
	}
	r := w.resource
	if r == nil {
		return errors.New("Backup resource no longer exists.")
	}
	w.server = app.ServerOf(a.DB, r)
	if w.server == nil || transferred(w.server) || w.server.Int("team_id") != team.ID() || !app.Functional(a.DB, w.server) {
		return errors.New("Server is not functional")
	}
	if b.T.Name == volumes {
		return w.run("", execution)
	}
	w.kind, w.container = Target(a.DB, r)
	name := slug(r.Str("name"))
	if r.T.Name == "service_databases" {
		service := a.DB.Find("services", r.Get("service_id"))
		if service == nil {
			return errors.New("Service no longer exists.")
		}
		name = slug(service.Str("name"))
	}
	if !valid.ContainerPattern.MatchString(w.container) {
		return errors.New("Invalid database container.")
	}
	w.dir = a.BasePath + "/backups/databases/" + folder + name + "-" + w.container
	if r.ID() == 0 {
		w.container = "coolify-db"
		w.dir = a.BasePath + "/backups/coolify/coolify-db-" + slug(w.server.Str("ip"))
	}
	names := b.Str("databases_to_backup")
	if r.ID() == 0 {
		names = "coolify"
	} else if b.Bool("dump_all") && slices.Contains([]string{"postgresql", "mysql", "mariadb"}, w.kind) {
		names = "all"
	} else if names == "" {
		field := map[string]string{"postgresql": "postgres_db", "mysql": "mysql_database", "mariadb": "mariadb_database", "sqlite": "sqlite_databases", "clickhouse": "clickhouse_db"}[w.kind]
		if field != "" && r.Has(field) {
			names = r.Str(field)
		}
		if w.kind == "mongodb" {
			names = "all"
		}
		if names == "" && r.T.Name == "service_databases" && field != "" {
			cmd := "printenv " + strings.ToUpper(field)
			switch w.kind {
			case "postgresql":
				cmd = "sh -c " + remote.Quote(`printf %s "${POSTGRES_DB:-${POSTGRES_USER:-${PGUSER:-${POSTGRESQL_USERNAME:-postgres}}}}"`)
			case "mariadb":
				cmd = "sh -c " + remote.Quote(`printf %s "${MARIADB_DATABASE:-$MYSQL_DATABASE}"`)
			}
			names = remote.Try(ctx, a.Remote, w.server, "docker exec "+remote.Quote(w.container)+" "+cmd)
		}
	}
	sep := ","
	if w.kind == "mongodb" {
		sep = "|"
	}
	var failures []error
	for _, n := range strings.Split(names, sep) {
		if err := w.run(strings.TrimSpace(n), ""); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

var invalidPart = regexp.MustCompile(`[^a-zA-Z0-9_.-]+`)

func (w *backup) run(name, id string) (failure error) {
	b, r := w.schedule, w.resource
	if id == "" {
		id = store.NewID()
	}
	fields := map[string]any{"uuid": id, scheduleKey(b): b.ID()}
	if w.target == nil {
		label := name
		if w.kind == "mongodb" {
			label, _, _ = strings.Cut(name, ":")
			if label == "*" {
				label = "all"
			}
		}
		fields["database_name"] = label
	} else {
		fields["s3_storage_id"] = b.Get("s3_storage_id")
	}
	x := w.DB.Create(executionTable(b), fields)
	defer heartbeat(w.DB, x)()
	var warning string
	defer func() {
		if w.target != nil && x.Bool("s3_cleanup_pending") {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(w.ctx), 2*time.Minute)
			defer cancel()
			if err := cleanupPartial(ctx, w.App, w.server, b, x); err != nil {
				warning += " Partial storage upload cleanup failed."
				w.Jobs.PushAt(store.Now().Add(time.Minute), "volume-recovery:"+x.UUID(), "volume_backup_recovery", map[string]any{"id": x.ID()})
			}
		}
		status, event, message := "success", "backup_success", warning
		if failure != nil {
			status, event, message = "failed", "backup_failed", failure.Error()
		} else if warning != "" && w.target == nil {
			event = "backup_success_with_s3_warning"
		}
		if w.target != nil {
			event = "volume_" + event
		}
		known, locked := env.New(w.DB, r).LogSecrets(w.DB.All("environment_variables", "resourceable_type = ? AND resourceable_id = ?", app.Class(r.T.Name), r.ID()), false)
		message = env.RedactText(message, known, locked)
		w.DB.Update(x, map[string]any{"status": status, "finished_at": store.Now(), "message": message})
		w.Events.Send(app.Message{Team: b.Int("team_id"), Type: x.T.Name, UUID: x.UUID()})
		if failure != errBackupBusy && w.Jobs.Has("notify") {
			w.Jobs.Push("notify", map[string]any{"team": b.Int("team_id"), "event": event, "upload_failed": w.target != nil && warning != "" && !x.Bool("s3_uploaded"), "backup_id": b.ID(), "execution_id": x.ID(), "database_name": name, "database_uuid": r.UUID(), "database_type": w.kind, "frequency": b.Str("frequency"), "output": message})
		}
		if failure != nil {
			failure = errors.New(message)
		} else if err := w.retention(); err != nil {
			slog.Warn("backup retention incomplete", "schedule", b.ID(), "table", b.T.Name)
		}
	}()
	if err := w.ctx.Err(); err != nil {
		return w.dumpFailure(err)
	}
	if !safeID.MatchString(id) {
		return errors.New("Invalid execution identifier.")
	}
	var filename, cmd string
	if w.target != nil {
		var kind, source string
		if w.target.T.Name == "local_file_volumes" {
			kind, source = "directory", w.target.Str("fs_path")
		} else {
			kind, source = "volume", w.target.Str("name")
		}
		filename = fmt.Sprintf("%s-%s-%d-%s.tar.gz", kind, slug(source), store.Now().Unix(), id)
	} else {
		if !strings.HasPrefix(r.Str("status"), "running") && r.ID() != 0 {
			return errors.New("Database is not running.")
		}
		if name == "" {
			return errors.New("No database to back up. Select a database in the backup settings.")
		}
		if OperationBusy(w.DB, "database-operation:"+r.UUID()) {
			return errBackupBusy
		}
		if activity := w.DB.One("activity_log", `subject_type=? AND subject_id=? AND json_extract(properties,'$.operation') IN ('database-start','database_import') ORDER BY id DESC LIMIT 1`, app.Class(r.T.Name), r.ID()); activity != nil && ActivityOf(activity, r, b.Int("team_id")) {
			p := activity.Map("properties")
			age := 15 * time.Minute
			if p["operation"] == "database_import" {
				age = max(2*time.Hour, w.Jobs.Kind("database_import").Timeout+30*time.Minute)
			} else if p["status"] == "queued" {
				age = 10 * time.Minute
			}
			if (p["status"] == "queued" || p["status"] == "in_progress") && activity.Time("updated_at").After(store.Now().Add(-age)) {
				return errBackupBusy
			}
		}
		part := invalidPart.ReplaceAllString(x.Str("database_name"), "-")
		prefix, ext := w.kind+"-dump-"+part, ".dmp"
		switch w.kind {
		case "postgresql":
			prefix = "pg-dump-" + part
		case "mongodb":
			prefix, ext = "mongo-dump-"+part, ".tar.gz"
		case "clickhouse":
			prefix, ext = "clickhouse-backup", ".zip"
		case "sqlite":
			prefix, ext = "sqlite-backup-"+part, ".gz"
		}
		if b.Bool("dump_all") && ext == ".dmp" {
			ext = ".gz"
		}
		filename = fmt.Sprintf("%s-%d-%s%s", prefix, store.Now().Unix(), id, ext)
	}
	file := w.dir + "/" + filename
	w.DB.Update(x, map[string]any{"filename": file})
	dir := remote.Quote(w.dir)
	prepare := []string{"mkdir -p " + dir}
	if user := w.server.Str("user"); user != "" && user != "root" {
		if !valid.ServerUserPattern.MatchString(user) {
			return errors.New("Invalid SSH user.")
		}
		prepare = append(prepare, "find "+dir+" -user root -exec chown -h "+remote.Quote(user+":"+user)+" {} +")
	}
	prepare = append(prepare, "chmod 700 "+dir)
	if _, err := remote.Run(w.ctx, w.Remote, w.server, prepare...); err != nil {
		return err
	}
	if w.target != nil {
		if err := w.archiveVolume(x, file); err != nil {
			return err
		}
		if x.Bool("s3_uploaded") {
			return nil
		}
	} else {
		var err error
		cmd, err = w.dump(name, file)
		if err != nil {
			return err
		}
		if w.kind == "clickhouse" {
			defer remote.Try(context.WithoutCancel(w.ctx), w.Remote, w.server, "docker exec "+remote.Quote(w.container)+" rm -f "+remote.Quote("/var/lib/clickhouse/backups/"+filename))
		}
		script := dumpScript(cmd)
		if user := w.server.Str("user"); user != "" && user != "root" {
			script = "sudo " + script
		}
		// A lost connection can mean the dump is still running. Never retry it.
		deadline, _ := w.ctx.Deadline()
		if err = w.ctx.Err(); err != nil {
			return w.dumpFailure(err)
		}
		res, err := w.Remote.Do(w.ctx, remote.Call{Server: w.server, Script: script, Timeout: time.Until(deadline)})
		if err == nil && res.Code != 0 {
			err = remote.Failure(res)
		}
		if err != nil {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(w.ctx), time.Minute)
			defer cancel()
			if _, removeErr := remote.Run(cleanup, w.Remote, w.server, "rm -f -- "+remote.Quote(file)); removeErr == nil {
				w.DB.Update(x, map[string]any{"filename": nil})
			}
			return w.dumpFailure(err)
		}
	}
	size, err := remote.Run(w.ctx, w.Remote, w.server, "stat -c %s -- "+remote.Quote(file))
	if err != nil {
		return err
	}
	if store.ToInt(size) < 1 {
		return errors.New("The backup file is empty.")
	}
	w.DB.Update(x, map[string]any{"size": store.ToInt(size)})
	if b.Bool("save_s3") {
		targets := Destinations(w.DB, b)
		if len(targets) == 0 {
			warning = "Storage upload failed: The selected backup storage no longer exists."
			if w.target == nil {
				id := b.Str("s3_storage_id")
				if id == "" {
					id = "null"
				}
				warning = "Backup storage configuration is missing or has been deleted (storage ID: " + id + "). Uploads to a backup storage are disabled for this schedule."
				w.DB.Update(b, map[string]any{"save_s3": false, "s3_storage_id": nil})
			}
			return nil
		}
		if w.target != nil {
			w.DB.Update(x, map[string]any{"s3_cleanup_pending": true})
		}
		for _, s := range targets {
			rep := w.DB.New(replicaTable(b), map[string]any{"execution_id": x.ID(), "s3_storage_id": s.ID()})
			if w.target != nil {
				w.DB.Save(rep)
			}
			err := transfer(w.ctx, w.App, w.server, s, "upload", file, file)
			update := map[string]any{"s3_uploaded": err == nil}
			if err != nil {
				update["message"] = err.Error()
				warning += "Upload failed for " + s.Str("name") + ". " + err.Error() + " "
			}
			if !saveReplica(w.DB, rep, update) {
				warning += s.Str("name") + ": replica persistence failed. "
			}
		}
		w.DB.Update(x, map[string]any{"s3_uploaded": warning == ""})
		if warning == "" && w.target != nil {
			w.DB.Update(x, map[string]any{"s3_cleanup_pending": false})
		}
		if b.Bool("disable_local_backup") && warning == "" {
			if err := removeArchive(w.ctx, w.App, w.server, x, false, b); err != nil {
				warning = "Storage upload succeeded, but the local archive could not be deleted."
			}
		}
	}
	return nil
}

// A failed replica write must not prevent uploads to the remaining destinations.
func saveReplica(d *store.DB, rep *store.Row, values map[string]any) (ok bool) {
	defer func() {
		if cause := recover(); cause != nil {
			if err, isError := cause.(error); !isError || !strings.HasPrefix(err.Error(), "store: ") {
				panic(cause)
			}
			ok = false
		}
	}()
	d.Update(rep, values)
	return true
}

func (w *backup) dumpFailure(err error) error {
	var exit *remote.Error
	var lost *remote.Lost
	code := 0
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		code = 124
	case errors.As(err, &lost):
		code = 255
	case errors.As(err, &exit):
		code = exit.Code
	}
	var reason string
	switch code {
	case 124:
		seconds := w.schedule.Int("timeout")
		return fmt.Errorf("The backup stopped with exit code 124: it did not finish within the backup timeout of %d seconds. The timeout covers all dumps and uploads. Increase it in the backup settings. The backup timeout of %d seconds has passed.", seconds, seconds)
	case 137:
		reason = "the dump process or the database container was killed (SIGKILL). Check the database memory limit and the server kernel log."
	case 143:
		reason = "the dump process or the database container was terminated (SIGTERM), possibly by a stop or restart."
	case 255:
		reason = "the SSH connection to the server closed. Check network connectivity and the SSH server log."
	default:
		return err
	}
	return fmt.Errorf("The backup stopped with exit code %d: %s\n%w", code, reason, err)
}

func (w *backup) dump(name, file string) (string, error) {
	q := remote.Quote
	exec := "docker exec " + q(w.container) + " "
	all := w.schedule.Bool("dump_all") && slices.Contains([]string{"postgresql", "mysql", "mariadb"}, w.kind)
	var cmd string
	switch w.kind {
	case "postgresql":
		user := "postgres"
		if w.resource.Has("postgres_user") {
			user = q(w.resource.Str("postgres_user"))
		}
		prefix := ""
		if w.resource.T.Name == "service_databases" {
			user = postgresUser
			prefix = `export PGPASSWORD="${POSTGRES_PASSWORD:-$PGPASSWORD}"; `
		}
		if supabase.MatchString(w.resource.Str("image")) {
			prefix += "export PGHOST=127.0.0.1; "
		}
		pg := "pg_dump --format=custom --username " + user + " -- " + q(name)
		if all {
			pg = "pg_dumpall --username " + user
		}
		if prefix != "" {
			pg = "sh -c " + q(prefix+"exec "+pg)
		}
		cmd = exec + pg
	case "mysql", "mariadb":
		bin, pass := "mysqldump", "$MYSQL_ROOT_PASSWORD"
		if w.kind == "mariadb" {
			bin, pass = "mariadb-dump", "${MARIADB_ROOT_PASSWORD:-$MYSQL_ROOT_PASSWORD}"
		}
		arg := "-- " + q(name)
		if all {
			arg = "--all-databases --single-transaction --quick --lock-tables=false"
		}
		login := `export MYSQL_PWD="` + pass + `"
set -- -u root
`
		if w.resource.T.Name == "service_databases" {
			login += strings.ReplaceAll(`if ! CLIENT -u root -N -e 'SELECT 1' >/dev/null 2>&1; then
  root_password=$MYSQL_PWD
  unset MYSQL_PWD
  if ! CLIENT -u root -N -e 'SELECT 1' >/dev/null 2>&1; then
    user=${MARIADB_USER:-$MYSQL_USER}
    export MYSQL_PWD="${MARIADB_PASSWORD:-$MYSQL_PASSWORD}"
    if [ -n "$user" ] && CLIENT -u "$user" -N -e 'SELECT 1' >/dev/null 2>&1; then
      set -- -u "$user" --no-tablespaces
    else
      export MYSQL_PWD="$root_password"
    fi
  fi
fi
`, "CLIENT", w.kind)
		}
		cmd = exec + "sh -c " + q(login+"exec "+bin+` "$@" `+arg)
	case "mongodb":
		db, exclude, _ := strings.Cut(name, ":")
		args := `set --
if [ -n "$MONGO_INITDB_ROOT_USERNAME" ]; then
  set -- --username="$MONGO_INITDB_ROOT_USERNAME" --password="$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase=admin
fi
exec mongodump "$@" --gzip --archive`
		if w.resource.Has("enable_ssl") && w.resource.Bool("enable_ssl") {
			args += " " + mongoTLS
		}
		if db != "all" && db != "*" {
			args += " --db " + q(db)
		}
		for _, c := range strings.Split(exclude, ",") {
			if c != "" {
				args += " --excludeCollection " + q(strings.TrimSpace(c))
			}
		}
		cmd = exec + "sh -c " + q(args)
	case "clickhouse":
		if !valid.DBIdentifierPattern.MatchString(name) {
			return "", errors.New("Invalid ClickHouse database name.")
		}
		archive := filepath.Base(file)
		return exec + "clickhouse-client --query " + q("BACKUP DATABASE `"+name+"` TO File('"+archive+"')") + " && docker cp " + q(w.container+":/var/lib/clickhouse/backups/"+archive) + " " + q(file), nil
	case "sqlite":
		if !valid.ContainerPattern.MatchString(name) {
			return "", errors.New("Invalid database file name.")
		}
		cmd = exec + "sh -c " + q(`f=$(mktemp) && sqlite3 -readonly `+q("/var/lib/sqlite/"+name)+` '.timeout 10000' "VACUUM INTO '$f'" && cat "$f"; s=$?; rm -f "$f"; exit $s`)
	default:
		return "", errors.New("Scheduled backups are not supported for this database type.")
	}
	if all && w.kind != "mongodb" || w.kind == "sqlite" {
		cmd += " | " + compressor(w.DB, w.server)
	}
	return cmd + " > " + q(file), nil
}

func dumpScript(cmd string) string {
	return "bash -o pipefail -ec " + remote.Quote("umask 077; "+cmd)
}

func compressor(d *store.DB, server *store.Row) string {
	percent := app.SettingsOf(d, server).Int("backup_compression_cpu_percentage")
	if percent != 50 && percent != 75 && percent != 100 {
		percent = 25
	}
	return fmt.Sprintf(`(if command -v pigz >/dev/null 2>&1; then pigz -3 -p "$(( ($(nproc) * %d + 99) / 100 ))"; else gzip -3; fi)`, percent)
}

// Odoo can create additional databases after a schedule is saved.
func DefaultDumpAll(db *store.DB, r *store.Row) bool {
	return r.T.Name == "service_databases" && db.Exists("services", "id=? AND service_type='odoo'", r.Int("service_id"))
}
