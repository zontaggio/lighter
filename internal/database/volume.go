package database

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/resource"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

var containerID = regexp.MustCompile("^[a-f0-9]{6,64}$")

func volumeSource(v *store.Row) (string, string, error) {
	if v.T.Name == "local_file_volumes" {
		if !v.Bool("is_directory") || v.Bool("is_host_file") {
			return "", "", errors.New("Only directory file storages can be backed up.")
		}
		return "bind", v.Str("fs_path"), nil
	}
	if !v.Blank("host_path") {
		return "bind", v.Str("host_path"), nil
	}
	if !valid.VolumeNamePattern.MatchString(v.Str("name")) {
		return "", "", errors.New("Invalid volume name.")
	}
	return "volume", v.Str("name"), nil
}

// GNU tar returns 1 when a source file changes while the archive is read.
// Preserve fatal errors and the compressor's independent exit status.
const volumeTar = `tar -C /source -cf - . || { code=$?; [ "$code" = 1 ] || exit "$code"; }`

func (w *backup) archiveVolume(x *store.Row, file string) (result error) {
	kind, source, err := volumeSource(w.target)
	if err != nil {
		return err
	}
	q := remote.Quote
	verify := "docker volume inspect " + q(source) + " >/dev/null"
	if kind == "bind" {
		if !strings.HasPrefix(source, "/") || strings.ContainsAny(source, ",\n\r\x00") {
			return errors.New("Invalid backup source.")
		}
		verify = "test -d " + q(source)
	}
	if _, err := remote.Run(w.ctx, w.Remote, w.server, verify); err != nil {
		return err
	}
	if w.schedule.Bool("stop_during_backup") {
		out, err := remote.Run(w.ctx, w.Remote, w.server, `containers=$(docker ps -q --no-trunc) || exit 1
for id in $containers; do
 mounts=$(docker inspect --format '{{if not .State.Paused}}{{range .Mounts}}{{println .Source}}{{println .Name}}{{end}}{{end}}' "$id") || {
   remaining=$(docker ps -aq --filter "id=$id") || exit 1
   [ -z "$remaining" ] && continue
   exit 1
 }
 if printf '%s\n' "$mounts" | grep -Fqx -- `+q(source)+`; then echo "$id"; fi
done`)
		if err != nil {
			return err
		}
		ids := strings.Fields(out)
		for _, id := range ids {
			if !containerID.MatchString(id) {
				return errors.New("Invalid container identifier.")
			}
		}
		if len(ids) > 0 {
			w.DB.Update(x, map[string]any{"stop_container_ids": ids, "stop_recovery_pending": true})
			defer func() {
				ctx, cancel := context.WithTimeout(context.WithoutCancel(w.ctx), 2*time.Minute)
				defer cancel()
				if err := restartContainers(ctx, w.App, w.server, x); err != nil {
					w.Jobs.PushAt(store.Now().Add(time.Minute), "volume-recovery:"+x.UUID(), "volume_backup_recovery", map[string]any{"id": x.ID()})
					result = errors.Join(result, err)
				}
			}()
			if _, err := remote.Run(w.ctx, w.Remote, w.server, app.DockerStop(w.DB, w.server, 30, strings.Join(ids, " "))); err != nil {
				return err
			}
		}
	}
	mount := "type=" + kind + ",src=" + source + ",dst=/source,readonly"
	if w.schedule.Bool("disable_local_backup") && w.schedule.Bool("save_s3") {
		targets := Destinations(w.DB, w.schedule)
		var endpoint *url.URL
		if len(targets) == 1 && targets[0].Str("type") == "s3" {
			endpoint, _ = url.Parse(targets[0].Str("endpoint"))
		}
		if endpoint != nil && strings.Trim(endpoint.Path, "/") == "" {
			s := targets[0]
			w.DB.Update(x, map[string]any{"s3_cleanup_pending": true, "local_storage_deleted": true})
			rep := w.DB.Create(replicaTable(w.schedule), map[string]any{"execution_id": x.ID(), "s3_storage_id": s.ID()})
			raw, uploadErr := rclone(w.ctx, w.App, w.server, s, "stream", mount, file)
			size := store.ToInt(strings.TrimSpace(raw))
			// Multipart completion can become visible after the uploader loses
			// its response. Accept only a complete object of exactly the sent size.
			matched := false
			for attempt := 0; size > 0 && attempt < 3 && w.ctx.Err() == nil; attempt++ {
				if attempt > 0 {
					w.Remote.Sleep(time.Second)
				}
				if ObjectSize(w.ctx, w.App, w.server, s, file) == size {
					matched = true
					break
				}
			}
			if !matched {
				if uploadErr != nil {
					return uploadErr
				}
				return errors.New("The uploaded archive does not match the streamed size.")
			}
			w.DB.Update(rep, map[string]any{"s3_uploaded": true})
			w.DB.Update(x, map[string]any{"s3_cleanup_pending": false, "s3_uploaded": true, "size": size})
			return nil
		}
	}
	cmd := "docker run --rm --name " + q("volume-backup-"+x.UUID()) + " --mount " + q(mount) + " alpine:3.22 sh -c " + q(volumeTar) + " | " + compressor(w.DB, w.server) + " > " + q(file)
	cmd = "bash -o pipefail -ec " + q("umask 077; "+cmd)
	if user := w.server.Str("user"); user != "" && user != "root" {
		cmd = strings.Join(remote.Sudo([]string{cmd}, user), "\n")
	}
	res, err := remote.Retry(w.ctx, w.Remote, remote.Call{Server: w.server, Script: cmd, Timeout: left(w.ctx)})
	if err == nil && res.Code != 0 {
		err = remote.Failure(res)
	}
	if err != nil {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(w.ctx), time.Minute)
		defer cancel()
		dropPartial(ctx, w.App, w.server, x)
	}
	return err
}

// left is the time until the deadline of a context, for a command that may take longer than the default limit.
func left(ctx context.Context) time.Duration {
	if deadline, ok := ctx.Deadline(); ok {
		return max(time.Until(deadline), time.Second)
	}
	return 0
}

// dropPartial removes what an interrupted backup left on the server: the container that writes and the unfinished file.
func dropPartial(ctx context.Context, a *app.App, server, x *store.Row) error {
	file := x.Str("filename")
	if file == "" || filepath.Clean(file) != file || !strings.HasPrefix(file, filepath.Clean(a.BasePath)+"/backups/") || !safeID.MatchString(x.UUID()) {
		return nil
	}
	if _, err := remote.Run(ctx, a.Remote, server, "docker rm -f "+remote.Quote("volume-backup-"+x.UUID())+" >/dev/null 2>&1 || true", "rm -f -- "+remote.Quote(file)); err != nil {
		return err
	}
	a.DB.Update(x, map[string]any{"filename": nil})
	return nil
}

func restartContainers(ctx context.Context, a *app.App, server, x *store.Row) error {
	var failures []error
	var remaining []string
	for _, v := range x.List("stop_container_ids") {
		id := store.String(v)
		if !containerID.MatchString(id) {
			return errors.New("Invalid recovery container identifier.")
		}
		cmd := "if state=$(docker inspect --format '{{.State.Running}}' " + remote.Quote(id) + " 2>&1); then [ \"$state\" = true ] || docker start " + remote.Quote(id) + "; else case \"$state\" in *'No such object:'*|*'no such object:'*|*'No such container:'*) exit 0;; *) exit 1;; esac; fi"
		if _, err := remote.Run(ctx, a.Remote, server, cmd); err != nil {
			remaining = append(remaining, id)
			failures = append(failures, err)
		}
	}
	a.DB.Update(x, map[string]any{"stop_recovery_pending": len(remaining) > 0, "stop_container_ids": remaining})
	return errors.Join(failures...)
}

func recoveryCategory(restart, cleanup error) string {
	if restart != nil {
		var exit *remote.Error
		if errors.As(restart, &exit) && exit.Code == 255 {
			return "server_unreachable"
		}
		for _, msg := range []string{"ssh connection failed", "connection refused", "connection timed out", "operation timed out", "no route to host", "network is unreachable", "could not resolve hostname", "permission denied (publickey", "host key verification failed"} {
			if strings.Contains(strings.ToLower(restart.Error()), msg) {
				return "server_unreachable"
			}
		}
		return "remote_command"
	}
	switch {
	case errors.Is(cleanup, errS3Auth):
		return "s3_auth"
	case errors.Is(cleanup, errS3Bucket):
		return "s3_bucket"
	default:
		return "unknown"
	}
}

func recoverVolumes(ctx context.Context, a *app.App, id int64) error {
	if id == 0 {
		for _, table := range []string{"local_persistent_volumes", "local_file_volumes"} {
			for _, row := range a.DB.Rows("SELECT id FROM scheduled_volume_backups WHERE backupable_type=? AND NOT EXISTS (SELECT 1 FROM "+table+" WHERE id=backupable_id)", app.Class(table)) {
				a.Jobs.PushOnce("orphan-volume-backup:"+store.String(row[0]), "delete_orphan_volume_backup", map[string]any{"id": row[0]})
			}
		}
	}
	var failures []error
	for _, x := range a.DB.All("scheduled_volume_backup_executions", "(status='running' OR stop_recovery_pending=1 OR s3_cleanup_pending=1) AND (?=0 OR id=?)", id, id) {
		b := a.DB.Find(volumes, x.Int("scheduled_volume_backup_id"))
		if b == nil {
			continue
		}
		if id == 0 && (x.Bool("recovery_needs_attention") || x.Str("status") == "running" && x.Time("updated_at").Add(5*time.Minute).After(store.Now())) {
			continue
		}
		r := app.Morph(a.DB, app.Morph(a.DB, b, "backupable"), "resource")
		if r == nil {
			continue
		}
		server := app.ServerOf(a.DB, r)
		if server == nil || server.Int("team_id") != b.Int("team_id") {
			continue
		}
		if !app.Functional(a.DB, server) {
			continue
		}
		release := ClaimBackup(a, b)
		if release == nil {
			continue
		}
		err := func() error {
			defer release()
			x = a.DB.Find(x.T.Name, x.ID())
			if x == nil {
				return nil
			}
			attention := x.Bool("recovery_needs_attention")
			var restart, cleanup error
			if x.Bool("stop_recovery_pending") {
				restart = restartContainers(ctx, a, server, x)
			}
			if x.Bool("s3_cleanup_pending") {
				cleanup = cleanupPartial(ctx, a, server, b, x)
			}
			err := errors.Join(restart, cleanup)
			if err != nil {
				category := recoveryCategory(restart, cleanup)
				needsAttention := category != "server_unreachable"
				a.DB.Update(x, map[string]any{"recovery_needs_attention": needsAttention, "recovery_last_attempt_at": store.Now(), "recovery_error": category})
				if needsAttention && !attention && a.Jobs.Has("notify") {
					a.Jobs.Push("notify", map[string]any{"event": "recovery_failed", "team": b.Int("team_id"), "execution_id": x.ID()})
				}
			} else {
				a.DB.Update(x, map[string]any{"recovery_needs_attention": false, "recovery_error": nil, "recovery_last_attempt_at": nil})
			}
			if x.Str("status") == "running" {
				if !x.Bool("local_storage_deleted") && cleanup == nil {
					err = errors.Join(err, dropPartial(ctx, a, server, x))
				}
				a.DB.Update(x, map[string]any{"status": "failed", "finished_at": store.Now(), "message": "The backup was interrupted."})
			}
			return err
		}()
		if err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func hostVolume(driver string, options map[string]string) bool {
	if driver != "local" || options["device"] == "" && options["type"] == "" {
		return false
	}
	for _, opt := range strings.Split(options["o"], ",") {
		if name := strings.TrimSpace(opt); name == "bind" || name == "rbind" {
			return true
		}
	}
	return !slices.Contains([]string{"nfs", "nfs4", "cifs", "smb3", "tmpfs"}, options["type"])
}
func cloneVolume(a *app.App, j app.Job) (failure error) {
	src, dst := j.Str("source_volume"), j.Str("target_volume")
	if !valid.VolumeNamePattern.MatchString(src) || !valid.VolumeNamePattern.MatchString(dst) {
		return errors.New("Invalid volume name.")
	}
	from := a.DB.Find("servers", j.Int("source_server_id"))
	to := from
	if j.Args["target_server_id"] != nil {
		to = a.DB.Find("servers", j.Int("target_server_id"))
	}
	if from == nil || to == nil || from.Int("team_id") != to.Int("team_id") {
		return errors.New("Invalid servers for volume clone.")
	}
	same := from.ID() == to.ID()
	if same && src == dst {
		return nil
	}
	q := remote.Quote
	out, err := remote.Run(j.Context, a.Remote, from, "docker volume inspect "+q(src)+" 2>/dev/null || echo '[]'")
	if err != nil {
		return err
	}
	var info []struct {
		Driver  string
		Options map[string]string
	}
	if err := json.Unmarshal([]byte(out), &info); err != nil {
		return err
	}
	if len(info) == 0 {
		return nil
	}
	driver, options := info[0].Driver, info[0].Options
	host := hostVolume(driver, options)
	if host {
		driver, options = "local", nil
	}
	create := "docker volume create"
	if driver != "" && driver != "local" {
		create += " --driver " + q(driver)
	}
	for _, k := range slices.Sorted(maps.Keys(options)) {
		v := options[k]
		if !valid.VolumeNamePattern.MatchString(k) {
			return errors.New("Invalid volume driver option.")
		}
		create += " --opt " + q(k+"="+v)
	}
	if v := a.DB.Find("local_persistent_volumes", j.Int("volume_id")); v != nil && v.Str("name") == dst {
		owner := app.Morph(a.DB, v, "resource")
		if owner != nil && (owner.T.Name == "service_applications" || owner.T.Name == "service_databases") {
			owner = a.DB.Find("services", owner.Int("service_id"))
		}
		if owner != nil {
			create += " --label " + q("com.docker.compose.project="+owner.UUID()) + " --label " + q("com.docker.compose.volume="+dst)
		}
		if driver == "local" && len(options) == 0 {
			defer func() {
				if failure == nil {
					a.DB.Update(v, map[string]any{"ignores_compose_driver_options": true})
				}
			}()
		}
	}
	create += " " + q(dst)
	// Keep driver options together, including quoted shell metacharacters.
	if user := to.Str("user"); user != "" && user != "root" {
		create = "sudo sh -c " + q(create)
	}
	if _, err := remote.RunRaw(j.Context, a.Remote, to, create); err != nil {
		return err
	}
	if host {
		return nil
	}
	if same {
		_, err := remote.Run(j.Context, a.Remote, from, "docker run --rm -v "+q(src)+":/source:ro -v "+q(dst)+":/target alpine:3.22 sh -c 'cp -a /source/. /target/'")
		return err
	}
	tmp, err := os.CreateTemp(a.DataDir, "volume-*.tar.gz")
	if err != nil {
		return err
	}
	tmp.Close()
	defer os.Remove(tmp.Name())
	source, err := resource.CloneDirectory(j.Context, a, from)
	if err != nil {
		return err
	}
	defer remote.Try(context.WithoutCancel(j.Context), a.Remote, from, "rm -rf -- "+q(source))
	target, err := resource.CloneDirectory(j.Context, a, to)
	if err != nil {
		return err
	}
	defer remote.Try(context.WithoutCancel(j.Context), a.Remote, to, "rm -rf -- "+q(target))
	source += "/volume.tar.gz"
	target += "/volume.tar.gz"
	archive := "docker run --rm -v " + q(src) + ":/source:ro alpine:3.22 tar -C /source -czf - . > " + q(source)
	if _, err := remote.RunRaw(j.Context, a.Remote, from, "umask 077", archive); err != nil {
		return err
	}
	if err := a.Remote.Download(j.Context, from, source, tmp.Name()); err != nil {
		return err
	}
	if err := a.Remote.Upload(j.Context, to, tmp.Name(), target); err != nil {
		return err
	}
	_, err = remote.Run(j.Context, a.Remote, to, fmt.Sprintf("docker run --rm -i -v %s:/target alpine:3.22 tar -C /target -xzf - < %s", q(dst), q(target)))
	return err
}

func cleanupPartial(ctx context.Context, a *app.App, server, b, x *store.Row) error {
	var failures []error
	for _, rep := range a.DB.All(replicaTable(b), "execution_id=? AND COALESCE(s3_uploaded,0)=0 AND s3_storage_deleted=0", x.ID()) {
		s := a.DB.One("s3_storages", "team_id=? AND id=?", b.Int("team_id"), rep.Get("s3_storage_id"))
		if s != nil && !x.Blank("filename") {
			file := x.Str("filename")
			if filepath.Clean(file) != file || !strings.HasPrefix(file, filepath.Clean(a.BasePath)+"/backups/") {
				return errors.New("Invalid backup file path.")
			}
			if err := transfer(ctx, a, server, s, "delete", "", file); err != nil {
				failures = append(failures, err)
				continue
			}
		}
		a.DB.Update(rep, map[string]any{"s3_storage_deleted": true})
	}
	if len(failures) == 0 {
		a.DB.Update(x, map[string]any{"s3_cleanup_pending": false})
	}
	return errors.Join(failures...)
}

// DeleteVolumeSchedule keeps the execution history until every selected
// archive has been removed. A missing mount never authorizes a host command.
func DeleteVolumeSchedule(ctx context.Context, a *app.App, server, b *store.Row, local, offsite bool) error {
	release := ClaimBackup(a, b)
	if release == nil {
		return errors.New("A volume backup is still in progress.")
	}
	defer release()
	rows := a.DB.All(executionTable(b), scheduleKey(b)+"=?", b.ID())
	for _, x := range rows {
		if x.Str("status") == "running" || x.Bool("stop_recovery_pending") || x.Bool("s3_cleanup_pending") {
			return errors.New("A volume backup is still in progress.")
		}
	}
	for _, x := range rows {
		if x.Blank("filename") {
			continue
		}
		if local && !x.Bool("local_storage_deleted") {
			if server == nil || server.Int("team_id") != b.Int("team_id") || !app.Functional(a.DB, server) {
				return errors.New("The server is unavailable.")
			}
			if err := removeArchive(ctx, a, server, x, false, b); err != nil {
				return err
			}
		}
		if offsite && !x.Bool("s3_storage_deleted") && (x.Bool("s3_uploaded") || a.DB.Exists(replicaTable(b), "execution_id=? AND s3_uploaded=1 AND s3_storage_deleted=0", x.ID())) {
			if err := removeArchive(ctx, a, server, x, true, b); err != nil {
				return err
			}
		}
	}
	return a.DB.Tx(func(d *store.DB) error {
		for _, x := range rows {
			d.Delete(x)
		}
		d.Delete(b)
		return nil
	})
}
