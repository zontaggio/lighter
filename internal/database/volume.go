package database

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"jangada/internal/app"
	"jangada/internal/remote"
	"jangada/internal/store"
	"jangada/internal/valid"
)

var containerID = regexp.MustCompile("^[a-f0-9]{12,64}$")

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
		out, err := remote.Run(w.ctx, w.Remote, w.server, "docker ps -q --no-trunc --filter "+q("volume="+source))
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
			if _, err := remote.Run(w.ctx, w.Remote, w.server, "docker stop --time=30 "+strings.Join(ids, " ")); err != nil {
				return err
			}
		}
	}
	cmd := "docker run --rm --name " + q("volume-backup-"+x.UUID()) + " --mount " + q("type="+kind+",src="+source+",dst=/source,readonly") + " alpine:3.22 tar -C /source -czf - . > " + q(file)
	_, err = remote.Run(w.ctx, w.Remote, w.server, "sh -ec "+q("umask 077; "+cmd))
	if err != nil {
		remote.Try(w.ctx, w.Remote, w.server, "rm -f -- "+q(file))
	}
	return err
}

func restartContainers(ctx context.Context, a *app.App, server, x *store.Row) error {
	var failures []error
	for _, v := range x.List("stop_container_ids") {
		id := store.String(v)
		if !containerID.MatchString(id) {
			return errors.New("Invalid recovery container identifier.")
		}
		if _, err := remote.Run(ctx, a.Remote, server, ignoreMissing("docker start "+remote.Quote(id))); err != nil {
			failures = append(failures, err)
		}
	}
	update := map[string]any{"stop_recovery_pending": len(failures) > 0, "recovery_last_attempt_at": store.Now(), "recovery_error": nil, "recovery_needs_attention": false}
	if len(failures) > 0 {
		update["recovery_error"] = "Could not restart all containers."
		update["recovery_needs_attention"] = true
	}
	a.DB.Update(x, update)
	return errors.Join(failures...)
}

func recoverVolumes(ctx context.Context, a *app.App, id int64) error {
	var failures []error
	for _, x := range a.DB.All("scheduled_volume_backup_executions", "stop_recovery_pending = 1 AND (? = 0 OR id = ?)", id, id) {
		b := a.DB.Find(volumes, x.Int("scheduled_volume_backup_id"))
		if b == nil {
			continue
		}
		if id == 0 && x.Str("status") == "running" && x.Time("created_at").Add(time.Duration(b.Int("timeout"))*time.Second).After(store.Now()) {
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
		if err := restartContainers(ctx, a, server, x); err != nil {
			failures = append(failures, err)
			if a.Jobs.Has("notify") {
				a.Jobs.Push("notify", map[string]any{"event": "recovery_failed", "team": b.Int("team_id"), "execution_id": x.ID()})
			}
		} else if x.Str("status") == "running" {
			a.DB.Update(x, map[string]any{"status": "failed", "finished_at": store.Now(), "message": "The backup was interrupted."})
		}
	}
	return errors.Join(failures...)
}

func cloneVolume(a *app.App, j app.Job) error {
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
	host := options["device"] != "" || options["type"] != ""
	if host {
		driver, options = "local", nil
	}
	create := "docker volume create --driver " + q(driver)
	for k, v := range options {
		if !valid.VolumeNamePattern.MatchString(k) {
			return errors.New("Invalid volume driver option.")
		}
		create += " --opt " + q(k+"="+v)
	}
	if _, err := remote.Run(j.Context, a.Remote, to, create+" "+q(dst)); err != nil {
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
	path := "/tmp/clone-" + store.NewID() + ".tar.gz"
	defer remote.Try(context.WithoutCancel(j.Context), a.Remote, from, "rm -f -- "+q(path))
	defer remote.Try(context.WithoutCancel(j.Context), a.Remote, to, "rm -f -- "+q(path))
	archive := "docker run --rm -v " + q(src) + ":/source:ro alpine:3.22 tar -C /source -czf - . > " + q(path)
	if _, err := remote.RunRaw(j.Context, a.Remote, from, "umask 077", archive); err != nil {
		return err
	}
	if err := a.Remote.Download(j.Context, from, path, tmp.Name()); err != nil {
		return err
	}
	if err := a.Remote.Upload(j.Context, to, tmp.Name(), path); err != nil {
		return err
	}
	_, err = remote.Run(j.Context, a.Remote, to, fmt.Sprintf("docker run --rm -i -v %s:/target alpine:3.22 tar -C /target -xzf - < %s", q(dst), q(path)))
	return err
}
