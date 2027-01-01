package database

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"database/sql"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/store"
)

// Instance archives include the key needed to read encrypted columns. Only root
// administrators may choose where to send one.
func instanceBackup(ctx context.Context, a *app.App, b *store.Row) (err error) {
	dir := filepath.Join(a.DataDir, "backups")
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	work, err := os.MkdirTemp(dir, ".snapshot-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	name := "lighter-" + store.Now().UTC().Format("20060102T150405Z") + "-" + app.Secret(8) + ".tar.gz"
	file := filepath.Join(dir, name)
	x := a.DB.Create(executionTable(b), map[string]any{scheduleKey(b): b.ID(), "status": "running", "filename": file})
	warning := ""
	defer func() {
		status := "success"
		message := warning
		if err != nil {
			status = "failed"
			message = err.Error()
		}
		a.DB.Update(x, map[string]any{"status": status, "message": message})
		a.DB.Update(b, map[string]any{"last_execution_at": store.Now()})
		if a.Jobs.Has("notify") {
			a.Jobs.Push("notify", map[string]any{"team": 0, "event": "backup_" + status, "backup_id": b.ID(), "execution_id": x.ID()})
		}
		a.Events.Send(app.Message{Team: 0, Type: x.T.Name, UUID: x.UUID()})
	}()
	source, err := sql.Open("sqlite", "file:"+a.Database()+"?mode=ro&_pragma=busy_timeout(10000)")
	if err != nil {
		return err
	}
	defer source.Close()
	if _, err = source.ExecContext(ctx, "VACUUM INTO ?", filepath.Join(work, "lighter.db")); err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(work, "APP_KEY"), []byte(a.AppKey), 0600); err != nil {
		return err
	}
	if err = packInstance(a, work); err != nil {
		return err
	}
	if err = os.Rename(filepath.Join(work, "archive"), file); err != nil {
		return err
	}
	info, err := os.Stat(file)
	if err != nil {
		return err
	}
	a.DB.Update(x, map[string]any{"size": info.Size()})
	var failures []error
	if b.Bool("save_s3") {
		targets := Destinations(a.DB, b)
		if len(targets) == 0 {
			failures = append(failures, errors.New("No S3 destination available."))
		}
		for _, s := range targets {
			e := instanceObject(ctx, a, s, "PUT", file)
			values := map[string]any{"execution_id": x.ID(), "s3_storage_id": s.ID(), "s3_uploaded": e == nil}
			if e != nil {
				values["message"] = e.Error()
				failures = append(failures, e)
			}
			a.DB.Create(replicaTable(b), values)
		}
		a.DB.Update(x, map[string]any{"s3_uploaded": len(failures) == 0})
		if len(failures) == 0 && b.Bool("disable_local_backup") {
			if e := removeInstance(a, x); e != nil {
				failures = append(failures, e)
			}
		}
	}
	a.DB.Update(x, map[string]any{"status": "success"})
	w := backup{App: a, ctx: ctx, schedule: b}
	failures = append(failures, w.retention())
	if e := errors.Join(failures...); e != nil {
		warning = e.Error()
	}
	return nil
}

// InstanceArchive matches the name of an archive. Those from before 2027 begin with the old name of Lighter.
var InstanceArchive = regexp.MustCompile(`^(lighter|jangada)-[0-9]{8}T[0-9]{6}Z-[a-zA-Z0-9_-]+\.tar\.gz$`)

func removeInstance(a *app.App, x *store.Row) error {
	file := x.Str("filename")
	if filepath.Dir(file) != filepath.Join(a.DataDir, "backups") || !InstanceArchive.MatchString(filepath.Base(file)) {
		return errors.New("Invalid instance backup path.")
	}
	if err := os.Remove(file); err != nil && !os.IsNotExist(err) {
		return err
	}
	a.DB.Update(x, map[string]any{"local_storage_deleted": true})
	return nil
}
func instanceObject(ctx context.Context, a *app.App, s *store.Row, method, file string) error {
	if s.Int("team_id") != 0 || !s.Bool("is_usable") || s.Str("type") != "s3" || !strings.HasPrefix(s.Str("endpoint"), "https://") {
		return errors.New("Choose a usable S3 storage with HTTPS.")
	}
	dir, name := "lighter/", filepath.Base(file)
	if strings.HasPrefix(name, "jangada-") {
		dir = "github.com/zontaggio/jangada/" // where the version of that time put it
	}
	return s3Object(ctx, a, s, method, dir+name, file)
}

func packInstance(a *app.App, work string) error {
	f, err := os.OpenFile(filepath.Join(work, "archive"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(f)
	w := tar.NewWriter(gz)
	add := func(root, name string) error {
		src, e := os.Open(filepath.Join(root, name))
		if e != nil {
			return e
		}
		defer src.Close()
		st, e := src.Stat()
		if e != nil {
			return e
		}
		if e = w.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: st.Size()}); e != nil {
			return e
		}
		_, e = io.Copy(w, src)
		return e
	}
	for _, name := range []string{"lighter.db", "APP_KEY"} {
		if err = add(work, name); err != nil {
			break
		}
	}
	if err == nil {
		keys, e := os.ReadDir(filepath.Join(a.DataDir, "ssh", "keys"))
		if e != nil && !os.IsNotExist(e) {
			err = e
		}
		for _, key := range keys {
			if key.Type().IsRegular() {
				if err = add(a.DataDir, "ssh/keys/"+key.Name()); err != nil {
					break
				}
			}
		}
	}
	return errors.Join(err, w.Close(), gz.Close(), f.Close())
}
