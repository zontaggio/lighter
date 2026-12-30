package database

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"jangada/internal/app"
	"jangada/internal/notify"
	"jangada/internal/store"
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
	name := "jangada-" + store.Now().UTC().Format("20060102T150405Z") + "-" + app.Secret(8) + ".tar.gz"
	file := filepath.Join(dir, name)
	x := a.DB.Create(executionTable(b), map[string]any{scheduleKey(b): b.ID(), "status": "running", "filename": file})
	defer func() {
		status := "success"
		message := ""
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
	if _, err = source.ExecContext(ctx, "VACUUM INTO ?", filepath.Join(work, "jangada.db")); err != nil {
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
	if b.Bool("save_s3") {
		targets := Destinations(a.DB, b)
		if len(targets) == 0 {
			return errors.New("Choose a usable S3 storage with HTTPS.")
		}
		var failures []error
		for _, dest := range targets {
			replica := a.DB.Create(replicaTable(b), map[string]any{"execution_id": x.ID(), "s3_storage_id": dest.ID()})
			e := uploadInstance(ctx, a, dest, file, name, info.Size())
			changes := map[string]any{"s3_uploaded": e == nil}
			if e != nil {
				changes["message"] = e.Error()
				failures = append(failures, e)
			}
			a.DB.Update(replica, changes)
		}
		if len(failures) > 0 {
			return errors.Join(failures...)
		}
		a.DB.Update(x, map[string]any{"s3_uploaded": true})
	}
	return nil
}
func uploadInstance(ctx context.Context, a *app.App, s *store.Row, file, name string, size int64) error {
	if s.Int("team_id") != 0 || !s.Bool("is_usable") || s.Str("type") != "s3" || !strings.HasPrefix(s.Str("endpoint"), "https://") {
		return errors.New("Choose a usable S3 storage with HTTPS.")
	}
	link, e := temporaryURL(s, "PUT", "jangada/"+name, "", 3600)
	if e != nil {
		return e
	}
	f, e := os.Open(file)
	if e != nil {
		return e
	}
	defer f.Close()
	req, e := http.NewRequestWithContext(ctx, "PUT", link, f)
	if e != nil {
		return errors.New("Invalid S3 endpoint.")
	}
	req.ContentLength = size
	res, e := notify.Do(a, req)
	if e != nil {
		return errors.New("Cannot reach backup storage.")
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		return errors.New("S3 backup upload failed.")
	}
	return nil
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
	for _, name := range []string{"jangada.db", "APP_KEY"} {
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
