package database

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/store"
)

func TestInstanceBackup(t *testing.T) {
	a := apptest.New(t)
	s := a.DB.Create("s3_storages", map[string]any{"name": "Backup", "team_id": 0, "endpoint": "https://s3.amazonaws.com", "key": "test", "secret": "sample", "bucket": "backup", "is_usable": true})
	b := a.DB.Create(schedules, map[string]any{"database_type": "instance", "database_id": 0, "team_id": 0, "frequency": "daily", "s3_storage_id": s.ID(), "save_s3": true})
	second := a.DB.Create("s3_storages", map[string]any{"name": "Additional", "team_id": 0, "endpoint": "https://s3.amazonaws.com", "key": "test", "secret": "sample", "bucket": "additional", "is_usable": true})
	a.DB.Create("scheduled_database_backup_s3_storage", map[string]any{"scheduled_database_backup_id": b.ID(), "s3_storage_id": second.ID()})
	uploads := map[string]bool{}
	var uploaded int64
	a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
		uploads[req.URL.Path] = true
		uploaded, _ = io.Copy(io.Discard, req.Body)
		return 200, ""
	})
	var writes atomic.Int64
	done := make(chan struct{})
	stop := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				a.DB.Exec("UPDATE teams SET name=? WHERE id=0", store.NewID())
				writes.Add(1)
			}
		}
	}()
	err := Backup(t.Context(), a, b, "")
	close(stop)
	<-done
	if err != nil || writes.Load() == 0 {
		t.Fatal(err, writes.Load())
	}
	x := a.DB.One(executionTable(b), "status='success'")
	if len(uploads) != 2 || a.DB.Count(replicaTable(b), "execution_id=? AND s3_uploaded=1", x.ID()) != 2 || uploaded == 0 || x.Int("size") != uploaded {
		t.Fatal("archive not uploaded")
	}
	for path := range uploads {
		if !strings.HasSuffix(path, "/lighter/"+filepath.Base(x.Str("filename"))) || strings.Contains(path, "github.com") {
			t.Error(path)
		}
	}
	// Archives from before the new name are still found where they are.
	clear(uploads)
	a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) { uploads[req.URL.Path] = true; return 204, "" })
	if err = instanceObject(t.Context(), a, s, "DELETE", "/data/backups/jangada-20261230T000000Z-abcdefgh.tar.gz"); err != nil {
		t.Fatal(err)
	}
	for path := range uploads {
		if !strings.HasSuffix(path, "/github.com/zontaggio/jangada/jangada-20261230T000000Z-abcdefgh.tar.gz") {
			t.Error(path)
		}
	}
	f, err := os.Open(x.Str("filename"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	tr := tar.NewReader(z)
	dir := t.TempDir()
	var key string
	ssh := false
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		switch h.Name {
		case "lighter.db":
			if err = os.WriteFile(filepath.Join(dir, h.Name), data, 0600); err != nil {
				t.Fatal(err)
			}
		case "APP_KEY":
			key = string(data)
		case "ssh/keys/id.root@host.docker.internal":
			ssh = len(data) > 0
		}
	}
	db, err := store.Open(filepath.Join(dir, "lighter.db"), key)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if !ssh || db.Value("PRAGMA integrity_check") != "ok" || db.Find("s3_storages", s.ID()).Str("secret") != "sample" {
		t.Fatal("incomplete snapshot")
	}
}

func TestInstanceRotation(t *testing.T) {
	a := apptest.New(t)
	b := a.DB.Create(schedules, map[string]any{"database_type": "instance", "team_id": 0, "database_id": 0, "save_s3": true, "frequency": "weekly", "database_backup_retention_amount_locally": 1, "database_backup_retention_amount_s3": 1})
	for _, name := range []string{"east", "west"} {
		s := a.DB.Create("s3_storages", map[string]any{"team_id": 0, "name": name, "bucket": name, "endpoint": "https://s3.amazonaws.com", "key": "test", "secret": "example", "is_usable": true})
		a.DB.Create("scheduled_database_backup_s3_storage", map[string]any{scheduleKey(b): b.ID(), "s3_storage_id": s.ID()})
	}
	calls := map[string]int{}
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) { calls[r.Method]++; return 200, "" })
	for range 2 {
		if err := Backup(t.Context(), a, b, ""); err != nil {
			t.Fatal(err)
		}
	}
	files, _ := filepath.Glob(filepath.Join(a.DataDir, "backups", "*.tar.gz"))
	if len(files) != 1 || calls["PUT"] != 4 || calls["DELETE"] != 2 {
		t.Fatal(files, calls)
	}
	a.DB.Update(b, map[string]any{"disable_local_backup": true})
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) { return 503, "" })
	if err := Backup(t.Context(), a, b, ""); err != nil {
		t.Fatal(err)
	}
	x := a.DB.One(executionTable(b), "1=1 ORDER BY id DESC")
	if _, err := os.Stat(x.Str("filename")); err != nil || x.Blank("message") || x.Bool("s3_uploaded") {
		t.Fatal("lost local copy after failed upload")
	}
}
