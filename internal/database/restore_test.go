package database

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"jangada/internal/app"
	"jangada/internal/store"
)

func TestRestoreScripts(t *testing.T) {
	_, r, _ := fixture(t, "standalone_sqlites", map[string]any{"image": "sqlite", "sqlite_databases": "main.db,main.db.old"})
	for _, target := range []string{"main.db", "../main.db", "missing.db"} {
		script, err := restoreScript(r, "sqlite", "/tmp/test", app.Job{Args: map[string]any{"sqlite_database": target, "path": "main.db.old.gz"}})
		if target == "main.db" {
			if err != nil || !strings.Contains(script, "'/var/lib/sqlite/main.db'") {
				t.Fatal("ignored selected database")
			}
		} else if err == nil {
			t.Error(target)
		}
	}
	for _, engine := range strings.Fields("mysql mariadb postgresql mongodb sqlite") {
		for flags := range 8 {
			j := app.Job{Args: map[string]any{"path": "sqlite-backup-main.db.old-1.db", "dump_all": flags&1 != 0, "replace_existing": flags&2 != 0, "restore_mysql_users": flags&4 != 0, "keep_owners": flags&4 != 0}}
			script, err := restoreScript(r, engine, "/tmp/test", j)
			if err != nil {
				t.Fatal(err)
			}
			if engine == "postgresql" && flags&1 == 0 && strings.Contains(script, "--no-owner --no-acl") != (flags&4 == 0) {
				t.Error(engine, flags)
			}
			if (engine == "mysql" || engine == "mariadb") && flags&1 != 0 && strings.Contains(script, "function is_system") != (flags&4 == 0) {
				t.Error(engine, flags)
			}
			if engine == "sqlite" && !strings.Contains(script, "/var/lib/sqlite/main.db.old") {
				t.Fatal(script)
			}
			cmd := exec.Command("sh", "-n")
			cmd.Stdin = strings.NewReader(script)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%s %d: %s", engine, flags, out)
			}
		}
	}
}

func TestPostgresPreflight(t *testing.T) {
	file := t.TempDir() + "/backup"
	script := strings.ReplaceAll(fragment("scan"), "/tmp/IMPORT_PATH", file)
	for _, tc := range []struct {
		sql     string
		blocked bool
	}{
		{"SELECT 1;", false}, {"COPY public.example (field) FROM stdin;\nfrom program\n\\.\n", false},
		{"COPY t FROM PROGRAM 'example';", true}, {"ALTER /* comment */ SYSTEM RESET ALL;", true}, {"SELECT lo_import('example');", true}, {"\\! example", true},
	} {
		if err := os.WriteFile(file, []byte(tc.sql), 0600); err != nil {
			t.Fatal(err)
		}
		if BlockedUpload(file) != tc.blocked {
			t.Errorf("early upload scan: %q", tc.sql)
		}
		out, err := exec.Command("sh", "-c", script).CombinedOutput()
		if (err != nil) != tc.blocked {
			t.Errorf("%q: %v %s", tc.sql, err, out)
		}
	}
}

func TestBackupFileValidation(t *testing.T) {
	compressed := func(text string) string {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		if _, err := z.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	file := t.TempDir() + "/upload"
	for _, tc := range []struct {
		name, content string
		ok            bool
	}{
		{"data.db.gz", compressed("SQLite format 3\x00"), true},
		{"data.sqlite3.gz", compressed("not a SQLite database"), false},
		{"data.sqlite.gz", "\x1f\x8b", false},
		{"export.sql", "SELECT 1;", true}, {"export.SQL.GZ", "\x1f\x8b", true}, {"export.sql.gz", "not gzip", false}, {"export.php.sql", "SELECT 1;", false}, {"export.SH.dmp", "PGDMP", false}, {".sql", "SELECT 1;", false}, {"demo..bak", "SELECT 1;", false}, {"test.dump", "PGDMP\x00", true}, {"test.db", "SQLite format 3\x00", true}, {"test.sql", "ab\x00c", false}, {"test.bson", "\x05\x00\x00\x00\x00", true}, {"test.bson", "\x06\x00\x00\x00\x00", false}, {"test.xz", "\xfd7zXZ\x00", true}, {"test.bz2", "BZh", true}, {"test.zip", "PK\x03\x04", true}, {"test.tar", strings.Repeat("a", 257) + "ustar", true},
	} {
		if err := os.WriteFile(file, []byte(tc.content), 0600); err != nil {
			t.Fatal(err)
		}
		if _, ok := InspectUpload(file, BackupExtension(tc.name), int64(len(tc.content))); ok != tc.ok {
			t.Error(tc.name)
		}
	}
}

func TestUploadExpiry(t *testing.T) {
	a, r, _ := fixture(t, "standalone_redis", map[string]any{})
	for _, id := range []string{"old", "current"} {
		dir := filepath.Dir(UploadPath(a, 0, r, id))
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if id == "old" {
			past := time.Now().Add(-25 * time.Hour)
			if err := os.Chtimes(dir, past, past); err != nil {
				t.Fatal(err)
			}
		}
	}
	key := "database-operation:" + r.UUID()
	a.Jobs.PushAt(store.Now().Add(time.Hour), key, "database_import", nil)
	a.Jobs.Push("cleanup_database_import_uploads", nil)
	a.Jobs.Drain()
	if _, err := os.Stat(filepath.Dir(UploadPath(a, 0, r, "old"))); err != nil {
		t.Fatal("removed active import", err)
	}
	a.DB.Exec("DELETE FROM jobs WHERE key=?", key)
	a.Jobs.Push("cleanup_database_import_uploads", nil)
	a.Jobs.Drain()
	for _, id := range []string{"old", "current"} {
		_, err := os.Stat(filepath.Dir(UploadPath(a, 0, r, id)))
		if os.IsNotExist(err) != (id == "old") {
			t.Fatal(id, err)
		}
	}
}

func TestArchiveDecoder(t *testing.T) {
	for _, tc := range []struct{ magic, command string }{{"425a68", "bzip2"}, {"fd377a585a00", "xz"}, {"504b0304", "zip"}} {
		if _, err := exec.LookPath(tc.command); err != nil {
			t.Skip(tc.command)
		}
		dir := t.TempDir()
		var data []byte
		if tc.command == "zip" {
			var buf bytes.Buffer
			w := zip.NewWriter(&buf)
			f, _ := w.Create("my backup.sql")
			f.Write([]byte("SELECT 1;"))
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			data = buf.Bytes()
		} else {
			cmd := exec.Command(tc.command, "-c")
			cmd.Stdin = strings.NewReader("SELECT 1;")
			var err error
			data, err = cmd.Output()
			if err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command("sh", "-ec", archiveDecoder(tc.magic))
		cmd.Env = append(os.Environ(), "TMPDIR="+dir)
		cmd.Stdin = bytes.NewReader(data)
		if out, err := cmd.CombinedOutput(); err != nil || string(out) != "SELECT 1;" {
			t.Fatalf("%s %v %s", tc.magic, err, out)
		}
	}
}

func TestImportProgress(t *testing.T) {
	a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "private-password"})
	x := a.DB.Create("activity_log", map[string]any{"description": "Database import", "properties": map[string]any{"type_uuid": r.UUID(), "status": "in_progress"}})
	messages, stop := a.Events.Subscribe(0)
	defer stop()
	a.Remote = chunkOutput{f}
	_, err := Restore(t.Context(), a, r, "/backup", app.Job{Args: map[string]any{"activity_id": x.ID(), "team": 0}})
	out := store.String(a.DB.Find("activity_log", x.ID()).Map("properties")["output"])
	if err == nil || strings.Contains(out, "private-password") || !strings.Contains(out, "warning") || len(messages) == 0 {
		t.Fatal("live import progress missing or unredacted")
	}
}

func TestClickhouse(t *testing.T) {
	a, r, _ := fixture(t, "standalone_clickhouses", map[string]any{"clickhouse_admin_user": "testuser", "clickhouse_admin_password": "fake", "is_public": true, "public_port": 9123})
	server := a.DB.Find("servers", 0)
	for _, db := range []string{"mydb", "default", "production"} {
		r.Set("clickhouse_db", db)
		if db == "default" {
			r.Set("clickhouse_db", nil)
		}
		internal, external := URLs(a.DB, r, server, nil)
		for _, value := range []any{internal, external} {
			if !strings.HasSuffix(store.String(value), "/"+db) || !strings.Contains(store.String(value), "testuser:") {
				t.Error(db)
			}
		}
	}
	w := backup{resource: r, kind: "clickhouse", container: r.UUID(), schedule: a.DB.New("scheduled_database_backups")}
	const path = "/data/coolify/backups/clickhouse/backup-uuid.zip"
	cmd, err := w.dump("analytics", path)
	if err != nil || strings.Contains(cmd, "--password") || !strings.Contains(cmd, "clickhouse-client --query") || !strings.Contains(cmd, "BACKUP DATABASE `analytics`") || !strings.Contains(cmd, "docker cp '"+r.UUID()+":/var/lib/clickhouse/backups/backup-uuid.zip' '"+path+"'") {
		t.Fatal(cmd, err)
	}
	if _, err := w.dump("a`;invalid", path); err == nil {
		t.Fatal("unsafe name")
	}
}
