package database

import (
	"jangada/internal/app"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestRestoreScripts(t *testing.T) {
	_, r, _ := fixture(t, "standalone_sqlites", map[string]any{"image": "sqlite", "sqlite_databases": "main.db,main.db.old"})
	for _, engine := range strings.Fields("mysql mariadb postgresql mongodb sqlite") {
		for flags := range 8 {
			j := app.Job{Args: map[string]any{"path": "sqlite-backup-main.db.old-1.db", "dump_all": flags&1 != 0, "replace_existing": flags&2 != 0, "restore_mysql_users": flags&4 != 0, "keep_owners": flags&4 != 0}}
			script, err := restoreScript(r, engine, "/tmp/test", j)
			if err != nil {
				t.Fatal(err)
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
	file := t.TempDir() + "/upload"
	for _, tc := range []struct {
		name, content string
		ok            bool
	}{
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
