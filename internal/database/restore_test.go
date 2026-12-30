package database

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"jangada/internal/remote"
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
	if _, err := restoreScript(r, "redis", "/tmp/test", app.Job{}); err == nil {
		t.Fatal("unsupported restore")
	}
	for _, image := range []string{"postgres:17", "supabase/postgres:17"} {
		r.Set("image", image)
		script, err := restoreScript(r, "postgresql", "/tmp/restore file", app.Job{})
		if err != nil || strings.Contains(script, "PGHOST=127.0.0.1") != strings.HasPrefix(image, "supabase/") || !strings.Contains(script, "backup='/tmp/restore file'") {
			t.Error(image, err)
		}
	}
	for _, engine := range strings.Fields("mysql mariadb postgresql mongodb sqlite") {
		for flags := range 8 {
			j := app.Job{Args: map[string]any{"path": "sqlite-backup-main.db.old-1.db", "dump_all": flags&1 != 0, "replace_existing": flags&2 != 0, "restore_mysql_users": flags&4 != 0, "keep_owners": flags&4 != 0}}
			script, err := restoreScript(r, engine, "/tmp/test", j)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(script, "Blocked PostgreSQL restore") != (engine == "postgresql") {
				t.Error(engine, "safety check")
			}
			if engine == "postgresql" && flags&1 == 0 && (!strings.Contains(script, "--exit-on-error --single-transaction") || strings.Contains(script, "--clean --if-exists") != (flags&2 != 0)) {
				t.Error("replacement options", flags)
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

func gzipUpload(t *testing.T, text string) string {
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
func TestBackupFileValidation(t *testing.T) {
	compressed := func(s string) string { return gzipUpload(t, s) }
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
		bad := exec.Command("sh", "-ec", archiveDecoder(tc.magic))
		bad.Env = append(os.Environ(), "TMPDIR="+dir)
		bad.Stdin = strings.NewReader("truncated")
		if bad.Run() == nil {
			t.Fatal("invalid archive accepted", tc.command)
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

// Exercise the scripts with clients that log their arguments and stdin.
// A rejected dump must never reach a destructive client command.
func TestRestoreClients(t *testing.T) {
	_, r, _ := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "example"})
	dir := t.TempDir()
	file, log := dir+"/restore file", dir+"/commands"
	const client = `#!/bin/sh
name=$(basename "$0")
echo "$name $*" >> "$LOG"
case "$name $*" in
 *"SELECT 1"*) test "$FAIL" != connect;exit $?;;
 *"SELECT rolsuper"*) test "$FAIL" = role || echo t;exit 0;;
 "psql "*" -At "*) test "$FAIL" != collision || echo 1;exit 0;;
 "psql "*"--single-transaction"*) test "$FAIL" != restore || exit 1;;
 "pg_restore -f "*) if test "$FAIL" = blocked; then echo "COPY t FROM PROGRAM 'example';";else echo "SELECT 1;";fi;exit 0;;
 "pg_restore -l "*) exit 0;;
 "mysql --help"|"mariadb --help") echo --commands;exit 0;;
esac
cat >> "$LOG"
`
	for _, name := range []string{"psql", "pg_restore", "createdb", "dropdb", "mysql", "mariadb", "mongorestore"} {
		if err := os.WriteFile(dir+"/"+name, []byte(client), 0700); err != nil {
			t.Fatal(err)
		}
	}
	run := func(kind, data, flags, fail string, ok bool, want, avoid string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		os.Remove(log)
		opts := map[string]any{}
		for _, flag := range strings.Fields(flags) {
			opts[flag] = true
		}
		script, err := restoreScript(r, kind, file, app.Job{Args: opts})
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = []string{"PATH=" + dir + ":" + os.Getenv("PATH"), "LOG=" + log, "FAIL=" + fail, "PGUSER=operator", "POSTGRES_DB=prod", "MYSQL_DATABASE=main", "MYSQL_USER=app", "MYSQL_PASSWORD=sample"}
		if fail == "noawk" {
			for _, name := range strings.Fields("head od tr cat gunzip tail wc grep mktemp find basename") {
				tool, e := exec.LookPath(name)
				if e != nil {
					t.Fatal(e)
				}
				if e = os.Symlink(tool, dir+"/"+name); e != nil {
					t.Fatal(e)
				}
			}
			cmd.Env[0] = "PATH=" + dir
		}
		if fail == "primary" {
			cmd.Env = append(cmd.Env, "POSTGRES_USER=primary")
		}
		if fail == "root" {
			cmd.Env = append(cmd.Env, "MYSQL_USER=")
		}
		out, err := cmd.CombinedOutput()
		b, _ := os.ReadFile(log)
		got := string(b)
		if fail == "noawk" && !strings.Contains(string(out), "awk is required") {
			t.Error(string(out))
		}
		if ok != (err == nil) || !strings.Contains(got, want) || avoid != "" && strings.Contains(got, avoid) {
			t.Errorf("%s %s %s: %v %s, calls %q", kind, flags, fail, err, out, got)
		}
	}
	const sql = "SELECT 421;\n"
	var z bytes.Buffer
	gz := gzip.NewWriter(&z)
	gz.Write([]byte(sql))
	gz.Close()
	for _, kind := range []string{"postgresql", "mysql", "mariadb", "mongodb"} {
		run(kind, z.String()[:z.Len()-4], "replace_existing", "", false, "", " ")
		run(kind, "\x00unsupported", "", "", false, "", " ")
	}
	run("postgresql", sql, "", "primary", true, "-U primary -d prod", "operator")
	run("postgresql", sql, "dump_all", "", true, "createdb -U operator prod", "--single-transaction")
	run("postgresql", "\x00invalid", "dump_all", "", false, "", "dropdb")
	run("postgresql", sql, "", "", true, "--single-transaction -U operator -d prod", "createdb")
	run("postgresql", sql, "replace_existing", "", true, "--if-exists coolify_restore_old_", "--if-exists coolify_restore_new_")
	run("postgresql", sql, "replace_existing", "restore", false, "--if-exists coolify_restore_new_", "ALTER DATABASE")
	run("postgresql", sql, "replace_existing", "collision", false, "psql", "createdb")
	run("postgresql", sql, "replace_existing", "connect", false, "SELECT 1", "createdb")
	run("postgresql", sql, "dump_all", "role", false, "SELECT rolsuper", "dropdb")
	run("postgresql", "PGDMPexample", "dump_all", "", true, "pg_restore -U operator -d prod", "--no-owner")
	run("postgresql", "PGDMPexample", "replace_existing", "", true, "--no-owner --no-acl --clean --if-exists", "createdb")
	run("postgresql", "PGDMPexample", "keep_owners", "", true, "--exit-on-error --single-transaction", "--no-owner")
	run("postgresql", "PGDMPexample", "replace_existing", "blocked", false, "pg_restore -f", "createdb")
	run("postgresql", gzipUpload(t, "COPY t FROM PROGRAM 'example';"), "replace_existing", "", false, "", "createdb")
	const all = "USE \x60mysql\x60;\nSELECT 'system-only';\nUSE \x60main\x60;\n" + sql
	for _, kind := range []string{"mysql", "mariadb"} {
		run(kind, z.String(), "", "", true, kind+" --commands=FALSE -u app -psample main", "-u root")
		run(kind, sql, "", "root", true, kind+" --commands=FALSE -u root", "-u app")
		run(kind, "source forbidden.sql\n", "", "", false, "", kind)
		run(kind, "SELECT 'source example.sql';\n", "", "", true, "source example", "")
		run(kind, all, "dump_all", "", true, sql, "system-only")
		run(kind, all, "dump_all restore_mysql_users", "", true, "system-only", "")
		run(kind, "SELECT 'CREATE USER example', 'mysql.user';\n", "dump_all", "", true, "CREATE USER example", "")
		run(kind, "\x00invalid", "dump_all", "", false, "", kind)
		run(kind, "CREATE USER 'test';\n", "dump_all", "", false, "", "DROP DATABASE")
	}
	run("mysql", all, "dump_all", "noawk", false, "", "mysql")
	const mongo = "\x6d\xe2\x99\x81test"
	z.Reset()
	gz.Reset(&z)
	gz.Write([]byte(mongo))
	gz.Close()
	run("mongodb", z.String(), "", "", true, "--gzip", "--drop")
	run("mongodb", mongo, "replace_existing", "", true, "--drop --archive=", "--gzip")
	pack := func(files map[string]string) string {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		for path, contents := range files {
			if err := tw.WriteHeader(&tar.Header{Name: path, Size: int64(len(contents)), Mode: 0600}); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write([]byte(contents)); err != nil {
				t.Fatal(err)
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}
	run("mongodb", pack(map[string]string{"archive": mongo}), "", "", true, "--archive=", "--dir=")
	run("mongodb", pack(map[string]string{"db/a.bson": "sample", "db/a.metadata.json": "{}"}), "", "", true, "--dir=", "--archive=")
	run("mongodb", pack(map[string]string{"db/a.bson.gz": "sample", "db/a.metadata.json": "{}"}), "", "", true, "--gzip --dir=", "--archive=")
	run("mongodb", pack(map[string]string{"a": "text", "b": "text"}), "", "", false, "", "mongorestore")
}

func TestInterruptedImport(t *testing.T) {
	a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "test"})
	x := a.DB.Create("activity_log", map[string]any{"description": "Database import", "subject_id": r.ID(), "subject_type": app.Class(r.T.Name), "properties": map[string]any{"operation": "database_import", "type_uuid": r.UUID(), "team_id": 0, "status": "queued"}})
	j := app.Job{Context: t.Context(), Args: map[string]any{"activity_id": x.ID(), "team": 0, "table": r.T.Name, "id": r.ID(), "source": "server", "path": "/backup.sql"}}
	runs, stops := 0, 0
	f.Reply = func(cmd string) remote.Result {
		switch {
		case strings.Contains(cmd, "bash -o pipefail"):
			runs++
			return remote.Result{Code: 255}
		case strings.Contains(cmd, "docker ps --format"):
			return remote.Result{Stdout: r.UUID() + "\n"}
		case strings.Contains(cmd, "/proc/[0-9]"):
			stops++
			p := a.DB.Find("activity_log", x.ID()).Map("properties")
			if !strings.Contains(cmd, store.String(p["operation_id"])) || p["stopping"] != true || strings.Contains(cmd, "/backup.sql") {
				t.Fatal("cleanup not scoped to operation")
			}
			if stops == 1 {
				return remote.Result{Code: 1}
			}
		}
		return remote.Result{Stdout: "100"}
	}
	run := a.Jobs.Kind("database_import").Run
	var later app.Later
	if err := run(j); !errors.As(err, &later) {
		t.Fatalf("cleanup not retried: %v", err)
	}
	delete(j.Args, "operation_id")
	if run(j) == nil || runs != 1 || stops != 2 || a.DB.Find("activity_log", x.ID()).Map("properties")["status"] != "error" {
		t.Fatal(runs, stops)
	}
	if run(j) != nil || stops != 2 || runs != 1 {
		t.Fatal("finished operation replayed")
	}
}

func TestCompressedPreflight(t *testing.T) {
	file := t.TempDir() + "/upload"
	check := func(raw string, blocked bool) {
		t.Helper()
		if err := os.WriteFile(file, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if BlockedUpload(file) != blocked {
			t.Errorf("blocked=%t, header=%x", !blocked, raw[:5])
		}
	}
	for _, sql := range []string{"COPY t FROM PROGRAM 'example';", "SELECT 1;", "PGDMPfrom program"} {
		blocked := strings.HasPrefix(sql, "COPY")
		check(sql, blocked)
		check(gzipUpload(t, sql), blocked)
		for n := 1; n <= 2; n++ {
			var z bytes.Buffer
			w := zip.NewWriter(&z)
			for _, name := range []string{"one.sql", "two.sql"}[:n] {
				f, err := w.Create(name)
				if err != nil {
					t.Fatal(err)
				}
				f.Write([]byte(sql))
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			check(z.String(), n == 1 && blocked)
		}
		if path, err := exec.LookPath("bzip2"); err == nil {
			cmd := exec.Command(path, "-c")
			cmd.Stdin = strings.NewReader(sql)
			out, err := cmd.Output()
			if err != nil {
				t.Fatal(err)
			}
			check(string(out), blocked)
		}
	}
}

func TestRestoreExitStatus(t *testing.T) {
	for _, tc := range []struct {
		code string
		want int
	}{{"0", 0}, {"3", 3}, {"124", 1}, {"255", 1}} {
		for _, user := range []string{"root", "operator"} {
			cmd := restoreCommand("printf input | cat >/dev/null", "sh -c 'exit "+tc.code+"'")
			if user != "root" {
				cmd = remote.Sudo([]string{cmd}, user)[0]
			}
			c := exec.Command("bash", "-ec", "sudo(){ \"$@\"; }; "+cmd)
			c.Run()
			if c.ProcessState.ExitCode() != tc.want {
				t.Error(cmd, c.ProcessState.ExitCode())
			}
		}
	}
}

func TestStopImportContainer(t *testing.T) {
	a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "test"})
	for _, tc := range []struct {
		names string
		code  int
		done  bool
	}{{"", 1, false}, {"other", 0, true}, {"other\n" + r.UUID() + "\n", 0, false}} {
		f.Reply = func(cmd string) remote.Result {
			if strings.Contains(cmd, "docker exec") {
				return remote.Result{Code: 1}
			}
			if strings.Contains(cmd, "docker ps") {
				return remote.Result{Code: tc.code, Stdout: tc.names}
			}
			return remote.Result{}
		}
		if stopImport(t.Context(), a, app.ServerOf(a.DB, r), r.UUID(), strings.Repeat("a", 26)) != tc.done {
			t.Error(tc)
		}
	}
}

func TestRecoveredImport(t *testing.T) {
	a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "test"})
	h := app.ServerOf(a.DB, r)
	key := "database-operation:" + r.UUID()
	for _, mode := range []string{"restart", "stale", "invalid", "missing", "other server", "finished", "panic", "client failure"} {
		p := map[string]any{"operation": "database_import", "type_uuid": r.UUID(), "team_id": 0, "status": "in_progress", "container": r.UUID(), "server_uuid": h.UUID(), "operation_id": strings.Repeat("a", 26)}
		switch mode {
		case "invalid":
			p["operation_id"] = "../invalid"
		case "missing":
			delete(p, "operation_id")
		case "other server":
			p["server_uuid"] = "different"
		case "finished":
			p["status"] = "finished"
		case "panic", "client failure":
			p["status"] = "queued"
		}
		x := a.DB.Create("activity_log", map[string]any{"description": "Database import", "subject_id": r.ID(), "subject_type": app.Class(r.T.Name), "properties": p})
		if mode == "stale" {
			a.DB.Exec("UPDATE activity_log SET updated_at=? WHERE id=?", store.Now().Add(-24*time.Hour), x.ID())
		}
		stops, attempts := 0, 0
		f.Reply = func(cmd string) remote.Result {
			if strings.Contains(cmd, "/proc/[0-9]") {
				stops++
			}
			if strings.Contains(cmd, "bash -o pipefail") {
				attempts++
				if mode == "panic" {
					panic("private detail")
				}
				return remote.Result{Code: 1}
			}
			return remote.Result{Stdout: "123"}
		}
		args := map[string]any{"activity_id": x.ID(), "team": 0, "id": r.ID(), "table": r.T.Name, "source": "server", "path": "/backup.sql"}
		a.Jobs.PushOnce(key, "database_import", args)
		a.Jobs.Drain()
		a.Jobs.PushOnce(key, "database_import", args)
		a.Jobs.Drain()
		result := a.DB.Find("activity_log", x.ID()).Map("properties")
		if (stops == 1) != (mode == "restart" || mode == "stale" || mode == "panic") || stops > 1 || (attempts == 1) != (mode == "panic" || mode == "client failure") || attempts > 1 || strings.Contains(store.String(result["output"]), "private detail") || result["status"] != "error" && mode != "finished" {
			t.Error(mode, attempts, stops, result["status"])
		}
	}
}

// Run the generated non-root command against a private process tree.
// The shell functions record signals without touching host processes.
func TestImportSignals(t *testing.T) {
	a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "test"})
	op := strings.Repeat("b", 26)
	dir := t.TempDir()
	for pid, value := range map[string]string{"self": "", "10": op, "11": op + "x", "12": "other"} {
		if err := os.MkdirAll(filepath.Join(dir, "proc", pid), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "proc", pid, "environ"), []byte("LANG=C\x00JANGADA_IMPORT="+value+"\x00HOME=/\x00"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	f.Reply = func(cmd string) remote.Result {
		if !strings.Contains(cmd, "docker exec") {
			return remote.Result{}
		}
		cmd = strings.NewReplacer("/proc/", "proc/", "/tmp/", "tmp/").Replace(cmd)
		command, ok := strings.CutPrefix(cmd, "sudo bash -c ")
		if !ok {
			t.Fatal("missing sudo shell")
		}
		c := exec.Command("bash", "-ec", `
 docker(){
   test "$1" = exec && test "$4" = "$container" && test "$5" = sh && test "$6" = -c || exit 2
   body=$7
   shift 8
   eval "$body"
 }
 sleep(){ :; }
 kill(){ echo "$@"; rm -f "proc/$2/environ"; }
 eval `+command)
		c.Dir = dir
		c.Env = []string{"PATH=/usr/bin:/bin", "container=" + r.UUID()}
		if out, err := c.CombinedOutput(); err != nil || string(out) != "-TERM 10\n" {
			t.Fatalf("signals: %q, %v", out, err)
		}
		return remote.Result{}
	}
	if !stopImport(t.Context(), a, app.ServerOf(a.DB, r).Set("user", "operator"), r.UUID(), op) || len(f.Calls()) != 2 {
		t.Fatal("incomplete import cleanup")
	}
}
