package database

import (
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/env"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

const MaxImportBytes = 10 << 30

func UploadPath(a *app.App, team int64, r *store.Row, id string) string {
	if !safeID.MatchString(r.UUID()) || !safeID.MatchString(id) {
		return ""
	}
	return filepath.Join(a.DataDir, "upload", "imports", fmt.Sprint(team), r.UUID(), id, "restore")
}

func BackupExtension(name string) string {
	name = strings.ToLower(filepath.Base(name))
	for _, suffix := range strings.Fields("sql.gz tar.gz bson.gz archive.gz db.gz sqlite.gz sqlite3.gz sql gz zip tar tgz dump bak bson archive bz2 xz dmp db sqlite sqlite3") {
		stem, ok := strings.CutSuffix(name, "."+suffix)
		if !ok {
			continue
		}
		if stem == "" || strings.HasSuffix(stem, ".") {
			return ""
		}
		for _, part := range strings.Split(stem, ".") {
			if slices.Contains(strings.Fields("asp aspx bat bash cgi cmd com exe htm html jar js jsp php php3 php4 php5 phtml pl ps1 py rb sh"), part) {
				return ""
			}
		}
		return suffix
	}
	return ""
}

func InspectUpload(file, ext string, size int64) (string, bool) {
	f, err := os.Open(file)
	if err != nil {
		return "", false
	}
	defer f.Close()
	buf, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil || len(buf) == 0 {
		return "", false
	}
	s := string(buf)
	mime, _, _ := strings.Cut(http.DetectContentType(buf), ";")
	text := utf8.Valid(buf) && !strings.ContainsRune(s, 0)
	switch ext {
	case "sql":
		return mime, text
	case "bak", "dump", "archive", "dmp":
		return mime, text || strings.HasPrefix(s, "PGDMP")
	case "zip":
		return mime, strings.HasPrefix(s, "PK\x03\x04") || strings.HasPrefix(s, "PK\x05\x06") || strings.HasPrefix(s, "PK\x07\x08")
	case "tar":
		return "application/x-tar", len(s) >= 262 && s[257:262] == "ustar"
	case "bz2":
		return "application/x-bzip2", strings.HasPrefix(s, "BZh")
	case "xz":
		return "application/x-xz", strings.HasPrefix(s, "\xfd7zXZ\x00")
	case "bson":
		return mime, len(buf) >= 5 && binary.LittleEndian.Uint32(buf) >= 5 && int64(binary.LittleEndian.Uint32(buf)) <= size
	case "db.gz", "sqlite.gz", "sqlite3.gz":
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return "", false
		}
		z, err := gzip.NewReader(f)
		if err != nil {
			return "", false
		}
		defer z.Close()
		var header [16]byte
		_, err = io.ReadFull(z, header[:])
		return "application/gzip", err == nil && string(header[:]) == "SQLite format 3\x00"
	case "db", "sqlite", "sqlite3":
		return "application/vnd.sqlite3", strings.HasPrefix(s, "SQLite format 3\x00")
	default:
		return "application/gzip", (ext == "tgz" || strings.HasSuffix(ext, "gz")) && strings.HasPrefix(s, "\x1f\x8b")
	}
}

const importTimeout = 10 * time.Hour

func registerImports(a *app.App) {
	a.Jobs.Register("database_import", app.Kind{Timeout: importTimeout, Run: func(j app.Job) error {
		act := a.DB.Find("activity_log", j.Int("activity_id"))
		if act == nil {
			return nil
		}
		r := a.DB.Find(j.Str("table"), j.Int("id"))
		p := maps.Clone(act.Map("properties"))
		if r == nil || p["operation"] != "database_import" || !ActivityOf(act, r, j.Int("team")) {
			return errors.New("Database import activity no longer matches its resource.")
		}
		server := app.ServerOf(a.DB, r)
		_, container := Target(a.DB, r)
		if server == nil || server.Int("team_id") != j.Int("team") || !valid.ContainerPattern.MatchString(container) {
			err := errors.New("Invalid database server or container.")
			if p["status"] == "queued" {
				p["status"], p["exitCode"], p["output"] = "error", 1, err.Error()
				a.DB.Update(act, map[string]any{"properties": p})
				a.Events.Send(app.Message{Team: j.Int("team"), Type: "database_import"})
			}
			return err
		}
		var out string
		var err error
		interrupted := p["status"] == "in_progress"
		switch p["status"] {
		case "queued":
			p["status"], p["operation_id"], p["server_uuid"], p["container"] = "in_progress", rand.Text(), server.UUID(), container
			a.DB.Update(act, map[string]any{"properties": p})
			j.Args["operation_id"] = p["operation_id"]
			p = maps.Clone(p)
			out, err = importSource(j, a, r)
		case "in_progress":
			err = errors.New("The database import was interrupted.")
		default:
			return nil
		}
		var exit *remote.Error
		var lost *remote.Lost
		if err != nil && (j.Context.Err() != nil || errors.As(err, &lost) || errors.As(err, &exit) && (exit.Code == 255 || exit.Code == 124) || interrupted) {
			code := store.ToInt(p["exitCode"])
			if exit != nil {
				code = int64(exit.Code)
			}
			if errors.Is(j.Context.Err(), context.DeadlineExceeded) {
				code = 124
			}
			reason := "The database import was interrupted."
			switch code {
			case 124:
				reason = "The import timed out."
			case 255:
				reason = "The connection to the server was lost."
			}
			p["exitCode"] = max(code, 1)
			op := store.String(p["operation_id"])
			if len(op) == 26 && safeID.MatchString(op) && p["server_uuid"] == server.UUID() && p["container"] == container {
				if p["stop_requested_at"] == nil {
					p["stop_requested_at"] = store.Now()
				}
				p["stopping"] = true
				p["output"] = reason + " Waiting for the remote restore to stop."
				a.DB.Update(act, map[string]any{"properties": p})
				if !stopImport(j.Context, a, server, container, op) {
					return app.Later{After: time.Minute, Args: j.Args}
				}
				p = maps.Clone(p)
				delete(p, "stopping")
				reason += " The import was stopped."
			}
			err = errors.New(reason + " The database may be partly restored.")
		}
		if err == nil {
			p["status"], p["exitCode"] = "finished", 0
		} else {
			p["status"], p["failed_at"], out = "error", store.Now(), err.Error()
			if p["exitCode"] == nil {
				p["exitCode"] = 1
				if exit != nil {
					p["exitCode"] = exit.Code
				}
			}
		}
		if r != nil {
			known, locked := env.New(a.DB, r).LogSecrets(a.DB.All("environment_variables", "resourceable_type=? AND resourceable_id=?", app.Class(r.T.Name), r.ID()), true)
			out = env.RedactText(out, known, locked)
		}
		p["output"] = out
		a.DB.Update(act, map[string]any{"properties": p})
		a.Events.Send(app.Message{Team: j.Int("team"), Type: "database_import"})
		if err != nil {
			return errors.New(out)
		}
		return nil
	}})
	a.Jobs.Register("cleanup_database_import_uploads", app.Kind{Run: func(j app.Job) error {
		dirs, err := filepath.Glob(filepath.Join(a.DataDir, "upload/imports/*/*/*"))
		for _, dir := range dirs {
			age := 24 * time.Hour
			if strings.HasSuffix(dir, ".chunks") {
				age = time.Hour
			}
			if info, e := os.Stat(dir); e == nil && info.ModTime().Before(store.Now().Add(-age)) {
				if a.DB.Value("SELECT 1 FROM jobs WHERE key=?", "database-operation:"+filepath.Base(filepath.Dir(dir))) != nil {
					continue
				}
				if e = os.RemoveAll(dir); e != nil {
					return e
				}
			}
		}
		return err
	}})
}
func importSource(j app.Job, a *app.App, r *store.Row) (out string, err error) {
	// A worker panic, like a disconnect, leaves the remote outcome unknown.
	defer func() {
		if recover() != nil {
			out = ""
			err = &remote.Lost{Err: errors.New("Import worker interrupted.")}
		}
	}()
	if r == nil {
		return "", errors.New("Database not found.")
	}
	server := app.ServerOf(a.DB, r)
	if server == nil || server.Int("team_id") != j.Int("team") {
		return "", errors.New("Invalid database server.")
	}
	ctx := j.Context
	file := j.Str("path")
	if j.Str("source") != "server" {
		dir := "/tmp/lighter-import-" + importID(j)
		if _, err := remote.RunRaw(ctx, a.Remote, server, "mkdir -m 700 "+dir); err != nil {
			return "", err
		}
		defer remote.Try(context.WithoutCancel(ctx), a.Remote, server, "rm -rf "+dir)
		file = dir + "/restore"
		if j.Str("source") == "upload" {
			local := UploadPath(a, j.Int("team"), r, j.Str("upload_id"))
			if local == "" {
				return "", errors.New("Invalid upload.")
			}
			defer os.RemoveAll(filepath.Dir(local))
			if err := a.Remote.Upload(ctx, server, local, file); err != nil {
				return "", err
			}
		} else {
			s := a.DB.One("s3_storages", "uuid=? AND team_id=? AND is_usable=1", j.Str("s3_storage_uuid"), j.Int("team"))
			if s == nil {
				return "", errors.New("S3 storage was not found or has an invalid bucket.")
			}
			if err := transfer(ctx, a, server, s, "download", file, j.Str("path")); err != nil {
				return "", err
			}
		}
	}
	size, err := remote.Run(ctx, a.Remote, server, "stat -c %s -- "+remote.Quote(file))
	if err != nil || store.ToInt(size) < 1 || store.ToInt(size) > MaxImportBytes {
		return "", errors.New("The backup file is empty or exceeds the 10 GiB limit.")
	}
	return Restore(ctx, a, r, file, j)
}

func importID(j app.Job) string {
	if id := j.Str("operation_id"); len(id) == 26 && safeID.MatchString(id) {
		return id
	}
	return rand.Text()
}

// Only processes started by this import inherit its marker. Never trust a
// cached PID, a user-supplied path or a command line containing a filename.
func stopImport(ctx context.Context, a *app.App, server *store.Row, container, op string) bool {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	cmd := "docker exec -u 0 " + remote.Quote(container) + " sh -c " + remote.Quote(fragment("stop")) + " sh " + remote.Quote(op)
	// A stopped or removed container cannot have surviving import processes.
	if _, err := remote.Run(ctx, a.Remote, server, cmd); err != nil {
		running, err := remote.Run(ctx, a.Remote, server, "docker ps --format '{{.Names}}'")
		if err != nil || slices.Contains(strings.Fields(running), container) {
			return false
		}
	}
	_, err := remote.Run(ctx, a.Remote, server, "rm -rf /tmp/lighter-import-"+op)
	return err == nil
}
