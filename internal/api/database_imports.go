package api

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unicode/utf8"

	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/database"
	"github.com/zontaggio/jangada/internal/env"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

func DatabaseImport(c *Ctx, r *store.Row) (int, any) {
	if c.R.Method == "GET" {
		c.Authorize("view", r)
		x := c.DB.Find("activity_log", store.ToInt(c.Param("activity")))
		if x == nil {
			c.Fail(404, "Database import not found.")
		}
		p := x.Map("properties")
		if p["operation"] != "database_import" || !database.ActivityOf(x, r, c.Team) {
			c.Fail(404, "Database import not found.")
		}
		result := map[string]any{"id": x.ID(), "status": p["status"], "exit_code": p["exitCode"], "output": nil, "created_at": x.Get("created_at"), "updated_at": x.Get("updated_at"), "finished_at": nil}
		if slices.Contains([]string{"finished", "error", "killed", "cancelled", "closed"}, store.String(p["status"])) {
			result["finished_at"] = x.Get("updated_at")
		}
		if c.CanReadSecrets(r) && c.Actor.Allow("update", r) {
			result["output"] = p["output"]
			if p["output"] == nil {
				// Coolify stores output chunks in the activity description.
				type chunk struct {
					Order  int
					Output string
				}
				var chunks []chunk
				json.Unmarshal([]byte(x.Str("description")), &chunks)
				slices.SortStableFunc(chunks, func(a, b chunk) int { return cmp.Compare(a.Order, b.Order) })
				var out strings.Builder
				for _, chunk := range chunks {
					out.WriteString(chunk.Output)
				}
				result["output"] = env.RedactText(out.String(), nil, nil)
			}
		}
		return 200, result
	}
	if strings.HasSuffix(c.R.URL.Path, "/uploads") {
		return uploadImport(c, r)
	}
	c.Authorize("update", r)
	fields := strings.Fields("source upload_id s3_storage_uuid path dump_all replace_existing keep_owners restore_mysql_users sqlite_database")
	errs := c.Errors(fields, valid.Rules{"source": {"required", "in:upload,s3,server"}, "upload_id": {"required_if:source,upload", "uuid"}, "s3_storage_uuid": {"required_if:source,s3", "string"}, "path": {"required_if:source,s3,server", "string", "max:4096"}, "dump_all": {"boolean"}, "replace_existing": {"boolean"}, "keep_owners": {"boolean"}, "restore_mysql_users": {"boolean"}, "sqlite_database": {"string", "max:255"}})
	source := c.Str("source")
	if errs == nil {
		errs = valid.Errors{}
	}
	if source == "upload" && c.Filled("path") {
		errs["path"] = append([]string{"The path field is prohibited when source is upload."}, errs["path"]...)
	}
	for field, want := range map[string]string{"upload_id": "upload", "s3_storage_uuid": "s3"} {
		if source != want && c.Filled(field) {
			errs[field] = append([]string{"The " + strings.ReplaceAll(field, "_", " ") + " field is prohibited unless source is in " + want + "."}, errs[field]...)
		}
	}
	if len(errs) > 0 {
		panic(app.InvalidAll(errs))
	}
	if !can(c.Actor.Token, "root") && !can(c.Actor.Token, "deploy") {
		c.Fail(403, "Missing required permissions: deploy. An import runs the dump in the database container, so it needs a token with the deploy permission.")
	}
	kind, container := database.Target(c.DB, r)
	if !slices.Contains([]string{"postgresql", "mysql", "mariadb", "mongodb", "sqlite"}, kind) {
		c.Fail(422, "Database imports are not supported for this database type.")
	}
	if !strings.HasPrefix(r.Str("status"), "running") {
		c.Fail(422, "The database must be running before an import can start.")
	}
	server := app.ServerOf(c.DB, r)
	if server == nil || server.Int("team_id") != c.Team || !valid.ContainerPattern.MatchString(container) {
		c.Fail(400, "The database server or container is invalid.")
	}
	settings := app.SettingsOf(c.DB, server)
	if settings.Bool("is_swarm_manager") || settings.Bool("is_swarm_worker") {
		c.Fail(501, "Database imports are not supported for Swarm servers yet.")
	}
	if kind == "sqlite" && c.Filled("sqlite_database") && !slices.Contains(strings.Split(r.Str("sqlite_databases"), ","), c.Str("sqlite_database")) {
		c.Fail(422, "The SQLite database file is not one of the files of this database.")
	}
	stagedKey := "import:" + r.UUID()
	var staged string
	if c.Session != nil {
		staged = c.Session.Data[stagedKey]
	}
	if source == "upload" || staged != "" {
		unlock := lockStaging(r)
		defer unlock()
	}
	checkImportSource(c, r, server, container)
	args := c.Only(fields...)
	args["team"], args["table"], args["id"] = c.Team, r.T.Name, r.ID()
	var x *store.Row
	err := c.DB.Tx(func(d *store.DB) error {
		key := "database-operation:" + r.UUID()
		if database.OperationBusy(d, key) {
			return app.Fail(409, "Another start, restart or import of this database is already in progress.")
		}
		x = d.Create("activity_log", map[string]any{"description": "Database import", "subject_type": app.Class(r.T.Name), "subject_id": r.ID(), "properties": map[string]any{"team_id": c.Team, "type_uuid": r.UUID(), "operation": "database_import", "status": "queued"}})
		args["activity_id"] = x.ID()
		c.Jobs.Enqueue(d, store.Now(), key, "database_import", args)
		return nil
	})
	if err != nil {
		panic(err)
	}
	if staged != "" {
		if source != "upload" {
			if file := database.UploadPath(c.App, c.Team, r, staged); file != "" {
				os.Remove(file)
			}
		}
		delete(c.Session.Data, stagedKey)
		c.API.Sessions.Save(c.Session)
	}
	c.Audit("api.database.import_started", map[string]any{"team_id": c.Team, "database_uuid": r.UUID(), "database_name": r.Str("name"), "source": source, "activity_id": x.ID()})
	url := fmt.Sprintf("%s/%d", strings.TrimSuffix(c.R.URL.Path, "/"), x.ID())
	c.W.Header().Set("Location", url)
	return 202, map[string]any{"id": x.ID(), "status": "queued", "message": "Database import queued.", "status_url": url}
}

func checkImportSource(c *Ctx, r, server *store.Row, container string) {
	source, path := c.Str("source"), c.Str("path")
	if source == "upload" {
		file := database.UploadPath(c.App, c.Team, r, c.Str("upload_id"))
		info, err := os.Stat(file)
		if err != nil {
			c.Fail(422, "The completed upload was not found.")
		}
		if kind, _ := database.Target(c.DB, r); kind == "postgresql" && database.BlockedUpload(file) {
			os.RemoveAll(filepath.Dir(file))
			c.Fail(422, "The uploaded backup contains disallowed PostgreSQL restore directives.")
		}
		importSpace(c, server, info.Size())
		return
	}
	bad := !utf8.ValidString(path) || strings.Contains(path, "..") || strings.ContainsAny(path, "$()\x60|;&><\r\n\x00'\"\\")
	if source == "server" && (bad || !strings.HasPrefix(path, "/")) {
		c.Fail(422, "The server path is invalid.")
	}
	var storage *store.Row
	if source == "s3" {
		storage = c.DB.One("s3_storages", "team_id=? AND (uuid=? OR CAST(id AS TEXT)=?) AND is_usable=1", c.Team, c.Str("s3_storage_uuid"), c.Str("s3_storage_uuid"))
		if storage == nil || storage.Str("type") == "s3" && !valid.Bucket(storage.Str("bucket")) {
			c.Fail(422, "S3 storage was not found or has an invalid bucket.")
		}
		if storage.Str("type") == "sftp" && storage.Blank("sftp_host_key") {
			c.Fail(422, "Validate the SFTP host key before checking a file.")
		}
		c.In["s3_storage_uuid"] = storage.UUID()
	}
	if source == "s3" && (bad || database.BackupExtension(path) == "") {
		c.Fail(422, "The S3 path is invalid.")
	}
	if !c.Actor.CanTeam(access.Write, c.Team) {
		pattern := fmt.Sprintf("^%s/backups/databases/[^/]*-%d/[^/]*-%s/[^/]+$", regexp.QuoteMeta(c.BasePath), c.Team, regexp.QuoteMeta(container))
		if !regexp.MustCompile(pattern).MatchString("/" + strings.TrimLeft(path, "/")) {
			c.Fail(403, "You can import only backups of this database. Importing other files needs write access on the whole team.")
		}
	}
	if source == "server" {
		size := store.ToInt(remote.Try(c.R.Context(), c.Remote, server, "stat -c %s -- "+remote.Quote(path)))
		if size <= 0 || size > database.MaxImportBytes {
			c.Fail(422, "The backup file is empty or exceeds the 10 GiB limit.")
		}
		importSpace(c, server, size)
	} else {
		size := database.ObjectSize(c.R.Context(), c.App, server, storage, path)
		if size < 1 || size > database.MaxImportBytes {
			c.Fail(422, "The S3 backup was not found or exceeds the 10 GiB limit.")
		}
		importSpace(c, server, size)
	}
}

func importSpace(c *Ctx, server *store.Row, size int64) {
	root := remote.Try(c.R.Context(), c.Remote, server, "docker info --format '{{.DockerRootDir}}'")
	cmd := "df -Pk -- /tmp"
	if strings.HasPrefix(root, "/") && !strings.ContainsAny(root, " \t\n\r") {
		cmd += " " + remote.Quote(root)
	}
	var free int64 = -1
	for _, line := range strings.Split(remote.Try(c.R.Context(), c.Remote, server, cmd), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		kb, err := strconv.ParseInt(fields[3], 10, 64)
		if err == nil && (free < 0 || kb*1024 < free) {
			free = kb * 1024
		}
	}
	const gib = 1 << 30
	if needed := size*2 + gib; free >= 0 && free < needed {
		c.Fail(507, fmt.Sprintf("The database server has %.1f GiB free disk space, but the import needs about %.1f GiB: two copies of the backup and 1 GiB that stays free.", float64(free)/gib, float64(needed)/gib))
	}
}

func uploadImport(c *Ctx, r *store.Row) (int, any) {
	c.Authorize("uploadBackup", r)
	delete(c.In, "file")
	if strings.HasPrefix(c.R.Header.Get("Content-Type"), "multipart/") {
		c.R.Body = http.MaxBytesReader(c.W, c.R.Body, database.MaxImportBytes+(1<<20))
		if err := c.R.ParseMultipartForm(4 << 20); err != nil {
			c.Fail(413, "Payload too large.")
		}
		defer c.R.MultipartForm.RemoveAll()
		for k, v := range c.R.MultipartForm.Value {
			c.In[k] = v[0]
		}
		delete(c.In, "file")
		if len(c.R.MultipartForm.File["file"]) > 0 {
			c.In["file"] = true
		}
	}
	c.Check(nil, valid.Rules{"upload_id": {"required", "uuid"}, "file": {"required"}, "dzchunkindex": {"integer", "min:0"}, "dztotalchunkcount": {"integer", "min:1", "max:10000"}, "dztotalfilesize": {"integer", "min:0"}})
	h := c.R.MultipartForm.File["file"][0]
	ext := database.BackupExtension(h.Filename)
	if ext == "" {
		panic(app.Invalid("file", "Unsupported backup file extension."))
	}
	total, n, i := store.ToInt(c.In["dztotalfilesize"]), max(1, store.ToInt(c.In["dztotalchunkcount"])), store.ToInt(c.In["dzchunkindex"])
	if total > database.MaxImportBytes || h.Size > database.MaxImportBytes {
		panic(app.Invalid("file", "The backup exceeds the 10 GiB limit."))
	}
	if n > 1 && total == 0 {
		panic(app.Invalid("dztotalfilesize", "The total file size is required for an upload in more than one chunk."))
	}
	if h.Size > total && total > 0 {
		c.Fail(422, "The upload is larger than its declared size.")
	}
	id := c.Str("upload_id")
	file := database.UploadPath(c.App, c.Team, r, id)
	if file == "" || i >= n {
		c.Fail(422, "Invalid upload.")
	}
	dir := filepath.Dir(file) + ".chunks"
	if err := os.MkdirAll(dir, 0700); err != nil {
		panic(err)
	}
	in, err := h.Open()
	if err != nil {
		panic(err)
	}
	defer in.Close()
	if total == 0 {
		total = h.Size
	}
	lock := filepath.Join(dir, ".busy")
	if err := os.Mkdir(lock, 0700); err != nil {
		c.Fail(429, "Too many uploads at the same time. Try again later.")
	}
	defer os.Remove(lock)
	if h.Size == 0 {
		c.Fail(422, "The upload is larger than its declared size.")
	}
	reserveUpload(c, dir, total)
	part := func(index int64) string { return filepath.Join(dir, fmt.Sprint(index)+".part") }
	entries, err := filepath.Glob(filepath.Join(dir, "*.part"))
	if err != nil {
		panic(err)
	}
	size, count := h.Size, int64(1)
	for _, path := range entries {
		if path == part(i) {
			continue
		}
		idx, err := strconv.ParseInt(strings.TrimSuffix(filepath.Base(path), ".part"), 10, 64)
		if err != nil || idx >= n {
			c.Fail(422, "Invalid upload chunk count.")
		}
		info, err := os.Stat(path)
		if err != nil {
			panic(err)
		}
		size += info.Size()
		count++
	}
	if size > total {
		c.Fail(422, "The upload is larger than its declared size.")
	}
	if err := writePart(part(i), in); err != nil {
		c.Fail(500, "Could not store the uploaded backup.")
	}
	if count < n {
		return 200, map[string]any{"upload_id": id, "status": true, "done": count * 100 / n}
	}
	defer os.RemoveAll(dir)
	pending := part(0)
	for k := int64(1); k < n; k++ {
		if err := appendPart(pending, part(k)); err != nil {
			panic(err)
		}
	}
	mime, ok := database.InspectUpload(pending, ext, size)
	if !ok {
		panic(app.Invalid("file", "Uploaded file failed validation."))
	}
	unlock := lockStaging(r)
	defer unlock()
	busy := c.DB.Value("SELECT 1 FROM jobs WHERE key=?", "database-operation:"+r.UUID()) != nil
	if busy {
		if _, err := os.Stat(file); err == nil {
			c.Fail(409, "Upload already in use.")
		}
	}
	if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		panic(err)
	}
	// Account for the reservation or the staged file on every quota check.
	uploadMu.Lock()
	defer uploadMu.Unlock()
	if err := os.Rename(pending, file); err != nil {
		panic(err)
	}
	os.Remove(filepath.Join(dir, ".size"))
	if !busy {
		pruneUploads(filepath.Dir(file))
	}
	if c.Session != nil {
		if c.Session.Data == nil {
			c.Session.Data = map[string]string{}
		}
		c.Session.Data["import:"+r.UUID()] = id
		c.API.Sessions.Save(c.Session)
	}
	return 201, map[string]any{"upload_id": id, "filename": h.Filename, "mime_type": mime, "size": size}
}

// A queued import owns its staged file until the worker removes it.
var staging sync.Map

func lockStaging(r *store.Row) func() {
	key := r.UUID()
	if _, loaded := staging.LoadOrStore(key, true); loaded {
		panic(app.Fail(429, "Too many uploads at the same time. Try again later."))
	}
	return func() { staging.Delete(key) }
}

func writePart(path string, in io.Reader) error {
	out, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

func appendPart(dst, src string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if closeErr := out.Close(); err != nil {
		return err
	} else if closeErr != nil {
		return closeErr
	}
	return os.Remove(src)
}

func pruneUploads(current string) {
	paths, _ := filepath.Glob(filepath.Join(filepath.Dir(current), "*", "restore"))
	var old []os.FileInfo
	for _, path := range paths {
		dir := filepath.Dir(path)
		if info, err := os.Stat(dir); err == nil && dir != current {
			old = append(old, info)
		}
	}
	slices.SortFunc(old, func(a, b os.FileInfo) int { return b.ModTime().Compare(a.ModTime()) })
	for _, info := range old[min(2, len(old)):] {
		os.RemoveAll(filepath.Join(filepath.Dir(current), info.Name()))
	}
}

// Reservations include the bytes that have not arrived yet. They expire with the staged files.
var uploadMu sync.Mutex

func reserveUpload(c *Ctx, dir string, total int64) {
	uploadMu.Lock()
	defer uploadMu.Unlock()
	reservation := filepath.Join(dir, ".size")
	if raw, err := os.ReadFile(reservation); err == nil {
		if store.ToInt(string(raw)) != total {
			c.Fail(422, "The upload is larger than its declared size.")
		}
		return
	}
	var own, all, outstanding int64
	root := filepath.Join(c.DataDir, "upload", "imports")
	staged, _ := filepath.Glob(filepath.Join(root, "*", "*", "*", "restore"))
	teamRoot := filepath.Join(root, fmt.Sprint(c.Team)) + "/"
	for _, file := range staged {
		if info, err := os.Stat(file); err == nil {
			all += info.Size()
			if strings.HasPrefix(file, teamRoot) {
				own += info.Size()
			}
		}
	}
	files, err := filepath.Glob(filepath.Join(root, "*", "*", "*.chunks", ".size"))
	if err != nil {
		panic(err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		size := store.ToInt(string(raw))
		all += size
		var stored int64
		entries, err := os.ReadDir(filepath.Dir(f))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			panic(err)
		}
		for _, entry := range entries {
			if entry.Name() != ".size" && entry.Type().IsRegular() {
				if info, err := entry.Info(); err == nil {
					stored += info.Size()
				}
			}
		}
		outstanding += max(0, size-stored)
		if strings.HasPrefix(f, teamRoot) {
			own += size
		}
	}
	if own+total > 2*database.MaxImportBytes {
		c.Fail(507, "The backup uploads of this team use their storage limit of 20 GiB. Import the uploaded backups, or wait until unfinished uploads expire, then try again.")
	}
	if all+total > 10*database.MaxImportBytes {
		c.Fail(507, "The backup uploads of all teams use their storage limit. Try again later.")
	}
	var fs syscall.Statfs_t
	if syscall.Statfs(dir, &fs) != nil || !uploadFits(int64(fs.Bavail)*int64(fs.Bsize), int64(fs.Blocks)*int64(fs.Bsize), total+outstanding) {
		c.Fail(507, "Not enough free disk space for this upload.")
	}
	if err := os.WriteFile(reservation, []byte(fmt.Sprint(total)), 0600); err != nil {
		panic(err)
	}
}

func CheckImportFile(c *Ctx) (int, any) {
	r := c.Database(c.Param("uuid"))
	c.Authorize("update", r)
	c.Authorize("deploy", r)
	if c.Str("source") == "s3" && c.Str("s3_storage_uuid") == "" {
		c.Fail(422, "Please select a storage.")
	}
	if c.Str("source") != "s3" && c.Str("path") == "" {
		return 200, card{}
	}
	c.Check([]string{"path", "source", "s3_storage_uuid"}, valid.Rules{"path": {"required", "string", "max:4096"}, "source": {"in:s3,server"}, "s3_storage_uuid": {"string"}})
	_, container := database.Target(c.DB, r)
	server := app.ServerOf(c.DB, r)
	if server == nil || server.Int("team_id") != c.Team || !valid.ContainerPattern.MatchString(container) {
		c.Fail(400, "The database server or container is invalid.")
	}
	if !c.Has("source") {
		c.In["source"] = "server"
	}
	checkImportSource(c, r, server, container)
	return 200, map[string]any{"toast": "Backup file found."}
}

func uploadFits(free, disk, incoming int64) bool {
	return free-incoming >= max(2<<30, disk/10)
}
