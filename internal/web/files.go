package web

import (
	"cmp"
	"context"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"jangada/internal/api"
	"jangada/internal/app"
	"jangada/internal/database"
	"jangada/internal/remote"
	"jangada/internal/store"
)

func fileAllowed(x *place) bool {
	return x.Actor.Admin(x.Team) && x.Actor.WholeTeam(x.Team) && x.P.Int("team_id") == x.Team
}

func (s *Server) filePages() {
	const kinds = "database application service"
	s.tab(kinds, "", "Files", "files", fileAllowed, s.filesTab)
	for _, kind := range strings.Fields(kinds) {
		s.api.UI("POST /files/"+kind+"/{uuid}/{op}", api.Ready, func(c *api.Ctx) (int, any) { return s.fileChange(s.placeOf(c, kind)) })
		s.page("/files/"+kind+"/{uuid}/download", func(c *api.Ctx) *Page {
			x := s.placeOf(c, kind)
			q := c.R.URL.Query()
			target := s.fileTarget(x, q.Get("server"), q.Get("container"))
			name := cleanFile(c, q.Get("path"))
			return sendArchive(c, target.Server, target.Name, name, q.Get("dir") == "1")
		})
	}
}
func cleanFile(c *api.Ctx, name string) string {
	if name == "/" || !strings.HasPrefix(name, "/") || path.Clean(name) != name || strings.ContainsAny(name, "\r\n\x00") {
		c.Fail(422, "Invalid path.")
	}
	return name
}
func (s *Server) fileTarget(x *place, server, name string) container {
	if !fileAllowed(x) {
		x.Fail(403, "Terminal access required.")
	}
	list, _ := s.containers(x)
	for _, v := range list {
		if v.Name == name && v.Server.UUID() == server {
			return v
		}
	}
	x.Fail(404, "Container is not running.")
	return container{}
}
func fileExec(target container) string {
	p := "docker exec -i " + remote.Quote(target.Name) + " "
	if target.Server.Str("user") != "" && target.Server.Str("user") != "root" {
		p = "sudo " + p
	}
	return p
}

type fileEntry struct {
	name, mode, size, owner, group string
	directory                      bool
}

func fileEntries(raw string) []fileEntry {
	var files []fileEntry
	for entry := range strings.SplitSeq(raw, "\x00") {
		meta, name, ok := strings.Cut(entry, "\n")
		name = strings.TrimPrefix(name, "./")
		if !ok || name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\r\n") {
			continue
		}
		fields := strings.SplitN(meta, " ", 5)
		if len(fields) != 5 || !fileMode.MatchString(fields[0]) {
			continue
		}
		files = append(files, fileEntry{name, fields[0], fields[1], fields[2], fields[3], fields[4] == "directory"})
	}
	slices.SortStableFunc(files, func(a, b fileEntry) int {
		if a.directory != b.directory {
			if a.directory {
				return -1
			}
			return 1
		}
		return cmp.Compare(strings.ToLower(a.name), strings.ToLower(b.name))
	})
	return files
}

func (s *Server) filesTab(x *place) []any {
	list, parts := s.containers(x)
	if len(list) == 0 {
		return append(parts, Text("No container is running."))
	}
	q := x.R.URL.Query()
	target := list[0]
	var opts []Option
	for _, t := range list {
		key := t.Server.UUID() + ":" + t.Name
		opts = append(opts, Option{Value: key, Label: t.Name})
		if key == q.Get("target") {
			target = t
		}
	}
	key := target.Server.UUID() + ":" + target.Name
	dir := q.Get("path")
	if dir == "" {
		dir = "/"
	}
	if dir != "/" {
		cleanFile(x.Ctx, dir)
	}
	base := x.URL + "/files?target=" + url.QueryEscape(key) + "&path="
	link := base + url.QueryEscape(dir)
	parts = append(parts, Query{Fields: []any{Field{Name: "target", Label: "Container", Type: "select", Value: key, Options: opts}, Field{Name: "path", Label: "Path", Value: dir}}})
	if dir != "/" {
		parts = append(parts, Button{Label: "Parent directory", URL: base + url.QueryEscape(path.Dir(dir))})
	}
	prefix := "/files/" + x.Kind + "/" + x.Row.UUID() + "/"
	form := func(op, label, name string, fields ...any) Form {
		return Form{Action: "POST /ui" + prefix + op, Title: label, Submit: label, All: true, Then: link, Fields: append([]any{Field{Name: "server", Type: "hidden", Value: target.Server.UUID()}, Field{Name: "container", Type: "hidden", Value: target.Name}, Field{Name: "path", Type: "hidden", Value: name}}, fields...)}
	}
	run := func(cmd string) (string, error) {
		ctx, cancel := context.WithTimeout(x.R.Context(), 30*time.Second)
		defer cancel()
		res, err := s.Remote.Do(ctx, remote.Call{Server: target.Server, Command: fileExec(target) + "sh -c " + remote.Quote(cmd)})
		if err == nil && res.Code != 0 {
			err = remote.Failure(res)
		}
		return res.Stdout, err
	}
	if id := q.Get("download"); id != "" {
		d := database.FileDownload(s.App, x.Actor.User.ID(), id)
		if d == nil {
			parts = append(parts, Button{Label: "Check download", URL: x.R.URL.RequestURI()})
		} else if d.URL != "" {
			parts = append(parts, Button{Label: "Download", URL: d.URL})
		} else {
			parts = append(parts, Alert{"bad", d.Message})
		}
	}
	if name := q.Get("edit"); name != "" {
		cleanFile(x.Ctx, name)
		data, err := run("head -c 5242881 -- " + remote.Quote(name))
		if err != nil || len(data) > 5<<20 || strings.IndexByte(data, 0) >= 0 || !utf8.ValidString(data) {
			return append(parts, Alert{"warn", "Choose a readable text file up to 5 MiB."})
		}
		return append(parts, Button{Label: "Close", URL: link}, form("save", "Save", name, Field{Name: "content", Type: "code", Label: name, Value: data}))
	}
	raw, err := run("cd " + remote.Quote(dir) + ` && for f in .[!.]* ..?* *; do [ -e "$f" ] || [ -L "$f" ] || continue; stat -c '%a %s %u %g %F' -- "$f" && printf '%s\0' "$f"; done`)
	if err != nil {
		if strings.Contains(err.Error(), "executable file not found") || strings.Contains(err.Error(), "sh: not found") {
			return append(parts, Alert{"bad", "The container has no shell. Jangada needs sh to browse files."})
		}
		return append(parts, Alert{"bad", "Cannot list the directory."})
	}
	rows := Table{Head: []string{"Name", "Permissions", "Owner", "Group", "Bytes", "Actions"}, Search: "Filter files", Empty: "Empty directory."}
	for i, entry := range fileEntries(raw) {
		n, mode, isdir := entry.name, entry.mode, entry.directory
		name := path.Join(dir, n)
		href := link + "&edit=" + url.QueryEscape(name)
		if isdir {
			href = base + url.QueryEscape(name)
		}
		id := "file-" + store.String(i)
		actions := []any{Button{Label: "Manage", Opens: id}}
		params := url.Values{"path": {name}, "server": {target.Server.UUID()}, "container": {target.Name}}
		if isdir {
			params.Set("dir", "1")
		}
		if x.Settings().Int("file_download_s3_storage_id") > 0 {
			actions = append(actions, Button{Label: "Download", Action: "POST /ui" + prefix + "prepare", Body: body{"server": target.Server.UUID(), "container": target.Name, "path": name, "dir": isdir}})
		} else {
			actions = append(actions, Button{Label: "Download", URL: prefix + "download?" + params.Encode()})
		}
		rows.Rows = append(rows.Rows, Row{Cells: []any{Button{Label: n, Kind: "link", URL: href}, mode, entry.owner, entry.group, entry.size, actions}})
		parts = append(parts, Dialog{ID: id, Title: n, Body: []any{form("rename", "Rename", name, Field{Name: "name", Label: "Name", Value: n, Required: true}), form("chmod", "Change permissions", name, Field{Name: "mode", Label: "Permissions", Value: mode}), Button{Label: "Delete", Kind: "danger", Action: "POST /ui" + prefix + "delete", Body: body{"path": name, "container": target.Name, "server": target.Server.UUID()}, Confirm: &Confirm{Title: "Delete " + n + "?", Password: true}}}})
	}
	parts = append(parts, rows)
	for _, op := range []string{"file", "directory", "upload"} {
		label := "New " + op
		field := Field{Name: "name", Label: "Name", Required: true}
		if op == "upload" {
			label = "Upload"
			field = Field{Name: "file", Type: "file", Label: "File", Required: true}
		}
		parts = append(parts, Button{Label: label, Opens: op}, Dialog{ID: op, Title: label, Body: []any{form(op, label, dir, field)}})
	}
	return parts
}

var fileMode = regexp.MustCompile("^[0-7]{3,4}$")

func (s *Server) fileChange(x *place) (int, any) {
	if !fileAllowed(x) {
		x.Fail(403, "Terminal access required.")
	}
	op := x.Param("op")
	var data, name string
	var input io.Reader
	if op == "upload" {
		x.R.Body = http.MaxBytesReader(x.W, x.R.Body, (250<<20)+65536)
		if err := x.R.ParseMultipartForm(2 << 20); err != nil {
			x.Fail(413, "Upload too large.")
		}
		defer x.R.MultipartForm.RemoveAll()
		for k, v := range x.R.MultipartForm.Value {
			x.In[k] = v[0]
		}
		f, h, err := x.R.FormFile("file")
		if err != nil {
			x.Fail(422, "Choose a file.")
		}
		defer f.Close()
		if h.Size > 250<<20 {
			x.Fail(413, "Upload too large.")
		}
		input, name = f, h.Filename
	} else {
		name = x.Str("name")
		data = x.Str("content")
	}
	t := s.fileTarget(x, x.Str("server"), x.Str("container"))
	p := x.Str("path")
	if op == "upload" || op == "directory" || op == "file" || op == "rename" {
		if name == "" || name == "." || name == ".." || path.Base(name) != name || strings.ContainsAny(name, "\x00\r\n") {
			x.Fail(422, "Invalid filename.")
		}
		if op != "rename" {
			if p != "/" {
				cleanFile(x.Ctx, p)
			}
			p = path.Join(p, name)
		}
	}
	cleanFile(x.Ctx, p)
	q := remote.Quote(p)
	var cmd string
	switch op {
	case "directory":
		cmd = "mkdir -- " + q
	case "file", "upload":
		cmd = "set -C; cat > " + q
	case "save":
		if len(data) > 5<<20 {
			x.Fail(413, "File too large.")
		}
		cmd = "test -f " + q + " && cat > " + q
	case "rename":
		cmd = "mv -n -- " + q + " " + remote.Quote(path.Join(path.Dir(p), name))
	case "chmod":
		if !fileMode.MatchString(x.Str("mode")) {
			x.Fail(422, "Invalid permissions.")
		}
		cmd = "chmod " + x.Str("mode") + " -- " + q
	case "delete":
		x.NeedPassword()
		cmd = "rm -rf -- " + q
	case "prepare":
		id := store.NewID()
		uid := x.Actor.User.ID()
		s.tooMany("s3-download:"+x.Actor.User.Str("id"), 10, time.Hour, "Too many download requests. Try again later.")
		storage := x.Settings().Int("file_download_s3_storage_id")
		if storage == 0 {
			x.Fail(422, "Download storage unavailable.")
		}
		err := x.DB.Tx(func(d *store.DB) error {
			if store.ToInt(d.Value("SELECT COUNT(*) FROM jobs WHERE kind='prepare_file_download' AND json_extract(args,'$.user_id')=?", uid)) >= 3 {
				return app.Fail(429, "Too many downloads in progress.")
			}
			x.Jobs.Enqueue(d, store.Now(), "", "prepare_file_download", body{"team": x.Team, "user_id": uid, "server_id": t.Server.ID(), "container": t.Name, "path": p, "download_name": path.Base(p), "is_dir": x.Bool("dir", false), "s3_storage_id": storage, "download_id": id})
			return nil
		})
		if err != nil {
			panic(err)
		}
		return 200, body{"redirect": x.URL + "/files?download=" + id + "&target=" + url.QueryEscape(t.Server.UUID()+":"+t.Name) + "&path=" + url.QueryEscape(path.Dir(p))}
	default:
		x.Fail(404, "Unknown file operation.")
	}
	ctx, cancel := context.WithTimeout(x.R.Context(), 30*time.Second)
	defer cancel()
	result, err := s.Remote.Do(ctx, remote.Call{Server: t.Server, Command: fileExec(t) + "sh -c " + remote.Quote(cmd), Input: data, Reader: input})
	if err != nil || result.Code != 0 {
		x.Fail(422, "The container could not complete the file operation.")
	}
	x.Audit("ui.files."+op, body{"resource_uuid": x.Row.UUID(), "container": t.Name})
	return 200, body{}
}

func requireArchiveKey(c *api.Ctx, server *store.Row) {
	if server == nil || server.Int("team_id") != c.Team || !c.DB.Exists("private_keys", "id=? AND team_id=?", server.Get("private_key_id"), server.Int("team_id")) {
		c.Fail(403, "Private key not found for this server.")
	}
}

func sendArchive(c *api.Ctx, server *store.Row, id, p string, dir bool) *Page {
	key := "download:" + c.Actor.User.Str("id")
	if n, _ := c.Limits.Hit(key, time.Minute); n > 30 {
		c.Fail(429, "Too many downloads.")
	}
	ctx, cancel := context.WithTimeout(c.R.Context(), time.Hour)
	defer cancel()
	requireArchiveKey(c, server)
	limit := int64(1 << 30)
	expected := int64(-1)
	contentType := "application/octet-stream"
	if id != "" {
		meta, err := remote.RunRaw(ctx, c.Remote, server, fileExec(container{Name: id, Server: server})+"stat -L -c '%s %F' -- "+remote.Quote(p))
		size, kind, _ := strings.Cut(meta, " ")
		n, parseErr := strconv.ParseInt(size, 10, 64)
		if err != nil || parseErr != nil || n < 0 || dir && kind != "directory" || !dir && kind != "regular file" && kind != "regular empty file" {
			c.Fail(404, "Cannot download file.")
		}
		if !dir {
			if n > limit {
				c.Fail(413, "File too large.")
			}
			expected, limit = n, n
		}
	} else {
		prefix := ""
		if server.Str("user") != "" && server.Str("user") != "root" {
			prefix = "sudo "
		}
		size, err := remote.RunRaw(ctx, c.Remote, server, prefix+"stat -c %s -- "+remote.Quote(p))
		n, parseErr := strconv.ParseInt(strings.TrimSpace(size), 10, 64)
		if err != nil || parseErr != nil || n < 0 {
			c.Fail(404, "Cannot download file.")
		}
		expected, limit = n, n
		if strings.HasSuffix(p, ".gz") {
			contentType = "application/gzip"
		}
	}
	name := path.Base(p)
	cmd := "cat -- " + remote.Quote(p)
	if dir {
		cmd = "tar -czf - -C " + remote.Quote(p) + " ."
		name += ".tar.gz"
	}
	if id != "" {
		cmd = "docker exec " + remote.Quote(id) + " " + cmd
	}
	if server.Str("user") != "" && server.Str("user") != "root" {
		cmd = "sudo " + cmd
	}
	h := c.W.Header()
	h.Set("Content-Type", contentType)
	if expected >= 0 {
		h.Set("Content-Length", strconv.FormatInt(expected, 10))
	}
	h.Set("Cache-Control", "private, no-store")
	h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	sent := int64(0)
	idle := time.AfterFunc(time.Minute, cancel)
	defer idle.Stop()
	res, err := c.Remote.Do(ctx, remote.Call{Server: server, Command: cmd, Stream: true, Output: func(stderr bool, b string) {
		if stderr || ctx.Err() != nil {
			return
		}
		if int64(len(b)) > limit-sent {
			cancel()
			return
		}
		idle.Reset(time.Minute)
		n, e := io.WriteString(c.W, b)
		sent += int64(n)
		if e != nil {
			cancel()
		}
	}})
	if err != nil || res.Code != 0 || ctx.Err() != nil || expected >= 0 && sent != expected {
		if sent == 0 {
			h.Del("Content-Disposition")
			h.Del("Content-Length")
			h.Del("Content-Type")
			c.Fail(404, "Cannot download file.")
		}
		slog.Error("download interrupted", "server", server.ID(), "sent", sent, "expected", expected, "exit", res.Code)
		panic(http.ErrAbortHandler)
	}
	return nil
}
