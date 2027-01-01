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

	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/database"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

// A ticket binds one transfer or edit to the container the user selected.
// The route rechecks team membership and the running container on every use.
type fileTicket struct {
	user, team                                int64
	resource, server, container, id, path, op string
	dir                                       bool
}

func (s *Server) fileTicket(x *place, t container, path, op string, dir bool) string {
	token := app.Secret(48)
	s.fileTickets.Store(token, fileTicket{x.Actor.User.ID(), x.Team, x.Row.UUID(), t.Server.UUID(), t.Name, t.ID, path, op, dir})
	time.AfterFunc(15*time.Minute, func() { s.fileTickets.Delete(token) })
	return token
}

func (s *Server) takeFileTicket(x *place, token, op string) (fileTicket, container) {
	value, _ := s.fileTickets.Load(token)
	ticket, ok := value.(fileTicket)
	if !ok || ticket.user != x.Actor.User.ID() || ticket.team != x.Team || ticket.resource != x.Row.UUID() || ticket.op != op || !s.fileTickets.CompareAndDelete(token, ticket) {
		x.Fail(404, "File action expired. Open the file again.")
	}
	target := s.fileTarget(x, ticket.server, ticket.container)
	if target.ID != ticket.id {
		x.Fail(409, "The container changed. Open the file again.")
	}
	return ticket, target
}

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
			ticket, target := s.takeFileTicket(x, c.R.URL.Query().Get("ticket"), "download")
			return sendArchive(c, target.Server, cmp.Or(target.ID, target.Name), ticket.path, ticket.dir)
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
func fileAccess(c *api.Ctx, t container) (string, string) {
	ctx, cancel := context.WithTimeout(c.R.Context(), 30*time.Second)
	defer cancel()
	prefix, root, err := database.ContainerFiles(ctx, c.App, t.Server, cmp.Or(t.ID, t.Name))
	if err != nil {
		c.Fail(422, "Cannot open the container filesystem. Check its status and helper permissions.")
	}
	return prefix, root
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
		if !ok || strings.Trim(name, ". ") == "" || strings.ContainsAny(name, "/\r\n") {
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
	if x.Kind != "service" && !strings.HasPrefix(x.Row.Str("status"), "running") {
		return []any{Text("No container is running.")}
	}
	if len(x.R.URL.Query()) == 0 {
		return []any{HTML(`<p data-load-files>Loading containers… <a href="?load=1">Retry</a></p>`)}
	}
	list, parts := s.containers(x)
	if len(list) == 0 {
		return append(parts, Text("No container is running."), Link{Label: "Retry", URL: x.URL + "/files?load=1"})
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
	if selected := q.Get("target"); selected != "" && selected != key {
		return append(parts, Alert{Kind: "warn", Text: "Container is not running."}, Link{Label: "Retry", URL: x.URL + "/files"})
	}
	dir := q.Get("path")
	if dir == "" {
		dir = remote.Try(x.R.Context(), s.Remote, target.Server, "docker inspect --format '{{.Config.WorkingDir}}' "+remote.Quote(cmp.Or(target.ID, target.Name)))
		if !strings.HasPrefix(dir, "/") || strings.ContainsAny(dir, "\r\n\x00") {
			dir = "/"
		}
		dir = path.Clean(dir)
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
		if op == "save" || op == "upload" {
			fields = append(fields, Field{Name: "ticket", Type: "hidden", Value: s.fileTicket(x, target, name, op, false)})
		}
		return Form{Action: "POST /ui" + prefix + op, Title: label, Submit: label, All: true, Then: link, Fields: append([]any{Field{Name: "server", Type: "hidden", Value: target.Server.UUID()}, Field{Name: "container", Type: "hidden", Value: target.Name}, Field{Name: "path", Type: "hidden", Value: name}}, fields...)}
	}
	exec, root := fileAccess(x.Ctx, target)
	run := func(cmd string) (string, error) {
		ctx, cancel := context.WithTimeout(x.R.Context(), 30*time.Second)
		defer cancel()
		res, err := s.Remote.Do(ctx, remote.Call{Server: target.Server, Command: exec + "sh -c " + remote.Quote(cmd)})
		if err == nil && res.Code != 0 {
			err = remote.Failure(res)
		}
		return res.Stdout, err
	}
	if id := q.Get("download"); id != "" {
		d := database.TakeFileDownload(s.App, x.Actor.User.ID(), id, x.Row.UUID(), cmp.Or(target.ID, target.Name))
		if d == nil || d.Archive != "" {
			parts = append(parts, Button{Label: "Check download", URL: x.R.URL.RequestURI()})
		} else if d.URL != "" {
			parts = append(parts, Button{Label: "Download", URL: d.URL})
		} else {
			parts = append(parts, Alert{Kind: "bad", Text: d.Message})
		}
	}
	if name := q.Get("edit"); name != "" {
		cleanFile(x.Ctx, name)
		data, err := run("test ! -L " + remote.Quote(root+name) + " && test -f " + remote.Quote(root+name) + " && head -c 5242881 -- " + remote.Quote(root+name))
		if err != nil || len(data) > 5<<20 || strings.IndexByte(data, 0) >= 0 || !utf8.ValidString(data) {
			return append(parts, Alert{Kind: "warn", Text: "Choose a readable text file up to 5 MiB."})
		}
		return append(parts, Button{Label: "Close", URL: link}, form("save", "Save", name, Field{Name: "value", Type: "code", Label: name, Value: data, Help: "Language: " + fileLanguage(name)}))
	}
	raw, err := run("cd " + remote.Quote(root+dir) + ` && for f in .[!.]* ..?* *; do [ -e "$f" ] || [ -L "$f" ] || continue; stat -c '%a %s %u %g %F' -- "$f" && printf '%s\0' "$f"; done`)
	if err != nil {
		if root != "" {
			return append(parts, Alert{Kind: "bad", Text: "The container has no shell and the file helper could not open this directory. Check that the server can pull the helper image."})
		}
		return append(parts, Alert{Kind: "bad", Text: "Cannot list the directory."})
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
		actions = append(actions, Button{Label: "Download", Action: "POST /ui" + prefix + "prepare", Body: body{"server": target.Server.UUID(), "container": target.Name, "path": name, "dir": isdir}})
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

func fileLanguage(name string) string {
	key := strings.ToLower(path.Base(name))
	if ext := path.Ext(key); ext != "" {
		key = ext[1:]
	}
	switch key {
	case "dockerfile", "containerfile":
		return "dockerfile"
	case "sh", "bash", "zsh", "bashrc", "bash_profile", "bash_aliases", "profile", "zshrc", "zprofile":
		return "shell"
	case "ini", "toml", "cnf", "conf", "env", "gitignore", "dockerignore", "editorconfig", "npmrc", "gitconfig":
		return "ini"
	case "js", "mjs", "cjs":
		return "javascript"
	case "ts":
		return "typescript"
	case "py":
		return "python"
	case "rb":
		return "ruby"
	case "rs":
		return "rust"
	case "yml", "yaml":
		return "yaml"
	case "md", "markdown":
		return "markdown"
	case "html", "htm":
		return "html"
	case "xml", "svg":
		return "xml"
	case "go", "php", "json", "java", "css", "scss", "sql":
		return key
	}
	return "plaintext"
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
		input, name = f, path.Base(strings.ReplaceAll(h.Filename, `\`, "/"))
	} else {
		name = x.Str("name")
		data = x.Str("value")
	}
	p := x.Str("path")
	var t container
	if op == "save" || op == "upload" {
		ticket, selected := s.takeFileTicket(x, x.Str("ticket"), op)
		if ticket.path != p || ticket.container != x.Str("container") || ticket.server != x.Str("server") {
			x.Fail(422, "File selection changed.")
		}
		t = selected
	} else {
		t = s.fileTarget(x, x.Str("server"), x.Str("container"))
	}
	if op == "upload" || op == "directory" || op == "file" || op == "rename" {
		if strings.Trim(name, ". ") == "" || path.Base(name) != name || strings.ContainsAny(name, "\x00\r\n") {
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
	exec, root := fileAccess(x.Ctx, t)
	q := remote.Quote(root + p)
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
		cmd = "test ! -L " + q + " && test -f " + q + " && cat > " + q
	case "rename":
		cmd = "mv -n -- " + q + " " + remote.Quote(root+path.Join(path.Dir(p), name))
	case "chmod":
		if !fileMode.MatchString(x.Str("mode")) {
			x.Fail(422, "Invalid permissions.")
		}
		cmd = "chmod " + x.Str("mode") + " -- " + q
	case "delete":
		x.NeedPassword()
		cmd = "rm -rf -- " + q
	case "prepare":
		if x.Settings().Int("file_download_s3_storage_id") == 0 {
			ticket := s.fileTicket(x, t, p, "download", x.Bool("dir", false))
			return 200, body{"redirect": "/files/" + x.Kind + "/" + x.Row.UUID() + "/download?ticket=" + ticket}
		}
		sizeCmd := "stat -L -c '%s %F' -- " + q
		if x.Bool("dir", false) {
			sizeCmd = "du -sk -- " + q
		}
		measured, e := remote.RunRaw(x.R.Context(), x.Remote, t.Server, exec+sizeCmd)
		fields := strings.Fields(measured)
		if e != nil || len(fields) == 0 {
			x.Fail(422, "Cannot determine file size.")
		}
		bytes, e := strconv.ParseInt(fields[0], 10, 64)
		if e != nil || bytes < 0 {
			x.Fail(422, "Cannot determine file size.")
		}
		if bytes > 5<<30 || x.Bool("dir", false) && bytes > 5<<20 {
			x.Fail(413, "File too large.")
		}
		id := s.queueDownload(x.Ctx, body{"use_helper": root != "", "resource": x.Row.UUID(), "server_id": t.Server.ID(), "container": cmp.Or(t.ID, t.Name), "path": p, "download_name": path.Base(p), "is_dir": x.Bool("dir", false)})
		return 200, body{"redirect": x.URL + "/files?download=" + id + "&target=" + url.QueryEscape(t.Server.UUID()+":"+t.Name) + "&path=" + url.QueryEscape(path.Dir(p))}
	default:
		x.Fail(404, "Unknown file operation.")
	}
	limit := 30 * time.Second
	if op == "upload" {
		limit = time.Hour // 250 MB take time on a slow line, and a part of a file blocks the next try
	}
	ctx, cancel := context.WithTimeout(x.R.Context(), limit)
	defer cancel()
	result, err := s.Remote.Do(ctx, remote.Call{Server: t.Server, Command: exec + "sh -c " + remote.Quote(cmd), Input: data, Reader: input})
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
	exec := ""
	if id != "" {
		var root string
		exec, root = fileAccess(c, container{Name: id, Server: server})
		p = root + p
		meta, err := remote.RunRaw(ctx, c.Remote, server, exec+"stat -L -c '%s %F' -- "+remote.Quote(p))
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
		n, ok := archiveSize(ctx, c, server, p)
		if !ok {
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
		cmd = exec + cmd
	} else if server.Str("user") != "" && server.Str("user") != "root" {
		cmd = "sudo " + cmd
	}
	h := c.W.Header()
	h.Set("Content-Type", contentType)
	if expected >= 0 {
		h.Set("Content-Length", strconv.FormatInt(expected, 10))
	}
	h.Set("Cache-Control", "private, no-store")
	disposition := mime.FormatMediaType("attachment", map[string]string{"filename": name})
	if id == "" && disposition == "attachment; filename="+name {
		disposition = "attachment; filename=" + strconv.Quote(name)
	}
	h.Set("Content-Disposition", disposition)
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
		reason := strings.TrimSpace(res.Stderr)
		if err != nil {
			reason = err.Error()
		}
		slog.Error("download interrupted", "server", server.ID(), "sent", sent, "expected", expected, "exit", res.Code, "reason", app.RedactText(reason, nil, nil))
		panic(http.ErrAbortHandler)
	}
	return nil
}

func (s *Server) queueDownload(c *api.Ctx, args body) string {
	id := store.NewID()
	uid := c.Actor.User.ID()
	s.tooMany("s3-download:"+c.Actor.User.Str("id"), 10, time.Hour, "Too many download requests. Try again later.")
	storage := c.Settings().Int("file_download_s3_storage_id")
	if storage == 0 {
		c.Fail(422, "Download storage unavailable.")
	}
	err := c.DB.Tx(func(d *store.DB) error {
		if store.ToInt(d.Value("SELECT COUNT(*) FROM jobs WHERE kind='prepare_file_download' AND json_extract(args,'$.user_id')=?", uid)) >= 3 {
			return app.Fail(429, "Too many downloads in progress.")
		}
		args["team"], args["user_id"], args["s3_storage_id"], args["download_id"] = c.Team, uid, storage, id
		c.Jobs.Enqueue(d, store.Now(), "", "prepare_file_download", args)
		return nil
	})
	if err != nil {
		panic(err)
	}
	return id
}

func archiveSize(ctx context.Context, c *api.Ctx, server *store.Row, p string) (int64, bool) {
	prefix := ""
	if server.Str("user") != "" && server.Str("user") != "root" {
		prefix = "sudo "
	}
	size, err := remote.RunRaw(ctx, c.Remote, server, prefix+"stat -c %s -- "+remote.Quote(p))
	n, parseErr := strconv.ParseInt(strings.TrimSpace(size), 10, 64)
	return n, err == nil && parseErr == nil && n >= 0
}
