// Package resource handles storage and lifecycle operations shared by applications, databases and services.
package resource

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"

	"jangada/internal/app"
	"jangada/internal/doc"
	"jangada/internal/remote"
	"jangada/internal/store"
)

const (
	Files   = "local_file_volumes"
	Volumes = "local_persistent_volumes"
	Binary  = "[binary file]"
	Large   = "[file too large to display]"
	limit   = 5242880
	Scope   = "resource_type = ? AND resource_id = ?"
)

func Directory(base string, d *store.DB, r *store.Row) string {
	if r.T.Name == "service_applications" || r.T.Name == "service_databases" {
		r = d.Find("services", r.Int("service_id"))
	}
	if r == nil || r.UUID() == "" || strings.ContainsAny(r.UUID(), "/.") {
		return ""
	}
	folder := r.T.Name
	if folder != "applications" && folder != "services" {
		folder = "databases"
	}
	return path.Join(base, folder, r.UUID())
}

func Inside(base, p string) bool { return base != "" && (p == base || strings.HasPrefix(p, base+"/")) }

func Resolve(base, p, label string) (string, error) {
	p = strings.TrimSpace(p)
	bad := func(reason string) (string, error) { return "", fmt.Errorf("Invalid %s: %s", label, reason) }
	if p == "" {
		return bad("the path is empty.")
	}
	if strings.HasPrefix(p, "~") {
		return bad("use an absolute path instead of ~.")
	}
	if err := safePath(p, label); err != nil {
		return "", err
	}
	if !path.IsAbs(p) {
		full := path.Join(base, p)
		if !Inside(base, full) {
			return bad("a relative path must stay inside the resource directory.")
		}
		return full, nil
	}
	full := path.Clean(p)
	if Inside(base, full) {
		return full, nil
	}
	if dots.MatchString(p) {
		return bad("'.' and '..' segments are not allowed.")
	}
	if full == "/" {
		return bad("the root directory cannot be mounted.")
	}
	return full, nil
}

var dots = regexp.MustCompile(`(^|/)\.{1,2}(/|$)`)

func safePath(p, label string) error {
	if strings.ContainsRune(p, 0) {
		return fmt.Errorf("Invalid %s: contains null byte.", label)
	}
	if strings.Contains(p, "\\") {
		return fmt.Errorf("Invalid %s: backslash directory separators are not allowed.", label)
	}
	for _, bad := range [][2]string{{"\x60", "backtick (command substitution)"}, {"$(", "command substitution"}, {"${", "variable substitution with potential command injection"}, {"|", "pipe operator"}, {"&", "background/AND operator"}, {";", "command separator"}, {"\n", "newline (command separator)"}, {"\r", "carriage return"}, {"\t", "tab (token separator)"}, {">", "output redirection"}, {"<", "input redirection"}} {
		if strings.Contains(p, bad[0]) {
			return fmt.Errorf("Invalid %s: contains forbidden character '%s' (%s). Shell metacharacters are not allowed for security reasons.", label, bad[0], bad[1])
		}
	}
	return nil
}

func Mount(p, label string, host bool) (string, error) {
	if err := safePath(p, label); err != nil {
		return "", err
	}
	if host {
		if !path.IsAbs(p) {
			return "", fmt.Errorf("Invalid %s: must be an absolute path.", label)
		}
		if strings.HasSuffix(p, "/") {
			return "", fmt.Errorf("Invalid %s: must point to a file, not a directory.", label)
		}
	}
	if dots.MatchString(p) {
		return "", fmt.Errorf("Invalid %s: relative path segments ('.' or '..') are not allowed.", label)
	}
	return path.Clean("/" + p), nil
}

func CheckPath(ctx context.Context, a *app.App, s *store.Row, base, p string, dir bool) error {
	if s == nil {
		return errors.New("Server not found.")
	}
	if Inside(base, p) {
		cmd := "sh -c " + remote.Quote(confine) + " sh " + remote.Quote(base) + " " + remote.Quote(p)
		if remote.Try(ctx, a.Remote, s, cmd) != "OK" {
			return errors.New("Invalid storage path: resolved path must stay inside the resource configuration directory.")
		}
	} else if !dir && remote.Try(ctx, a.Remote, s, "test -L "+remote.Quote(p)+" && echo LINK || echo OK") != "OK" {
		return fmt.Errorf("%s is a symbolic link on the server. Coolify does not write a file through a symbolic link. Remove the link or use another path.", p)
	}
	return nil
}

func CheckBackup(d *store.DB, v *store.Row) {
	if d.Exists("scheduled_volume_backups", "backupable_type = ? AND backupable_id = ?", app.Class(v.T.Name), v.ID()) {
		kind := "volume"
		if v.T.Name == Files {
			kind = "directory"
		}
		panic(app.Fail(422, "Delete this "+kind+" backup schedule and its archives before deleting the "+kind+"."))
	}
}

func Register(a *app.App) {
	registerTransfers(a)
	for _, table := range []string{Files, Volumes} {
		a.DB.On(table, func(d *store.DB, e store.Event, v *store.Row) {
			if e == store.Deleting {
				CheckBackup(d, v)
			}
			if table != Files {
				return
			}
			if e == store.Saving {
				v.Set("fs_path_hash", fmt.Sprintf("%x", sha256.Sum256([]byte(v.Str("fs_path")))))
			}
			if e != store.Created || v.Bool("is_host_file") {
				return
			}
			owner := app.Morph(d, v, "resource")
			if owner == nil {
				return
			}
			base := Directory(a.BasePath, d, owner)
			p, err := Resolve(base, v.Str("fs_path"), "storage path")
			if err == nil && Inside(base, p) {
				d.AfterCommit(func() { a.Jobs.Push("server_storage_save", map[string]any{"id": v.ID()}) })
			}
		})
	}
	a.Jobs.Register("server_storage_save", app.Kind{Run: func(j app.Job) error {
		if v := a.DB.Find(Files, j.Int("id")); v != nil {
			return FileOperation(j.Context, a, v, nil, "save")
		}
		return nil
	}})
	a.Jobs.Register("server_files_from_server", app.Kind{Run: func(j app.Job) error {
		for _, v := range a.DB.All(Files, Scope, app.Class(j.Str("table")), j.Int("id")) {
			if err := FileOperation(j.Context, a, v, nil, "load"); err != nil {
				return err
			}
		}
		return nil
	}})
}

func FileOperation(ctx context.Context, a *app.App, v, s *store.Row, operation string) error {
	if v.Bool("is_host_file") {
		return nil
	}
	owner := app.Morph(a.DB, v, "resource")
	if owner == nil {
		return nil
	}
	if s == nil {
		s = app.ServerOf(a.DB, owner)
		if operation != "load" && owner.T.Name == "applications" {
			for _, extra := range a.DB.All("servers", "id IN (SELECT server_id FROM additional_destinations WHERE application_id = ?)", owner.ID()) {
				if err := FileOperation(ctx, a, v, extra, operation); err != nil {
					return err
				}
			}
		}
	}
	base := Directory(a.BasePath, a.DB, owner)
	p, err := Resolve(base, v.Str("fs_path"), "storage path")
	if err != nil {
		return err
	}
	if base == "" || p == base {
		return errors.New("Invalid storage path.")
	}
	if operation == "delete" && !Inside(base, p) {
		return nil
	}
	if err = CheckPath(ctx, a, s, base, p, v.Bool("is_directory")); err != nil {
		return err
	}
	q := remote.Quote(p)
	if operation == "delete" {
		_, err = remote.Run(ctx, a.Remote, s, "rm -rf -- "+q)
		return err
	}
	state := remote.Try(ctx, a.Remote, s, "sh -c "+remote.Quote(fileStates)+" sh "+q)
	switch state {
	case "1:file":
		if operation == "ensure" {
			return nil
		}
		if operation == "load" || v.Bool("is_directory") {
			encoded, err := remote.Run(ctx, a.Remote, s, "head -c 5242881 "+q+" | base64")
			if err != nil {
				return err
			}
			raw, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil {
				return err
			}
			content := string(raw)
			if len(raw) > limit {
				content = Large
			} else if !utf8.Valid(raw) || strings.IndexFunc(content, func(c rune) bool { return c < 32 && c != 9 && c != 10 && c != 13 }) >= 0 {
				content = Binary
			}
			a.DB.Update(v, map[string]any{"content": content, "is_directory": false})
			if operation != "load" {
				return errors.New("The following file is a file on the server, but you are trying to mark it as a directory. Please delete the file on the server or mark it as directory.")
			}
			return nil
		}
	case "1:missing", "1:directory", "1:empty-directory":
		if operation == "load" {
			return nil
		}
		if v.Bool("is_directory") {
			_, err = remote.Run(ctx, a.Remote, s, "mkdir -p "+q)
			return err
		}
		if state == "1:directory" || state == "1:empty-directory" && !Inside(base, p) {
			return errors.New("Cannot replace a nonempty directory with a file.")
		}
		if state == "1:empty-directory" {
			if _, err = remote.Run(ctx, a.Remote, s, "rmdir "+q); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("Coolify cannot check the file %s on the server.", p)
	}
	if v.Str("content") == Binary || v.Str("content") == Large {
		return nil
	}
	if _, err = remote.Run(ctx, a.Remote, s, "mkdir -p "+remote.Quote(path.Dir(p))); err != nil {
		return err
	}
	if v.Str("content") == "" {
		if _, err := remote.Run(ctx, a.Remote, s, "touch -- "+q); err != nil {
			return err
		}
	} else if err := remote.Write(ctx, a.Remote, s, p, v.Str("content")); err != nil {
		return err
	}
	commands := []string{"chmod a+rx " + q}
	for _, key := range []string{"chown", "chmod"} {
		if !v.Blank(key) {
			commands = append(commands, key+" -- "+remote.Quote(v.Str(key))+" "+q)
		}
	}
	_, err = remote.Run(ctx, a.Remote, s, commands...)
	return err
}

func EnsureContentFilesOnServer(ctx context.Context, a *app.App, s *store.Row, files []*store.Row, log func(string, string)) int {
	var candidates []*store.Row
	cmd := "sh -c " + remote.Quote(fileStates) + " sh"
	for _, v := range files {
		if v.Bool("is_host_file") || v.Bool("is_based_on_git") || v.Bool("is_directory") || v.Str("content") == Binary || v.Str("content") == Large {
			continue
		}
		owner := app.Morph(a.DB, v, "resource")
		if owner == nil {
			continue
		}
		p, err := Resolve(Directory(a.BasePath, a.DB, owner), v.Str("fs_path"), "storage path")
		if err != nil {
			log("Warning: "+err.Error(), "stderr")
			continue
		}
		cmd += " " + remote.Quote(p)
		candidates = append(candidates, v)
	}
	if len(candidates) == 0 {
		return 0
	}
	states := strings.Fields(remote.Try(ctx, a.Remote, s, cmd))
	written := 0
	for i, v := range candidates {
		if i >= len(states) {
			log("Warning: Coolify cannot check the configuration file.", "stderr")
			continue
		}
		index, state, _ := strings.Cut(states[i], ":")
		if store.ToInt(index) != int64(i+1) || state == "file" {
			continue
		}
		if state != "missing" && state != "empty-directory" {
			log("Warning: Coolify did not write the configuration file for "+v.Str("mount_path")+".", "stderr")
			continue
		}
		if err := FileOperation(ctx, a, v, s, "ensure"); err != nil {
			log("Warning: "+err.Error(), "stderr")
		} else {
			written++
		}
	}
	return written
}

const confine = `resolve() {
    path=$1
    rest=
    case $path in /*) ;; *) return 1 ;; esac
    while [ ! -e "$path" ]; do
        if [ -L "$path" ]; then return 1; fi
        rest=/${path##*/}$rest
        path=${path%/*}
        [ -n "$path" ] || path=/
    done
    case "$rest/" in */./*|*/../*) return 1 ;; esac
    path=$(readlink -f "$path") || return 1
    printf "%s\n" "${path%/}$rest"
}
base=$(resolve "$1") || exit 1
target=$(resolve "$2") || exit 1
case $target in "$base"|"$base"/*) echo OK ;; *) echo NOK ;; esac`

const fileStates = `i=0
for path in "$@"; do
    i=$((i + 1))
    if [ -L "$path" ]; then
        if [ -f "$path" ]; then state=file; else state=other; fi
    elif [ -f "$path" ]; then
        state=file
    elif [ -d "$path" ]; then
        state=directory
        if entries=$(ls -A "$path" 2>/dev/null); then
            if [ -z "$entries" ]; then state=empty-directory; fi
        fi
    elif [ -e "$path" ]; then
        state=other
    else
        state=missing
    fi
    printf "%s:%s\n" "$i" "$state"
done`

var bindVariable = regexp.MustCompile(`\$\{(\w+)(?::?-([^}]*))?\}`)

// ReadOnly checks the original Compose mount, including variable paths in previews.
func ReadOnly(d *store.DB, base string, r, owner, v *store.Row) bool {
	if v.T.Name == Volumes && (r.T.Name == "services" || r.T.Name == "applications" && r.Str("build_pack") == "dockercompose") {
		return true
	}
	if !r.Has("docker_compose_raw") || r.Blank("docker_compose_raw") {
		return false
	}
	root, err := doc.ParseMap(r.Str("docker_compose_raw"))
	if err != nil {
		return false
	}
	services := root.Map("services")
	dir := Directory(base, d, r)
	for _, name := range services.Keys() {
		if r.T.Name == "services" && owner.Str("name") != name {
			continue
		}
		for _, item := range services.Map(name).List("volumes") {
			var source, target string
			ro := false
			switch m := item.(type) {
			case string:
				mode := ""
				depth := 0
				for i, c := range m {
					if c == '{' {
						depth++
					}
					if c == '}' {
						depth--
					}
					if c == ':' && depth == 0 {
						source = m[:i]
						target, mode, _ = strings.Cut(m[i+1:], ":")
						break
					}
				}
				for _, flag := range strings.Split(mode, ",") {
					if strings.TrimSpace(flag) == "ro" {
						ro = true
					}
				}
			case *doc.Map:
				source, target, ro = m.Str("source"), m.Str("target"), store.ToBool(m.Get("read_only"))
			}
			if !ro || source == "" || strings.TrimLeft(target, "/") != strings.TrimLeft(v.Str("mount_path"), "/") {
				continue
			}
			if v.T.Name == Volumes {
				return true
			}
			matches := func(p string) bool {
				resolved, err := Resolve(dir, p, "source")
				return p == v.Str("fs_path") || err == nil && resolved == v.Str("fs_path")
			}
			if matches(source) {
				return true
			}
			for _, preview := range []bool{false, true} {
				if preview && r.T.Name != "applications" {
					continue
				}
				candidate := bindVariable.ReplaceAllStringFunc(source, func(raw string) string {
					parts := bindVariable.FindStringSubmatch(raw)
					row := d.One("environment_variables", "resourceable_type = ? AND resourceable_id = ? AND key = ? AND is_preview = ?", app.Class(r.T.Name), r.ID(), parts[1], preview)
					if row != nil && !row.Blank("value") {
						return row.Str("value")
					}
					return parts[2]
				})
				if matches(candidate) {
					return true
				}
			}
		}
	}
	return false
}

// ComposeVolume reports whether the application declares an existing Docker volume.
func ComposeVolume(r *store.Row, name string) bool {
	if name == "" || r.Str("build_pack") != "dockercompose" {
		return false
	}
	raw, err := doc.ParseMap(r.Str("docker_compose_raw"))
	if err != nil {
		return false
	}
	volumes := raw.Map("volumes")
	for _, key := range volumes.Keys() {
		v := volumes.Map(key)
		if v.Get("external") != true {
			continue
		}
		n := v.Str("name")
		if n == "" {
			n = key
		}
		if n == name {
			return true
		}
	}
	return false
}

// SQLiteUsers includes Compose applications whose external mounts have no storage row.
func SQLiteUsers(a *app.App, d *store.DB, r *store.Row) []*store.Row {
	if r.T.Name != "standalone_sqlites" {
		return nil
	}
	v := d.One(Volumes, Scope+" AND host_path IS NULL ORDER BY id", app.Class(r.T.Name), r.ID())
	team, ok := a.TeamOf(d, r)
	server := app.ServerOf(d, r)
	if !ok || server == nil || v == nil {
		return nil
	}
	var out []*store.Row
	for _, candidate := range d.All("applications", "build_pack='dockercompose' OR id IN (SELECT resource_id FROM local_persistent_volumes WHERE resource_type=? AND standalone_sqlite_id=?)", app.Class("applications"), r.ID()) {
		if owner, ok := a.TeamOf(d, candidate); !ok || owner != team {
			continue
		}
		if host := app.ServerOf(d, candidate); host == nil || host.ID() != server.ID() {
			continue
		}
		if ComposeVolume(candidate, v.Str("name")) || d.Exists(Volumes, Scope+" AND standalone_sqlite_id=?", app.Class("applications"), candidate.ID(), r.ID()) {
			out = append(out, candidate)
		}
	}
	return out
}
