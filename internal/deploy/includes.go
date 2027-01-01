package deploy

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/remote"
)

const maxComposeSize = 5 << 20

var badReference = regexp.MustCompile(`(^[/~]|[\x00-\x1f\\$]|://|^[\w.-]+@[\w.-]+:)`)

func repositoryPath(dir string, v any) (string, error) {
	file, ok := v.(string)
	if !ok || strings.TrimSpace(file) == "" || badReference.MatchString(file) {
		return "", errors.New("expected a relative path inside the repository")
	}
	name := path.Join(dir, file)
	if name == ".." || strings.HasPrefix(name, "../") || path.IsAbs(name) {
		return "", errors.New("path outside the repository")
	}
	return name, nil
}

type composeFile struct{ file, dir string }

func composeReferences(m *doc.Map, dir string) (files []composeFile, env []string, err error) {
	if m.Has("include") && m.List("include") == nil {
		return nil, nil, errors.New("the include section must be a list")
	}
	paths := func(v any) ([]string, error) {
		values, ok := v.([]any)
		if !ok {
			values = []any{v}
		}
		var out []string
		for _, item := range values {
			name, e := repositoryPath(dir, item)
			if e != nil {
				return nil, e
			}
			out = append(out, name)
		}
		return out, nil
	}
	for _, item := range m.List("include") {
		entry, ok := item.(*doc.Map)
		if !ok {
			entry = doc.New("path", item)
		}
		names, e := paths(entry.Get("path"))
		if e != nil || len(names) == 0 {
			return nil, nil, errors.New("invalid compose include path")
		}
		project := path.Dir(names[0])
		if entry.Has("project_directory") {
			project, e = repositoryPath(dir, entry.Get("project_directory"))
			if e != nil {
				return nil, nil, e
			}
		}
		if entry.Has("env_file") {
			vars, e := paths(entry.Get("env_file"))
			if e != nil {
				return nil, nil, e
			}
			env = append(env, vars...)
		}
		for _, file := range names {
			files = append(files, composeFile{file, project})
		}
	}
	services := m.Map("services")
	for _, key := range services.Keys() {
		ext := services.Map(key).Map("extends")
		if ext.Has("file") {
			name, e := repositoryPath(dir, ext.Get("file"))
			if e != nil {
				return nil, nil, e
			}
			files = append(files, composeFile{name, path.Dir(name)})
		}
	}
	return files, env, nil
}

// Only files read from Git go into this temporary project. In particular a
// checkout symlink or a local .env must never decide what Compose loads.
func flatten(root, flat string, main composeFile, run func(string) (string, error)) (string, error) {
	version, err := run("docker compose version --short")
	if err != nil {
		return "", err
	}
	var major, minor, patch int
	if n, _ := fmt.Sscanf(strings.TrimPrefix(strings.TrimSpace(version), "v"), "%d.%d.%d", &major, &minor, &patch); n != 3 || major < 2 || major == 2 && minor < 25 {
		return "", errors.New("the include section needs Docker Compose 2.25.0 or later")
	}
	var env []string
	pending := []composeFile{main}
	seen := map[composeFile]bool{}
	contents := map[string]*doc.Map{}
	for len(pending) > 0 {
		next := pending[0]
		pending = pending[1:]
		if seen[next] {
			continue
		}
		if len(seen) >= 400 {
			return "", errors.New("too many Compose project directories")
		}
		seen[next] = true
		m := contents[next.file]
		if m == nil {
			if len(contents) >= 20 {
				return "", errors.New("a Docker Compose file can include and extend at most 19 files")
			}
			target := flat + "/" + next.file
			file := remote.Quote(next.file)
			dst := remote.Quote(target)
			cmd := "mkdir -p " + remote.Quote(path.Dir(target)) + " && cd " + remote.Quote(root) + " && file=" + file + " && " + enterSubmodule + ` git ls-tree HEAD -- "$file" | grep -qE '^100(644|755) blob ' && git show "HEAD:$file" > ` + dst + ` && test "$(wc -c < ` + dst + `)" -le 5242880 && cat ` + dst
			raw, e := run(cmd)
			if e != nil {
				return "", e
			}
			if len(raw) > maxComposeSize {
				return "", errors.New("compose file exceeds 5 MiB")
			}
			m, e = doc.ParseMap(raw)
			if e != nil {
				return "", e
			}
			contents[next.file] = m
		}
		files, vars, e := composeReferences(m, next.dir)
		if e != nil {
			return "", e
		}
		pending = append(pending, files...)
		env = append(env, vars...)
	}
	cmd := "cd " + remote.Quote(flat) + " && "
	for _, name := range env {
		cmd += "mkdir -p " + remote.Quote("./"+path.Dir(name)) + " && touch " + remote.Quote("./"+name) + " && "
	}
	raw, err := run(cmd + "COMPOSE_EXPERIMENTAL_GIT_REMOTE=0 COMPOSE_EXPERIMENTAL_OCI_REMOTE=0 docker compose --project-directory " + remote.Quote("./"+main.dir) + " -f " + remote.Quote("./"+main.file) + " config --no-interpolate --no-path-resolution --no-normalize")
	if err != nil {
		return "", err
	}
	if len(raw) > maxComposeSize {
		return "", errors.New("expanded compose file exceeds 5 MiB")
	}
	m, err := doc.ParseMap(raw)
	if err != nil {
		return "", err
	}
	services := m.Map("services")
	for _, key := range services.Keys() {
		for _, v := range services.Map(key).List("volumes") {
			if vol, ok := v.(*doc.Map); ok && vol.Str("type") == "bind" {
				if src := vol.Str("source"); src != "" && !strings.ContainsAny(src[:1], "./~$") {
					vol.Set("source", "./"+src)
				}
			}
		}
	}
	out := doc.Dump(m, 10, 2)
	if len(out) > maxComposeSize {
		return "", errors.New("expanded compose file exceeds 5 MiB")
	}
	return out, nil
}

const enterSubmodule = `while sub=$(git ls-tree -r HEAD | while read -r mode type object path; do if [ "$mode" = 160000 ]; then case "$file" in "$path"/*) echo "$path"; break ;; esac; fi; done) && [ -n "$sub" ]; do { cd "$sub" && [ -e .git ]; } || { echo "The Git submodule $sub is not checked out." >&2; exit 1; }; file="$` + `{file#"$sub"/}"; done;`
