package compose

import (
	"crypto/sha256"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/doc"
	"github.com/zontaggio/jangada/internal/env"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

var windowsPath = regexp.MustCompile(`^[A-Za-z]:[\\/]`)
var previewPath = regexp.MustCompile(`-pr-[0-9]+$`)
var sourceVar = regexp.MustCompile(`\$\{(\w+)(?::?-([^}]*))?\}`)

func (p *parser) mounts(name string, s *doc.Map) error {
	owner := p.r
	if p.service {
		owner = p.parts[name]
	}
	mounts := s.List("volumes")
	for i, v := range mounts {
		long, _ := v.(*doc.Map)
		source, target, rest := long.Str("source"), long.Str("target"), ""
		if long == nil {
			var mode string
			source, target, mode = splitVolume(doc.Text(v))
			rest = ":" + target
			if mode != "" {
				rest += ":" + mode
			}
		}
		if long != nil {
			if err := validateArraySource(source); err != nil {
				return err
			}
		}
		if source == "" {
			if long.Str("type") == "bind" && long.Has("content") {
				return fmt.Errorf("Invalid Docker volume definition (array syntax): A bind volume with content needs a source path.")
			}
			continue
		}
		if long != nil {
			if dst, mode, ok := strings.Cut(target, ":"); ok && (mode == "ro" || mode == "rw") {
				target = dst
				long.Set("target", target).Set("read_only", mode == "ro")
			}
		}
		fallback := source
		if long.Str("type") == "bind" {
			if m := sourceVar.FindStringSubmatch(source); m != nil && m[0] == source && strings.Contains(source, ":-") {
				if v := p.vars[m[1]]; v != nil && (p.service || v.Bool("is_runtime")) {
					value, _ := p.env.Local(v)
					if strings.Contains(value, "$") || env.HasSecretRef(value) {
						continue
					}
					source = p.expandSource(source, true)
				} else {
					source = p.expandSource(source, false)
				}
			} else {
				source = p.expandSource(source, false)
			}
		} else if long == nil && strings.Contains(source, "${") {
			fallback = p.expandSource(source, false)
			source = p.expandSource(source, true)
			if !localPath(source) {
				source = fallback
			}
			if localPath(source) {
				if m := sourceVar.FindStringSubmatch(source); m != nil {
					return fmt.Errorf("The volume %s uses the variable %s, which has no value.", target, m[1])
				}
				if err := validateMount(source, target); err != nil {
					return err
				}
			}
			if source != fallback && !localPath(fallback) {
				old := p.volumeName(fallback)
				if p.hasStorage(owner, old) {
					// Only discard the obsolete binding recorded for this exact host
					// path. Other services may use the same target with their own data.
					if p.pr == 0 {
						for _, file := range p.db.All("local_file_volumes", "resource_type=? AND resource_id=? AND mount_path=? AND fs_path=? AND content IS NULL AND is_directory=1", app.Class(owner.T.Name), owner.ID(), target, p.bindPath(source)) {
							p.db.Purge(file)
						}
					}
					if p.warn != nil {
						p.warn(fmt.Sprintf("The volume %s stays in use, so its data does not move. Its variable gives the host path %s. To use that path, copy the data, delete the storage entry %s in Persistent Storage, and redeploy.", old, source, old))
					}
					source = fallback
				}
			}
		}
		if err := validateMount(source, target); err != nil {
			return err
		}
		// Windows drive letters belong to the host path. Leave those mounts to Compose.
		if windowsPath.MatchString(source) {
			continue
		}
		if source == "/var/run/docker.sock" || source == "/etc/localtime" || source == "/etc/timezone" {
			continue
		}
		if long.Str("type") == "bind" || localPath(source) {
			var err error
			source, err = p.resolveBind(owner, source, target)
			if err != nil {
				return err
			}
			var variable any
			if long == nil && localPath(fallback) && p.bindPath(fallback) != source {
				saved := p.bindPath(fallback)
				if p.db.Exists("local_file_volumes", "resource_type=? AND resource_id=? AND mount_path=? AND fs_path=?", app.Class(owner.T.Name), owner.ID(), target, saved) {
					if p.warn != nil {
						p.warn(fmt.Sprintf("The storage %s keeps its saved host path %s. Its variable gives %s. To use that path, open the storage and click Use the variable path.", target, saved, source))
					}
					variable, source = source, saved
				}
			}
			keep := true
			if long != nil {
				bind := long.Map("bind")
				if bind == nil {
					bind = doc.New()
					long.Set("bind", bind)
				}
				if !bind.Has("create_host_path") {
					bind.Set("create_host_path", true)
				}
				keep = store.ToBool(bind.Get("create_host_path"))
			}
			if !keep {
				for _, row := range p.db.All("local_file_volumes", "resource_type=? AND resource_id=? AND mount_path=? AND fs_path=?", app.Class(owner.T.Name), owner.ID(), target, source) {
					p.db.Purge(row)
				}
			}
			if keep {
				file := p.db.One("local_file_volumes", "resource_type = ? AND resource_id = ? AND mount_path = ? AND fs_path = ?", app.Class(owner.T.Name), owner.ID(), target, source)
				if file == nil && p.pr == 0 && !long.Has("content") && variable == nil {
					file = p.renameBind(owner, name, target, source)
				}
				if file == nil {
					dir := !long.Has("content")
					for _, k := range []string{"is_directory", "isDirectory"} {
						if long.Has(k) {
							dir = store.ToBool(long.Get(k))
						}
					}
					file = p.db.Create("local_file_volumes", map[string]any{"resource_type": app.Class(owner.T.Name), "resource_id": owner.ID(), "mount_path": target, "fs_path": source, "fs_path_hash": fmt.Sprintf("%x", sha256.Sum256([]byte(source))), "content": long.Get("content"), "is_directory": dir})
				}
				if file.Get("variable_fs_path") != variable {
					p.db.Update(file, map[string]any{"variable_fs_path": variable})
				}
				if file.Bool("is_preview_suffix_enabled") {
					source += p.suffix
				}
			}
		} else {
			decl := p.volumes.Map(source)
			legacy := p.volumeName(source)
			external := store.ToBool(decl.Get("external")) || decl.Map("external") != nil
			if external && p.pr == 0 {
				if (p.service || !p.legacy) && (legacy == source || !p.hasStorage(owner, legacy)) {
					continue
				}
				p.externalWarning(decl, source, legacy)
				decl = nil
			} else if external || p.pr != 0 && (decl.Map("driver_opts").Str("type") == "nfs" || decl.Map("driver_opts").Str("type") == "cifs") {
				p.volumes.Delete(source)
				decl = nil
			} else if driver := decl.Map("driver_opts").Str("type"); driver == "nfs" || driver == "cifs" {
				continue
			}
			source = legacy
			if !p.service && p.r.Int("compose_parsing_version") < 3 {
				decl = nil
			}
			saved := p.db.One("local_persistent_volumes", "resource_type=? AND resource_id=? AND name=?", app.Class(owner.T.Name), owner.ID(), source)
			if decl == nil || saved != nil && saved.Bool("ignores_compose_driver_options") {
				decl = doc.New()
			} else {
				decl = decl.Clone()
				if opts := decl.Map("driver_opts"); p.pr != 0 && opts.Str("device") != "" && opts.Str("type") != "tmpfs" {
					decl.Delete("driver_opts")
				}
			}
			p.volumes.Set(source, decl.Set("name", source))
			if (p.service || !p.legacy) && saved == nil {
				p.db.Create("local_persistent_volumes", map[string]any{"name": source, "mount_path": target, "resource_type": app.Class(owner.T.Name), "resource_id": owner.ID()})
			}
		}
		if long != nil {
			long.Set("source", source)
			long.Delete("mode")
			long.Delete("content")
			long.Delete("is_directory")
			long.Delete("isDirectory")
		} else {
			mounts[i] = source + rest
		}
	}
	if p.service {
		p.serviceMounts(owner, s, mounts)
	}
	return nil
}

// Only append mounts created independently in Storages. Rows discovered by
// parsing an earlier Compose revision must not bring deleted mounts back.
// Preserve the saved content on a path change only when exactly one old
// binding and one new binding are unmatched. Sibling services often mount
// distinct files at the same container path.
func (p *parser) renameBind(owner *store.Row, name, target, source string) *store.Row {
	root := p.bindPath(".") + "/"
	if !strings.HasPrefix(source, root) {
		return nil
	}
	rows := p.db.All("local_file_volumes", "resource_type=? AND resource_id=? AND mount_path=?", app.Class(owner.T.Name), owner.ID(), target)
	if len(rows) == 0 {
		return nil
	}
	declared := map[string]bool{}
	for _, service := range p.services.Keys() {
		if p.service && name != service {
			continue
		}
		for _, raw := range p.services.Map(service).List("volumes") {
			m, _ := raw.(*doc.Map)
			src, dst := m.Str("source"), m.Str("target")
			if m == nil {
				src, dst, _ = splitVolume(doc.Text(raw))
			}
			if dst != target {
				continue
			}
			if strings.Contains(src, "$") {
				return nil
			}
			if localPath(src) || m.Str("type") == "bind" {
				declared[p.bindPath(src)] = true
			}
		}
	}
	var old *store.Row
	for _, row := range rows {
		path := row.Str("fs_path")
		if declared[path] {
			delete(declared, path)
			continue
		}
		if old != nil || row.Bool("is_host_file") || row.Bool("is_based_on_git") || !strings.HasPrefix(path, root) {
			return nil
		}
		old = row
	}
	if old == nil || len(declared) != 1 || !declared[source] {
		return nil
	}
	p.db.Update(old, map[string]any{"fs_path": source})
	return old
}

func (p *parser) serviceMounts(owner *store.Row, s *doc.Map, mounts []any) {
	targets := map[string]bool{}
	for _, v := range mounts {
		if m, ok := v.(*doc.Map); ok {
			targets[path.Clean(m.Str("target"))] = true
		} else {
			_, target, _ := splitVolume(doc.Text(v))
			targets[path.Clean(target)] = true
		}
	}
	for _, table := range []string{"local_file_volumes", "local_persistent_volumes"} {
		for _, v := range p.db.All(table, "resource_type=? AND resource_id=? AND service_mount=1 ORDER BY id", app.Class(owner.T.Name), owner.ID()) {
			target := path.Clean(v.Str("mount_path"))
			if targets[target] {
				continue
			}
			targets[target] = true
			kind, source := "bind", ""
			if table == "local_persistent_volumes" {
				kind, source = "volume", v.Str("name")
				p.volumes.Set(source, doc.New("name", source))
			} else {
				source = v.Str("fs_path")
			}
			mounts = append(mounts, doc.New("type", kind, "source", source, "target", target))
			s.Set("volumes", mounts)
		}
	}
}

func (p *parser) hasStorage(owner *store.Row, name string) bool {
	return p.db.Exists("local_persistent_volumes", "resource_type=? AND resource_id=? AND name=?", app.Class(owner.T.Name), owner.ID(), name)
}
func localPath(s string) bool {
	return strings.HasPrefix(s, ".") || strings.HasPrefix(s, "/") || strings.HasPrefix(s, "~/")
}
func (p *parser) expandSource(source string, values bool) string {
	return sourceVar.ReplaceAllStringFunc(source, func(v string) string {
		m := sourceVar.FindStringSubmatch(v)
		if row := p.vars[m[1]]; values && row != nil && (p.service || row.Bool("is_runtime")) {
			if value, _ := p.env.Local(row); value != "" && !strings.Contains(value, "$") && !env.HasSecretRef(value) {
				return value
			}
		}
		if m[2] != "" {
			return m[2]
		}
		return "${" + m[1] + "}"
	})
}
func (p *parser) volumeName(source string) string {
	if !p.service {
		switch p.r.Int("compose_parsing_version") {
		case 1:
			return source + p.suffix
		case 2:
			return p.r.UUID() + "-" + source + p.suffix
		}
	}
	return p.r.UUID() + "_" + slug(strings.ReplaceAll(source, "/", "")) + p.suffix
}
func (p *parser) bindPath(source string) string {
	source = strings.TrimPrefix(source, "~/")
	if path.IsAbs(source) {
		return path.Clean(source)
	}
	dir := p.r.T.Name
	if p.service {
		switch p.r.Int("compose_parsing_version") {
		case 1, 2:
			return source
		case 3:
			dir = "applications"
		}
	}
	return path.Join("/data/coolify", dir, p.r.UUID(), source)
}

func (p *parser) resolveBind(owner *store.Row, source, target string) (string, error) {
	if strings.Contains(source, "..") {
		base := p.bindPath(".")
		depth := 0
		full := source
		if !path.IsAbs(source) {
			full = base + "/" + source
		}
		for segment := range strings.SplitSeq(full, "/") {
			switch segment {
			case "", ".":
			case "..":
				depth--
			default:
				depth++
			}
			if depth < 0 {
				return "", fmt.Errorf("Invalid Docker volume definition: the source path resolves above the root directory.")
			}
		}
		if strings.HasPrefix(source, "../") {
			old := base + source[1:]
			if p.legacy && !p.service {
				return path.Clean(old), nil
			}
			for _, row := range p.db.All("local_file_volumes", "resource_type=? AND resource_id=? AND mount_path=?", app.Class(owner.T.Name), owner.ID(), target) {
				if previewPath.ReplaceAllString(row.Str("fs_path"), "") == old {
					source = old
					break
				}
			}
		}
	}
	return p.bindPath(source), nil
}

func (p *parser) externalWarning(decl *doc.Map, source, legacy string) {
	if p.warn != nil {
		docker := externalName(source, decl)
		details := "external"
		if docker != "" && docker != source && (safeName.MatchString(docker) || volumeName.MatchString(docker)) {
			details += " (Docker volume '" + docker + "')"
		}
		if p.legacy && !p.service {
			if legacy != source {
				p.warn(fmt.Sprintf("Volume '%s' is declared as %s, but this application uses an old Compose parser, so Jangada uses '%s'. To use the external volume, copy your data into it, then clone this application or create it again.", source, details, legacy))
			}
		} else {
			p.warn(fmt.Sprintf("Volume '%s' is declared as %s, but Jangada still uses '%s' because this resource used it before. To use the external volume, copy your data into it and delete the storage entry '%s', then redeploy.", source, details, legacy, legacy))
		}
	}

}

func externalName(source string, decl *doc.Map) string {
	if !store.ToBool(decl.Get("external")) && decl.Map("external") == nil {
		return ""
	}
	if docker := decl.Str("name"); docker != "" {
		return docker
	}
	if docker := decl.Map("external").Str("name"); docker != "" {
		return docker
	}
	return source
}

// ExternalNames includes even unmounted declarations. A stale storage row
// can share a name with a volume now managed outside this stack.
func ExternalNames(r *store.Row) map[string]bool {
	if !r.Has("docker_compose_raw") || r.Blank("docker_compose_raw") {
		return nil
	}
	root, err := doc.ParseMap(r.Str("docker_compose_raw"))
	if err != nil {
		return nil
	}
	out := map[string]bool{}
	volumes := root.Map("volumes")
	for _, key := range volumes.Keys() {
		if name := externalName(key, volumes.Map(key)); name != "" {
			out[name] = true
		}
	}
	return out
}

// ExternalMounts lists mounts supplied by Docker, excluding older resources
// that still use a local volume with the generated name.
func ExternalMounts(db *store.DB, r, owner *store.Row) map[string]string {
	out := map[string]string{}
	if r.T.Name != "services" && (r.T.Name != "applications" || r.Str("build_pack") != "dockercompose" || r.Int("compose_parsing_version") < 3) {
		return out
	}
	root, err := doc.ParseMap(r.Str("docker_compose_raw"))
	if err != nil {
		return out
	}
	for _, name := range root.Map("services").Keys() {
		if r.T.Name == "services" && owner.Str("name") != name {
			continue
		}
		for _, mount := range root.Map("services").Map(name).List("volumes") {
			source, target, _ := strings.Cut(doc.Text(mount), ":")
			target, _, _ = strings.Cut(target, ":")
			if m, ok := mount.(*doc.Map); ok {
				source, target = m.Str("source"), m.Str("target")
			}
			docker := externalName(source, root.Map("volumes").Map(source))
			if target == "" || docker == "" {
				continue
			}
			if db.Exists("local_persistent_volumes", "resource_type=? AND resource_id=? AND name=?", app.Class(owner.T.Name), owner.ID(), r.UUID()+"_"+slug(source)) {
				continue
			}
			out[name+" "+target] = docker
		}
	}
	return out
}

// Separate the mount fields without splitting variable defaults or drive letters.
func splitVolume(raw string) (source, target, mode string) {
	raw = strings.TrimSpace(raw)
	first, last, depth := -1, -1, 0
	for i, c := range raw {
		switch c {
		case '{':
			depth++
		case '}':
			if depth > 0 {
				depth--
			}
		case ':':
			if depth != 0 {
				continue
			}
			if first < 0 {
				first = i
			} else if first == 1 && drive.MatchString(raw) {
				first = i
			} else {
				last = i
			}
		}
	}
	if first < 0 {
		return raw, raw, ""
	}
	source, target = raw[:first], raw[first+1:]
	if last > first {
		for _, part := range strings.Split(raw[last+1:], ",") {
			switch strings.TrimSpace(part) {
			case "ro", "rw", "z", "Z", "rslave", "rprivate", "rshared", "slave", "private", "shared", "cached", "delegated", "consistent":
			default:
				return source, target, ""
			}
		}
		target, mode = raw[first+1:last], raw[last+1:]
	}
	return
}

var drive = regexp.MustCompile(`^[A-Za-z]:`)

func validateMount(source, target string) error {
	const forbidden = ";&|\x60<>\n\r\t\x00"
	if strings.ContainsAny(source, forbidden) || strings.Contains(source, "$(") {
		return unsafe("volume source", source)
	}
	if strings.ContainsAny(target, forbidden+"$") {
		return unsafe("volume target", target)
	}
	return nil
}

// DeclaredVolume protects names that a deployment could still mount.
// An unreadable Compose file is not evidence that a volume was removed.
func DeclaredVolume(d *store.DB, r, owner, v *store.Row) bool {
	used, _ := VolumeUsage(d, r, owner, v)
	return used
}

// A storage entry retained from before an external declaration may be
// released after migration. Never offer to remove the external volume itself.
func VolumeUsage(d *store.DB, r, owner, v *store.Row) (used bool, replaces string) {
	raw, err := doc.ParseMap(r.Str("docker_compose_raw"))
	if err != nil || raw.Map("services") == nil {
		return true, ""
	}
	name := v.Str("name")
	p := parser{r: r, service: r.T.Name == "services", db: d, env: env.New(d, r), vars: map[string]*store.Row{}}
	for _, variable := range d.All("environment_variables", "resourceable_type=? AND resourceable_id=? AND is_preview=0", app.Class(r.T.Name), r.ID()) {
		p.vars[variable.Str("key")] = variable
	}
	volumes := raw.Map("volumes")
	for _, key := range volumes.Keys() {
		if externalName(key, volumes.Map(key)) == name {
			return true, ""
		}
	}
	services := raw.Map("services")
	for _, key := range services.Keys() {
		if p.service && owner.Str("name") != key {
			continue
		}
		for _, item := range services.Map(key).List("volumes") {
			var source string
			switch m := item.(type) {
			case string:
				source, _, _ = splitVolume(m)
				if localPath(p.expandSource(source, true)) {
					continue
				}
				source = p.expandSource(source, false)
			case *doc.Map:
				if m.Str("type") == "bind" {
					continue
				}
				source = m.Str("source")
			}
			if source == "" || localPath(source) {
				continue
			}
			base := p.volumeName(source)
			if name == base && (p.service || r.Int("compose_parsing_version") >= 3 && r.Str("build_pack") == "dockercompose") {
				if external := externalName(source, volumes.Map(source)); external != "" {
					replaces = external
					continue
				}
			}
			if name == base || name == source {
				return true, ""
			}
			if id, ok := strings.CutPrefix(name, base+"-pr-"); ok && !p.service && d.Exists("application_previews", "application_id=? AND pull_request_id=?", r.ID(), id) {
				return true, ""
			}
		}
	}
	return false, replaces
}

var arraySource = regexp.MustCompile(`^\$\{[A-Za-z_][A-Za-z0-9_]*\}(?:[/\w.-]*)$|^\$\{[A-Za-z_][A-Za-z0-9_]*:-([^}]*)\}$`)

func validateArraySource(source string) error {
	if strings.IndexFunc(source, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
		return unsafe("volume source", source)
	}
	if m := arraySource.FindStringSubmatch(source); m != nil {
		source = m[1]
	}
	if err := valid.ShellPath(source, "volume source"); err != nil {
		return fmt.Errorf("Invalid Docker volume definition (array syntax): %w", err)
	}
	return nil
}

// PreviewVolumes returns only the named volumes mounted by a service. An
// external volume is replaced by an isolated one for pull requests.
func PreviewVolumes(r *store.Row, pr int64) []string {
	if pr <= 0 {
		return nil
	}
	raw, err := doc.ParseMap(r.Str("docker_compose_raw"))
	if err != nil {
		return nil
	}
	p := parser{r: r, suffix: fmt.Sprintf("-pr-%d", pr)}
	var names []string
	services := raw.Map("services")
	for _, key := range services.Keys() {
		for _, item := range services.Map(key).List("volumes") {
			var src string
			switch v := item.(type) {
			case string:
				source, target, _ := splitVolume(v)
				if target != "" {
					src = source
				}
			case *doc.Map:
				if v.Str("type") == "volume" {
					src = v.Str("source")
				}
			}
			if safeName.MatchString(src) {
				names = append(names, p.volumeName(src))
			}
		}
	}
	return names
}
