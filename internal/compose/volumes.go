package compose

import (
	"crypto/sha256"
	"fmt"
	"path"
	"regexp"
	"strings"

	"jangada/internal/app"
	"jangada/internal/doc"
	"jangada/internal/store"
)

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
			raw := doc.Text(v)
			depth := 0
			for j, c := range raw {
				if c == '{' {
					depth++
				}
				if c == '}' {
					depth--
				}
				if c == ':' && depth == 0 {
					source, rest = raw[:j], raw[j:]
					target, _, _ = strings.Cut(raw[j+1:], ":")
					break
				}
			}
		}
		if source == "" {
			if long.Str("type") == "bind" && long.Has("content") {
				return fmt.Errorf("Invalid Docker volume definition (array syntax): A bind volume with content needs a source path.")
			}
			continue
		}
		source = sourceVar.ReplaceAllStringFunc(source, func(v string) string {
			m := sourceVar.FindStringSubmatch(v)
			if row := p.vars[m[1]]; row != nil && !row.Blank("value") {
				return row.Str("value")
			}
			if m[2] == "" {
				return "${" + m[1] + "}"
			}
			return m[2]
		})
		if strings.ContainsAny(source, ";&|\x60<>\n\r\x00") || strings.Contains(source, "$(") {
			return unsafe("volume source", source)
		}
		if strings.ContainsAny(target, ";&|\x60<>\n\r\x00$") {
			return unsafe("volume target", target)
		}
		if source == "/var/run/docker.sock" || source == "/etc/localtime" || source == "/etc/timezone" {
			continue
		}
		if long.Str("type") == "bind" || strings.HasPrefix(source, "/") || strings.HasPrefix(source, ".") {
			if !path.IsAbs(source) {
				source = path.Join("/data/coolify", p.r.T.Name, p.r.UUID(), source)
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
			if keep {
				file := p.db.One("local_file_volumes", "resource_type = ? AND resource_id = ? AND mount_path = ? AND fs_path = ?", app.Class(owner.T.Name), owner.ID(), target, source)
				if file == nil {
					dir := !long.Has("content")
					for _, k := range []string{"is_directory", "isDirectory"} {
						if long.Has(k) {
							dir = store.ToBool(long.Get(k))
						}
					}
					file = p.db.Create("local_file_volumes", map[string]any{"resource_type": app.Class(owner.T.Name), "resource_id": owner.ID(), "mount_path": target, "fs_path": source, "fs_path_hash": fmt.Sprintf("%x", sha256.Sum256([]byte(source))), "content": long.Get("content"), "is_directory": dir})
				}
				if file.Bool("is_preview_suffix_enabled") {
					source += p.suffix
				}
			}
		} else {
			decl := p.volumes.Map(source)
			external := store.ToBool(decl.Get("external")) || decl.Map("external") != nil || strings.HasPrefix(decl.Map("driver_opts").Str("type"), "nfs")
			if external && p.pr == 0 {
				continue
			}
			if external {
				p.volumes.Delete(source)
			}
			source = p.r.UUID() + "_" + source + p.suffix
			if decl == nil || p.pr != 0 {
				decl = doc.New()
			} else {
				decl = decl.Clone()
			}
			p.volumes.Set(source, decl.Set("name", source))
			if !p.db.Exists("local_persistent_volumes", "resource_type = ? AND resource_id = ? AND name = ? AND mount_path = ?", app.Class(owner.T.Name), owner.ID(), source, target) {
				p.db.Create("local_persistent_volumes", map[string]any{"name": source, "mount_path": target, "resource_type": app.Class(owner.T.Name), "resource_id": owner.ID()})
			}
		}
		if long != nil {
			long.Set("source", source)
			long.Delete("content")
			long.Delete("is_directory")
			long.Delete("isDirectory")
		} else {
			mounts[i] = source + rest
		}
	}
	return nil
}
