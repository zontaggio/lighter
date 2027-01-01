package compose

import (
	"fmt"
	"path"
	"strings"

	"github.com/zontaggio/lighter/internal/doc"
)

// PrepareRaw keeps the original form of labels, and collects literal bind
// paths before any of them are created. Compose expands variables itself.
func PrepareRaw(m *doc.Map, uuid, dir string) ([]string, error) {
	managed := doc.New("coolify.managed", "true", "coolify.applicationUuid", uuid, "coolify.type", "application")
	var dirs []string
	services := m.Map("services")
	for _, name := range services.Keys() {
		s := services.Map(name)
		if labels := s.Map("labels"); labels != nil {
			for _, key := range managed.Keys() {
				labels.Set(key, managed.Get(key))
			}
		} else {
			var labels []any
			for _, label := range s.List("labels") {
				key, _, _ := strings.Cut(doc.Text(label), "=")
				if !managed.Has(strings.TrimSpace(key)) {
					labels = append(labels, label)
				}
			}
			for _, key := range managed.Keys() {
				labels = append(labels, key+"="+managed.Str(key))
			}
			s.Set("labels", labels)
		}
		for _, volume := range s.List("volumes") {
			var source string
			if mount, ok := volume.(*doc.Map); ok {
				if mount.Str("type") != "bind" {
					continue
				}
				source = mount.Str("source")
			} else {
				source, _, _ = splitVolume(doc.Text(volume))
				if !localPath(source) {
					continue
				}
			}
			if err := validateArraySource(source); err != nil {
				return nil, err
			}
			source = strings.TrimSpace(source)
			if source == "" {
				return nil, fmt.Errorf("Invalid volume source: path is empty")
			}
			if arraySource.MatchString(source) {
				continue
			}
			if strings.HasPrefix(source, ".") {
				rel := path.Clean(strings.TrimPrefix(dir, "/") + "/" + source)
				if rel == ".." || strings.HasPrefix(rel, "../") {
					return nil, fmt.Errorf("Invalid volume source: resolves to a path above /")
				}
				source = "/" + rel
			}
			if source != "/var/run/docker.sock" && source != "/tmp" && source != "/tmp/" {
				dirs = append(dirs, source)
			}
		}
	}
	return dirs, nil
}
