package compose

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/zontaggio/jangada/internal/doc"
)

var mountMode = regexp.MustCompile(`^[a-zA-Z,]+$`)

type RemovedMount struct{ Container, Volume string }

func (m RemovedMount) Message() string {
	return "Removing container " + m.Container + ", so that it does not keep the deleted volume " + m.Volume + "."
}

// RemovedMounts identifies containers Compose would recreate with a deleted
// managed volume because the image still declares its path with VOLUME.
func RemovedMounts(output, uuid string, services *doc.Map, only string, known map[string]bool) []RemovedMount {
	var removed []RemovedMount
	for line := range strings.SplitSeq(output, "\n") {
		var c struct {
			Name, Service string
			ImageVolumes  map[string]any
			Mounts        []struct{ Name, Type, Destination string }
		}
		if json.Unmarshal([]byte(line), &c) != nil || services.Map(c.Service) == nil || only != "" && only != c.Service {
			continue
		}
		name := strings.TrimLeft(c.Name, "/")
		if name == "" || strings.HasPrefix(name, "-") {
			continue
		}
		targets := volumeTargets(services.Map(c.Service).List("volumes"))
		if targets == nil {
			continue
		}
		for path := range c.ImageVolumes {
			dest := strings.TrimRight(path, "/")
			if targets[dest] {
				continue
			}
			for _, m := range c.Mounts {
				if m.Type == "volume" && strings.HasPrefix(m.Name, uuid+"_") && !known[m.Name] && strings.TrimRight(m.Destination, "/") == dest {
					removed = append(removed, RemovedMount{name, m.Name})
					goto nextContainer
				}
			}
		}
	nextContainer:
	}
	return removed
}

func volumeTargets(volumes []any) map[string]bool {
	targets := map[string]bool{}
	for _, v := range volumes {
		var target string
		if m, ok := v.(*doc.Map); ok {
			target = m.Str("target")
		} else {
			parts := strings.Split(doc.Text(v), ":")
			i := len(parts) - 1
			if i > 0 && mountMode.MatchString(parts[i]) {
				i--
			}
			target = parts[i]
		}
		if !strings.HasPrefix(target, "/") || strings.Contains(target, "$") {
			return nil
		}
		targets[strings.TrimRight(target, "/")] = true
	}
	return targets
}
