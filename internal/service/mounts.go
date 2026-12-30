package service

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"

	"jangada/internal/app"
	"jangada/internal/doc"
	"jangada/internal/remote"
	"jangada/internal/store"
)

var mountMode = regexp.MustCompile(`^[a-zA-Z,]+$`)

// A recreated container inherits mounts at image VOLUME paths. Remove the old
// container only when the managed volume and its storage row were both removed.
func removedMountCommands(ctx context.Context, a *app.App, r, part *store.Row, services *doc.Map) []string {
	const format = `{"name":{{json .Name}},"service":{{json (index .Config.Labels "com.docker.compose.service")}},"imageVolumes":{{json .Config.Volumes}},"mounts":{{json .Mounts}}}`
	q := remote.Quote
	cmd := "docker ps -aq --filter " + q("label=com.docker.compose.project="+r.UUID()) + " | xargs -r docker inspect --format " + q(format) + " 2>/dev/null || true"
	output := remote.Try(ctx, a.Remote, app.ServerOf(a.DB, r), cmd)
	if output == "" {
		return nil
	}
	known := map[string]bool{}
	for _, item := range Parts(a.DB, r) {
		for _, v := range a.DB.All("local_persistent_volumes", "resource_type = ? AND resource_id = ?", app.Class(item.T.Name), item.ID()) {
			known[v.Str("name")] = true
		}
	}
	var commands []string
	for line := range strings.SplitSeq(output, "\n") {
		var c struct {
			Name, Service string
			ImageVolumes  map[string]any
			Mounts        []struct{ Name, Type, Destination string }
		}
		if json.Unmarshal([]byte(line), &c) != nil || services.Map(c.Service) == nil || part != nil && part.Str("name") != c.Service {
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
				if m.Type == "volume" && strings.HasPrefix(m.Name, r.UUID()+"_") && !known[m.Name] && strings.TrimRight(m.Destination, "/") == dest {
					commands = append(commands, "echo "+q("Removing container "+name+", so that it does not keep the deleted volume "+m.Name+"."), "docker stop "+q(name)+" || true", "docker rm -f "+q(name))
					goto nextContainer
				}
			}
		}
	nextContainer:
	}
	return commands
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
		if !strings.HasPrefix(target, "/") {
			return nil
		}
		targets[strings.TrimRight(target, "/")] = true
	}
	return targets
}
