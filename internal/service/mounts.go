package service

import (
	"context"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/compose"
	"github.com/zontaggio/jangada/internal/doc"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/store"
)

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
	only := ""
	if part != nil {
		only = part.Str("name")
	}
	var commands []string
	for _, old := range compose.RemovedMounts(output, r.UUID(), services, only, known) {
		commands = append(commands, "echo "+q(old.Message()), "docker stop "+q(old.Container)+" || true", "docker rm -f "+q(old.Container))
	}
	return commands
}
