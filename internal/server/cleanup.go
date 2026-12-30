package server

import (
	"slices"
	"strings"
	"time"

	"jangada/internal/app"
	"jangada/internal/remote"
	"jangada/internal/store"
)

func cleanup(a *app.App, j app.Job, s *store.Row) error {
	db := a.DB
	execution := db.Create("docker_cleanup_executions", map[string]any{"server_id": s.ID()})
	status, message := "success", "Docker cleanup completed."
	log := []any{}
	defer func() {
		if a.Jobs.Has("notify") {
			a.Jobs.Push("notify", payload{"server": s.ID(), "team": s.Int("team_id"), "event": "docker_cleanup_" + status, "message": message})
		}
		db.Update(execution, map[string]any{"status": status, "message": message, "cleanup_log": log, "finished_at": store.Now()})
	}()
	if !app.Functional(db, s) || Transferred(s) {
		status, message = "failed", "Server is not functional."
		return nil
	}
	st := app.SettingsOf(db, s)
	if !j.Bool("manual") && !st.Bool("force_docker_cleanup") {
		disk := remote.Try(j.Context, a.Remote, s, `df -P / | awk 'NR==2 {gsub(/%/,"",$5); print $5}'`)
		if disk != "" && store.ToInt(disk) < st.Int("docker_cleanup_threshold") {
			message = "Disk usage is below the threshold."
			return nil
		}
	}
	commands := []string{`docker ps -a --filter status=created --filter status=exited --filter status=dead --filter label=coolify.managed=true --format '{{.ID}} coolify.proxy={{.Label "coolify.proxy"}} coolify.type={{.Label "coolify.type"}}' | grep -v -E 'coolify\.proxy=true |coolify\.type=(database|application|service)$' | awk '{print $1}' | xargs -r docker rm`, "docker image prune -f"}
	active := db.One("application_deployment_queues", "(server_id=? OR build_server_id=?) AND status IN ('queued','in_progress') AND updated_at>=?", s.ID(), s.ID(), store.Now().Add(-time.Duration(st.Int("dynamic_timeout"))*time.Second))
	if active != nil {
		log = append(log, payload{"command": "docker builder prune, docker buildx prune", "output": "Skipped: the build cache was not pruned because deployment " + active.Str("deployment_uuid") + " is queued or running on this server."})
	} else {
		commands = append(commands, "docker builder prune -af", remote.RailpackHelper(a.HelperImage+":"+a.HelperVersion, remote.RailpackPrune))
	}
	if j.Bool("delete_unused_volumes") {
		commands = append(commands, "docker volume prune -af")
	}
	if j.Bool("delete_unused_networks") {
		commands = append(commands, "docker network prune -f")
	}
	commands = append(commands, pruneImages(a, j, s)...)
	for _, cmd := range commands {
		out, err := remote.Run(j.Context, a.Remote, s, cmd)
		if err != nil {
			status, message = "failed", "Docker cleanup failed."
			return err
		}
		log = append(log, map[string]any{"command": cmd, "output": out})
	}
	return nil
}

type localImage struct{ repository, tag, created, ref, id string }

func readImages(raw string) []localImage {
	var images []localImage
	seen := map[string]bool{}
	for line := range strings.SplitSeq(raw, "\n") {
		p := strings.Split(line, "#")
		if len(p) != 5 || p[0] == "" || p[0] == "<none>" || strings.HasPrefix(p[0], "-") {
			continue
		}
		ref := p[0] + ":" + p[1]
		if p[1] == "" || p[1] == "<none>" {
			if !strings.HasPrefix(p[3], "sha256:") {
				continue
			}
			ref = p[0] + "@" + p[3]
		}
		if !seen[ref] {
			images = append(images, localImage{p[0], p[1], p[2], ref, p[4]})
			seen[ref] = true
		}
	}
	slices.SortStableFunc(images, func(a, b localImage) int { return strings.Compare(b.created, a.created) })
	return images
}

// Each Compose service retains its own inactive tags. A build image is useful
// only while its matching runtime tag is retained.
func expiredImages(images []localImage, inUse map[string]bool, prefix string, keep int) []string {
	retained := map[string]bool{}
	counts := map[string]int{}
	var remove []string
	var builds []localImage
	for _, img := range images {
		suffix, ok := strings.CutPrefix(img.repository, prefix)
		if !ok || prefix == "" || strings.Contains(suffix, "/") {
			continue
		}
		if inUse[img.ref] || img.id != "" && inUse[img.id] {
			retained[img.ref] = true
			continue
		}
		switch {
		case strings.HasPrefix(img.tag, "pr-"):
			remove = append(remove, img.ref)
		case strings.HasSuffix(img.tag, "-build"):
			builds = append(builds, img)
		case counts[img.repository] < keep:
			counts[img.repository]++
			retained[img.ref] = true
		default:
			remove = append(remove, img.ref)
		}
	}
	for _, img := range builds {
		if !retained[strings.TrimSuffix(img.ref, "-build")] {
			remove = append(remove, img.ref)
		}
	}
	return remove
}

func pruneImages(a *app.App, j app.Job, h *store.Row) []string {
	apps := Resources(a.DB, h, "applications")
	if len(apps) == 0 {
		return nil
	}
	containers, err := remote.Run(j.Context, a.Remote, h, "docker ps -a --format '{{.Image}}'")
	if err != nil {
		return nil
	}
	used := map[string]bool{}
	for line := range strings.SplitSeq(containers, "\n") {
		used[line] = true
	}
	images := readImages(remote.Try(j.Context, a.Remote, h, "docker images --format '{{.Repository}}#{{.Tag}}#{{.CreatedAt}}#{{.Digest}}#{{.ID}}' --digests"))
	st := app.SettingsOf(a.DB, h)
	var out, refs []string
	for _, r := range apps {
		if a.DB.Exists("application_deployment_queues", "application_id=? AND status IN ('queued','in_progress') AND updated_at>=?", r.ID(), store.Now().Add(-time.Duration(st.Int("dynamic_timeout"))*time.Second)) {
			continue
		}
		prefix := r.Str("docker_registry_image_name")
		if prefix == "" {
			prefix = r.UUID()
		}
		keep := 0
		if !st.Bool("disable_application_image_retention") {
			keep = 2
			if settings := a.DB.One("application_settings", "application_id=?", r.ID()); settings != nil && !settings.Null("docker_images_to_keep") {
				keep = int(settings.Int("docker_images_to_keep"))
			}
		}
		for _, ref := range expiredImages(images, used, prefix, keep) {
			refs = append(refs, remote.Quote(ref))
		}
	}
	for batch := range slices.Chunk(refs, 50) {
		out = append(out, "docker rmi -- "+strings.Join(batch, " ")+" 2>/dev/null || true")
	}
	return out
}
