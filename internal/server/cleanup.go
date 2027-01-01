package server

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

const (
	// A command that hangs fails the cleanup before its job ends without a result.
	cleanupTimeout  = 10 * time.Minute
	cleanupDeadline = 9 * time.Minute
	cleanupWait     = time.Minute // before a manual cleanup tries again while another one runs
	buildCachePrune = "docker builder prune, docker buildx prune"
)

// cleanup runs a scheduled or a manual cleanup and records it.
func cleanup(a *app.App, j app.Job, s *store.Row) error {
	manual := j.Bool("manual")
	if !lockCleanup(a, s) {
		if !manual {
			j.Args["task_result"] = "skipped"
			return nil
		}
		// One full cleanup may hold the lock.
		until := j.Int("until")
		if until == 0 {
			until = store.Now().Add(cleanupTimeout + 3*cleanupWait).Unix()
			j.Args["until"] = until
		}
		if store.Now().Unix() > until {
			return errors.New("Another Docker cleanup still runs on this server.")
		}
		return app.Later{After: cleanupWait, Args: j.Args}
	}
	defer unlockCleanup(a, s)
	x := a.DB.Create("docker_cleanup_executions", payload{"server_id": s.ID()})
	message, log, err := recordedCleanup(a, j, s)
	status := "success"
	if err != nil {
		status, message = "failed", err.Error()
	}
	finishCleanup(a, s, x, status, message, log)
	if errors.Is(err, errNotFunctional) {
		return nil
	}
	return err
}

var errNotFunctional = errors.New("Server is not functional (unreachable, unusable, or disabled)")

func recordedCleanup(a *app.App, j app.Job, s *store.Row) (string, []any, error) {
	if !app.Functional(a.DB, s) || Transferred(s) {
		return "", nil, errNotFunctional
	}
	st, manual := app.SettingsOf(a.DB, s), j.Bool("manual")
	before := diskUsage(j.Context, a, s)
	forced := manual || st.Bool("force_docker_cleanup")
	if !forced && before != "" && before != "0" && store.ToInt(before) < st.Int("docker_cleanup_threshold") {
		return "No cleanup needed for " + s.Str("name"), nil, nil
	}
	log, kept, err := removeUnused(a, j, s, manual)
	if err != nil {
		return "", log, err
	}
	message := "Docker cleanup job executed successfully, but no disk usage could be determined."
	if forced || before != "" && before != "0" {
		after := diskUsage(j.Context, a, s)
		usage := "Disk usage before: " + before + "%, Disk usage after: " + after + "%."
		saved := store.ToInt(before) - store.ToInt(after)
		switch {
		case manual:
			message = "Manual Docker cleanup job executed successfully. " + usage
		case forced:
			message = "Forced Docker cleanup job executed successfully. " + usage
		case after != "" && saved > 0:
			message = fmt.Sprintf("Saved %d%% disk space. %s", saved, usage)
		default:
			message = "Docker cleanup job executed successfully, but no disk space was saved. " + usage
		}
	}
	return strings.TrimSpace(message + " " + kept), log, nil
}

// cleanupAfterStop frees space when the disk is full. A cleanup that runs already does the same work.
func cleanupAfterStop(a *app.App, j app.Job, s *store.Row) error {
	if !app.Functional(a.DB, s) || !lockCleanup(a, s) {
		return nil
	}
	defer unlockCleanup(a, s)
	if used := diskUsage(j.Context, a, s); used != "" && store.ToInt(used) < app.SettingsOf(a.DB, s).Int("docker_cleanup_threshold") {
		return nil
	}
	_, _, err := removeUnused(a, j, s, false)
	return err
}

func lockCleanup(a *app.App, s *store.Row) bool {
	_, busy := a.ServerProgress.LoadOrStore("docker-cleanup:"+s.UUID(), true)
	return !busy
}
func unlockCleanup(a *app.App, s *store.Row) { a.ServerProgress.Delete("docker-cleanup:" + s.UUID()) }

func diskUsage(ctx context.Context, a *app.App, s *store.Row) string {
	return strings.TrimSpace(remote.Try(ctx, a.Remote, s, `df -P / | awk 'NR==2 {gsub(/%/,"",$5); print $5}'`))
}

func finishCleanup(a *app.App, s, x *store.Row, status, message string, log []any) {
	values := payload{"status": status, "message": message, "finished_at": store.Now()}
	if log != nil {
		values["cleanup_log"] = log
	}
	a.DB.Update(x, values)
	a.Events.Send(app.Message{Team: s.Int("team_id"), Type: "docker_cleanup_done", UUID: s.UUID()})
	if !a.Jobs.Has("notify") {
		return
	}
	notice := payload{"server": s.ID(), "team": s.Int("team_id"), "event": "docker_cleanup_" + status, "message": message}
	if status == "failed" {
		notice["message"] = "Docker cleanup job failed with the following error: " + message
	}
	a.Jobs.Push("notify", notice)
}

// Recover closes the records of cleanups that a stopped process left behind. It runs once before the workers start.
func Recover(a *app.App) {
	for _, x := range a.DB.All("docker_cleanup_executions", "status='running' AND finished_at IS NULL") {
		const message = "Docker cleanup was interrupted: its worker stopped before the cleanup finished."
		if s := a.DB.Find("servers", x.Int("server_id")); s != nil {
			finishCleanup(a, s, x, "failed", message, nil)
		} else {
			a.DB.Update(x, payload{"status": "failed", "message": message, "finished_at": store.Now()})
		}
	}
}

// removeUnused returns its log and why it kept the build cache, if it did.
func removeUnused(a *app.App, j app.Job, s *store.Row, pruneCache bool) ([]any, string, error) {
	db, st := a.DB, app.SettingsOf(a.DB, s)
	ctx, cancel := context.WithTimeout(j.Context, cleanupDeadline)
	defer cancel()
	log, kept := []any{}, ""
	skip := func(command, output string) { log = append(log, payload{"command": command, "output": output}) }
	apps := append(Resources(db, s, "applications"), additionalApplications(db, s)...)
	commands := expiredImageCommands(ctx, a, s, apps)
	commands = append(commands, `docker ps -a --filter status=created --filter status=exited --filter status=dead --filter label=coolify.managed=true --format '{{.ID}} coolify.proxy={{.Label "coolify.proxy"}} coolify.type={{.Label "coolify.type"}}' | grep -v -E 'coolify\.proxy=true |coolify\.type=(database|application|service)$' | awk '{print $1}' | xargs -r docker rm`)

	active := db.One("application_deployment_queues", "(server_id=? OR build_server_id=?) AND status IN ('queued','in_progress') AND updated_at>=?", s.ID(), s.ID(), store.Now().Add(-time.Duration(st.Int("dynamic_timeout"))*time.Second))
	// Docker 29 drops the lease of a running download when it prunes images, and the download fails.
	if active != nil || db.Value("SELECT 1 FROM jobs WHERE kind IN ('start_service','restart_service','deploy_service_application','database_start','database_restart') AND run_at<=?", store.Now().UnixMilli()) != nil {
		skip("docker image prune -f", "Skipped: untagged images stay because a deployment or a start may download images now.")
	} else {
		commands = append(commands, "docker image prune -f")
	}
	commands = append(commands, unusedImages(apps, a.HelperImage+":"+a.HelperTag(), a.RcloneImage()))
	if active != nil && !pruneCache {
		kept = "Skipped: the build cache was not pruned because deployment " + active.Str("deployment_uuid") + " is queued or running on this server."
		skip(buildCachePrune, kept)
	} else {
		commands = append(commands, "docker builder prune -af", remote.RailpackHelper(a.HelperImage+":"+a.HelperTag(), remote.RailpackPrune))
	}
	commands = append(commands, oldHelperImages(a.HelperTag()))
	if j.Bool("delete_unused_volumes") {
		commands = append(commands, "docker volume prune -af")
	}
	if j.Bool("delete_unused_networks") {
		commands = append(commands, "docker network prune -f")
	}
	for _, command := range commands {
		out, err := remote.Run(ctx, a.Remote, s, command)
		if ctx.Err() != nil {
			return log, kept, fmt.Errorf("Docker cleanup did not finish within %.0f seconds. The remaining cleanup commands were not run.", cleanupDeadline.Seconds())
		}
		if err == nil {
			log = append(log, payload{"command": command, "output": out})
		}
	}
	a.Cleaned(s)
	return log, kept, nil
}

// unusedImages removes every image that no container uses, except images of applications, the current helper, the
// rclone image of storage transfers, and images with our label. An image pulled by digest is listed as repo@digest.
func unusedImages(apps []*store.Row, keep ...string) string {
	var repositories []string
	for _, r := range apps {
		if name := regexp.QuoteMeta(imageRepository(r)); !slices.Contains(repositories, name) {
			repositories = append(repositories, name)
		}
	}
	filter := "grep -v '<none>'"
	if len(repositories) > 0 {
		filter += " | grep -v -E " + remote.Quote("^("+strings.Join(repositories, "|")+")[_:@].+")
	}
	for i, image := range keep {
		keep[i] = "(" + listedImage(image) + ")"
	}
	return "docker images --digests --format '{{if eq .Tag \"<none>\"}}{{.Repository}}@{{.Digest}}{{else}}{{.Repository}}:{{.Tag}}{{end}}' | " + filter + " | grep -v -E " + remote.Quote(strings.Join(keep, "|")) +
		` | xargs -r -I {} sh -c 'docker inspect --format "{{index .Config.Labels \"coolify.managed\"}}" "{}" 2>/dev/null | grep -q true || docker rmi "{}" 2>/dev/null' || true`
}

var imageRegistry = regexp.MustCompile(`^(?:[^/]*[.:][^/]*|localhost)/`)

// listedImage matches the image in the output of docker images, with any registry before its name.
func listedImage(image string) string {
	if _, digest, ok := strings.Cut(image, "@"); ok {
		return "@" + regexp.QuoteMeta(digest) + "$"
	}
	name := strings.TrimPrefix(imageRegistry.ReplaceAllString(image, ""), "library/")
	if !strings.Contains(name[strings.LastIndex(name, "/")+1:], ":") {
		name += ":latest"
	}
	return "(^|/)" + regexp.QuoteMeta(name) + "$"
}

// oldHelperImages removes images that carry our label, which unusedImages keeps. Docker keeps the ones in use.
func oldHelperImages(version string) string {
	return "docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '(^|/)coollabsio/(coolify-helper|coolify-realtime|sentinel):' | grep -v -E " +
		remote.Quote(":<none>$|(^|/)coollabsio/coolify-helper:"+regexp.QuoteMeta(version)+"$") + " | xargs -r docker rmi 2>/dev/null || true"
}

func imageRepository(r *store.Row) string {
	if name := r.Str("docker_registry_image_name"); name != "" {
		return name
	}
	return r.UUID()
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

func expiredImageCommands(ctx context.Context, a *app.App, h *store.Row, apps []*store.Row) []string {
	if len(apps) == 0 {
		return nil
	}
	containers, err := remote.Run(ctx, a.Remote, h, "docker ps -a --format '{{.Image}}'")
	if err != nil {
		return nil
	}
	used := map[string]bool{}
	for line := range strings.SplitSeq(containers, "\n") {
		used[line] = true
	}
	images := readImages(remote.Try(ctx, a.Remote, h, "docker images --format '{{.Repository}}#{{.Tag}}#{{.CreatedAt}}#{{.Digest}}#{{.ID}}' --digests"))
	st := app.SettingsOf(a.DB, h)
	var out, refs []string
	for _, r := range apps {
		if a.DB.Exists("application_deployment_queues", "application_id=? AND status IN ('queued','in_progress') AND updated_at>=?", r.ID(), store.Now().Add(-time.Duration(st.Int("dynamic_timeout"))*time.Second)) {
			continue
		}
		keep := 0
		if !st.Bool("disable_application_image_retention") {
			keep = 2
			if settings := a.DB.One("application_settings", "application_id=?", r.ID()); settings != nil && !settings.Null("docker_images_to_keep") {
				keep = int(settings.Int("docker_images_to_keep"))
			}
		}
		for _, ref := range expiredImages(images, used, imageRepository(r), keep) {
			refs = append(refs, remote.Quote(ref))
		}
	}
	for batch := range slices.Chunk(refs, 50) {
		out = append(out, "docker rmi -- "+strings.Join(batch, " ")+" 2>/dev/null || true")
	}
	return out
}
