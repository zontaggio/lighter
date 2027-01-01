package deploy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/compose"
	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/env"
	"github.com/zontaggio/lighter/internal/git"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

func LoadCompose(ctx context.Context, a *app.App, r *store.Row) (string, error) {
	s := app.ServerOf(a.DB, r)
	if s == nil {
		return "", errors.New("Server not found.")
	}
	run := func(script string) (string, error) {
		return remote.Run(ctx, a.Remote, s, "sh -c "+remote.Quote(script))
	}
	dir := "/tmp/" + store.NewID()
	o := git.Options{UUID: path.Base(dir), BaseDir: dir + "/checkout", OnlyCheckout: true, OnServer: true}
	ls, err := git.LsRemote(ctx, a, r, o)
	if err != nil {
		return "", err
	}
	probe := ls.Commands + " " + remote.Quote("refs/heads/"+r.Str("git_branch"))
	if ls.Git != "git" {
		probe = "sh -c " + remote.Quote(probe)
	}
	if _, err = remote.Run(ctx, a.Remote, s, probe); err != nil {
		return "", composeReadError(a, r, err, true)
	}
	cmd, err := git.Import(ctx, a, r, o)
	if err != nil {
		return "", err
	}
	defer remote.Try(context.WithoutCancel(ctx), a.Remote, s, "rm -rf "+dir)
	file := remote.Quote(strings.TrimPrefix(path.Join(r.Str("base_directory"), r.Str("docker_compose_location")), "/"))
	// A lazy fetch after this shell exits would lose its temporary SSH key.
	partial := cmd.Git == "git"
	flags := " clone --quiet "
	if partial {
		flags += "--filter=blob:none "
	}
	clone := strings.Replace(cmd.Commands, " clone ", flags, 1)
	script := "cd " + dir + " || exit 1; exec 3>&1; exec >&2 && " + clone + " && cd " + remote.Quote(o.BaseDir) + ` && git read-tree HEAD && git ls-files -s | while read -r mode object stage path; do if [ "$mode" = 160000 ]; then case ` + file + ` in "$path"/*) ` + cmd.Git + ` submodule update --init --recursive --depth=1 -- "$path" >/dev/null || exit 1 ;; esac; fi; done && cd ` + o.BaseDir + ` && exec >&3 3>&- && { file=` + file + `; ` + enterSubmodule + ` git ls-tree HEAD -- "$file" | { read -r mode type object path; case "$mode" in 100644|100755) ;; 120000) echo 'The Docker Compose file is a symbolic link.' >&2; exit 1 ;; *) echo 'No such file' >&2; exit 1 ;; esac; if [ "$(git cat-file -s "$object" </dev/null)" -gt 5242880 ]; then echo '__COOLIFY_COMPOSE_TOO_LARGE__'; else git cat-file blob "$object" </dev/null; fi; }; }`
	raw, err := remote.Run(ctx, a.Remote, s, "mkdir -m 700 "+dir, "sh -c "+remote.Quote(script))
	if err != nil {
		return "", composeReadError(a, r, err, false)
	}
	if raw == "" {
		return "", composeReadError(a, r, nil, false)
	}
	if raw == "__COOLIFY_COMPOSE_TOO_LARGE__" || len(raw) > maxComposeSize {
		return "", errors.New("compose file exceeds 5 MiB")
	}
	if m, e := doc.ParseMap(raw); e == nil && m.Has("include") {
		// Includes can reference any tracked file. Hydrate the partial clone before flattening.
		if partial {
			if _, err = run("cd " + remote.Quote(o.BaseDir) + " && git fetch --refetch --no-filter origin"); err != nil {
				return "", composeReadError(a, r, err, false)
			}
		}
		base := strings.TrimPrefix(path.Clean("/"+r.Str("base_directory")), "/")
		name, err := repositoryPath(base, strings.TrimPrefix(r.Str("docker_compose_location"), "/"))
		if err != nil {
			return "", err
		}
		return flatten(o.BaseDir, dir+"/flat", composeFile{name, base}, run)
	}
	return raw, nil
}

// Only pass recognized Git diagnostics to the page. SSH stderr can include
// the complete command, including private keys or authorization headers.
type ComposeReadError string

func (e ComposeReadError) Error() string { return string(e) }

var gitStatusError = regexp.MustCompile(`The requested URL returned error: [0-9]{3}`)

func composeReadError(a *app.App, r *store.Row, err error, source bool) error {
	where := fmt.Sprintf("%s (branch: %s)", path.Join("/", r.Str("base_directory"), r.Str("docker_compose_location")), r.Str("git_branch"))
	if err == nil {
		return ComposeReadError("Docker Compose file at " + where + " is empty.")
	}
	text := err.Error()
	message := "Failed to read the Docker Compose file from the repository."
	if source {
		message = "Failed to read Git source. Please verify repository access and try again."
	}
	switch {
	case !source && strings.HasSuffix(text, "The Docker Compose file is a symbolic link."):
		message = "Docker Compose file at " + where + " is a symbolic link."
	case !source && strings.HasSuffix(text, "No such file"):
		message = "Docker Compose file not found at: " + where
	case strings.Contains(text, "Connection reset by peer") || strings.Contains(text, "early EOF"):
		message += " The connection to the Git host broke while the server downloaded the repository."
		if strings.Contains(text, "Connection reset by peer") {
			message += " Connection reset by peer."
		}
		if !a.DB.One("application_settings", "application_id=?", r.ID()).Bool("is_git_shallow_clone_enabled") {
			message += " Try to set Clone depth to Shallow clone."
		}
	case gitStatusError.MatchString(text):
		message += " " + gitStatusError.FindString(text)

	case strings.Contains(text, "Permission denied (publickey)"):
		message += " Permission denied (publickey)."
	case strings.Contains(text, "Repository not found"):
		message += " Repository not found."
	}
	slog.Warn("Compose load failed", "application", r.UUID(), "message", message)
	return ComposeReadError(message)
}

var forkFileFlag = regexp.MustCompile(`(?:^|\s)(?:-[^-\s]*f|--(?:file|env-file|project-directory)(?:=|\s|$))`)
var customCompose = regexp.MustCompile(`^docker compose (?:--profile(?:=| )[a-zA-Z0-9][a-zA-Z0-9_.-]* )*(?:up|build|pull)(?: [a-zA-Z0-9_.=-]+)*$`)

func previewComposeCommand(cmd string) bool {
	return customCompose.MatchString(cmd) && !forkFileFlag.MatchString(cmd)
}

func (d *deployment) fork() bool {
	return d.pr != 0 && (d.preview == nil || !d.preview.Bool("is_same_repository"))
}

// Installed by resource, which also owns the clone and migration jobs.
var EnsureComposeFiles func(context.Context, *app.App, *store.Row, []*store.Row, func(string, string)) int

func (d *deployment) composePack() {
	d.checkout(d.resolve())
	file := path.Join(d.work, d.r.Str("docker_compose_location"))
	if !safePath.MatchString(file) || !strings.HasPrefix(file, d.work+"/") {
		fail("Invalid compose location.")
	}
	var raw string
	if d.fork() || d.pr != 0 && d.s.Bool("is_raw_compose_deployment_enabled") {
		text, err := LoadCompose(d.ctx, d.a, d.r)
		if err != nil {
			fail(err.Error())
		}
		raw = text
	} else {
		raw = d.helper("file=" + remote.Quote(file) + "; root=" + remote.Quote(d.root) + `; if [ -L "$file" ]; then echo __COOLIFY_COMPOSE_SYMLINK__; elif [ ! -f "$file" ]; then echo __COOLIFY_COMPOSE_NOT_FOUND__; else case "$(realpath "$file")" in "$root"/*) if [ "$(stat -c %s "$file")" -gt 5242880 ]; then echo __COOLIFY_COMPOSE_TOO_LARGE__; else cat "$file"; fi ;; *) echo __COOLIFY_COMPOSE_SYMLINK__ ;; esac; fi`)
	}
	parsed, err := doc.ParseMap(raw)
	if err == nil && parsed.Has("include") && !d.fork() {
		main := composeFile{strings.TrimPrefix(file, d.root+"/"), strings.TrimPrefix(strings.TrimPrefix(d.work, d.root), "/")}
		raw, err = flatten(d.root, "/artifacts/flat-"+d.id, main, func(cmd string) (string, error) { return d.helper(cmd), nil })
		if err != nil {
			fail(err.Error())
		}
		parsed, err = doc.ParseMap(raw)
	}
	if err != nil || parsed.Map("services").Len() == 0 || strings.Contains(raw, "!override") || strings.Contains(raw, "!reset") {
		fail("Invalid Docker Compose file.")
	}
	if err := compose.Validate(parsed); err != nil {
		fail(err.Error())
	}
	if err := env.CheckCompose(d.a.DB, d.r, d.r.Str("docker_compose_raw"), raw, true); err != nil {
		fail(err.Error())
	}
	if err := checkBuildContexts(parsed.Map("services"), d.r.Str("base_directory"), d.r.Str("docker_compose_location")); err != nil {
		fail(err.Error())
	}
	if d.fork() {
		if parsed.Has("include") {
			fail("External Compose files not allowed in previews.")
		}
		for _, key := range parsed.Map("services").Keys() {
			svc := parsed.Map("services").Map(key)
			if svc.Has("label_file") || svc.Map("extends").Has("file") {
				fail("External service files not allowed in previews.")
			}
		}
	}
	if d.s.Bool("is_raw_compose_deployment_enabled") {
		dirs, err := compose.PrepareRaw(parsed, d.uuid, d.dir)
		if err != nil {
			fail(err.Error())
		}
		raw = doc.Dump(parsed, 10, 2)
		if !d.fork() {
			for _, dir := range dirs {
				d.call(d.server, "mkdir -p -- "+remote.Quote(dir)+" > /dev/null 2>&1 || true", true)
			}
		}
	}
	// Keep the preview checkout off the row saved by the completion hook.
	source := d.r
	if d.pr == 0 {
		d.a.DB.Update(d.r, map[string]any{"docker_compose_raw": raw})
		if d.pr == 0 && !d.r.Null("docker_compose_image_overrides") {
			var active any // an image that the file now names itself ends its override
			if left := compose.ImageOverrides(d.r); len(left) > 0 {
				active = left
			}
			d.a.DB.Update(d.r, map[string]any{"docker_compose_image_overrides": active})
		}
	} else {
		source = d.a.DB.Find("applications", d.r.ID()).Set("docker_compose_raw", raw)
	}
	if !d.s.Bool("is_preserve_repository_enabled") {
		d.helper("rm -fr " + d.root + "/.git")
	}
	m := d.parseCompose(source)
	services := m.Map("services")
	var prefix string
	for _, k := range d.builtins.Keys() {
		if val := d.builtins.Str(k); val != "" {
			prefix += k + "=" + remote.Quote(val) + " "
		}
	}
	build := []string{"COOLIFY_URL=" + env.Bash(d.builtins.Str("COOLIFY_URL")), "COOLIFY_FQDN=" + env.Bash(d.builtins.Str("COOLIFY_FQDN"))}
	d.serviceNames = doc.New()
	for _, name := range services.Keys() {
		key := "SERVICE_NAME_" + strings.ToUpper(strings.NewReplacer("-", "_", ".", "_").Replace(name))
		d.serviceNames.Set(key, name)
		build = append(build, key+"="+env.Bash(name))
	}
	vars, _ := d.buildEnv()
	for _, key := range vars.Keys() {
		if !d.builtins.Has(key) {
			build = append(build, key+"="+env.Bash(vars.Str(key)))
		}
	}
	fingerprint := d.fingerprint(build, prefix, raw)
	var paths, images []string
	for _, name := range services.Keys() {
		svc := services.Map(name)
		if !svc.Has("build") {
			continue
		}
		b := svc.Map("build")
		if b == nil {
			b = doc.New("context", svc.Str("build"))
			svc.Set("build", b)
		}
		if labels := b.Map("labels"); labels != nil {
			labels.Set("coolify.build-fingerprint", fingerprint)
		} else {
			b.Set("labels", append(b.List("labels"), "coolify.build-fingerprint="+fingerprint))
		}
		images = append(images, svc.Str("image"))
		context := b.Str("context")
		if context == "" {
			context = "."
		}
		paths = append(paths, context)
		dockerfile := b.Str("dockerfile")
		if dockerfile == "" {
			dockerfile = "Dockerfile"
		}
		if !b.Has("dockerfile_inline") {
			if path.IsAbs(dockerfile) {
				paths = append(paths, dockerfile)
			} else {
				paths = append(paths, strings.TrimRight(context, "/")+"/"+dockerfile)
			}
		}
		for _, v := range b.List("additional_contexts") {
			_, p, ok := strings.Cut(store.String(v), "=")
			if !ok && d.fork() {
				fail("Unverified build context.")
			}
			if !strings.HasPrefix(p, "service:") {
				paths = append(paths, p)
			}
		}
		if extra := b.Map("additional_contexts"); extra != nil {
			for _, k := range extra.Keys() {
				if p := extra.Str(k); !strings.HasPrefix(p, "service:") {
					paths = append(paths, p)
				}
			}
		}
		if d.fork() && b.Has("additional_contexts") && b.Map("additional_contexts") == nil && b.List("additional_contexts") == nil {
			fail("Unverified build contexts.")
		}

	}
	if d.s.Bool("use_build_secrets") && vars.Len() > 0 {
		if d.s.Bool("is_raw_compose_deployment_enabled") {
			d.log("Build secrets are configured. Ensure your docker-compose file includes build.secrets configuration for services that need them.", "stdout", "")
		} else {
			composeSecrets(m, vars.Keys(), d.hash(vars))
			d.log("Added build secrets configuration to docker-compose file (using environment variables).", "stdout", "")
		}
	}
	d.compose = doc.Dump(m, 10, 4)
	if d.s.Bool("is_raw_compose_deployment_enabled") {
		d.compose = raw
	}
	d.call(d.builder, "docker exec "+d.id+" rm -f "+file, false)
	if err := remote.Input(d.ctx, d.a.Remote, d.builder, sudo(d.builder, "docker exec -i "+d.id+" tee "+file+" > /dev/null"), d.compose); err != nil {
		fail(err.Error())
	}
	if d.fork() && len(paths) > 0 {
		secrets := m.Map("secrets")
		for _, key := range secrets.Keys() {
			if p := secrets.Map(key).Str("file"); p != "" {
				paths = append(paths, p)
			}
		}
		d.checkPaths(paths)
	}
	d.helper(write("/artifacts/build-time.env", strings.Join(build, "\n")))
	common := " --project-name " + d.name + " --project-directory " + d.work + " -f " + file
	buildCmd := "DOCKER_BUILDKIT=1 " + prefix + " docker compose --env-file /artifacts/build-time.env" + common + " build --pull"
	if d.q.Bool("force_rebuild") {
		buildCmd += " --no-cache"
	}
	if custom := d.r.Str("docker_compose_custom_build_command"); custom != "" {
		if d.q.Bool("force_rebuild") && !noCacheFlag.MatchString(custom) {
			custom = buildOptions(custom, "--no-cache")
		}
		buildCmd = d.custom(custom, file, "/artifacts/build-time.env")
	}
	keys := vars.Keys()
	if !d.s.Bool("use_build_secrets") {
		keys = nil
		var flags []string
		for _, k := range vars.Keys() {
			if !d.builtins.Has(k) {
				keys = append(keys, k)
				flags = append(flags, "--build-arg "+remote.Quote(k))
			}
		}
		buildCmd = buildOptions(buildCmd, strings.Join(flags, " "))
	}
	if d.reuseCompose(services, fingerprint) {
		d.log("Images found with the same Git Commit SHA and build inputs. Build step skipped.", "stdout", "")
	} else {
		if len(keys) > 0 && !d.s.Bool("is_raw_compose_deployment_enabled") && d.s.Bool("inject_build_args_to_dockerfile") {
			d.composeDockerfiles(services, keys)
		}
		d.helper(buildCmd)
	}
	if d.pr != 0 {
		for _, image := range images {
			d.inspectLabels(image)
		}
	}
	d.preserveCheckout()
	d.runtime()
	cmd := prefix + " docker compose --env-file " + d.work + "/.env" + common
	d.pullCompose(services, images, cmd)
	d.scanCompose(m, file)
	d.startDeploy()
	d.old()
	d.log("Starting new application.", "stdout", "")
	network := d.uuid
	if d.pr != 0 {
		network += fmt.Sprint("-", d.pr)
	}
	n := remote.Quote(network)
	if !d.swarm {
		d.host("docker network inspect " + n + " >/dev/null 2>&1 || docker network create --attachable " + n + " >/dev/null || true")
		d.host("docker network connect --gw-priority -1 " + n + " coolify-proxy >/dev/null 2>&1 || docker network connect " + n + " coolify-proxy >/dev/null 2>&1 || true")
	}
	mounts := d.host("docker ps -aq --filter " + remote.Quote("label=com.docker.compose.project="+d.uuid) + ` | xargs -r docker inspect --format '{"name":{{json .Name}},"service":{{json (index .Config.Labels "com.docker.compose.service")}},"imageVolumes":{{json .Config.Volumes}},"mounts":{{json .Mounts}}}' 2>/dev/null || true`)
	if mounts != "" && d.pr == 0 {
		known := map[string]bool{}
		for _, v := range d.a.DB.All("local_persistent_volumes", "resource_type=? AND resource_id=?", app.Class("applications"), d.r.ID()) {
			known[v.Str("name")] = true
		}
		for _, old := range compose.RemovedMounts(mounts, d.uuid, services, "", known) {
			d.log(old.Message(), "stdout", "")
			d.call(d.server, "docker stop "+remote.Quote(old.Container), true)
			d.host(remote.RemoveContainer(old.Container))
		}
	}
	if EnsureComposeFiles != nil && !d.fork() {
		files := d.files()
		for _, f := range files {
			f.Set("fs_path", d.filePath(f))
		}
		EnsureComposeFiles(d.ctx, d.a, d.server, files, func(message, stream string) { d.log(message, stream, "") })
	}
	custom := d.r.Str("docker_compose_custom_start_command")
	if custom == "" {
		d.helper(cmd + " up -d")
	}
	if err := d.save(); err != nil {
		fail(err.Error())
	}
	d.persisted = false
	if custom != "" {
		d.helper(d.custom(custom, file, d.work+"/.env"))
	}
	d.log("New container started.", "stdout", "")
}

var (
	composeCommand     = regexp.MustCompile(`docker\s+compose`)
	composeFileFlag    = regexp.MustCompile(`(?:^|\s)(?:-f(?:[=\s./~]|$)|--file(?:=|\s))`)
	composeEnvFlag     = regexp.MustCompile(`(?:^|\s)--env-file(?:=|\s)`)
	composeProjectFlag = regexp.MustCompile(`(?:^|\s)--project-directory(?:=|\s)`)
	composeBuild       = regexp.MustCompile(` (?:builder build|buildx build|build)(?:\s|$)`)
	noCacheFlag        = regexp.MustCompile(`(?:^|\s)--no-cache(?:[\s=]|$)`)
)

// scanCompose checks the image of each service before the running containers stop. Compose must not pull another image
// for a service that was checked.
func (d *deployment) parseCompose(source *store.Row) *doc.Map {
	m, err := compose.ParseWithWarnings(d.a.DB, source, d.pr, d.commit, func(w string) { d.log("Warning: "+w, "stdout", "") })
	if err != nil {
		fail(err.Error())
	}
	if d.pr == 0 && d.a.Jobs.Has("server_files_from_server") && d.a.DB.Exists("local_file_volumes", "resource_type=? AND resource_id=?", app.Class("applications"), d.r.ID()) {
		d.a.Jobs.Push("server_files_from_server", map[string]any{"table": "applications", "id": d.r.ID()})
	}
	return m
}

func (d *deployment) pullCompose(services *doc.Map, built []string, cmd string) {
	if d.builder == d.server && !d.r.Blank("docker_compose_custom_build_command") {
		return
	}
	var names []string
	for _, name := range services.Keys() {
		svc := services.Map(name)
		if image := svc.Str("image"); image != "" && !svc.Has("build") && !slices.Contains(built, image) {
			names = append(names, remote.Quote(name))
		}
	}
	if len(names) == 0 {
		return
	}
	pull := " pull --ignore-buildable " + strings.Join(names, " ")
	if d.builder == d.server {
		d.helper(cmd + pull)
		return
	}
	if err := d.save(); err != nil {
		fail(err.Error())
	}
	d.host("docker compose --env-file " + d.dir + "/.env --project-name " + d.name + " --project-directory " + d.dir + " -f " + d.composePath() + pull)
}

func (d *deployment) scanCompose(m *doc.Map, file string) {
	d.stayBlocked()
	services := m.Map("services")
	names := d.gate.Images(services)
	images := slices.Compact(slices.Sorted(maps.Values(names)))
	d.started = images
	if d.r.Blank("docker_compose_custom_build_command") {
		d.pins("Pulling the scanned builds of the security update.", images...)
	}
	if !d.gate.Applies() {
		return
	}
	check := func(err error) {
		if err != nil {
			d.blocked(err)
		}
	}
	if !d.r.Blank("docker_compose_custom_build_command") || !d.r.Blank("docker_compose_custom_start_command") {
		check(d.gate.Skip("custom_command"))
		return
	}
	local := map[string]bool{}
	for _, image := range images {
		d.gate.Local = false
		_, err := d.gate.Check(d.ctx, image)
		check(err)
		local[image] = d.gate.Local
	}
	if len(names) < services.Len() {
		check(d.gate.Skip("unknown"))
	}
	if d.s.Bool("is_raw_compose_deployment_enabled") {
		return
	}
	changed := false
	for name, image := range names {
		if local[image] {
			services.Map(name).Set("pull_policy", "never")
			changed = true
		}
	}
	if !changed {
		return
	}
	d.compose = doc.Dump(m, 10, 4)
	d.call(d.builder, "docker exec "+d.id+" rm -f "+file, false)
	if err := remote.Input(d.ctx, d.a.Remote, d.builder, sudo(d.builder, "docker exec -i "+d.id+" tee "+file+" > /dev/null"), d.compose); err != nil {
		fail(err.Error())
	}
}

func (d *deployment) custom(cmd, file, envFile string) string {
	return "cd " + d.work + " && " + composeFlags(cmd, file, envFile, d.work)
}

func composeFlags(cmd, file, envFile, work string) string {
	if loc := composeCommand.FindStringIndex(cmd); loc != nil {
		flags := ""
		if !composeFileFlag.MatchString(cmd) {
			flags += " -f " + file
		}
		if !composeEnvFlag.MatchString(cmd) {
			flags += " --env-file " + envFile
		}
		if work != "" && !composeProjectFlag.MatchString(cmd) {
			flags += " --project-directory " + work
		}
		cmd = cmd[:loc[0]] + "docker compose" + flags + cmd[loc[1]:]
	}
	return cmd
}

// ComposePreview shows the saved command with generated paths but never
// includes a build variable's value.
func ComposePreview(db *store.DB, r *store.Row, build bool) string {
	cmd, envFile := r.Str("docker_compose_custom_start_command"), "{workdir}/.env"
	if build {
		cmd, envFile = r.Str("docker_compose_custom_build_command"), "/artifacts/build-time.env"
	}
	if cmd == "" {
		return ""
	}
	file := "." + path.Join("/", r.Str("base_directory"), r.Str("docker_compose_location"))
	cmd = composeFlags(cmd, file, envFile, "")
	if build && !db.One("application_settings", "application_id=?", r.ID()).Bool("use_build_secrets") {
		var args []string
		for _, v := range db.All("environment_variables", "resourceable_type=? AND resourceable_id=? AND is_preview=0 AND is_buildtime=1 ORDER BY id", app.Class("applications"), r.ID()) {
			if k := v.Str("key"); valid.EnvKeyPattern.MatchString(k) {
				args = append(args, "--build-arg "+remote.Quote(k))
			}
		}
		cmd = buildOptions(cmd, strings.Join(args, " "))
	}
	return cmd
}

func buildOptions(cmd, options string) string {
	if loc := composeBuild.FindStringIndex(cmd); loc != nil && strings.TrimSpace(options) != "" {
		end := loc[0] + len(strings.TrimRight(cmd[loc[0]:loc[1]], " \t\n\r"))
		return cmd[:end] + " " + options + cmd[end:]
	}
	return cmd
}

var remoteContext = regexp.MustCompile(`(?i)^([a-z][a-z0-9+.-]*://|git@|service:|target:)`)

func buildContext(build any) string {
	switch b := build.(type) {
	case string:
		return b
	case *doc.Map:
		if !b.Has("context") {
			return "."
		}
		v, _ := b.Get("context").(string)
		return v
	}
	return ""
}

func composeDockerfile(build any) string {
	dir := buildContext(build)
	file := "Dockerfile"
	if b, ok := build.(*doc.Map); ok {
		if b.Has("dockerfile_inline") {
			return ""
		}
		if b.Has("dockerfile") {
			file, _ = b.Get("dockerfile").(string)
		}
	}
	if dir == "" || file == "" || strings.Contains(dir+file, "$") || remoteContext.MatchString(dir) {
		return ""
	}
	if path.IsAbs(file) {
		return file
	}
	return strings.TrimRight(dir, "/") + "/" + file
}

// Compose resolves contexts against the project directory, even for a nested -f file.
func checkBuildContexts(services *doc.Map, base, location string) error {
	base = path.Join("/", base)
	for _, name := range services.Keys() {
		dir := buildContext(services.Map(name).Get("build"))
		if dir == "" || path.IsAbs(dir) || remoteContext.MatchString(dir) || strings.Contains(dir, "$") {
			continue
		}
		p := path.Join(strings.TrimPrefix(base, "/"), dir)
		if p != ".." && !strings.HasPrefix(p, "../") {
			continue
		}
		message := fmt.Sprintf("The build context %q of service %q is outside the repository. Lighter runs Docker Compose in the base directory (%s), so relative paths resolve from the base directory.", dir, name, base)
		if sub := path.Dir(location); sub != "/" && sub != "." {
			message += " To resolve paths from the Compose file directory, set Base Directory to " + path.Join(base, sub) + " and Docker Compose Location to /" + path.Base(location) + "."
		}
		return errors.New(message)
	}
	return nil
}

func (d *deployment) buildPathCommand(paths []string) string {
	var args []string
	for _, p := range paths {
		absolute := path.Join(d.work, p)
		if strings.Contains(p, "$") || path.IsAbs(p) || strings.Contains(p, ":") || absolute != d.root && !strings.HasPrefix(absolute, d.root+"/") {
			fail("Build path outside repository.")
		}
		args = append(args, remote.Quote(p), remote.Quote(absolute))
	}
	return "root=$(realpath " + remote.Quote(d.root) + ") && cd " + remote.Quote(d.work) + " && found=inside && for path in " + strings.Join(args, " ") + `; do if [ -e "$path" ] || [ -L "$path" ]; then real=$(realpath "$path" 2>/dev/null); case "$real/" in "$root"/*) ;; *) found="outside $path"; break ;; esac; fi; done && echo "$found"`
}

func (d *deployment) checkPaths(paths []string) {
	out := d.helper(d.buildPathCommand(paths))
	if out != "inside" {
		fail("Build path outside repository.")
	}
}
func (d *deployment) fingerprint(build []string, prefix, rawCompose string) string {
	settings := doc.New()
	for _, k := range strings.Fields("git_repository git_branch git_commit_sha source_id source_type private_key_id build_pack is_static is_spa static_image base_directory publish_directory install_command build_command dockerfile dockerfile_location dockerfile_target_build docker_compose_location docker_compose_raw docker_compose_custom_build_command is_git_submodules_enabled is_git_lfs_enabled is_git_shallow_clone_enabled is_env_sorting_enabled use_build_secrets inject_build_args_to_dockerfile include_source_commit_in_build include_network_hosts_in_build disable_build_cache is_build_server_enabled custom_nginx_configuration") {
		row := d.r
		if !row.Has(k) {
			row = d.s
		}
		v := row.Get(k)
		if k == "docker_compose_raw" {
			v = rawCompose
		}
		if v == "" {
			v = nil
		}
		settings.Set(k, v)
	}
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	encoder.Encode([]any{settings, build, prefix})
	raw := strings.NewReplacer(`\u003c`, "<", `\u003e`, ">", `\u0026`, "&").Replace(strings.TrimSpace(buf.String()))
	return fmt.Sprintf("%x", sha256.Sum256([]byte(strings.ReplaceAll(string(raw), "/", `\/`))))
}

func (d *deployment) reuseCompose(services *doc.Map, fingerprint string) bool {
	if d.q.Bool("force_rebuild") || d.builder != d.server || d.pr != 0 || d.s.Bool("is_raw_compose_deployment_enabled") || !d.r.Blank("docker_compose_custom_build_command") || fingerprint == "" || d.commit == "" || d.commit == "HEAD" || d.remoteBuildSecret() {
		return false
	}
	var images []string
	for _, name := range services.Keys() {
		svc := services.Map(name)
		if !svc.Has("build") {
			continue
		}
		image := d.uuid + "_" + name + ":" + d.commit
		if svc.Str("image") != image {
			return false
		}
		images = append(images, remote.Quote(image))
	}
	if len(images) == 0 {
		return false
	}
	out := d.call(d.server, "docker image inspect --format '"+`{{ index .Config.Labels "coolify.build-fingerprint" }}`+"' "+strings.Join(images, " ")+" 2>/dev/null", true)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != len(images) {
		return false
	}
	for _, line := range lines {
		if strings.TrimSpace(line) != fingerprint {
			return false
		}
	}
	return true
}

func composeSecrets(m *doc.Map, keys []string, hash string) {
	secrets := m.Map("secrets")
	if secrets == nil {
		secrets = doc.New()
		m.Set("secrets", secrets)
	}
	for _, key := range keys {
		secrets.Set(key, doc.New("environment", key))
	}
	services := m.Map("services")
	for _, name := range services.Keys() {
		b := services.Map(name).Map("build")
		if b == nil {
			continue
		}
		list := b.List("secrets")
		for _, k := range keys {
			if !slices.Contains(list, any(k)) {
				list = append(list, k)
			}
		}
		b.Set("secrets", list)
		const arg = "COOLIFY_BUILD_SECRETS_HASH"
		if args := b.List("args"); len(args) > 0 {
			b.Set("args", append(args, arg+"="+hash))
		} else {
			args := b.Map("args")
			if args == nil {
				args = doc.New()
				b.Set("args", args)
			}
			args.Set(arg, hash)
		}
	}
}

func (d *deployment) composeDockerfiles(services *doc.Map, keys []string) {
	var args, mounts []string
	for _, k := range keys {
		if d.s.Bool("use_build_secrets") {
			mounts = append(mounts, "--mount=type=secret,id="+k+",env="+k)
		} else {
			args = append(args, "ARG "+k)
		}
	}
	if len(mounts) > 0 {
		args = []string{"ARG COOLIFY_BUILD_SECRETS_HASH"}
	}
	seen := map[string]bool{}
	for _, name := range services.Keys() {
		build := services.Map(name).Get("build")
		if build == nil {
			continue
		}
		file := composeDockerfile(build)
		if file == "" || path.IsAbs(file) || strings.ContainsAny(file, "\x00\r\n:") {
			d.log(composeArgWarning(name, build, keys), "stdout", "")
			continue
		}
		if seen[file] {
			continue
		}
		seen[file] = true
		d.checkPaths([]string{file})
		file = path.Join(d.work, file)
		raw := d.helper("cat " + remote.Quote(file))
		d.helper(write(remote.Quote(file), rewriteDockerfile(raw, args, mounts)))
		if len(mounts) > 0 {
			d.log("Modified Dockerfile for service "+name+" to use build secrets.", "stdout", "")
		} else {
			d.log(fmt.Sprintf("Added %d ARG declarations to Dockerfile for service %s.", len(args), name), "stdout", "")
		}
	}
}

func composeArgWarning(name string, build any, keys []string) string {
	b, _ := build.(*doc.Map)
	dir := buildContext(build)
	reason := "Lighter cannot inspect the build definition"
	switch {
	case b.Has("dockerfile_inline"):
		reason = "the service uses an inline Dockerfile (dockerfile_inline)"
	case strings.Contains(dir+b.Str("dockerfile"), "$"):
		reason = "the build context or Dockerfile path uses variables"
	case remoteContext.MatchString(dir):
		reason = "the build context is remote"
	}
	var names []string
	for _, k := range keys {
		if valid.EnvKeyPattern.MatchString(k) {
			names = append(names, k)
		}
	}
	slices.Sort(names)
	list := strings.Join(names[:min(len(names), 10)], ", ")
	if len(names) > 10 {
		list += fmt.Sprintf(" and %d more", len(names)-10)
	}
	return "Skipping ARG injection for service " + name + ": " + reason + ". Declare ARG in the Dockerfile for the variables you need: " + list + "."
}
