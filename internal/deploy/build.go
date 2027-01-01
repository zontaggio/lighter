package deploy

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/env"
	"github.com/zontaggio/lighter/internal/git"
	"github.com/zontaggio/lighter/internal/imagescan"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/valid"
)

var sha = regexp.MustCompile(`(?m)^([a-fA-F0-9]{40,64})\s`)
var legacyKey = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
var unsafeKey = regexp.MustCompile(`[^A-Za-z0-9_]`)

const nixpacksPlan = "the Nixpacks plan"

func (d *deployment) resolve() git.Options {
	d.refreshGitHubRepository()
	o := git.Options{UUID: d.id, GitType: d.q.Str("git_type"), Untrusted: d.fork()}
	if d.pr != 0 && o.GitType == "bitbucket" && (d.commit == "HEAD" || strings.TrimSpace(d.commit) == "") {
		// Bitbucket doesn't advertise pull request refs. A new webhook supplies the commit.
		db := d.a.DB
		prev := db.One(queues, `application_id=? AND pull_request_id=? AND id!=? AND "commit" NOT IN ('HEAD','') ORDER BY id DESC`, d.r.ID(), d.pr, d.q.ID())
		if prev == nil || invalidCommit(prev.Str("commit")) != "" {
			fail(fmt.Sprintf("Cannot find the commit of Bitbucket pull request #%d. Push a commit to the pull request and try again.", d.pr))
		}
		d.commit = prev.Str("commit")
		db.Update(d.q, map[string]any{"commit": d.commit})
	}
	cmd, err := git.LsRemote(d.ctx, d.a, d.r, o)
	if err != nil {
		fail(err.Error())
	}
	branch := "refs/heads/" + d.branch
	if d.pr != 0 {
		branch = d.branch
	}
	var out string
	if strings.HasPrefix(cmd.Git, "GIT_SSH_COMMAND=") {
		out = d.gitCommand(strings.TrimSuffix(cmd.Commands, "'")+" "+strings.TrimSuffix(strings.TrimPrefix(remote.Quote(remote.Quote(branch)), "'"), "'")+"'", 1)
	} else {
		_, port := git.Convert(d.r.Str("git_repository"))
		out = d.gitCommand(helperCommand(d.id, fmt.Sprintf(`GIT_SSH_COMMAND="ssh -F /root/.ssh/coolify_git_%s.config -o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=4 -p %d -o Port=%d -o LogLevel=ERROR" `, d.id, port, port)+cmd.Git+" ls-remote -- "+remote.Quote(cmd.FullRepoURL)+" "+remote.Quote(branch)), 1)
	}
	d.saveHosts(d.helper("cat /root/.ssh/coolify_git_" + d.id + ".known_hosts"))
	if d.commit == "HEAD" {
		m := sha.FindStringSubmatch(out)
		if m == nil {
			fail("Could not resolve git reference.")
		}
		d.commit = m[1]
		d.a.DB.Update(d.q, map[string]any{"commit": d.commit})
	}
	d.reuseCommitMessage()
	o.Commit = d.commit
	return o
}

func (d *deployment) reuseCommitMessage() {
	if !d.q.Blank("commit_message") || strings.TrimSpace(d.commit) == "" || strings.TrimSpace(d.commit) == "HEAD" {
		return
	}
	db := d.a.DB
	old := db.One(queues, `application_id=? AND "commit"=? AND status!='skipped' AND commit_message!='' ORDER BY id DESC`, d.r.ID(), d.commit)
	if old != nil && !old.Blank("commit_message") {
		db.Update(d.q, map[string]any{"commit_message": old.Str("commit_message")})
	}
}

func (d *deployment) checkout(o git.Options) {
	cmd, err := git.Import(d.ctx, d.a, d.r, o)
	if err != nil {
		fail(err.Error())
	}
	d.gitCommand(cmd.Commands, remote.Tries)
	d.saveHosts(d.helper("cat /root/.ssh/coolify_git_" + d.id + ".known_hosts"))
	if d.work != d.root {
		check := d.helper("root=$(realpath " + d.root + ") && dir=" + d.work + ` && while [ ! -e "$dir" ] && [ ! -L "$dir" ]; do dir=$(dirname "$dir"); done && real=$(realpath "$dir") && case "$real/" in "$root"/*) echo inside ;; *) echo outside ;; esac`)
		if check != "inside" {
			fail("Base directory outside repository.")
		}
	}
	d.workdir()
	message := d.call(d.builder, "docker exec "+d.id+" bash -c "+remote.Quote("cd "+d.root+" && git log -1 "+remote.Quote(d.commit)+" --pretty=%B"), true)
	d.a.DB.Update(d.q, map[string]any{"commit_message": optional(env.RedactText(message, d.known, d.locked))})
}

func (d *deployment) remoteBuildSecret() bool {
	for _, v := range d.vars {
		if v.Bool("is_buildtime") && d.values.Remote(v) {
			return true
		}
	}
	return false
}

func (d *deployment) cached() bool {
	if d.q.Bool("force_rebuild") || d.s.Bool("disable_build_cache") && !d.q.Bool("restart_only") || d.pr != 0 {
		return false
	}
	inspect := "docker images -q " + d.image + " 2>/dev/null"
	found := d.call(d.builder, inspect, true)
	if found == "" && !d.r.Blank("docker_registry_image_name") {
		d.call(d.builder, remote.DockerConfig(d.builder)+"docker pull "+remote.Quote(d.image)+" 2>/dev/null", true)
		found = d.call(d.builder, inspect, true)
	}
	if found == "" {
		return false
	}
	if d.q.Bool("rollback") {
		return true
	}
	last := d.a.DB.One(queues, "application_id = ? AND status = 'finished' AND pull_request_id = 0 ORDER BY id DESC", d.r.ID())
	if d.remoteBuildSecret() {
		d.log("Remote build-time secrets are configured. Running the build to check for updated values.", "stdout", "")
		return false
	}
	return last != nil && last.Map("configuration_snapshot") != nil && Diff(last.Map("configuration_snapshot"), Snapshot(d.a, d.a.DB, d.r))["requires_build"] == false
}

// A pull request must never change the production health check.
func (d *deployment) readHealth(file string) {
	if d.pr != 0 || d.pack != "dockerfile" {
		return
	}
	DockerHealth(d.r, d.helper("cat "+file))
	if d.r.Dirty("custom_healthcheck_found", "health_check_interval", "health_check_timeout", "health_check_retries", "health_check_start_period") {
		d.a.DB.Save(d.r)
	}
}

func (d *deployment) build() {
	inline := !d.r.Blank("dockerfile") && d.pack == "dockerfile"
	var o git.Options
	initialCommit := d.commit
	if !inline && (!d.additional || d.r.Blank("docker_registry_image_name")) {
		o = d.resolve()
	}
	d.image = d.imageName(inline, initialCommit)
	if !safeImage.MatchString(d.image) {
		fail("Invalid image name.")
	}
	if inline && d.q.Bool("restart_only") && d.cached() {
		d.reused = true
		d.workdir()
		return
	}
	if d.additional && !d.r.Blank("docker_registry_image_name") {
		d.workdir()
		d.helper("docker pull " + remote.Quote(d.image))
		return
	}
	if !inline {
		if d.pack != "dockerfile" && d.cached() {
			d.reused = true
			d.workdir()
			return
		}
		d.checkout(o)
		if d.pack == "dockerfile" && d.cached() {
			d.reused = true
			return
		}
		if !d.s.Bool("is_preserve_repository_enabled") {
			d.helper("rm -fr " + d.root + "/.git")
		}
	}
	vars, control := d.buildEnv()
	var plan *doc.Map
	if d.pack == "nixpacks" {
		plan = d.plan(control, vars)
	}
	d.workdir()
	file := path.Join(d.work, cmp.Or(d.r.Str("dockerfile_location"), "Dockerfile"))
	if !safePath.MatchString(file) || !strings.HasPrefix(file, d.work+"/") {
		fail("Invalid Dockerfile location.")
	}
	if inline {
		d.helper(write(file, d.r.Str("dockerfile")))
	} else {
		d.readHealth(file)
	}
	expanded := map[string]bool{}
	for _, v := range d.vars {
		k := v.Str("key")
		if v.Bool("is_buildtime") && vars.Has(k) && !d.builtins.Has(k) {
			expanded[k] = d.values.Interpolates(v, vars.Str(k))
		}
	}
	var lines, dotted []string
	for _, k := range vars.Keys() {
		value := env.Bash(vars.Str(k))
		if expanded[k] {
			value = env.BashExpanded(vars.Str(k))
		}
		if valid.ShellEnvKeyPattern.MatchString(k) {
			lines = append(lines, k+"="+value)
		} else {
			dotted = append(dotted, k+"="+value)
		}
	}
	d.helper(write("/artifacts/build-time.env", strings.Join(lines, "\n")))
	if d.launcher = len(dotted) > 0; d.launcher {
		// A shell cannot assign names with dots, so env passes them.
		d.helper(write(buildLauncher, "set -a\nsource /artifacts/build-time.env\nset +a\nexport DOCKER_CONFIG=/root/.docker\nexec env "+strings.Join(dotted, " ")+` "$@"`+"\n"))
	}
	d.compose = d.generate()
	production := d.image
	static := d.s.Bool("is_static") && (d.pack == "nixpacks" || d.pack == "railpack" || d.pack == "dockerfile")
	if static {
		i := strings.LastIndexByte(d.image, ':')
		d.image = d.image[:min(len(d.image), i+1+122)] + "-build"
	}
	var command string
	switch d.pack {
	case "dockerfile", "nixpacks":
		if plan != nil {
			d.helper(write("/artifacts/thegameplan.json", strings.ReplaceAll(pretty(plan), "/", `\/`)))
			d.helper("nixpacks build -c /artifacts/thegameplan.json --cache-key " + remote.Quote(d.uuid) + " --no-error-without-start -n " + d.image + " " + d.work + " -o " + d.work)
			file = d.work + "/.nixpacks/Dockerfile"
		}
		command = d.dockerBuild(file, vars, plan)
	case "static":
		command = d.static("")
	case "railpack":
		command = d.railpack(vars, control)
	default:
		fail("Unsupported build pack.")
	}
	d.helper(write("/artifacts/build.sh", command))
	d.helper("cat /artifacts/build.sh")
	d.helper("bash /artifacts/build.sh")
	if static {
		built := d.image
		d.image = production
		d.helper(write("/artifacts/build.sh", d.static(built)))
		d.helper("cat /artifacts/build.sh")
		d.helper("bash /artifacts/build.sh")
	}
	if plan != nil {
		d.helper("rm /artifacts/thegameplan.json")
	}
}

func (d *deployment) buildEnv() (*doc.Map, *doc.Map) {
	vars, control := doc.New(), doc.New()
	for _, v := range d.vars {
		k := v.Str("key")
		if !v.Bool("is_buildtime") && !(d.pack == "railpack" && strings.HasPrefix(k, "RAILPACK_")) || d.serviceNames.Has(k) {
			continue
		}
		if !d.buildKey(k, v.Bool("is_runtime")) {
			continue
		}
		val, ok, err := d.values.Value(v)
		if err != nil {
			fail(err.Error())
		}
		if !ok {
			continue
		}
		if strings.HasPrefix(k, "NIXPACKS_") || strings.HasPrefix(k, "RAILPACK_") {
			if d.pack == "railpack" && strings.HasPrefix(k, "RAILPACK_") || d.pack == "nixpacks" && strings.HasPrefix(k, "NIXPACKS_") {
				control.Set(k, val)
			}
			continue
		}
		if strings.HasPrefix(k, "DOCKER_") || k == "BASH_ENV" || k == "ENV" || k == "PATH" || strings.HasPrefix(k, "LD_") {
			continue
		}
		vars.Set(k, val)
	}
	if d.s.Bool("include_source_commit_in_build") {
		vars.Set("SOURCE_COMMIT", d.commit)
	}
	for _, k := range d.builtins.Keys() {
		vars.Set(k, d.builtins.Str(k))
	}
	return vars, control
}

func (d *deployment) hash(vars *doc.Map) string {
	keys := vars.Keys()
	slices.Sort(keys)
	for i, k := range keys {
		keys[i] = k + "=" + vars.Str(k)
	}
	h := hmac.New(sha256.New, []byte(d.a.AppKey))
	h.Write([]byte(strings.Join(keys, "|")))
	return fmt.Sprintf("%x", h.Sum(nil))
}

const buildLauncher = "/artifacts/run-with-build-time-env"

// buildKey reports whether the build can use a variable name, and explains in the log why not.
func (d *deployment) buildKey(k string, runtime bool) bool {
	builder := map[string]string{"nixpacks": "Nixpacks", "railpack": "Railpack"}[d.pack]
	note := " It is skipped during the build."
	if runtime {
		note = " It is skipped during the build, but is still passed to the container."
	}
	switch {
	case valid.ShellEnvKeyPattern.MatchString(k), builder == "" && valid.EnvKeyPattern.MatchString(k):
		return true
	case valid.EnvKeyPattern.MatchString(k):
		d.log("Build-time variable "+displayKey(k)+" has a dot in its name, which "+builder+" cannot pass to the build."+note, "stderr", "")
		d.suggestKey(k)
		d.log("If the build needs the value, rename the variable. Otherwise, disable \"Available at Buildtime\" for it.", "stdout", "")
	case legacyKey.MatchString(k):
		d.log("Build-time variable "+displayKey(k)+" uses a name that new variables cannot use."+note, "stderr", "")
		d.suggestKey(k)
	default:
		d.invalidKey(k, "the deployment environment")
	}
	return false
}

func (d *deployment) invalidKey(k, origin string) {
	reason := "Invalid environment variable name from " + origin + ": " + displayKey(k)
	d.log(reason, "stderr", "")
	d.log("Build-time variable names must start with a letter or underscore and contain only letters, numbers, underscores, and dots.", "stderr", "")
	if origin == nixpacksPlan {
		d.log("How to fix: open nixpacks.toml, rename the key in the [variables] section to a plain name like MY_VARIABLE (no spaces, shell syntax, or command substitutions), then commit, push, and redeploy.", "stdout", "")
		d.log("Docs: https://nixpacks.com/docs/configuration/file", "stdout", "")
	} else {
		d.log("How to fix: rename the variable to use only letters, numbers, and underscores, then redeploy.", "stdout", "")
	}
	fail(reason)
}

func (d *deployment) suggestKey(k string) {
	name := unsafeKey.ReplaceAllString(k, "_")
	if name[0] >= '0' && name[0] <= '9' {
		name = "_" + name
	}
	d.log("Suggested name: "+displayKey(name), "stdout", "")
}

// displayKey shows control characters as escapes and cuts long names.
func displayKey(k string) string {
	if k == "" {
		return "(empty)"
	}
	k = strings.Trim(strconv.Quote(k), `"`)
	if r := []rune(k); len(r) > 80 {
		k = string(r[:80]) + "..."
	}
	return k
}

// buildShell runs a command with the build-time variables in its environment.
func (d *deployment) buildShell(cmd string) string {
	if d.launcher {
		return "cd " + d.work + " && bash " + buildLauncher + " /bin/bash -c " + remote.Quote(cmd)
	}
	return d.sourceEnv() + cmd
}

func (d *deployment) sourceEnv() string {
	return "cd " + d.work + " && set -a && source /artifacts/build-time.env && set +a && export DOCKER_CONFIG=/root/.docker && "
}

func (d *deployment) dockerBuild(file string, vars, plan *doc.Map) string {
	raw := d.helper("cat " + file)
	if d.pack == "dockerfile" {
		d.gate.Base = imagescan.BaseImage(raw, d.r.Str("dockerfile_target_build"))
	}
	var args, inject, empty, mounts []string
	secret := d.s.Bool("use_build_secrets")
	for _, k := range vars.Keys() {
		v := vars.Str(k)
		if v == "" {
			empty = append(empty, "--build-arg "+remote.Quote(k))
			continue
		}
		if secret {
			args = append(args, "--secret "+remote.Quote("id="+k+",env="+k))
			mounts = append(mounts, "--mount=type=secret,id="+k+",env="+k)
			continue
		}
		args = append(args, "--build-arg "+remote.Quote(k))
		if !d.builtins.Has(k) || strings.ContainsAny(v, "\r\n") {
			inject = append(inject, "ARG "+k)
		} else {
			inject = append(inject, "ARG "+k+"="+v)
		}
	}
	if plan != nil {
		m := plan.Map("variables")
		for _, k := range m.Keys() {
			if !vars.Has(k) {
				args = append(args, "--build-arg "+remote.Quote(k+"="+m.Str(k)))
			}
		}
	}
	hash := "COOLIFY_BUILD_SECRETS_HASH=" + d.hash(vars)
	args = append(args, "--build-arg "+remote.Quote(hash))
	args = append(args, empty...)
	inject = append(inject, "ARG "+hash)
	space := " "
	if plan == nil {
		space = "  "
	}
	if len(mounts) > 0 {
		d.helper(write(file, rewriteDockerfile(raw, []string{"ARG COOLIFY_BUILD_SECRETS_HASH"}, mounts)))
	} else if plan == nil && d.s.Bool("inject_build_args_to_dockerfile") {
		d.helper(write(file, rewriteDockerfile(raw, inject, nil)))
	}
	if target := d.r.Str("dockerfile_target_build"); target != "" {
		space = " --target " + remote.Quote(target) + " "
	}
	if d.q.Bool("force_rebuild") || d.s.Bool("disable_build_cache") {
		space += "--no-cache "
	}
	return d.buildShell("DOCKER_BUILDKIT=1 docker build " + space + d.hosts + "--network host -f " + file + " --progress plain -t " + d.image + " " + strings.Join(args, " ") + " " + d.work)
}

func pretty(m *doc.Map) string { b, _ := json.MarshalIndent(m, "", "    "); return string(b) }
func flags(vars *doc.Map) string {
	var args string
	for _, k := range vars.Keys() {
		if !valid.ShellEnvKeyPattern.MatchString(k) {
			fail("Invalid build argument name.")
		}
		if vars.Str(k) != "" {
			args += " --env " + remote.Quote(k+"="+vars.Str(k))
		}
	}
	return args
}

func (d *deployment) plan(control, vars *doc.Map) *doc.Map {
	for _, k := range d.builtins.Keys() {
		control.Set(k, d.builtins.Str(k))
	}
	cmd := "nixpacks plan -f json" + flags(control)
	for _, key := range []string{"install", "build", "start"} {
		if val := d.r.Str(key + "_command"); val != "" {
			cmd += " --" + key + "-cmd " + remote.Quote(val)
		}
	}
	raw := d.helper(cmd + " " + d.work)
	d.helper("nixpacks detect " + d.work)
	v, err := doc.ParseJSON(raw)
	plan, ok := v.(*doc.Map)
	if err != nil || !ok {
		fail("Nixpacks failed to generate a plan.")
	}
	m := plan.Map("variables")
	if m == nil {
		m = doc.New()
		plan.Set("variables", m)
	}
	for _, k := range slices.Clone(m.Keys()) {
		switch {
		case valid.ShellEnvKeyPattern.MatchString(k):
		case valid.EnvKeyPattern.MatchString(k):
			d.buildKey(k, false)
			m.Delete(k)
		default:
			d.invalidKey(k, nixpacksPlan)
		}
	}
	for _, k := range vars.Keys() {
		if !d.s.Bool("use_build_secrets") && vars.Str(k) != "" {
			m.Set(k, vars.Str(k))
		}
	}
	if setup := plan.Map("phases").Map("setup"); setup != nil {
		packages(setup)
	}
	return plan
}
func packages(m *doc.Map) {
	pkgs := m.List("aptPkgs")
	for _, p := range []string{"curl", "wget"} {
		if !slices.Contains(pkgs, any(p)) {
			pkgs = append(pkgs, p)
		}
	}
	m.Set("aptPkgs", pkgs)
}

func (d *deployment) static(built string) string {
	image := d.r.Str("static_image")
	if image != "nginx:alpine" {
		fail("The static image '" + image + "' is not supported.")
	}
	d.helper("docker pull " + remote.Quote(image))
	cpus, _ := strconv.ParseFloat(d.r.Str("limits_cpus"), 64)
	workers := int(math.Ceil(cpus))
	if workers < 1 {
		workers = 2
	}
	raw := "FROM " + image + `
        WORKDIR /usr/share/nginx/html/
        LABEL coolify.deploymentId=` + d.id + `
        COPY . .
        RUN rm -f /usr/share/nginx/html/nginx.conf
        RUN rm -f /usr/share/nginx/html/Dockerfile
        RUN rm -f /usr/share/nginx/html/docker-compose.yaml
        RUN rm -f /usr/share/nginx/html/.env
        COPY ./nginx.conf /etc/nginx/conf.d/default.conf
RUN sed -i 's/^worker_processes.*/worker_processes ` + strconv.Itoa(workers) + `;/' /etc/nginx/nginx.conf`
	if built != "" {
		publish := strings.Trim(d.r.Str("publish_directory"), "/")
		from := path.Join("/app", publish)
		if !safePath.MatchString(from) || from != "/app" && !strings.HasPrefix(from, "/app/") {
			fail("Invalid publish directory.")
		}
		raw = "FROM " + image + "\nWORKDIR /usr/share/nginx/html/\nLABEL coolify.deploymentId=" + d.id + "\nCOPY --from=" + built + " " + from + " .\n" + raw[strings.Index(raw, "COPY ./nginx.conf"):]
	}
	file := d.work + "/Dockerfile"
	d.helper("rm -f " + file + " && " + write(file, raw))
	d.helper("rm -f " + d.work + "/nginx.conf && " + write(d.work+"/nginx.conf", cmp.Or(d.r.Str("custom_nginx_configuration"), NginxConfig(d.s.Bool("is_spa")))))
	return "DOCKER_BUILDKIT=1 docker build  " + d.hosts + "--network host -f " + file + " --progress plain -t " + d.image + " " + d.work
}

func (d *deployment) push() {
	if d.additional || d.q.Bool("restart_only") || d.r.Blank("docker_registry_image_name") || d.pack == "dockerimage" || d.pr != 0 {
		return
	}
	db := d.a.DB
	team := d.project.Int("team_id")
	if ImageBuilder(db, d.r, team) != nil {
		fail("Another application of this team also builds the Docker image " + d.r.Str("docker_registry_image_name") + ". Set a different Docker image name for each application.")
	}
	for _, m := range db.All("team_user", "team_id = ? AND role = 'member'", team) {
		actor := access.Actor{DB: db, User: db.Find("users", m.Get("user_id"))}
		if actor.Can(access.Write, d.r) && ImageOutsideAccess(db, &actor, team, d.r) {
			fail("Registry image used by a different project.")
		}
	}
	d.call(d.builder, "docker images --format '{{json .}}' "+d.image, false)
	d.helper("docker push " + remote.Quote(d.image))
	if tag := d.r.Str("docker_registry_image_tag"); tag != "" && safeName.MatchString(tag) {
		target := remote.Quote(d.r.Str("docker_registry_image_name") + ":" + tag)
		d.helper("docker tag " + remote.Quote(d.image) + " " + target + " && docker push " + target)
	}
}

func NginxConfig(spa bool) string {
	cfg := nginx
	if spa {
		cfg = strings.ReplaceAll(strings.ReplaceAll(cfg, "index.html index.htm", "index.html"), "$uri $uri.html $uri/ =404", "$uri $uri/ /index.html")
	}
	return cfg
}

const nginx = `server {
    absolute_redirect off;

    location / {
        root /usr/share/nginx/html;
        index index.html index.htm;
        try_files $uri $uri.html $uri/ =404;
    }

    # Handle 404 errors
    error_page 404 /404.html;
    location = /404.html {
        root /usr/share/nginx/html;
        internal;
    }

    # Handle server errors (50x)
    error_page 500 502 503 504 /50x.html;
    location = /50x.html {
        root /usr/share/nginx/html;
        internal;
    }
}`

var tagUnsafe = regexp.MustCompile(`[^A-Za-z0-9_.-]`)

func (d *deployment) imageName(inline bool, initialCommit string) string {
	tag := strings.ReplaceAll(d.commit, "/", "-")
	if inline {
		tag = "latest"
	} else if d.pr != 0 {
		if initialCommit == "HEAD" {
			tag = d.id
		}
		tag = fmt.Sprintf("pr-%d-%s", d.pr, tagUnsafe.ReplaceAllString(tag, "-"))
	}
	tag = tag[:min(128, len(tag))]
	return cmp.Or(d.r.Str("docker_registry_image_name"), d.uuid) + ":" + tag
}
