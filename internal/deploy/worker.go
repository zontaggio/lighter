package deploy

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/dockeropts"
	"github.com/zontaggio/lighter/internal/env"
	"github.com/zontaggio/lighter/internal/git"
	"github.com/zontaggio/lighter/internal/imagescan"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

type deployment struct {
	a                             *app.App
	ctx                           context.Context
	q, r, s, server, builder      *store.Row
	project, environment, preview *store.Row

	launcher                              bool // build commands run through buildLauncher
	id, uuid, name, container, network    string
	root, work, dir, pack, commit, image  string
	branch, domains, port, compose, hosts string
	pr                                    int64

	vars                                      []*store.Row
	values                                    *env.Env
	known, locked                             []string
	builtins, serviceNames                    *doc.Map
	batch                                     int
	adminOutput                               bool
	persisted, skipCleanup, additional, swarm bool
	rolledOut                                 bool // the new version is healthy: a later failure must not remove it
	switching                                 bool // the containers change from here on, on the server and not on the build server
	done                                      bool // the new version serves and the old one is gone

	gate    imagescan.Gate
	reused  bool     // the image of an earlier build runs again
	started []string // the images to scan after the start
}

func Register(a *app.App) {
	registerCleanup(a)
	registerGitHub(a)
	// A cancellation must interrupt a long SSH call, including one that has
	// not yet created the helper. A rolled-back transition must do nothing.
	var active sync.Map
	a.DB.On(queues, func(db *store.DB, e store.Event, q *store.Row) {
		if e != store.Updated || !q.Dirty("status") || q.Str("status") != "cancelled-by-user" {
			return
		}
		id := q.ID()
		db.AfterCommit(func() {
			if fn, ok := active.Load(id); ok {
				fn.(context.CancelFunc)()
			}
		})
	})
	a.Jobs.Register("application_deployment", app.Kind{Timeout: 24 * time.Hour, Run: func(j app.Job) error {
		id := j.Int("id")
		ctx, cancel := context.WithCancel(j.Context)
		defer cancel()
		if _, loaded := active.LoadOrStore(id, cancel); loaded {
			return nil
		}
		defer active.Delete(id)
		q := a.DB.Find(queues, id)
		if q == nil || q.Str("status") != "in_progress" {
			return nil
		}
		return run(ctx, a, q)
	}})
	a.Jobs.Register("cancel_superseded_deployment", app.Kind{Run: func(j app.Job) error {
		q := a.DB.Find(queues, j.Int("id"))
		if q != nil && q.Str("status") == "cancelled-by-user" && a.DB.Exists("servers", "id=? AND team_id=?", q.Get("server_id"), j.Int("team")) {
			CleanupCancelled(j.Context, a, q)
		}
		return nil
	}})
}

// Run executes a deployment synchronously.
func Run(a *app.App, q *store.Row) string {
	if err := run(context.Background(), a, q); err != nil {
		return err.Error()
	}
	return ""
}

var safeName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)
var safePath = regexp.MustCompile(`^/[a-zA-Z0-9_./-]*$`)
var safeImage = regexp.MustCompile(`^(?:[a-zA-Z0-9]|\[[a-fA-F0-9:.]+\])[a-zA-Z0-9_./:@-]*$`)

const failed = "failed: Deployment failed. Removing the new version of your application."
const kept = "failed: Deployment failed after the new version became healthy. Keeping the new version of your application running."
const stopped = "failed: ========================================"

func run(ctx context.Context, a *app.App, q *store.Row) (err error) {
	db := a.DB
	r := db.Find("applications", q.Get("application_id"))
	server := db.Find("servers", q.Get("server_id"))
	if r == nil || server == nil {
		db.Exec("UPDATE application_deployment_queues SET status='failed',finished_at=?,updated_at=? WHERE id=? AND status IN ('queued','in_progress')", store.Now(), store.Now(), q.ID())
		NextAfterCancel(a, server, r)
		return errors.New("Missing application or server.")
	}
	if q.Str("status") != "queued" && q.Str("status") != "in_progress" {
		return nil
	}
	limit := time.Duration(app.SettingsOf(db, server).Int("dynamic_timeout")) * time.Second
	if limit <= 0 {
		limit = time.Hour
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	d := &deployment{ctx: ctx, a: a, q: q, r: r, server: server, builder: server, id: q.Str("deployment_uuid"), uuid: r.UUID(), pack: r.Str("build_pack"), commit: cmp.Or(strings.TrimSpace(q.Str("commit")), "HEAD"), pr: q.Int("pull_request_id"), branch: r.Str("git_branch"), domains: r.Str("fqdn")}
	d.environment = db.Find("environments", r.Get("environment_id"))
	d.project = db.Find("projects", d.environment.Get("project_id"))
	d.s = db.One("application_settings", "application_id = ?", r.ID())
	d.name = d.uuid
	d.swarm = app.TableOf(r.Str("destination_type")) == "swarm_dockers"
	now := store.Now().UTC()
	stamp := now.Format("20060102T150405")
	if d.swarm {
		stamp = strings.ReplaceAll(now.Format("150405.000000"), ".", "")
	}
	d.container = d.containerName(stamp)
	d.port = cmp.Or(strings.Split(r.Str("ports_exposes"), ",")[0], "80")
	d.root = "/artifacts/" + d.id
	d.work = path.Join(d.root, r.Str("base_directory"))
	if d.pr != 0 {
		d.preview = db.One("application_previews", "application_id = ? AND pull_request_id = ?", r.ID(), d.pr)
		d.name += fmt.Sprintf("-pr-%d", d.pr)
		d.branch = fmt.Sprintf("pull/%d/head", d.pr)
		if q.Str("git_type") == "gitlab" {
			d.branch = fmt.Sprintf("merge-requests/%d/head", d.pr)
		}
		d.domains = d.previewDomains()
	}
	d.dir = path.Join(a.BasePath, "applications", d.name)
	d.values = env.New(db, r)
	d.values.Server = server
	d.gate = imagescan.Gate{App: a, Queue: q, Row: r, Server: server, Log: func(text, stream string) { d.log(text, stream, "") }}
	d.vars = env.Ordered(db, r, d.pr != 0)
	if d.fork() {
		d.vars = d.forkVariables()
	}
	d.known, d.locked = d.values.LogSecrets(d.vars, true)
	d.builtins = d.coolify()
	if q.Str("status") == "queued" {
		db.Update(q, map[string]any{"status": "in_progress"})
	}
	var initial map[string]any
	defer func() {
		failure := recover()
		if !d.done && ctx.Err() == context.Canceled {
			// Shutdown leaves the durable job for the next process. User
			// cancellation has its own helper cleanup and queue advancement.
			return
		}
		if !d.done && ctx.Err() == context.DeadlineExceeded {
			err = errors.New(failed)
			d.note("Deployment exceeded the configured timeout of " + limit.String() + ".")
		} else if failure != nil {
			err = errors.New(failed)
			message := strings.TrimSpace(fmt.Sprint(failure))
			if message == "" && q.Map("scan_gate_result")["blocked"] != true { // the scan gate has logged its reasons
				message = "Deployment failed without an error message."
			}
			if message != "" {
				d.note(message)
			}
		}
		cancelled := false
		d.lasting(func() {
			cancelled = db.Value("SELECT status FROM application_deployment_queues WHERE id = ?", q.ID()) == "cancelled-by-user"
		})
		if cancelled {
			return
		}
		if !d.skipCleanup {
			if d.compose != "" && !d.persisted {
				if saveErr := d.save(); saveErr != nil {
					err = errors.New(failed)
					d.note(saveErr.Error())
				}
			}
			remote.Try(context.WithoutCancel(ctx), a.Remote, d.builder, app.DockerStop(a.DB, d.builder, 30, remote.Quote(d.id)))
			if err != nil && d.removeFailedContainer() {
				host := d.builder
				if d.switching {
					host = d.server
				}
				remote.Try(context.WithoutCancel(ctx), a.Remote, host, remote.RemoveContainer(d.container))
			}
		}
		status := "finished"
		if err != nil {
			status = "failed"
			if d.pr != 0 || d.pack == "dockercompose" {
				err = errors.New(stopped)
			} else if d.rolledOut {
				err = errors.New(kept)
			}
			d.note(strings.TrimPrefix(err.Error(), "failed: "))
		}
		d.lasting(func() { d.complete(status, initial) })
		if failure != nil {
			if _, ok := failure.(abort); !ok {
				panic(failure)
			}
		}
	}()
	d.skipCleanup = true
	if !safeName.MatchString(d.container) || !safeName.MatchString(d.id) || !safeName.MatchString(d.name) || !safePath.MatchString(d.dir) || !safePath.MatchString(d.work) || d.work != d.root && !strings.HasPrefix(d.work, d.root+"/") || !ref.MatchString(d.commit) {
		fail("Invalid deployment path or reference.")
	}
	if d.pr != 0 && q.Bool("is_webhook") && (!d.s.Bool("is_preview_deployments_enabled") || (d.preview == nil || !d.preview.Bool("is_same_repository")) && !d.s.Bool("is_pr_deployments_public_enabled")) {
		fail("Preview deployments disabled.")
	}
	destinationTable := "standalone_dockers"
	if d.swarm {
		destinationTable = "swarm_dockers"
	}
	dest := db.Find(destinationTable, q.Get("destination_id"))
	if dest == nil {
		fail("Missing destination.")
	}
	if dest.Int("server_id") != server.ID() || d.project.Int("team_id") != server.Int("team_id") {
		fail("Invalid deployment destination.")
	}
	d.additional = db.Exists("additional_destinations", "application_id=? AND server_id=? AND standalone_docker_id=?", r.ID(), server.ID(), dest.ID())
	d.network = dest.Str("network")
	d.checkServers()
	if !d.functional() {
		fail("Server is not functional.")
	}
	d.skipCleanup = false
	initial = Snapshot(a, db, r)
	candidates := buildServers(db, r, server, true)
	canBuild := d.pack != "dockerimage" && d.pack != "dockercompose" && (!d.additional || r.Blank("docker_registry_image_name"))
	deploymentOnly := app.SettingsOf(db, server).Str("server_role") == "deployment"
	if canBuild && deploymentOnly && r.Blank("docker_registry_image_name") && !q.Bool("restart_only") {
		fail("A deployment-only server needs a registry image name.")
	}
	if len(candidates) > 0 {
		if q.List("configuration_snapshot") != nil {
			fail(limited)
		}
		if snapshot := q.Map("configuration_snapshot"); snapshot != nil && reachesBuilder(snapshot, initial) {
			fail("This application builds on a build server of the team, and its build settings changed while the deployment waited in the queue. A user with write access on the whole team must deploy it again.")
		}
		if q.Bool("is_webhook") && needsApproval(a, db, r, server.Int("team_id")) {
			fail(unapproved)
		}
		b := leastBusy(db, candidates, false)
		for _, candidate := range candidates {
			if !q.Null("build_server_id") && candidate.ID() == q.Int("build_server_id") {
				b = candidate
			}
		}
		d.builder = b
		db.Update(q, map[string]any{"build_server_id": b.ID()})
	} else if canBuild && !q.Bool("restart_only") && (deploymentOnly || d.s.Bool("is_build_server_enabled") && !db.Find("teams", server.Int("team_id")).Bool("is_build_server_fallback_enabled")) {
		fail("No build server available.")
	}
	if e := d.values.Check(d.vars); e != nil {
		fail(e.Error())
	}

	d.log("Starting deployment of "+r.Str("name")+" to "+server.Str("name")+".", "stdout", "")
	d.prepare()
	d.command("pre_deployment_command")
	if d.pack == "dockercompose" {
		d.composePack()
		initial = Snapshot(a, db, r)
		d.finalCommand()
		return nil
	}
	if d.pack == "dockerimage" {
		d.image = imagescan.DockerImage(r.Str("docker_registry_image_name"), d.imageTag())
		pinned := store.String(q.Map("scan_gate_result")["repo_digest"])
		if parent := db.One(queues, "deployment_uuid = ? AND application_id = ? AND scan_gate_bypassed_by IS NOT NULL", q.Str("parent_deployment_uuid"), r.ID()); pinned == "" && parent != nil {
			pinned = store.String(parent.Map("scan_gate_result")["repo_digest"])
		}
		if pinned != "" {
			d.image = pinned
			d.log("Image scan: the deployment starts the blocked image "+pinned+".", "stdout", "")
		}
		d.workdir()
	} else {
		d.build()
	}
	if !safeImage.MatchString(d.image) {
		fail("Invalid image name.")
	}
	if d.compose == "" {
		d.compose = d.generate()
	}
	d.runtime()
	d.push()
	d.roll()
	d.rolledOut = true
	d.finalCommand()
	return nil
}

type abort string

// checkServers explains what an application on more servers than one cannot share.
func (d *deployment) checkServers() {
	db := d.a.DB
	others := db.All("servers", "id IN (SELECT server_id FROM additional_destinations WHERE application_id=?) ORDER BY id", d.r.ID())
	if d.pr != 0 || len(others) == 0 {
		return
	}
	if d.pack != "dockercompose" && d.r.Blank("docker_registry_image_name") {
		fail("Before deploying to multiple servers, you must set a Docker image in the General tab.")
	}
	if db.Exists("local_persistent_volumes", "resource_type=? AND resource_id=?", app.Class("applications"), d.r.ID()) {
		d.log("Warning: This application uses multiple servers and has persistent storage. Volumes are not shared between servers, so each server has its own data.", "stderr", "")
	}
	for _, s := range others {
		if reason := app.ProxyMismatch(app.ServerOf(db, d.r), s); reason != "" {
			d.log("Warning: "+reason+" The domains of this application will not work through the proxy on "+s.Str("name")+".", "stderr", "")
		}
	}
}

func fail(reason string) { panic(abort(reason)) }

// finalCommand runs when the new version serves already, so a command that fails does not fail the deployment.
func (d *deployment) finalCommand() {
	d.done = true
	defer func() {
		if e := recover(); e != nil {
			d.note("Post-deployment command failed. " + fmt.Sprint(e))
		}
	}()
	d.command("post_deployment_command")
}

// note is log for the end of a deployment, which goes on when the database does not take the line.
func (d *deployment) note(text string) {
	defer app.Recover("deployment log")
	d.log(text, "stderr", "")
}

// lasting tries for an hour when the database fails, for example on a full disk: a deployment without an end blocks the
// next ones.
func (d *deployment) lasting(f func()) {
	for try := 0; ; try++ {
		failure := func() (e any) {
			defer func() { e = recover() }()
			f()
			return nil
		}()
		if failure == nil {
			return
		}
		if err, ok := failure.(error); !ok || !strings.HasPrefix(err.Error(), "store: ") || try == 360 || d.ctx.Err() == context.Canceled {
			panic(failure)
		}
		slog.Error("store the end of a deployment", "deployment", d.id, "error", failure)
		d.a.Remote.Sleep(10 * time.Second)
	}
}
func (d *deployment) log(text, kind, cmd string) {
	clean := func(s string) string { return env.RedactText(s, d.known, d.locked) }
	storeLog(d.a.DB, d.q, clean(text), kind, optional(clean(cmd)), cmd != "" && !d.adminOutput, d.batch, d.adminOutput)
}
func (d *deployment) removeFailedContainer() bool {
	return !d.rolledOut && d.pr == 0 && d.pack != "dockercompose" && !d.s.Bool("is_consistent_container_name_enabled")
}

func (d *deployment) call(server *store.Row, cmd string, optional bool) string {
	return d.execute(server, cmd, optional, 1)
}

var gitFailure = regexp.MustCompile(`(?i)host key verification failed|remote host identification has changed|could not resolve host|failed to connect to|ssh: connect to host`)
var gatewayPrefix = regexp.MustCompile(`ParseAddr\("[a-fA-F0-9:]*:[a-fA-F0-9:]+/[0-9]+"`)
var registryDenied = regexp.MustCompile(`(?i)pull access denied|no basic auth credentials|/v2/[^\s]+: (unauthorized|denied)`)

func (d *deployment) execute(server *store.Row, cmd string, optional bool, attempts int) string {
	if d.ctx.Err() != nil || d.a.DB.Value("SELECT status FROM application_deployment_queues WHERE id = ?", d.q.ID()) != "in_progress" {
		fail("Deployment cancelled.")
	}
	displayCommand := cmd
	if user := server.Str("user"); user != "" && user != "root" {
		cmd = remote.SudoCommand(cmd, user)
	}
	d.batch++
	display := cmd
	sensitive := strings.Contains(displayCommand, "base64 -d") || strings.Contains(displayCommand, "x-access-token:") || strings.Contains(displayCommand, " --env ") || strings.Contains(displayCommand, "railpack prepare") || strings.Contains(displayCommand, "/artifacts/railpack-plan.json") && strings.Contains(displayCommand, "cat ")
	if sensitive || strings.Contains(cmd, " sh -c ") {
		display = "[redacted]"
	}
	// SSH writes arbitrary chunks. Redact whole lines, including values split
	// between writes, and batch long builds to limit writes to SQLite.
	var pending [2]string
	var keys [2]env.PrivateKeyFilter
	var streamed [2]bool
	kinds := [2]string{"stdout", "stderr"}
	last := time.Now()
	output := func(stderr bool, text string) {
		// A failed helper may repeat an entire shell command, including encoded
		// files or flags that cannot be recognized by value-based redaction.
		if sensitive {
			return
		}
		i := 0
		if stderr {
			i = 1
		}
		streamed[i] = true
		pending[i] += text
		if time.Since(last) < time.Second && len(pending[i]) < 32768 {
			return
		}
		if end := strings.LastIndexByte(pending[i], '\n'); end >= 0 {
			if clean := keys[i].Filter(pending[i][:end+1]); clean != "" {
				d.log(clean, kinds[i], display)
			}
			pending[i] = pending[i][end+1:]
			last = time.Now()
		}
	}
	deadline, _ := d.ctx.Deadline()
	out, err := remote.Retry(d.ctx, d.a.Remote, remote.Call{Server: server, Script: cmd, Output: output, Timeout: max(0, time.Until(deadline))})
	for i, raw := range []string{out.Stdout, out.Stderr} {
		if sensitive {
			break
		}
		if streamed[i] {
			raw = pending[i]
		}
		if clean := keys[i].Filter(raw); clean != "" {
			d.log(clean, kinds[i], display)
		}
	}
	if err != nil {
		var lost *remote.Lost
		if attempts > 1 && d.ctx.Err() == nil && errors.As(err, &lost) {
			d.helper("pkill git; rm -rf " + remote.Quote(d.root))
			return d.execute(server, displayCommand, optional, attempts-1)
		}
		if optional {
			return ""
		}
		if sensitive {
			fail("Deployment command failed (sensitive command hidden).")
		}
		if d.adminOutput {
			d.log(err.Error(), "stderr", "")
			fail("Deployment command failed.")
		}
		fail(env.RedactText(err.Error(), d.known, d.locked))
	}
	if out.Code != 0 {
		if optional {
			return ""
		}
		if d.adminOutput {
			fail(fmt.Sprintf("Command execution failed (exit code %d).", out.Code))
		}
		if sensitive {
			// Only pass known diagnostic phrases to the Git hint handler.
			fail(fmt.Sprintf("Command execution failed (exit code %d). Sensitive command hidden. %s", out.Code, gitFailure.FindString(out.Stderr)))
		}
		message := fmt.Sprintf("Command execution failed (exit code %d): %s\n%s", out.Code, display, remote.Failure(out).Error())
		switch {
		case out.Code == 255:
			message += "\nThe SSH connection to the server closed or the remote process returned 255. Check server connectivity and the command output before retrying."
		case gatewayPrefix.MatchString(out.Stderr):
			message += "\nDocker reported an IPv6 gateway with a prefix. Upgrade Docker Engine to 28.0.1 or newer. Plan for downtime before running systemctl restart docker."
		case registryDenied.MatchString(out.Stderr):
			message += fmt.Sprintf("\nCheck Docker registry logins of the SSH user (%s) on the server %s. Use the Registries page of this server.", server.Str("user"), server.Str("name"))
		}
		fail(env.RedactText(message, d.known, d.locked))
	}
	return strings.TrimSpace(out.Stdout)
}
func helperCommand(id, cmd string) string {
	return "docker exec " + id + " bash -c " + remote.Quote(cmd)
}
func (d *deployment) helper(cmd string) string {
	return d.call(d.builder, helperCommand(d.id, cmd), false)
}
func (d *deployment) host(cmd string) string { return d.call(d.server, cmd, false) }
func write(file, data string) string {
	return "echo '" + base64.StdEncoding.EncodeToString([]byte(data)) + "' | base64 -d | tee " + file + " > /dev/null"
}

func (d *deployment) prepare() {
	b := d.builder
	probe := func(cmd string) string { return remote.Try(d.ctx, d.a.Remote, b, cmd) }
	network := ""
	if b == d.server {
		network = "--network " + remote.Quote(d.network) + " "
		raw := probe("docker network inspect " + remote.Quote(d.network) + " -f '{{json .Containers}}' ")
		if d.s.Bool("include_network_hosts_in_build") {
			d.hosts = networkHosts(d.a.DB, raw)
		}
	}
	probe("docker version --format '{{.Server.Version}}'")
	if probe("docker buildx version >/dev/null 2>&1 && echo 'available' || echo 'not-available'") == "not-available" && d.pack == "railpack" {
		fail("Railpack requires Docker Buildx on the build server.")
	}
	if d.pack == "dockercompose" && d.fork() {
		for _, key := range []string{"docker_compose_custom_start_command", "docker_compose_custom_build_command"} {
			if cmd := d.r.Str(key); cmd != "" && !previewComposeCommand(cmd) {
				fail("Unsafe custom command for a fork.")
			}
		}
	}
	home := cmp.Or(probe("echo $HOME"), "/root")
	if !safePath.MatchString(home) {
		fail("Invalid home directory.")
	}
	probe("mkdir -p " + home + "/.docker/buildx")
	config := ""
	for _, h := range []string{home, "/root"} {
		file := h + "/.docker/config.json"
		if probe("test -f "+file+" && echo 'OK' || echo 'NOK'") == "OK" {
			config = "-v " + file + ":/root/.docker/config.json:ro "
			break
		}
		if b.Str("user") == "root" {
			break
		}
	}
	if config == "" && b != d.server {
		d.log("No Docker registry logins found for the SSH user on the build server. Configure private registry credentials on its Registries page.", "stderr", "")
	}
	ca := probe(`for f in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/ca-bundle.pem /etc/pki/tls/cacert.pem /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem /etc/ssl/cert.pem; do if [ -f "$f" ]; then echo "$f"; break; fi; done`)
	extra := ""
	if b == d.server {
		extra = " "
	}
	if safePath.MatchString(ca) {
		extra = "-v " + ca + ":/etc/ssl/certs/ca-certificates.crt:ro "
	}
	if d.pr == 0 {
		extra += dockeropts.SeccompMounts(d.r.Str("custom_docker_run_options"))
	}
	d.call(b, remote.RemoveContainer(d.id), true)
	d.call(b, "docker run -d "+network+"--name "+d.id+"  --rm "+config+"-v "+home+"/.docker/buildx:/root/.docker/buildx -v /var/run/docker.sock:/var/run/docker.sock "+extra+d.a.HelperImage+":"+d.a.HelperTag(), false)
	d.helper("mkdir -p " + d.root)
	d.helper(git.SSHSetup(d.a.DB, d.id, d.r.Str("git_ssh_known_hosts"), false))
}
func (d *deployment) workdir() {
	mkdir := func(server *store.Row) {
		if server.Str("user") == "root" {
			d.call(server, "mkdir -p "+d.a.BasePath+" && chmod 700 "+d.a.BasePath+" || true", false)
		}
		d.call(server, "mkdir -p "+d.dir, false)
	}
	if d.builder != d.server {
		mkdir(d.server)
	}
	d.helper("mkdir -p " + d.work)
	mkdir(d.builder)
}

var transientHost = regexp.MustCompile(`^(?:backup-of-|s3-restore-|coolify-(?:proxy|sentinel|proxy-error-pages)$)|-(?:[0-9]{8}T[0-9]{6}|[0-9]{12}|pr-[0-9]+)$`)

// A transient helper name invalidates every cached BuildKit RUN step.
func networkHosts(db *store.DB, raw string) string {
	var containers map[string]struct{ Name, IPv4Address string }
	if json.Unmarshal([]byte(raw), &containers) != nil {
		return ""
	}
	var hosts []string
	for _, c := range containers {
		name := c.Name
		addr, _, _ := strings.Cut(c.IPv4Address, "/")
		ip, err := netip.ParseAddr(addr)
		if err != nil || !ip.Is4() || !safeName.MatchString(name) || transientHost.MatchString(name) || db.Exists(queues, "deployment_uuid=?", name) {
			continue
		}
		hosts = append(hosts, "--add-host "+name+":"+ip.String())
	}
	slices.Sort(hosts)
	if len(hosts) == 0 {
		return ""
	}
	return strings.Join(hosts, " ") + " "
}

func (d *deployment) imageTag() string {
	if tag := d.q.Str("docker_registry_image_tag"); tag != "" {
		return tag
	}
	if (d.q.Bool("restart_only") || d.q.Bool("rollback")) && d.commit != "" && d.commit != "HEAD" {
		return d.commit
	}
	return cmp.Or(d.r.Str("docker_registry_image_tag"), "latest")
}

func (d *deployment) complete(status string, initial map[string]any) {
	a, q, r := d.a, d.q, d.r
	db := a.DB
	defer NextAfterCancel(a, d.server, r)
	defer func() {
		if failure := recover(); failure != nil {
			// A post-commit listener must not turn a completed rollout into a retry.
			if status != "finished" || db.Value("SELECT status FROM application_deployment_queues WHERE id=?", q.ID()) != "finished" {
				panic(failure)
			}
			d.log("A post-deployment notification failed.", "stderr", "")
		}
	}()
	if err := db.Tx(func(tx *store.DB) error {
		current := tx.Find(queues, q.ID())
		if current != nil && current.Str("status") == "in_progress" {
			if status == "finished" {
				if (d.reused || d.additional) && !q.Bool("rollback") {
					d.started = nil // scanned before
				}
				d.gate.Finish(tx, d.server, d.started)
			}
			tx.Update(current, map[string]any{"status": status})
			if status == "finished" {
				saveConfiguration(tx, r, current, initial)
			}
			finish(a, tx, current, r)
		}
		return nil
	}); err != nil {
		panic(err)
	}
}

func (d *deployment) containerName(stamp string) string {
	consistent := d.s.Bool("is_consistent_container_name_enabled")
	if consistent || d.pr != 0 {
		name := d.uuid
		if consistent {
			name = cmp.Or(d.s.Str("custom_internal_name"), name)
		}
		if d.pr != 0 {
			name += fmt.Sprintf("-pr-%d", d.pr)
		}
		return name
	}
	return cmp.Or(d.s.Str("custom_container_name_prefix"), d.uuid) + "-" + stamp
}
