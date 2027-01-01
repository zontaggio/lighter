// Package githubrunner provisions and removes ephemeral GitHub Actions runners.
package githubrunner

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/git"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/server"
	"github.com/zontaggio/lighter/internal/store"
)

const executions = "github_runner_executions"
const configs = "github_runner_configs"
const directory = "/data/coolify/github-runners/"
const active = "status IN ('provisioning','idle','running')"

type fields = map[string]any

var safeID = regexp.MustCompile("^[a-z0-9]+$")

func Register(a *app.App) {
	a.Jobs.Register("provision_github_runner", app.Kind{Run: func(j app.Job) error { return provision(a, j) }, Tries: 3, Backoff: 30 * time.Second})
	a.Jobs.Register("reconcile_github_runners", app.Kind{Run: func(j app.Job) error { return reconcile(a, j) }})
	a.Jobs.Register("cleanup_github_runner", app.Kind{Run: func(j app.Job) error {
		e := a.DB.Find(executions, j.Int("id"))
		if e == nil {
			return nil
		}
		return cleanup(a, j.Context, e)
	}, Tries: 3, Backoff: time.Minute})
	a.Jobs.Register("deregister_github_runner", app.Kind{Run: func(j app.Job) error {
		source := a.DB.Find("github_apps", j.Int("github_app"))
		if source == nil {
			return nil
		}
		path, err := orgPath(source)
		if err != nil {
			return err
		}
		res, err := git.API(j.Context, a, source, "DELETE", path+"runners/"+j.Str("runner"), nil)
		if res.Status == 404 || res.Status == 204 {
			return nil
		}
		return err
	}, Tries: 3, Backoff: time.Minute})
}

func orgPath(source *store.Row) (string, error) {
	org := strings.TrimSpace(source.Str("organization"))
	if org == "" || org == "." || org == ".." {
		return "", errors.New("GitHub Actions runners need a GitHub App that belongs to an organization.")
	}
	return "/orgs/" + url.PathEscape(org) + "/actions/", nil
}
func EnsureGroup(ctx context.Context, a *app.App, source *store.Row) (int64, bool, error) {
	path, err := orgPath(source)
	if err != nil {
		return 0, false, err
	}
	if id := source.Int("runner_group_id"); id > 0 {
		res, err := git.API(ctx, a, source, "GET", path+"runner-groups/"+source.Str("runner_group_id"), nil)
		if err == nil {
			return id, store.ToBool(res.Get("default")), nil
		}
		if res.Status != 404 {
			return 0, false, err
		}
	}
	res, err := git.API(ctx, a, source, "POST", path+"runner-groups", fields{"name": "Lighter " + source.UUID(), "visibility": "all", "allows_public_repositories": true})
	id := store.ToInt(res.Get("id"))
	if err != nil || id == 0 {
		return 0, false, errors.New("could not create runner group")
	}
	a.DB.Update(source, fields{"runner_group_id": id})
	return id, false, nil
}
func labels(config *store.Row) []string {
	l := []string{"self-hosted", "linux"}
	for _, v := range config.List("labels") {
		s := strings.ToLower(store.String(v))
		if !slices.Contains(l, s) {
			l = append(l, s)
		}
	}
	return l
}
func matches(config, e *store.Row) bool {
	if !config.Bool("allow_pull_requests") && e.Bool("is_pull_request") {
		return false
	}
	have := labels(config)
	custom := false
	for _, v := range e.List("labels") {
		i := slices.Index(have, strings.ToLower(store.String(v)))
		if i < 0 {
			return false
		}
		custom = custom || i >= 2
	}
	return custom
}

// Provisioning can outlive a transfer or the workflow that requested it.
func stillProvisioning(a *app.App, e, s *store.Row) bool {
	current := a.DB.Find("servers", s.ID())
	if current == nil || server.Transferred(current) {
		finish(a, e, "cancelled", "The server was transferred to another Lighter instance.")
		return false
	}
	return a.DB.Exists(executions, "id=? AND server_id=? AND status='provisioning'", e.ID(), s.ID())
}
func reserve(d *store.DB, id int64) (*store.Row, *store.Row, *store.Row) {
	var e, config, host *store.Row
	d.Tx(func(db *store.DB) error {
		e = db.One(executions, "id = ? AND status = 'queued'", id)
		if e == nil || !safeID.MatchString(e.UUID()) {
			return nil
		}
		best := int64(-1)
		for _, c := range db.All(configs, "github_app_id = ? AND is_enabled = 1 ORDER BY id", e.Int("github_app_id")) {
			if !matches(c, e) {
				continue
			}
			s := db.Find("servers", c.Int("server_id"))
			if s == nil || access.Localhost(s) || server.Transferred(s) || !app.Functional(db, s) {
				continue
			}
			settings := app.SettingsOf(db, s)
			if settings.Str("server_role") == "deployment" && !settings.Bool("is_build_server") {
				continue
			}
			used := db.Count(executions, "github_runner_config_id = ? AND "+active, c.ID())
			if used >= c.Int("max_runners") || best >= 0 && used >= best {
				continue
			}
			config, host, best = c, s, used
		}
		if config != nil {
			db.Update(e, fields{"github_runner_config_id": config.ID(), "server_id": host.ID(), "status": "provisioning", "runner_name": "coolify-runner-" + e.UUID(), "provision_attempts": e.Int("provision_attempts") + 1})
		}
		return nil
	})
	return e, config, host
}
func provision(a *app.App, j app.Job) error {
	e, c, s := reserve(a.DB, j.Int("id"))
	if c == nil {
		return nil
	}
	err := start(a, j.Context, e, c, s)
	if err != nil {
		if cleanErr := cleanup(a, j.Context, e); cleanErr != nil || e.Int("provision_attempts") >= 3 {
			finish(a, e, "failed", "Could not provision the GitHub runner.")
			return err
		}
		a.DB.Exec("UPDATE "+executions+" SET status = 'queued', server_id = NULL, github_runner_config_id = NULL, runner_id = NULL WHERE id = ? AND status = 'provisioning'", e.ID())
		return errors.New("runner provisioning failed")
	}
	if a.DB.Exec("UPDATE "+executions+" SET status = 'idle',ready_at = ? WHERE id = ? AND status = 'provisioning'", store.Now(), e.ID()) == 0 && !a.DB.Exists(executions, "id = ? AND status = 'running'", e.ID()) {
		return cleanup(a, j.Context, e)
	}
	return nil
}

const hook = `#!/bin/bash
case "${GITHUB_EVENT_NAME:-}" in
  pull_request|pull_request_target|pull_request_review|pull_request_review_comment|"")
    echo "::error::This Lighter runner does not run pull request jobs. Allow pull request jobs in the GitHub runner settings of the server to run them."
    exit 1
    ;;
esac
exit 0
`

func start(a *app.App, ctx context.Context, e, c, s *store.Row) error {
	source := a.DB.Find("github_apps", e.Int("github_app_id"))
	if source == nil || source.Int("team_id") != s.Int("team_id") && !source.Bool("is_system_wide") {
		return errors.New("missing GitHub App")
	}
	path, err := orgPath(source)
	if err != nil {
		return err
	}
	id := e.UUID()
	name := "coolify-runner-" + id
	image := c.Str("runner_image")
	if image == "" {
		image = "ghcr.io/actions/actions-runner:latest"
	}
	if strings.HasPrefix(image, "-") {
		return errors.New("invalid runner image")
	}
	image = remote.Quote(image)
	flags := "--label coolify.githubRunner=true --label coolify.githubRunnerExecution=" + id + " --label " + remote.Quote("coolify.githubRunnerServer="+s.UUID())
	limits := " --pids-limit 4096"
	if cpu := c.Str("cpu_limit"); cpu != "" {
		limits += " --cpus " + remote.Quote(cpu)
	}
	if mem := c.Str("memory_limit"); mem != "" {
		limits += " --memory " + remote.Quote(mem) + " --memory-swap " + remote.Quote(mem)
	}
	commands := []string{"docker network create " + flags + " " + name, remote.DockerConfig(s) + "docker pull " + image + " || docker image inspect " + image + " > /dev/null", "mkdir -p " + directory}
	volumes := " -v " + name + "-sock:/var/run -v " + name + "-work:/home/runner/_work -v " + name + "-externals:/home/runner/externals"
	dind := c.Str("docker_mode") != "none"
	if dind {
		isolation := "--runtime=sysbox-runc"
		if c.Str("docker_mode") == "dind" {
			isolation = "--privileged"
		} else if c.Str("docker_mode") != "sysbox" {
			return errors.New("unknown Docker mode")
		}
		for _, v := range []string{"sock", "work", "externals"} {
			commands = append(commands, "docker volume create "+flags+" "+name+"-"+v)
		}
		commands = append(commands, "docker image inspect 'docker:29.8-dind' > /dev/null 2>&1 || docker pull 'docker:29.8-dind'", "docker run -d "+isolation+" --name "+name+"-dind --network "+name+" "+flags+limits+volumes+" 'docker:29.8-dind' dockerd --host=unix:///var/run/docker.sock --group=123")
	}
	if !stillProvisioning(a, e, s) {
		return nil
	}
	if _, err = remote.Run(ctx, a.Remote, s, commands...); err != nil {
		return err
	}
	if dind {
		for i := 0; i < 60; i++ {
			if _, err = remote.Run(ctx, a.Remote, s, "docker exec "+name+"-dind docker version --format '{{.Server.Version}}'"); err == nil {
				break
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			a.Remote.Sleep(2 * time.Second)
		}
		if err != nil {
			return err
		}
	}
	group := source.Int("runner_group_id")
	if group == 0 {
		group, _, err = EnsureGroup(ctx, a, source)
		if err != nil {
			return err
		}
	}
	if !stillProvisioning(a, e, s) {
		return nil
	}
	res, err := git.API(ctx, a, source, "POST", path+"runners/generate-jitconfig", fields{"name": name, "runner_group_id": group, "labels": labels(c), "work_folder": "_work"})
	jit := store.String(res.Get("encoded_jit_config"))
	runner := store.ToInt(res.Get("runner.id"))
	if err != nil || runner == 0 || jit == "" || strings.ContainsAny(jit, "\n\r") {
		return errors.New("invalid runner registration")
	}
	a.DB.Update(e, fields{"runner_id": runner})
	if !stillProvisioning(a, e, s) {
		return errors.New("provisioning cancelled")
	}
	file := directory + id + ".env"
	cmd := "sh -c " + remote.Quote("umask 077 && rm -f "+file+" && cat > "+file)
	if s.Str("user") != "root" {
		cmd = "sudo " + cmd
	}
	if err = remote.Input(ctx, a.Remote, s, cmd, "ACTIONS_RUNNER_INPUT_JITCONFIG="+jit+"\n"); err != nil {
		return errors.New("could not write runner configuration")
	}
	defer func() {
		if cur := a.DB.Find("servers", s.ID()); cur != nil && !server.Transferred(cur) {
			remote.Try(ctx, a.Remote, cur, "rm -f "+file)
		}
	}()
	run := "docker run -d --name " + name + " --network " + name + " " + flags + limits + " --env-file " + file
	if !c.Bool("allow_pull_requests") {
		hookFile := directory + id + "-job-started.sh"
		if err = remote.Write(ctx, a.Remote, s, hookFile, hook); err != nil {
			return err
		}
		if _, err = remote.Run(ctx, a.Remote, s, "chmod 644 "+hookFile); err != nil {
			return err
		}
		run += " -v " + hookFile + ":/home/runner/coolify-job-started.sh:ro -e ACTIONS_RUNNER_HOOK_JOB_STARTED=/home/runner/coolify-job-started.sh"
	}
	if dind {
		if _, err = remote.Run(ctx, a.Remote, s, "docker exec "+name+"-dind chown 1001:123 /home/runner/_work"); err != nil {
			return err
		}
		run += " -e DOCKER_HOST=unix:///var/run/docker.sock -e RUNNER_WAIT_FOR_DOCKER_IN_SECONDS=120" + volumes
	}
	if !stillProvisioning(a, e, s) {
		return nil
	}
	_, err = remote.Run(ctx, a.Remote, s, run+" "+image+" /home/runner/run.sh")
	return err
}

func remove(ctx context.Context, a *app.App, s *store.Row, id string) error {
	if !safeID.MatchString(id) || server.Transferred(s) {
		return nil
	}
	name := "coolify-runner-" + id
	_, err := remote.Run(ctx, a.Remote, s, "docker rm -f -v "+name+" "+name+"-dind > /dev/null 2>&1 || true", "docker volume rm "+name+"-sock "+name+"-work "+name+"-externals > /dev/null 2>&1 || true", "docker network rm "+name+" > /dev/null 2>&1 || true", "rm -f "+directory+id+".env "+directory+id+"-job-started.sh")
	return err
}
func cleanup(a *app.App, ctx context.Context, e *store.Row) error {
	s := a.DB.Find("servers", e.Get("server_id"))
	if s != nil && server.Transferred(s) {
		return nil
	}
	var err error
	if s != nil {
		err = remove(ctx, a, s, e.UUID())
	}
	if e.Str("status") != "completed" && !e.Null("started_at") && !e.Null("workflow_job_id") && !e.Blank("repository_full_name") {
		if src := a.DB.Find("github_apps", e.Get("github_app_id")); src != nil {
			if _, cancelErr := CancelUnfinished(ctx, a, src, e.Str("repository_full_name"), e.Int("workflow_job_id")); cancelErr != nil {
				slog.Warn("Could not cancel runner workflow", "execution", e.UUID(), "error", cancelErr)
			}
		}
	}
	if e.Int("runner_id") > 0 {
		a.Jobs.PushOnce("deregister:"+e.Str("github_app_id")+":"+e.Str("runner_id"), "deregister_github_runner", fields{"github_app": e.Int("github_app_id"), "runner": e.Int("runner_id")})
	}
	return err
}
func finish(a *app.App, e *store.Row, status, reason string) {
	if a.DB.Exec("UPDATE "+executions+" SET status = ?,error_message = ?,completed_at = ? WHERE id = ? AND status = ?", status, reason, store.Now(), e.ID(), e.Str("status")) > 0 {
		a.Jobs.PushOnce("runner-clean:"+e.UUID(), "cleanup_github_runner", fields{"id": e.ID()})
	}
}
func reconcile(a *app.App, j app.Job) error {
	d := a.DB
	now := store.Now()
	if j.Args["server"] == nil {
		// A disabled host may still have a running workflow. Keep its timeout
		// for queued jobs, but do not contact it once the last workflow exits.
		for _, e := range d.All(executions, "server_id IS NULL AND "+active) {
			if err := d.Tx(func(tx *store.DB) error {
				if tx.Exec("DELETE FROM "+executions+" WHERE id=? AND server_id IS NULL AND "+active, e.ID()) == 1 && e.Int("runner_id") > 0 {
					a.Jobs.Enqueue(tx, now, "deregister:"+e.Str("github_app_id")+":"+e.Str("runner_id"), "deregister_github_runner", fields{"github_app": e.Int("github_app_id"), "runner": e.Int("runner_id")})
				}
				return nil
			}); err != nil {
				return err
			}
		}
		waits := map[int64]int64{}
		for _, row := range d.Rows("SELECT github_app_id,max(capacity_wait_timeout) FROM github_runner_configs GROUP BY github_app_id") {
			waits[store.ToInt(row[0])] = store.ToInt(row[1])
		}
		dispatched := map[int64]int{}
		for _, e := range d.All(executions, "status='queued' ORDER BY id") {
			source := e.Int("github_app_id")
			timeout, ok := waits[source]
			if !ok {
				timeout = 60
			}
			since := e.Time("queued_at")
			if since.IsZero() {
				since = e.Time("created_at")
			}
			if now.Sub(since) > time.Duration(timeout)*time.Minute {
				finish(a, e, "timed_out", fmt.Sprintf("No runner server had free capacity within %d minutes.", timeout))
			} else if dispatched[source] < 10 {
				dispatched[source]++
				a.Jobs.PushOnce("runner:"+e.UUID(), "provision_github_runner", fields{"id": e.ID()})
			}
		}
		for _, id := range d.Ints("SELECT server_id FROM github_runner_configs WHERE is_enabled=1 UNION SELECT server_id FROM github_runner_executions WHERE server_id IS NOT NULL AND " + active) {
			s := d.Find("servers", id)
			if s == nil || server.Transferred(s) || !app.Functional(d, s) {
				continue
			}
			a.Jobs.PushOnce(fmt.Sprintf("runner-server:%d", id), "reconcile_github_runners", fields{"server": id})
		}
		return nil
	}
	s := d.Find("servers", j.Int("server"))
	if s == nil || server.Transferred(s) || !app.Functional(d, s) {
		return nil
	}
	out, err := remote.Run(j.Context, a.Remote, s, `docker ps -a --filter label=coolify.githubRunner=true --format '{{.Label "coolify.githubRunnerExecution"}} {{.Names}} {{.State}} {{.Label "coolify.githubRunnerServer"}}'`)
	if err != nil {
		return err
	}
	states := map[string]string{}
	foreign := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		words := strings.Fields(line)
		if len(words) < 3 || len(words) > 4 || !safeID.MatchString(words[0]) {
			continue
		}
		if len(words) == 4 && words[3] != s.UUID() {
			foreign[words[0]] = true
		}
		if words[1] == "coolify-runner-"+words[0] {
			states[words[0]] = words[2]
		} else if words[1] == "coolify-runner-"+words[0]+"-dind" {
			if _, ok := states[words[0]]; !ok {
				states[words[0]] = ""
			}
		}
	}
	for _, e := range d.All(executions, "server_id = ? AND "+active, s.ID()) {
		state := states[e.UUID()]
		delete(states, e.UUID())
		if e.Str("status") == "provisioning" {
			if now.Sub(e.Time("updated_at")) > 20*time.Minute {
				finish(a, e, "failed", "Provisioning did not finish in 20 minutes.")
			}
			continue
		}
		if !slices.Contains([]string{"running", "restarting", "paused"}, state) {
			finish(a, e, "failed", "The runner container stopped before GitHub reported a job result.")
			continue
		}
		c := d.Find(configs, e.Get("github_runner_config_id"))
		if c == nil {
			continue
		}
		since := e.Time("ready_at")
		if e.Str("status") == "running" {
			since = e.Time("started_at")
		}
		if since.IsZero() {
			since = e.Time("updated_at")
		}
		if e.Str("status") == "idle" && now.Sub(since) > time.Duration(c.Int("idle_timeout"))*time.Minute {
			finish(a, e, "cancelled", fmt.Sprintf("No job was assigned to the runner within %d minutes.", c.Int("idle_timeout")))
		}
		if e.Str("status") == "running" && now.Sub(since) > time.Duration(c.Int("job_timeout"))*time.Minute {
			finish(a, e, "timed_out", fmt.Sprintf("The job ran longer than %d minutes.", c.Int("job_timeout")))
		}
	}
	for id := range states {
		if !foreign[id] && !d.Exists(executions, "uuid = ? AND "+active, id) {
			if err = remove(j.Context, a, s, id); err != nil {
				return err
			}
		}
	}
	return nil
}

func repoPath(repo string) (string, error) {
	org, name, ok := strings.Cut(repo, "/")
	for _, v := range []string{org, name} {
		if !ok || v == "" || v == "." || v == ".." || strings.ContainsAny(v, "/\\") {
			return "", errors.New("invalid repository")
		}
	}
	return "/repos/" + url.PathEscape(org) + "/" + url.PathEscape(name) + "/actions/", nil
}
func WorkflowRunEvent(ctx context.Context, a *app.App, source *store.Row, repo string, id int64) (string, error) {
	path, err := repoPath(repo)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	res, err := git.API(ctx, a, source, "GET", fmt.Sprintf("%sruns/%d", path, id), nil)
	if err != nil {
		return "", err
	}
	event, ok := res.Get("event").(string)
	if !ok {
		return "", errors.New("could not read workflow event")
	}
	return event, nil
}
func CancelUnfinished(ctx context.Context, a *app.App, source *store.Row, repo string, id int64) (bool, error) {
	path, err := repoPath(repo)
	if err != nil {
		return false, err
	}
	res, err := git.API(ctx, a, source, "GET", fmt.Sprintf("%sjobs/%d", path, id), nil)
	if res.Status == 404 || res.Get("status") == "completed" {
		return false, nil
	}
	run := store.ToInt(res.Get("run_id"))
	if err != nil || run <= 0 {
		return false, errors.New("could not read workflow job")
	}
	res, err = git.API(ctx, a, source, "POST", fmt.Sprintf("%sruns/%d/cancel", path, run), nil)
	if res.Status == 409 {
		return false, nil
	}
	return err == nil, err
}
