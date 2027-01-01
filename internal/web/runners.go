package web

import (
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/githubrunner"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

const runnerApps = "team_id=? AND app_id IS NOT NULL AND installation_id IS NOT NULL AND organization!=''"

var runnerLabel = regexp.MustCompile("^[a-z0-9][a-z0-9._-]{0,99}$")

func (s *Server) runnerPages() {
	s.tab("server", "", "GitHub Runners", "github-runners", func(x *place) bool { return !access.Localhost(x.Row) && x.can("update") }, runnerTab)
	s.api.UI("POST /servers/{uuid}/github-runners", api.Ready, saveRunner)
	s.api.UI("POST /servers/{uuid}/github-runners/{execution}/cancel", api.Ready, cancelRunner)
	s.api.UI("POST /servers/{uuid}/github-runners/disable", api.Ready, disableRunner)
}

func runnerReady(source *store.Row) bool { return len(missingForRunners(source)) == 0 }

// missingForRunners lists what a GitHub App still needs before it can run workflow jobs.
func missingForRunners(source *store.Row) []string {
	var out []string
	if source.Blank("organization") {
		out = append(out, "An organization, because runners are registered for one")
	}
	if source.Str("organization_self_hosted_runners") != "write" {
		out = append(out, `Organization permission "Self-hosted runners": write`)
	}
	if !slices.Contains([]string{"read", "write"}, source.Str("actions")) {
		out = append(out, `Repository permission "Actions": read`)
	}
	if !contains(source.List("webhook_events"), "workflow_job") {
		out = append(out, `Webhook event "Workflow job"`)
	}
	return out
}

func runnerTab(x *place) []any {
	cfg := x.DB.One("github_runner_configs", "server_id=?", x.Row.ID())
	if cfg == nil {
		cfg = x.DB.New("github_runner_configs")
	}
	var labels []string
	for _, item := range cfg.List("labels") {
		labels = append(labels, store.String(item))
	}
	var options []Option
	selected := cfg.Str("github_app_id")
	for _, s := range x.DB.All("github_apps", runnerApps+" ORDER BY name", x.Team) {
		if !cfg.Stored && selected == "" && runnerReady(s) {
			selected = s.Str("id")
		}
		options = append(options, Option{Label: s.Str("name") + " · " + s.Str("organization"), Value: s.Str("id")})
	}
	path := "POST /ui" + x.API + "/github-runners"
	form := Form{Title: "GitHub Actions runners", Action: path, Submit: "Save and enable", Done: "Runner configuration saved."}
	form.Fields = []any{Field{Name: "github_app_id", Label: "GitHub App", Type: "select", Options: options, Value: selected, Required: true}, Field{Name: "labels", Label: "Labels", Value: strings.Join(labels, ", "), Help: "Comma-separated custom labels requested by the workflow."}, Field{Name: "docker_mode", Label: "Docker mode", Type: "select", Options: []Option{{Value: "none", Label: "No Docker"}, {Value: "sysbox", Label: "Sysbox"}, {Value: "dind", Label: "Privileged Docker in Docker"}}, Value: cfg.Str("docker_mode")}}
	for _, k := range strings.Fields("max_runners capacity_wait_timeout idle_timeout job_timeout") {
		form.Fields = append(form.Fields, Field{Name: k, Type: "number", Value: cfg.Get(k), Required: true})
	}
	for _, k := range strings.Fields("runner_image cpu_limit memory_limit") {
		form.Fields = append(form.Fields, Field{Name: k, Value: cfg.Get(k)})
	}
	for _, k := range []string{"is_dedicated", "allow_pull_requests"} {
		form.Fields = append(form.Fields, Field{Name: k, Type: "check", Value: cfg.Bool(k)})
	}
	if cfg.Stored {
		form.Submit = "Save"
		if !cfg.Bool("is_enabled") {
			form.Fields = append(form.Fields, Field{Name: "enable", Label: "Enable runners", Type: "check"})
		}
	}
	var out []any
	if !app.BuildOnly(app.SettingsOf(x.DB, x.Row)) {
		if cfg.Stored && cfg.Bool("is_enabled") {
			out = append(out, Alert{Kind: "warn", Text: "Runners share this server with your resources."})
		} else {
			form.Fields = append(form.Fields, Field{Name: "confirm_shared", Type: "check", Label: "Allow runners to share this server with your resources"})
		}
	}
	if len(options) == 0 {
		out = append(out, Text("Install a GitHub App for an organization in this team first."), Button{Label: "Sources", URL: "/sources"})
	} else {
		out = append(out, form)
	}
	if cfg.Stored && cfg.Bool("is_enabled") {
		out = append(out, Button{Label: "Disable runners", Action: path + "/disable", Done: "Runners disabled. Running jobs will finish."})
	}
	recent := Table{Head: []string{"Repository", "Workflow", "Job", "Status", "Queued", ""}, Empty: "No jobs yet."}
	for _, e := range x.DB.All("github_runner_executions", runnerScope+" ORDER BY id DESC LIMIT 25", x.Row.ID(), x.Row.ID()) {
		var action any = ""
		if runnerActive(e) {
			action = Button{Label: "Cancel", Action: path + "/" + e.UUID() + "/cancel", Done: "Runner cancelled.", Confirm: &Confirm{Title: "Cancel this runner?", Text: e.Str("job_name")}}
		}
		recent.Rows = append(recent.Rows, Row{Cells: []any{e.Str("repository_full_name"), e.Str("workflow_name"), e.Str("job_name"), statusBadge(e.Str("status")), moment(e.Time("queued_at")), action}})
	}
	return append(out, recent)
}

func saveRunner(c *api.Ctx) (int, any) {
	wholeTeam(c)
	host := c.Server(c.Param("uuid"))
	c.Authorize("update", host)
	if access.Localhost(host) {
		c.Fail(403, "Runners cannot run on the instance host.")
	}
	fields := strings.Fields("confirm_shared enable github_app_id labels max_runners docker_mode runner_image cpu_limit memory_limit capacity_wait_timeout idle_timeout job_timeout is_dedicated allow_pull_requests")
	c.Check(fields, valid.Rules{"confirm_shared": {"boolean"}, "enable": {"boolean"}, "github_app_id": {"required|integer"}, "labels": {"required|string|max:1000"}, "max_runners": {"required|integer|min:1|max:32"}, "docker_mode": {"required|in:none,dind,sysbox"}, "runner_image": {"nullable|string|max:255", regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9./:_@-]*$`)}, "cpu_limit": {"nullable|string", regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)}, "memory_limit": {"nullable|string", regexp.MustCompile(`(?i)^[0-9]+[bkmg]?$`)}, "capacity_wait_timeout": {"required|integer|min:1|max:1440"}, "idle_timeout": {"required|integer|min:1|max:1440"}, "job_timeout": {"required|integer|min:1|max:7200"}, "is_dedicated": {"required|boolean"}, "allow_pull_requests": {"required|boolean"}})
	source := c.DB.One("github_apps", runnerApps+" AND id=?", c.Team, c.In["github_app_id"])
	if source == nil {
		panic(app.Invalid("github_app_id", "Select an organization GitHub App from this team."))
	}
	c.Authorize("update", source)
	if app.SettingsOf(c.DB, host).Str("server_role") == "deployment" {
		c.Fail(422, "GitHub Actions runners need a server with the Builds only or Deployments and builds role.")
	}
	var labels []string
	for _, label := range strings.Split(strings.ToLower(c.Str("labels")), ",") {
		label = strings.TrimSpace(label)
		if label == "" || slices.Contains(labels, label) || slices.Contains(strings.Fields("self-hosted linux x64 arm64 arm windows macos"), label) {
			continue
		}
		if !runnerLabel.MatchString(label) {
			panic(app.Invalid("labels", "Use letters, numbers, dots, dashes and underscores only."))
		}
		labels = append(labels, label)
	}
	if len(labels) == 0 {
		panic(app.Invalid("labels", "Add at least one custom label."))
	}
	cfg := c.DB.One("github_runner_configs", "server_id=?", host.ID())
	event := "updated"
	if cfg == nil {
		event = "created"
		cfg = c.DB.New("github_runner_configs", body{"server_id": host.ID()})
	}
	enabling := !cfg.Stored || !cfg.Bool("is_enabled") && c.Bool("enable", false)
	if enabling && !app.BuildOnly(app.SettingsOf(c.DB, host)) && !c.Bool("confirm_shared", false) {
		panic(app.Invalid("confirm_shared", "Confirm that runners can share this server with your resources."))
	}
	if c.Str("docker_mode") == "sysbox" {
		if _, err := remote.Run(c.R.Context(), c.Remote, host, "docker info --format '{{range $name, $runtime := .Runtimes}}{{$name}} {{end}}' | grep -qw sysbox-runc && test -x /usr/bin/fusermount3"); err != nil {
			panic(app.Invalid("docker_mode", "Sysbox and fusermount3 must be installed on this server."))
		}
	}
	toast := "Runner configuration saved."
	if !runnerReady(source) {
		toast += " Update the GitHub App permissions and subscribe to workflow jobs before running jobs."
	} else {
		_, defaultGroup, err := githubrunner.EnsureGroup(c.R.Context(), c.App, source)
		if err != nil {
			c.Fail(422, err.Error())
		}
		if defaultGroup {
			toast += " Check repository access to the default runner group."
		}
	}
	data := c.Only(fields...)
	data["labels"] = labels
	delete(data, "enable")
	delete(data, "confirm_shared")
	data["is_enabled"] = enabling || cfg.Bool("is_enabled")
	cfg.Fill(data)
	if cfg.Dirty() {
		c.DB.Save(cfg)
		c.Audit("ui.server.github_runners."+event, body{"team_id": c.Team, "server_uuid": host.UUID(), "github_app_id": source.ID()})
	}
	if enabling {
		for _, e := range c.DB.All("github_runner_executions", "github_app_id=? AND status='queued' ORDER BY id LIMIT 10", source.ID()) {
			c.Jobs.PushOnce("runner:"+e.UUID(), "provision_github_runner", body{"id": e.ID()})
		}
	}
	return 200, body{"toast": toast}
}

func disableRunner(c *api.Ctx) (int, any) {
	wholeTeam(c)
	host := c.Server(c.Param("uuid"))
	c.Authorize("update", host)
	err := c.DB.Tx(func(db *store.DB) error {
		cfg := db.One("github_runner_configs", "server_id=?", host.ID())
		if cfg == nil {
			c.Fail(404, "Runner configuration not found.")
		}
		db.Update(cfg, body{"is_enabled": false})
		for _, e := range db.All("github_runner_executions", "github_runner_config_id=? AND status='idle'", cfg.ID()) {
			db.Update(e, body{"status": "cancelled", "completed_at": store.Now(), "error_message": "Runners were disabled on this server."})
			c.Jobs.Enqueue(db, time.Now(), "", "cleanup_github_runner", body{"id": e.ID()})
		}
		return nil
	})
	if err != nil {
		panic(err)
	}
	c.Audit("ui.server.github_runners.disabled", body{"team_id": c.Team, "server_uuid": host.UUID()})
	return 200, body{}
}

const runnerScope = `(server_id=? OR (server_id IS NULL AND status='queued' AND github_app_id IN (SELECT github_app_id FROM github_runner_configs WHERE server_id=?)))`

func runnerActive(e *store.Row) bool {
	return slices.Contains([]string{"queued", "provisioning", "idle", "running"}, e.Str("status"))
}

func cancelRunner(c *api.Ctx) (int, any) {
	wholeTeam(c)
	host := c.Server(c.Param("uuid"))
	c.Authorize("update", host)
	err := c.DB.Tx(func(db *store.DB) error {
		e := db.One("github_runner_executions", runnerScope+" AND uuid=?", host.ID(), host.ID(), c.Param("execution"))
		if e == nil {
			c.Fail(404, "Runner execution not found.")
		}
		if runnerActive(e) {
			db.Update(e, body{"status": "cancelled", "completed_at": store.Now(), "error_message": "Cancelled by a user."})
			if !e.Null("server_id") {
				c.Jobs.Enqueue(db, time.Now(), "runner-clean:"+e.UUID(), "cleanup_github_runner", body{"id": e.ID()})
			}
		}
		return nil
	})
	if err != nil {
		panic(err)
	}
	return 200, body{}
}
