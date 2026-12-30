package web

import (
	"cmp"
	"encoding/json"
	"net/url"
	"strings"
	"time"

	"jangada/internal/api"
	"jangada/internal/app"
	"jangada/internal/deploy"
	"jangada/internal/git"
	"jangada/internal/store"
)

const deploymentTable = "application_deployment_queues"

func deploying(q *store.Row) bool {
	return q.Str("status") == "queued" || q.Str("status") == "in_progress"
}
func cancelButton(x *place, q *store.Row) any {
	if !x.can("deploy") || !deploying(q) {
		return nil
	}
	return Button{Label: "Cancel", Kind: "danger", Action: "POST /deployments/" + q.Str("deployment_uuid") + "/cancel", Confirm: &Confirm{Title: "Cancel deployment?", Button: "Cancel deployment"}}
}
func commitLink(x *place, q *store.Row) any {
	commit := q.Str("commit")
	if commit == "" || commit == "HEAD" || !gitApp(x) {
		return commit
	}
	links := git.RepositoryLinks(x.Row, app.Morph(x.DB, x.Row, "source"), commit)
	if links.Commit == "" {
		return commit
	}
	return Link{Label: commit[:min(8, len(commit))], URL: links.Commit}
}
func deploymentList(x *place) []any {
	q := x.R.URL.Query()
	where, args := "application_id=?", []any{x.Row.ID()}
	filters := Query{Fields: []any{Field{Name: "search", Label: "Search deployments", Value: q.Get("search")}}}
	for _, key := range []string{"status", "server_name", "pull_request_id"} {
		f := Field{Name: key, Label: headline(key), Type: "select", Value: q.Get(key), Options: []Option{{Label: "All"}}}
		for _, v := range x.DB.Rows("SELECT DISTINCT "+key+" FROM "+deploymentTable+" WHERE application_id=? ORDER BY 1", x.Row.ID()) {
			if text(v[0]) != "" {
				f.Options = append(f.Options, Option{Value: text(v[0]), Label: text(v[0])})
			}
		}
		filters.Fields = append(filters.Fields, f)
		if q.Get(key) != "" {
			where += " AND " + key + "=?"
			args = append(args, q.Get(key))
		}
	}
	if v := q.Get("search"); v != "" {
		where += " AND (deployment_uuid LIKE ? OR \"commit\" LIKE ? OR commit_message LIKE ?)"
		for range 3 {
			args = append(args, "%"+v+"%")
		}
	}
	filters.Fields = append(filters.Fields, appSelect("source", "Source", cmp.Or(q.Get("source"), "all"), "all webhook api mcp manual restart rollback"), appSelect("sort", "Sort", cmp.Or(q.Get("sort"), "newest"), "newest oldest"), appSelect("take", "Per page", cmp.Or(q.Get("take"), "10"), "10 25 50 100"))
	if clause := map[string]string{"webhook": "is_webhook", "api": "is_api", "mcp": "is_mcp", "manual": "NOT (is_api OR is_mcp OR is_webhook)", "restart": "restart_only", "rollback": "rollback"}[q.Get("source")]; clause != "" {
		where += " AND " + clause
	}
	order := " DESC"
	if q.Get("sort") == "oldest" {
		order = " ASC"
	}
	page, size := within(q.Get("page"), 1, 1000000, 1), within(q.Get("take"), 1, 100, 10)
	rows := x.DB.All(deploymentTable, where+" ORDER BY id"+order+" LIMIT ? OFFSET ?", append(args, size+1, (page-1)*size)...)
	t := Table{Head: []string{"Deployment", "Status", "Server", "Commit", "Message", "PR", ""}, Empty: "No deployments found."}
	for _, r := range rows[:min(size, len(rows))] {
		pull := strings.TrimPrefix(r.Str("pull_request_id"), "0")
		t.Rows = append(t.Rows, Row{Cells: []any{Link{Label: r.Str("created_at"), URL: x.URL + "/deployment/" + r.Str("deployment_uuid")}, statusBadge(r.Str("status")), r.Str("server_name"), commitLink(x, r), r.Str("commit_message"), pull, cancelButton(x, r)}})
	}
	var results any = t
	if len(rows) == 0 {
		results = Empty{"wind", []any{Text(t.Empty)}}
	}
	return []any{filters, results, pager(x.Ctx, page, len(rows) > size)}
}

func queueRow(c *api.Ctx, r *store.Row) *store.Row {
	q := c.DB.One(deploymentTable, "application_id=? AND deployment_uuid=?", r.ID(), c.Param("deployment"))
	if q == nil {
		c.Fail(404, "Deployment not found.")
	}
	return q
}
func deploymentDetail(x *place) []any {
	q := queueRow(x.Ctx, x.Row)
	facts := Facts{{"Status", statusBadge(q.Str("status"))}, {"Server", q.Str("server_name")}, {"Started", moment(q.Time("created_at"))}, {"Finished", moment(q.Time("finished_at"))}, {"Commit", commitLink(x, q)}, {"Message", q.Str("commit_message")}}
	if q.Str("status") == "queued" {
		facts = append(facts, Fact{"Ahead in queue", x.DB.Count(deploymentTable, "server_id=? AND id<? AND status='queued'", q.Int("server_id"), q.ID())})
	}
	gate := q.Map("scan_gate_result")
	if gate != nil || !q.Null("scan_gate_bypassed_by") {
		label := "Checked"
		if gate["scan_ran"] == false {
			label = "Skipped"
		}
		if store.ToBool(gate["blocked"]) {
			label = "Blocked"
		}
		if !q.Null("scan_gate_bypassed_by") {
			label = "Bypassed"
		}
		facts = append(facts, Fact{"Scan gate", label})
	}
	out := []any{facts}
	action := "POST /ui" + x.API + "/deployment/" + q.Str("deployment_uuid")
	if q.Str("status") == "queued" && x.can("deploy") {
		out = append(out, Button{Label: "Force start", Action: action + "/start", Confirm: &Confirm{Title: "Start deployment now?", Text: "This skips the queue.", Button: "Force start"}})
	}
	if b := cancelButton(x, q); b != nil {
		out = append(out, b)
	}
	if store.ToBool(gate["blocked"]) && x.can("deploy") && x.can("update") {
		out = append(out, Button{Label: "Deploy anyway", Kind: "danger", Action: "POST /ui" + x.API + "/deployment/" + q.Str("deployment_uuid") + "/retry", Then: x.URL + "/deployment/{deployment_uuid}", Confirm: &Confirm{Title: "Deploy anyway?", Text: "This deployment will skip the image scan gate.", Button: "Deploy anyway"}})
	}
	if !x.can("viewSensitive") {
		return out
	}
	if reason := text(gate["headline_plain"]); reason != "" {
		out = append(out, Alert{"warn", reason})
	}
	if next, ok := gate["action"].(body); ok {
		out = append(out, Text(text(next["sentence"])))
	}
	debug := x.R.URL.Query().Get("debug") == "true"
	if x.can("update") {
		settings := x.DB.One("application_settings", "application_id=?", x.Row.ID())
		if !x.R.URL.Query().Has("debug") {
			debug = settings.Bool("is_debug_enabled")
		}
		label := "Enable debug logging"
		if settings.Bool("is_debug_enabled") {
			label = "Disable debug logging"
		}
		out = append(out, Button{Label: label, Action: action + "/debug"})
	}
	path := "/deployment-log/" + x.Row.UUID() + "/" + q.Str("deployment_uuid")
	params := url.Values{}
	hide := x.R.URL.Query().Get("hide_times") == "true"
	if debug {
		params.Set("debug", "true")
	}
	if hide {
		params.Set("hide_times", "true")
	}
	if len(params) > 0 {
		path += "?" + params.Encode()
	}
	out = append(out, Query{Fields: []any{Field{Name: "debug", Label: "Show hidden lines", Type: "check", Value: debug}, Field{Name: "hide_times", Label: "Hide timestamps", Type: "check", Value: hide}}}, logOf("Deployment log", path))
	if diff := q.Map("configuration_diff"); diff != nil {
		out = append(out, configurationChanges(diff, true))
	}
	return out
}

func deploymentLog(c *api.Ctx) *Page {
	r := c.Application(c.Param("uuid"))
	c.Authorize("view", r)
	c.Authorize("viewSensitive", r)
	q := queueRow(c, r)
	debug := c.R.URL.Query().Get("debug") == "true"
	hide := c.R.URL.Query().Get("hide_times") == "true"
	stream(c.W, c.R, func(send func(string, any)) {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		live := deploying(q)
		seen := 0
		for q != nil {
			var lines []struct {
				Command, Output, Type, Timestamp string
				Hidden                           bool
			}
			json.Unmarshal([]byte(q.Str("logs")), &lines)
			for _, line := range lines[min(seen, len(lines)):] {
				if debug && line.Command != "" {
					send("", body{"text": "$ " + ansi.ReplaceAllString(line.Command, "")})
				}
				if debug || !line.Hidden {
					if hide {
						line.Timestamp = ""
					}
					send("", body{"text": strings.TrimSpace(line.Timestamp + " " + ansi.ReplaceAllString(line.Output, "")), "err": line.Type == "stderr"})
				}
			}
			seen = len(lines)
			if !deploying(q) {
				if live {
					send("end", 1)
				} else {
					send("complete", 1)
				}
				return
			}
			select {
			case <-c.R.Context().Done():
				return
			case <-ticker.C:
			}
			q = c.DB.Find(deploymentTable, q.ID())
		}
		send("complete", 1)
	})
	return nil
}

func retryBlocked(c *api.Ctx) (int, any) {
	r := c.Application(c.Param("uuid"))
	c.Authorize("update", r)
	c.Authorize("deploy", r)
	q := queueRow(c, r)
	gate := q.Map("scan_gate_result")
	if !store.ToBool(gate["blocked"]) || q.Str("status") != "failed" {
		c.Fail(422, "This deployment was not blocked.")
	}
	if c.DB.Exists(deploymentTable, "application_id=? AND pull_request_id=? AND id>? AND status!='skipped'", r.ID(), q.Int("pull_request_id"), q.ID()) {
		c.Fail(409, "A newer deployment exists.")
	}
	server := c.DB.One("servers", "id=? AND team_id=?", q.Int("server_id"), c.Team)
	dest := c.DB.One("standalone_dockers", "id=? AND server_id=?", q.Int("destination_id"), q.Int("server_id"))
	if server == nil || dest == nil || !(r.Str("destination_type") == app.Class("standalone_dockers") && r.Int("destination_id") == dest.ID() || c.DB.Exists("additional_destinations", "application_id=? AND standalone_docker_id=?", r.ID(), dest.ID())) {
		c.Fail(409, "Deployment destination changed.")
	}
	actor := c.Actor.User.ID()
	opts := deploy.Options{Commit: q.Str("commit"), GitType: q.Str("git_type"), PullRequestID: q.Int("pull_request_id"), DockerRegistryImageTag: q.Str("docker_registry_image_tag"), OnlyThisServer: q.Bool("only_this_server"), Server: server, Destination: dest, ScanGateBypassedBy: &actor}
	if r.Str("build_pack") == "dockerimage" {
		opts.ScanGatePinnedImage = text(gate["repo_digest"])
	}
	result := deploy.Queue(c.App, c.DB, r, opts)
	if result.Status != "queued" {
		c.Fail(409, result.Message)
	}
	c.Audit("ui.application.scan_gate_bypassed", body{"deployment_uuid": result.DeploymentUUID, "application_uuid": r.UUID()})
	return 200, body{"deployment_uuid": result.DeploymentUUID}
}

func configurationChanges(diff body, read bool) Section {
	t := Table{Head: []string{"Section", "Setting", "Before", "After", "Impact"}, Empty: "No configuration changes."}
	changes, _ := diff["changes"].([]any)
	for _, change := range changes {
		m, _ := change.(body)
		before, after := m["old_display_value"], m["new_display_value"]
		if !read {
			before, after = "Hidden", "Hidden"
		}
		t.Rows = append(t.Rows, Row{Cells: []any{m["section_label"], m["label"], before, after, m["impact"]}})
	}
	return Section{Title: "Configuration changes", Body: []any{t}}
}

func forceDeployment(c *api.Ctx) (int, any) {
	r := c.Application(c.Param("uuid"))
	c.Authorize("deploy", r)
	q := queueRow(c, r)
	if !deploy.StartQueued(c.App, q.ID(), true) {
		c.Fail(409, "This deployment is no longer queued.")
	}
	return 200, body{}
}

func toggleDeploymentDebug(c *api.Ctx) (int, any) {
	r := c.Application(c.Param("uuid"))
	c.Authorize("update", r)
	queueRow(c, r)
	settings := c.DB.One("application_settings", "application_id=?", r.ID())
	c.DB.Update(settings, body{"is_debug_enabled": !settings.Bool("is_debug_enabled")})
	return 200, body{}
}
