package deploy

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/doc"
	"github.com/zontaggio/jangada/internal/git"
	"github.com/zontaggio/jangada/internal/store"
)

func githubSource(a *app.App, db *store.DB, r *store.Row) *store.Row {
	if r == nil || app.TableOf(r.Str("source_type")) != "github_apps" {
		return nil
	}
	team, ok := a.TeamOf(db, r)
	if !ok {
		return nil
	}
	return db.One("github_apps", "id=? AND is_public=0 AND (team_id=? OR is_system_wide=1)", r.Get("source_id"), team)
}

// A repository may have been recreated under the same path. Keep webhook
// matching current without overwriting a source edited during the lookup.
func (d *deployment) refreshGitHubRepository() {
	r := d.r
	source := githubSource(d.a, d.a.DB, r)
	if source == nil {
		return
	}
	slug := git.RepositoryPath(r.Str("git_repository"))
	if !repoPattern.MatchString(slug) || strings.Contains(slug, "..") {
		return
	}
	ctx, cancel := context.WithTimeout(d.ctx, 10*time.Second)
	defer cancel()
	res, err := git.API(ctx, d.a, source, "GET", "repos/"+slug, nil)
	id, ok := res.Get("id").(int64)
	if err == nil && ok && id > 0 && id != r.Int("repository_project_id") {
		d.a.DB.Exec("UPDATE applications SET repository_project_id=? WHERE id=? AND source_id=? AND source_type=? AND git_repository=? AND deleted_at IS NULL", id, r.ID(), source.ID(), r.Str("source_type"), r.Str("git_repository"))
	}
}

func registerGitHub(a *app.App) {
	// Serialize updates for one application, including a preview being closed
	// while GitHub is still responding to the deployment creation request.
	var locks [64]sync.Mutex
	for _, kind := range []string{"sync_github_deployment", "application_pull_request_update"} {
		a.Jobs.Register(kind, app.Kind{Tries: 3, Backoff: 10 * time.Second, Timeout: 100 * time.Second, Run: func(j app.Job) error {
			id := j.Int("application")
			if id == 0 {
				if q := a.DB.Find(queues, j.Int("id")); q != nil {
					id = q.Int("application_id")
				}
			}
			lock := &locks[uint64(id)%64]
			lock.Lock()
			defer lock.Unlock()
			r := a.DB.One("applications", "id=? AND (deleted_at IS NULL OR deleted_at IS NOT NULL)", id)
			s := githubSource(a, a.DB, r)
			if s == nil {
				return nil
			}
			slug := git.RepositoryPath(r.Str("git_repository"))
			if !repoPattern.MatchString(slug) || strings.Contains(slug, "..") {
				return nil
			}
			g := github{a: a, r: r, s: s, j: j, repo: "repos/" + slug}
			if kind == "sync_github_deployment" {
				return g.sync()
			}
			return g.comment()
		}})
	}
	a.DB.On(queues, func(db *store.DB, e store.Event, q *store.Row) {
		if e != store.Updated || !q.Dirty("status") || !q.Blank("parent_deployment_uuid") {
			return
		}
		dispatchGithub(a, db, q)
	})
	a.DB.On("application_previews", func(db *store.DB, e store.Event, p *store.Row) {
		if e != store.Deleting || !p.Null("deleted_at") {
			return
		}
		r := db.Find("applications", p.Get("application_id"))
		s := githubSource(a, db, r)
		if s == nil {
			return
		}
		if !p.Blank("pull_request_issue_comment_id") {
			a.Jobs.Enqueue(db, time.Now(), "", "application_pull_request_update", map[string]any{"application": r.ID(), "status": "closed", "comment": p.Str("pull_request_issue_comment_id")})
		}
		if s.Str("deployments") == "write" {
			for _, q := range db.All(queues, "application_id=? AND pull_request_id=? AND github_deployment_state IS NOT 'inactive'", r.ID(), p.Int("pull_request_id")) {
				a.Jobs.Enqueue(db, time.Now(), "", "sync_github_deployment", map[string]any{"id": q.ID(), "application": r.ID(), "deactivate": true})
			}
		}
	})
}

func dispatchGithub(a *app.App, db *store.DB, q *store.Row) {
	r := db.Find("applications", q.Get("application_id"))
	s := githubSource(a, db, r)
	if s == nil {
		return
	}
	args := map[string]any{"id": q.ID(), "application": r.ID()}
	if s.Str("deployments") == "write" {
		a.Jobs.Enqueue(db, time.Now(), "", "sync_github_deployment", args)
	}
	if q.Int("pull_request_id") != 0 {
		a.Jobs.Enqueue(db, time.Now(), "", "application_pull_request_update", args)
	}
}

var repoPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]+/[a-zA-Z0-9_.-]+$`)

type github struct {
	a    *app.App
	r, s *store.Row
	j    app.Job
	repo string
}

func (g github) call(method, path string, data any) (git.Response, error) {
	ctx, cancel := context.WithTimeout(g.j.Context, 10*time.Second)
	defer cancel()
	return git.API(ctx, g.a, g.s, method, g.repo+path, data)
}

func (g github) preview(q *store.Row) *store.Row {
	return g.a.DB.One("application_previews", "application_id=? AND pull_request_id=?", g.r.ID(), q.Int("pull_request_id"))
}

func (g github) sync() error {
	q := g.a.DB.One(queues, "id=? AND application_id=?", g.j.Int("id"), g.r.ID())
	if q == nil || g.s.Str("deployments") != "write" || q.Str("github_deployment_state") == "inactive" || !q.Blank("parent_deployment_uuid") {
		return nil
	}
	state := map[string]string{"in_progress": "in_progress", "finished": "success", "failed": "failure", "cancelled-by-user": "error"}[q.Str("status")]
	if g.j.Bool("deactivate") {
		state = "inactive"
	}
	if state == "" || state == q.Str("github_deployment_state") {
		return nil
	}
	id := q.Int("github_deployment_id")
	if id == 0 {
		if state == "inactive" {
			g.a.DB.Update(q, map[string]any{"github_deployment_state": state})
			return nil
		}
		if state == "error" || state == "failure" && q.Blank("horizon_job_worker") {
			return nil
		}
		name, description := g.r.Str("name"), "Jangada deployment"
		commit := q.Str("commit")
		if commit == "HEAD" {
			commit = ""
		}
		ref := cmp.Or(commit, g.r.Str("git_branch"))
		preview := q.Int("pull_request_id") != 0
		if preview {
			name += " (preview)"
			description = "Jangada preview for PR #" + q.Str("pull_request_id")
			pr, err := g.call("GET", "/pulls/"+q.Str("pull_request_id"), nil)
			if err != nil {
				return err
			}
			ref = previewRef(commit, strings.TrimPrefix(g.repo, "repos/"), pr)
		}
		runes := []rune(name)
		response, err := g.call("POST", "/deployments", map[string]any{"ref": ref, "environment": string(runes[:min(255, len(runes))]), "description": description, "auto_merge": false, "required_contexts": []string{}, "transient_environment": preview, "production_environment": !preview})
		if err != nil {
			return err
		}
		id = store.ToInt(store.String(response.Get("id")))
		if id == 0 {
			return errors.New("GitHub did not return a deployment ID")
		}
		g.a.DB.Update(q, map[string]any{"github_deployment_id": id})
	}
	description := map[string]string{"in_progress": "Deploying with Jangada.", "success": "Deployed with Jangada.", "failure": "The Jangada deployment failed.", "error": "The Jangada deployment was cancelled.", "inactive": "The pull request was closed."}
	data := map[string]any{"state": state, "description": description[state], "log_url": strings.TrimRight(g.a.URL, "/") + q.Str("deployment_url")}
	if state == "success" {
		target := g.r
		if q.Int("pull_request_id") != 0 {
			target = g.preview(q)
		}
		address, _ := links(target, g.r.Str("build_pack"))
		if target == g.r && g.r.Str("build_pack") != "dockercompose" && !g.r.Blank("custom_labels") && !g.a.DB.One("application_settings", "application_id=?", g.r.ID()).Bool("is_container_label_readonly_enabled") {
			address = cmp.Or(labelURL(g.r.Str("custom_labels")), address)
		}
		if strings.HasPrefix(address, "http://") || strings.HasPrefix(address, "https://") {
			data["environment_url"] = address
		}
	}
	if _, err := g.call("POST", fmt.Sprintf("/deployments/%d/statuses", id), data); err != nil {
		return err
	}
	g.a.DB.Update(q, map[string]any{"github_deployment_state": state})
	return nil
}

var labelHost = regexp.MustCompile("(?i)(?:^|[^a-z])host\\(\\s*[`\"']([a-z0-9*][a-z0-9.*-]*)[`\"']")
var labelHostname = regexp.MustCompile(`^[a-z0-9*][a-z0-9.*-]*$`)

func labelURL(raw string) string {
	if decoded, ok := app.DecodeLabels(raw); ok {
		raw = decoded
	}
	tags, routers := parseLabels(raw)
	first, scheme := "", "http"
	add := func(host string, tls bool) {
		host = strings.ToLower(host)
		if !labelHostname.MatchString(host) {
			return
		}
		if first == "" {
			first = host
		}
		if first == host && tls {
			scheme = "https"
		}
	}
	for line := range strings.SplitSeq(raw, "\n") {
		k, _, _ := strings.Cut(strings.TrimSpace(line), "=")
		match := routerKey.FindStringSubmatch(k)
		if match == nil || !strings.EqualFold(match[2], "rule") || strings.EqualFold(tags["traefik.enable"], "false") {
			continue
		}
		attrs := routers[match[1]]
		for _, host := range labelHost.FindAllStringSubmatch(attrs["rule"], -1) {
			add(host[1], attrs["tls"] == "true" || attrs["tls.certresolver"] != "")
		}
	}
	for line := range strings.SplitSeq(raw, "\n") {
		k, _, _ := strings.Cut(strings.TrimSpace(line), "=")
		if !caddyKey.MatchString(k) {
			continue
		}
		for _, address := range strings.Fields(strings.ReplaceAll(tags[k], ",", " ")) {
			if !strings.Contains(address, "://") {
				address = "https://" + address
			}
			if u, err := url.Parse(address); err == nil {
				add(u.Hostname(), u.Scheme == "https" && u.Port() != "80")
			}
		}
	}
	if first == "" {
		return ""
	}
	return scheme + "://" + first
}

func previewRef(commit, slug string, pr git.Response) string {
	branch := store.String(pr.Get("head.ref"))
	sha := store.String(pr.Get("head.sha"))
	base := cmp.Or(store.String(pr.Get("base.repo.full_name")), slug)
	head := store.String(pr.Get("head.repo.full_name"))
	if branch != "" && strings.EqualFold(base, head) && (commit == "" || strings.EqualFold(commit, sha)) {
		return branch
	}
	return cmp.Or(commit, sha)
}

func links(target *store.Row, pack string) (string, string) {
	if target == nil {
		return "", ""
	}
	first := func(s string) string { return strings.TrimSpace(strings.Split(s, ",")[0]) }
	if pack != "dockercompose" {
		if domain := target.Str("fqdn"); domain != "" {
			return first(domain), "[Open Preview](" + domain + ") | "
		}
		return "", ""
	}
	domains, err := doc.ParseMap(target.Str("docker_compose_domains"))
	if err != nil {
		return "", ""
	}
	var address, text string
	for _, name := range domains.Keys() {
		if url := first(domains.Map(name).Str("domain")); url != "" {
			address = cmp.Or(address, url)
			text += "[Open " + name + "](" + url + ") | "
		}
	}
	return address, text
}

func (g github) comment() error {
	if g.j.Str("status") == "closed" {
		if id := g.j.Int("comment"); id > 0 {
			_, err := g.call("DELETE", fmt.Sprintf("/issues/comments/%d", id), nil)
			return err
		}
		return nil
	}
	q := g.a.DB.One(queues, "id=? AND application_id=?", g.j.Int("id"), g.r.ID())
	if q == nil {
		return nil
	}
	p := g.preview(q)
	if p == nil {
		return nil
	}
	state := map[string]string{"queued": "is queued. ⏳", "in_progress": "is in progress. 🟡", "finished": "is ready. 🟢", "failed": "failed. 🔴", "cancelled-by-user": "was cancelled. 🚫"}[q.Str("status")]
	if state == "" {
		return nil
	}
	body := "The preview deployment for **" + g.r.Str("name") + "** " + state + "\n\n"
	if q.Str("status") == "finished" {
		_, text := links(p, g.r.Str("build_pack"))
		body += text
	}
	logs := strings.TrimRight(g.a.URL, "/") + q.Str("deployment_url")
	application, _, _ := strings.Cut(logs, "/deployment/")
	gate := q.Map("scan_gate_result")
	if store.ToBool(gate["blocked"]) {
		body += "Image scan: blocked. [Open in Jangada](" + logs + ")\n\n"
	} else if gate["scan_ran"] == true {
		body += "Image scan: passed. [Open in Jangada](" + logs + ")\n\n"
	}
	body += "[Open Build Logs](" + logs + ") | [Open Application Logs](" + application + "/logs)\n\n\nLast updated at: " + store.Now().Format("2006-01-02 15:04:05") + " CET"
	payload := map[string]any{"body": body}
	if id := p.Int("pull_request_issue_comment_id"); id > 0 {
		res, err := g.call("PATCH", fmt.Sprintf("/issues/comments/%d", id), payload)
		if res.Status != 404 && res.Get("message") != "Not Found" {
			return err
		}
	}
	res, err := g.call("POST", "/issues/"+q.Str("pull_request_id")+"/comments", payload)
	if err != nil {
		return err
	}
	if id := store.ToInt(store.String(res.Get("id"))); id != 0 {
		g.a.DB.Update(p, map[string]any{"pull_request_issue_comment_id": id})
	}
	return nil
}
