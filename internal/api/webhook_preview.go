package api

import (
	"cmp"
	"context"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/deploy"
	"github.com/zontaggio/jangada/internal/git"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

func watchMatches(patterns string, files []string) bool {
	if strings.TrimSpace(patterns) == "" || files == nil {
		return true
	}
	type rule struct {
		re      *regexp.Regexp
		include bool
	}
	var rules []rule
	onlyExclusions := true
	for _, line := range strings.Split(patterns, "\n") {
		pattern, exclude := strings.CutPrefix(strings.TrimSpace(line), "!")
		pattern = strings.TrimLeft(strings.TrimSpace(pattern), "/")
		if pattern == "" {
			continue
		}
		if !exclude {
			onlyExclusions = false
		}
		var b strings.Builder
		b.WriteByte('^')
		for len(pattern) > 0 {
			switch {
			case strings.HasPrefix(pattern, "**"):
				pattern = pattern[2:]
				if strings.HasPrefix(pattern, "/") {
					b.WriteString("(.*/)?")
					pattern = pattern[1:]
				} else {
					b.WriteString(".*")
				}
			case pattern[0] == '*':
				b.WriteString("[^/]*")
				pattern = pattern[1:]
			case pattern[0] == '?':
				b.WriteString("[^/]")
				pattern = pattern[1:]
			case pattern[0] == '[' && strings.Contains(pattern, "]"):
				group, rest, _ := strings.Cut(pattern, "]")
				b.WriteString(strings.Replace(group, "[!", "[^", 1) + "]")
				pattern = rest
			default:
				b.WriteString(regexp.QuoteMeta(pattern[:1]))
				pattern = pattern[1:]
			}
		}
		re, err := regexp.Compile(b.String() + "$")
		if err == nil {
			rules = append(rules, rule{re, !exclude})
		}
	}
	for _, file := range files {
		include := onlyExclusions
		for _, rule := range rules {
			if rule.re.MatchString(file) {
				include = rule.include
			}
		}
		if include {
			return true
		}
	}
	return false
}

func (d *delivery) readPR() {
	action, number, link, sha, title := "action", "number", "pull_request.html_url", "pull_request.head.sha", "pull_request.title"
	head, base := "pull_request.head.ref", "pull_request.base.ref"
	from, to, repo := "pull_request.head.repo.id", "pull_request.base.repo.id", "repository.id"
	switch d.provider {
	case "gitlab":
		action, number, link, sha, title = "object_attributes.action", "object_attributes.iid", "object_attributes.url", "object_attributes.last_commit.id", "object_attributes.title"
		head, base = "object_attributes.source_branch", "object_attributes.target_branch"
		from, to, repo = "object_attributes.source_project_id", "object_attributes.target_project_id", "project.id"
	case "bitbucket":
		number, link, sha, title = "pullrequest.id", "pullrequest.links.html.href", "pullrequest.source.commit.hash", "pullrequest.title"
		head, base = "pullrequest.source.branch.name", "pullrequest.destination.branch.name"
		from, to, repo = "pullrequest.source.repository.uuid", "pullrequest.destination.repository.uuid", "repository.uuid"
	}
	act := d.str(action)
	if d.provider == "bitbucket" {
		act = strings.TrimPrefix(d.event, "pullrequest:")
	}
	closed := slices.Contains([]string{"closed", "close", "merge", "merged", "rejected", "fulfilled"}, act)
	github := d.provider == "github"
	commit := d.sha(sha)
	if d.provider == "gitea" && commit == "" {
		commit = d.sha("after")
	}
	if github && act == "" || d.get(action) != nil && d.str(action) == "" && d.get(action) != "" {
		panic(invalidField(action))
	}
	id := d.id(number, 2147483647, true)
	href := d.str(link)
	u, err := url.Parse(href)
	if github && href == "" || d.get(link) != nil && d.get(link) != "" && (err != nil || u.Hostname() == "" || u.Scheme != "http" && u.Scheme != "https" || len(href) > 255 || strings.ContainsAny(href, " \t\r\n")) {
		panic(invalidField(link))
	}
	if d.get(title) != nil && d.str(title) == "" && d.get(title) != "" {
		panic(invalidField(title))
	}
	d.branch = d.str(base)
	if github && closed {
		d.branch = d.str(head)
	} else if d.provider != "bitbucket" && d.str(head) == "" {
		d.branch = ""
	}
	identity := func(k string) string {
		switch v := d.get(k).(type) {
		case string, int64:
			return strings.TrimSpace(store.String(v))
		}
		return ""
	}
	src, dst, target := identity(from), identity(to), identity(repo)
	if d.provider == "gitea" && strings.HasPrefix(strings.TrimSpace(d.str(head)), "refs/pull/") {
		src = d.str(head)
	}
	same := src != "" && src == dst
	validRepo := src != "" && dst != "" && dst == target
	before, after := "", ""
	if github {
		before, after = d.sha("before"), cmp.Or(d.sha("after"), commit)
		a, b := d.id(from, 1<<63-1, false), d.id(to, 1<<63-1, false)
		if a == 0 || b == 0 {
			full := d.str("pull_request.head.repo.full_name")
			same = d.get("pull_request.head.repo.fork") != true && full != "" && strings.EqualFold(full, d.str("pull_request.base.repo.full_name"))
		}
		validRepo = true
	}
	d.pr = map[string]any{"action": act, "closed": closed, "pr": id, "url": href, "commit": cmp.Or(commit, "HEAD"), "same": same, "valid": validRepo, "before": before, "after": after, "repo": d.repo, "skip": skipMarker(d.str(title)) || d.provider == "gitlab" && skipMarker(d.str("object_attributes.last_commit.message"))}
}

func (d *delivery) pullRequest(r, s *store.Row) map[string]any {
	answer := func(status, message string) map[string]any {
		m := hookMessage(status, message)
		m["application"] = r.Str("name")
		return m
	}
	closed := d.pr["closed"] == true
	if !closed && !s.Bool("is_preview_deployments_enabled") {
		return answer("failed", "Preview deployments disabled.")
	}
	if d.provider == "github" {
		d.pr["application"] = r.ID()
		if d.source != nil {
			d.pr["source"] = d.source.ID()
		}
		d.Jobs.Push("process_github_pull_request_webhook", d.pr)
		return answer("queued", "PR webhook received, processing queued.")
	}
	id := store.ToInt(d.pr["pr"])
	p := d.DB.One("application_previews", "application_id=? AND pull_request_id=?", r.ID(), id)
	if closed {
		if p == nil {
			return answer("failed", "No preview deployment found.")
		}
		cleanupPreview(d.req.Context(), d.App, d.DB, r, p)
		return answer("success", "Preview deployment closed.")
	}
	allowed := map[string][]string{"gitlab": {"open", "opened", "synchronize", "reopened", "reopen", "update"}, "gitea": {"opened", "synchronized", "reopened"}, "bitbucket": {"created", "updated"}}
	if !slices.Contains(allowed[d.provider], store.String(d.pr["action"])) || d.pr["valid"] != true || d.pr["same"] != true && !s.Bool("is_pr_deployments_public_enabled") {
		return nil
	}
	if d.pr["skip"] == true {
		message := "PR title contains [skip cd] or [skip ci]. Skipping preview deployment."
		if d.provider == "gitlab" {
			message = "PR title or latest commit contains [skip cd] or [skip ci]. Skipping preview deployment."
		}
		return answer("skipped", message)
	}
	q := queuePreview(d.App, r, d.pr, d.provider)
	if q.Status != "queued" {
		return answer(q.Status, q.Message)
	}
	return answer("success", "Preview deployment queued.")
}

func queuePreview(a *app.App, r *store.Row, pr map[string]any, provider string) deploy.Queued {
	id := store.ToInt(pr["pr"])
	if err := a.DB.Tx(func(db *store.DB) error {
		p := db.One("application_previews", "application_id=? AND pull_request_id=?", r.ID(), id)
		if p == nil {
			newPreview(db, r, map[string]any{"pull_request_id": id, "pull_request_html_url": store.String(pr["url"]), "git_type": provider, "is_same_repository": pr["same"]})
		} else {
			db.Update(p, map[string]any{"is_same_repository": pr["same"]})
		}
		return nil
	}); err != nil {
		panic(err)
	}
	return deploy.Queue(a, a.DB, r, deploy.Options{IsWebhook: true, PullRequestID: id, GitType: provider, Commit: store.String(pr["commit"])})
}

func githubFiles(ctx context.Context, a *app.App, s *store.Row, repo, before, after string, pr int64) []string {
	files := []string{}
	if s == nil || !hookRepo.MatchString(repo) {
		return files
	}
	for page := 1; page <= 30; page++ {
		path := fmt.Sprintf("/repos/%s/pulls/%d/files?per_page=100&page=%d", repo, pr, page)
		if pr == 0 {
			if before == "" || after == "" {
				return files
			}
			path = "/repos/" + repo + "/compare/" + before + "..." + after
		}
		res, err := git.API(ctx, a, s, "GET", path, nil)
		if err != nil {
			return nil
		}
		items, _ := res.Data.([]any)
		if pr == 0 {
			items, _ = res.Get("files").([]any)
			if len(items) >= 300 {
				return nil
			}
		}
		for _, item := range items {
			for _, field := range []string{"filename", "previous_filename"} {
				if name, ok := valid.Get(item, field); ok && store.String(name) != "" {
					files = append(files, store.String(name))
				}
				if pr != 0 {
					break
				}
			}
		}
		if pr == 0 || len(items) < 100 {
			return files
		}
	}
	return nil
}

func (s *Server) webhookJobs() {
	s.DB.Exec("CREATE TABLE IF NOT EXISTS source_states (digest TEXT PRIMARY KEY, user_id INTEGER, team_id INTEGER, provider TEXT, source_id INTEGER, action TEXT, expires INTEGER)")
	s.Jobs.Register("process_github_pull_request_webhook", app.Kind{Run: func(j app.Job) error { return githubPullRequest(s.App, j) }})
	s.Jobs.Register("github_app_permission", app.Kind{Tries: 4, Backoff: 3 * time.Second, Run: func(j app.Job) error {
		source := s.DB.Find("github_apps", j.Int("id"))
		if source == nil {
			return nil
		}
		token, err := githubJWT(s.App, source)
		if err != nil {
			return err
		}
		res, err := git.Request(j.Context, s.App, "GET", git.Base(source)+"/app", token, nil)
		if err != nil {
			return err
		}
		values := map[string]any{"webhook_events": res.Get("events"), "deployments": nil}
		for _, k := range strings.Fields("contents metadata pull_requests administration organization_self_hosted_runners actions") {
			values[k] = res.Get("permissions." + k)
		}
		if !source.Null("installation_id") {
			install, err := git.Request(j.Context, s.App, "GET", git.Base(source)+"/app/installations/"+source.Str("installation_id"), token, nil)
			if err != nil {
				return err
			}
			values["deployments"] = install.Get("permissions.deployments")
			values["installation_account"] = install.Get("account.login")
		}
		s.DB.Update(source, values)
		return nil
	}})
}

func githubJWT(a *app.App, source *store.Row) (string, error) {
	k := a.DB.One("private_keys", "id=? AND team_id=?", source.Get("private_key_id"), source.Int("team_id"))
	if k == nil {
		return "", fmt.Errorf("Private key not found for this GitHub App.")
	}
	return git.JWT(k.Str("private_key"), source.Str("app_id"))
}

func githubPullRequest(a *app.App, j app.Job) error {
	r := a.DB.Find("applications", j.Int("application"))
	if r == nil {
		return nil
	}
	id := j.Int("pr")
	if j.Bool("closed") {
		if p := a.DB.One("application_previews", "application_id=? AND pull_request_id=?", r.ID(), id); p != nil {
			cleanupPreview(j.Context, a, a.DB, r, p)
		}
		return nil
	}
	settings := a.DB.One("application_settings", "application_id=?", r.ID())
	if !settings.Bool("is_preview_deployments_enabled") || !slices.Contains([]string{"opened", "synchronize", "reopened"}, j.Str("action")) {
		return nil
	}
	var source *store.Row
	if j.Args["source"] != nil {
		source = a.DB.Find("github_apps", j.Int("source"))
		if source == nil || r.Int("source_id") != source.ID() || r.Str("source_type") != app.Class("github_apps") {
			return nil
		}
	}
	skip := j.Bool("skip")
	if source != nil && j.Str("commit") != "HEAD" {
		res, err := git.API(j.Context, a, source, "GET", "/repos/"+j.Str("repo")+"/commits/"+j.Str("commit"), nil)
		if err == nil {
			skip = skip || skipMarker(store.String(res.Get("commit.message")))
		}
	}
	reason := ""
	var details []string
	switch {
	case skip:
		reason = "Skipped the preview deployment: the pull request title or the head commit message contains a skip marker ([skip ci] or [skip cd])."
	case !j.Bool("same") && !settings.Bool("is_pr_deployments_public_enabled"):
		reason = "Skipped the preview deployment: the pull request comes from a fork and public PR deployments are disabled."
	case !r.Blank("watch_paths"):
		pr := id
		if j.Str("action") == "synchronize" {
			pr = 0
		}
		files := githubFiles(j.Context, a, source, j.Str("repo"), j.Str("before"), j.Str("after"), pr)
		if !watchMatches(r.Str("watch_paths"), files) {
			names := strings.Join(files[:min(50, len(files))], ", ")
			if len(files) > 50 {
				names += ", ..."
			}
			details = []string{"Watch paths: " + strings.Join(strings.Fields(r.Str("watch_paths")), ", "), fmt.Sprintf("Changed files (%d): %s", len(files), names)}
			reason = "Skipped the preview deployment: no changed file matches the watch paths."
		}
	}
	if reason != "" {
		server := app.ServerOf(a.DB, r)
		uuid := store.NewID()
		e := a.DB.Find("environments", r.Get("environment_id"))
		project := a.DB.Find("projects", e.Get("project_id"))
		link := "/project/" + project.UUID() + "/environment/" + e.UUID() + "/application/" + r.UUID() + "/deployment/" + uuid
		q := a.DB.Create("application_deployment_queues", map[string]any{"application_id": r.ID(), "application_name": r.Str("name"), "deployment_uuid": uuid, "deployment_url": link, "server_id": server.ID(), "server_name": server.Str("name"), "destination_id": r.Get("destination_id"), "pull_request_id": id, "commit": j.Str("commit"), "commit_message": reason, "status": "skipped", "is_webhook": true, "git_type": "github", "finished_at": store.Now()})
		deploy.LogSkipped(a.DB, q, reason, details)
		return nil
	}
	queuePreview(a, r, j.Args, "github")
	return nil
}
