package api

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/deploy"
	"github.com/zontaggio/jangada/internal/git"
	"github.com/zontaggio/jangada/internal/githubrunner"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

// Webhooks is mounted outside the token-authenticated API. Only the raw body is signed.
func (s *Server) Webhooks() http.Handler { return http.HandlerFunc(s.webhook) }

type delivery struct {
	*app.App
	req                              *http.Request
	raw                              []byte
	payload                          map[string]any
	provider, event, signature, repo string
	manual                           bool
	source                           *store.Row
	repositoryID                     int64
	pushes                           map[string]push
	pr                               map[string]any
	branch                           string
}
type push struct {
	commit string
	skip   bool
	files  []string
}
type invalidField string

func (d *delivery) get(path string) any    { v, _ := valid.Get(d.payload, path); return v }
func (d *delivery) str(path string) string { v, _ := d.get(path).(string); return v }
func (d *delivery) id(path string, max int64, required bool) int64 {
	v := d.get(path)
	if v == nil && !required {
		return 0
	}
	n := store.ToInt(v)
	switch v.(type) {
	case string, int64:
	default:
		panic(invalidField(path))
	}
	if n < 1 || n > max || strconv.FormatInt(n, 10) != store.String(v) {
		panic(invalidField(path))
	}
	return n
}

var webhookSHA = regexp.MustCompile(`^[a-fA-F0-9]{7,64}$`)

func (d *delivery) sha(path string) string {
	v := d.get(path)
	if v == nil || v == "" {
		return ""
	}
	if !webhookSHA.MatchString(d.str(path)) {
		panic(invalidField(path))
	}
	return d.str(path)
}
func (d *delivery) validSignature(secret string) bool {
	if secret == "" || d.signature == "" {
		return false
	}
	if d.provider == "gitlab" {
		return hmac.Equal([]byte(d.signature), []byte(secret))
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(d.raw)
	return hmac.Equal([]byte(d.signature), []byte(hex.EncodeToString(mac.Sum(nil))))
}
func hookMessage(status, message string) map[string]any {
	return map[string]any{"status": status, "message": message}
}
func (d *delivery) failure(message string) any {
	m := hookMessage("failed", message)
	if d.provider == "gitlab" && d.manual {
		if strings.HasSuffix(message, "Branch deleted.") {
			m["status"] = "skipped"
		}
		return []any{m}
	}
	if d.provider == "bitbucket" || d.provider == "gitlab" || d.provider == "gitea" && !d.manual {
		return m
	}
	return Text(message)
}
func unauthenticatedHook() any {
	return []any{hookMessage("failed", "No matching application or invalid signature.")}
}

func (s *Server) webhook(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/webhooks/source/"), "/")
	if len(parts) < 2 || len(parts) > 3 || !slices.Contains([]string{"github", "gitlab", "gitea", "bitbucket"}, parts[0]) {
		http.NotFound(w, r)
		return
	}
	if r.Method == "GET" && len(parts) == 2 && (parts[1] == "redirect" && parts[0] != "bitbucket" || parts[0] == "github" && parts[1] == "install") {
		s.sourceCallback(w, r, parts[0], parts[1])
		return
	}
	if r.Method != "POST" || parts[1] != "events" || len(parts) == 3 && parts[2] != "manual" || parts[0] == "bitbucket" && len(parts) != 3 {
		http.NotFound(w, r)
		return
	}
	c := &Ctx{W: w, R: r, App: s.App}
	d := delivery{App: s.App, provider: parts[0], req: r, manual: len(parts) == 3, pushes: map[string]push{}}
	defer func() {
		if e := recover(); e != nil {
			if k, ok := e.(invalidField); ok {
				c.write(200, d.failure("Nothing to do. Invalid '"+string(k)+"' in the request."))
				return
			}
			c.write(problem(e))
		}
	}()
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		c.write(413, msg("Payload too large."))
		return
	}
	d.raw = raw
	if strings.HasPrefix(string(raw), "payload=") {
		v, _, _ := strings.Cut(string(raw[8:]), "&")
		decoded, _ := url.QueryUnescape(v)
		raw = []byte(decoded)
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if dec.Decode(&d.payload) != nil || !json.Valid(raw) {
		d.payload = nil
	}
	store.Normalize(d.payload)
	c.write(d.run(w))
}

func (d *delivery) run(w http.ResponseWriter) (int, any) {
	h := d.req.Header
	d.signature = strings.TrimPrefix(h.Get("X-Hub-Signature-256"), "sha256=")
	switch d.provider {
	case "github":
		d.event = strings.ToLower(h.Get("X-GitHub-Event"))
	case "gitea":
		d.event = strings.ToLower(cmp.Or(h.Get("X-Gitea-Event"), h.Get("X-Forgejo-Event")))
		if !d.manual {
			d.signature = cmp.Or(h.Get("X-Gitea-Signature"), h.Get("X-Forgejo-Signature"), d.signature)
		}
	case "gitlab":
		d.event = d.str("object_kind")
		d.signature = h.Get("X-Gitlab-Token")
		if !d.manual && h.Get("X-Gitlab-Event") == "System Hook" {
			if _, present := d.payload["object_kind"]; !present {
				d.event = d.str("event_name")
			}
			if p, ok := d.payload["project"].(map[string]any); ok {
				if _, present := p["id"]; !present {
					p["id"] = d.payload["project_id"]
				}
			}
		}
		if d.event != "push" && d.event != "merge_request" {
			return 200, d.failure("Event not allowed. Only push and merge_request events are allowed.")
		}
		if d.manual && d.signature == "" {
			return 200, unauthenticatedHook()
		}
	case "bitbucket":
		d.event = h.Get("X-Event-Key")
		d.signature = ""
		if v, ok := strings.CutPrefix(h.Get("X-Hub-Signature"), "sha256="); ok {
			d.signature = v
		}
		if !slices.Contains([]string{"repo:push", "pullrequest:updated", "pullrequest:created", "pullrequest:rejected", "pullrequest:fulfilled"}, d.event) {
			return 200, d.failure("Nothing to do. Event not handled.")
		}
	}
	if d.event == "ping" {
		return 200, Text("pong")
	}
	if !d.manual {
		if d.provider == "gitea" && d.event != "push" && d.event != "pull_request" {
			return 200, d.failure("Event not allowed. Only push and pull_request events are allowed.")
		}
		d.source = d.findSource()
		if d.source == nil {
			d.Audit(d.DB, "webhook.authentication.failed", map[string]any{"provider": d.provider}, "warning")
			if d.provider == "github" {
				return 200, Text("Invalid signature.")
			}
			reason := "Invalid webhook signature."
			if d.signature == "" {
				reason = "Missing webhook signature."
			}
			if d.provider == "gitlab" {
				reason = "Invalid webhook token."
				if d.signature == "" {
					reason = "Missing X-Gitlab-Token header."
				}
			}
			return 401, d.failure(reason)
		}
		if d.provider == "github" || d.provider == "gitlab" {
			d.recordWebhook(d.provider+"_app", d.source.UUID())
		}
		if d.provider == "github" && d.event == "workflow_job" {
			return 200, Text(githubrunner.WorkflowJob(d.req.Context(), d.App, d.source, d.payload))
		}
		if d.provider == "github" && (d.event == "installation" || d.event == "installation_repositories") {
			if d.str("action") == "new_permissions_accepted" {
				d.Jobs.Push("github_app_permission", map[string]any{"id": d.source.ID()})
			}
			return 200, Text("cool")
		}
	}
	if (d.provider == "github" || d.provider == "gitea") && d.event != "push" && d.event != "pull_request" {
		return 200, d.failure("Nothing to do. Event '" + d.event + "' is not supported.")
	}
	repoKey := "repository"
	d.repo = d.str("repository.full_name")
	if d.provider == "gitlab" {
		repoKey = "project"
		d.repo = d.str("project.path_with_namespace")
	}
	d.repo = strings.TrimSuffix(strings.ToLower(strings.Trim(d.repo, " \t\r\n/")), ".git")
	if !d.manual {
		d.repositoryID = d.id(repoKey+".id", 2147483647, d.provider != "github")
	}
	switch d.event {
	case "push":
		d.branch, _ = strings.CutPrefix(d.str("ref"), "refs/heads/")
		if !strings.HasPrefix(d.str("ref"), "refs/heads/") {
			d.branch = ""
		}
		if d.provider != "gitlab" {
			d.sha("after")
		}
		if d.branch != "" && (d.get("deleted") == true || d.str("after") != "" && strings.Trim(d.str("after"), "0") == "") {
			return 200, d.failure("Nothing to do. Branch deleted.")
		}
		if d.branch != "" {
			d.pushes[d.branch] = readPush(d.sha("after"), d.get("commits"))
		}
	case "repo:push":
		changes, _ := d.get("push.changes").([]any)
		for i := range changes {
			key := fmt.Sprintf("push.changes.%d.", i)
			branch := d.str(key + "new.name")
			if _, ok := d.pushes[branch]; ok || branch == "" || d.str(key+"new.type") != "branch" {
				continue
			}
			d.branch = branch
			p := readPush(d.sha(key+"new.target.hash"), d.get(key+"commits"))
			p.files = nil
			d.pushes[branch] = p
		}
	default:
		d.readPR()
	}
	if !d.manual && d.provider == "github" && (d.branch == "" || d.repositoryID == 0) {
		return 200, Text("Nothing to do. No id or branch found.")
	}
	if d.branch == "" {
		return 200, d.failure("Nothing to do. No branch found in the request.")
	}
	if (d.manual || d.provider == "github" && d.pr != nil) && !hookRepo.MatchString(d.repo) {
		return 200, d.failure("Nothing to do. Invalid repository.")
	}
	return d.dispatch(w)
}

var hookRepo = regexp.MustCompile(`^[a-zA-Z0-9_.-]+(/[a-zA-Z0-9_.-]+)+$`)

func (d *delivery) findSource() *store.Row {
	if d.signature == "" {
		return nil
	}
	field, where := "webhook_secret", "webhook_secret IS NOT NULL"
	var args []any
	switch d.provider {
	case "github":
		where = "app_id=? ORDER BY id"
		args = []any{d.req.Header.Get("X-GitHub-Hook-Installation-Target-Id")}
	case "gitlab":
		field, where = "webhook_token", "webhook_token IS NOT NULL"
	}
	var first *store.Row
	for _, r := range d.DB.All(d.provider+"_apps", where, args...) {
		if !d.validSignature(r.Str(field)) {
			continue
		}
		if d.provider != "github" || r.Int("installation_id") == store.ToInt(d.get("installation.id")) {
			return r
		}
		if first == nil {
			first = r
		}
	}
	return first
}

// Only mark authenticated deliveries for the server transfer checklist.
func (d *delivery) recordWebhook(kind, id string) {
	if id == "" {
		return
	}
	d.DB.Exec("INSERT OR REPLACE INTO transfer_webhooks(kind,uuid,seen_at) VALUES(?,?,?)", kind, id, store.Now().Unix())
	d.DB.Exec("DELETE FROM transfer_webhooks WHERE seen_at<?", store.Now().AddDate(0, 0, -60).Unix())
}

func (d *delivery) dispatch(w http.ResponseWriter) (int, any) {
	where := "build_pack!='dockerimage' AND (dockerfile IS NULL OR dockerfile='')"
	var args []any
	if d.manual {
		like := strings.ReplaceAll(d.repo, "_", "\\_")
		var filters []string
		for _, prefix := range []string{"", "%/", "%:"} {
			for _, suffix := range []string{"", ".git"} {
				filters = append(filters, `RTRIM(LOWER(git_repository),'/') LIKE ? ESCAPE '\'`)
				args = append(args, prefix+like+suffix)
			}
		}
		where += " AND (" + strings.Join(filters, " OR ") + ")"
	} else {
		where = "source_type=? AND source_id=? AND repository_project_id=?"
		args = []any{app.Class(d.source.T.Name), d.source.ID(), d.repositoryID}
	}
	matches := 0
	authenticated := false
	var failures []string
	var locked time.Duration
	out := []any{}
	for _, r := range d.DB.All("applications", where, args...) {
		branch := r.Str("git_branch")
		p, ok := d.pushes[branch]
		if d.pr == nil && !ok || d.pr != nil && d.pr["closed"] != true && branch != d.branch {
			continue
		}
		matches++
		if d.manual {
			repo := git.RepositoryPath(strings.ToLower(r.Str("git_repository")))
			if repo != d.repo && !strings.HasSuffix(repo, "/"+d.repo) {
				continue
			}
			secret := r.Str("manual_webhook_secret_" + d.provider)
			ip, _, _ := net.SplitHostPort(d.req.RemoteAddr)
			key := "manual-webhook:" + d.provider + ":" + ip + ":" + r.UUID()
			short := utf8.RuneCountInString(secret) < 32
			if short && d.Limits.Left(key+":locked") > 0 {
				locked = d.Limits.Left(key + ":locked")
				continue
			}
			if !d.validSignature(secret) {
				if short && secret != "" && d.signature != "" {
					failures = append(failures, key)
				}
				continue
			}
			d.recordWebhook("application", r.UUID())
		}
		authenticated = true
		server := app.ServerOf(d.DB, r)
		if server == nil || !app.Functional(d.DB, server) {
			out = append(out, map[string]any{"application": r.Str("name"), "status": "failed", "message": "Server is not functional."})
			continue
		}
		settings := d.DB.One("application_settings", "application_id=?", r.ID())
		var result map[string]any
		if d.pr != nil {
			result = d.pullRequest(r, settings)
		} else {
			result = d.push(r, settings, p)
		}
		if result != nil {
			if result["status"] == "queue_full" {
				w.Header().Set("Retry-After", "60")
				return 429, Text(store.String(result["message"]))
			}
			out = append(out, result)
		}
	}
	if d.manual && !authenticated {
		attempt := d.signature
		if d.provider != "gitlab" {
			attempt += hash(string(d.raw))
		}
		for _, key := range failures {
			if d.Limits.Once(key+":"+hash(d.AppKey+attempt), time.Minute) {
				n, left := d.Limits.Hit(key, time.Minute)
				if n >= 30 {
					d.Limits.Once(key+":locked", left)
				}
			}
		}
		if locked > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(1+int(locked.Seconds())))
			return 429, hookMessage("failed", "Too many failed webhook authentication attempts. Try again later.")
		}
		return 200, unauthenticatedHook()
	}
	if matches == 0 && d.provider == "github" {
		return 200, Text("Nothing to do. No applications found with branch '" + d.branch + "'.")
	}
	return 200, out
}

func skipMarker(s string) bool {
	s = strings.ToLower(s)
	return strings.Contains(s, "[skip ci]") || strings.Contains(s, "[skip cd]")
}
func readPush(commit string, v any) push {
	p := push{commit: cmp.Or(commit, "HEAD")}
	commits, ok := v.([]any)
	if !ok {
		return p
	}
	p.files = []string{}
	seen := map[string]bool{}
	messages, skip := 0, 0
	for _, item := range commits {
		m, _ := item.(map[string]any)
		if text, ok := m["message"].(string); ok && strings.TrimSpace(text) != "" {
			messages++
			if skipMarker(text) {
				skip++
			}
		}
		for _, k := range []string{"added", "removed", "modified"} {
			files, _ := m[k].([]any)
			for _, v := range files {
				if file, ok := v.(string); ok && file != "" && !seen[file] {
					p.files = append(p.files, file)
					seen[file] = true
				}
			}
		}
	}
	p.skip = messages > 0 && messages == skip
	return p
}

func (d *delivery) push(r, s *store.Row, p push) map[string]any {
	name := r.Str("name")
	result := map[string]any{"application_name": name, "application_uuid": r.UUID(), "status": "failed"}
	if d.provider == "bitbucket" {
		result = map[string]any{"application": name, "status": "failed"}
	}
	if !s.Bool("is_auto_deploy_enabled") {
		result["message"] = "Deployments disabled."
		if d.provider == "gitlab" {
			result["message"] = "Deployments disabled"
		} else if d.provider == "bitbucket" {
			result["message"] = "Auto deployment disabled."
		}
		return result
	}
	if !d.manual && d.provider == "github" && !r.Blank("watch_paths") && hookRepo.MatchString(d.repo) && strings.Trim(d.sha("before"), "0") != "" && p.commit != "HEAD" {
		if files := githubFiles(d.req.Context(), d.App, d.source, d.repo, d.sha("before"), p.commit, 0); files != nil {
			p.files = files
		}
	}
	if !watchMatches(r.Str("watch_paths"), p.files) {
		result["message"] = "Changed files do not match watch paths. Ignoring deployment."
		result["details"] = map[string]any{"changed_files": p.files, "watch_paths": strings.Split(r.Str("watch_paths"), "\n")}
		return result
	}
	if p.skip {
		result["application"] = name
		result["status"] = "skipped"
		result["message"] = "All commits contain [skip cd] or [skip ci]. Skipping deployment."
		return result
	}
	q := deploy.Queue(d.App, d.DB, r, deploy.Options{IsWebhook: true, Commit: p.commit})
	result["status"], result["message"] = q.Status, q.Message
	if q.Status == "queued" {
		result["status"] = "success"
		details := map[string]any{"provider": d.provider, "mode": "app", "application_name": r.Str("name"), "application_uuid": r.UUID(), "deployment_uuid": q.DeploymentUUID, "commit": p.commit}
		if team, ok := d.TeamOf(d.DB, r); ok {
			details["team_id"] = team
		}
		if d.manual {
			details["mode"] = "manual"
			details["repository"] = d.repo
		} else if d.provider == "github" {
			details["github_app_id"] = d.source.ID()
		}
		d.Audit(d.DB, "webhook.deployment.queued", details)
	}
	if d.provider == "github" {
		if d.manual {
			result["application"] = name
			if q.Status == "skipped" {
				delete(result, "application_name")
				delete(result, "application_uuid")
				return result
			}
		} else {
			result["status"] = q.Status
		}
		result["deployment_uuid"] = q.DeploymentUUID
	}
	return result
}
