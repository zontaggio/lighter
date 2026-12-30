package api

import (
	"context"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/compose"
	"github.com/zontaggio/jangada/internal/deploy"
	"github.com/zontaggio/jangada/internal/doc"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

func findPreview(c *Ctx, r *store.Row) *store.Row {
	id, err := strconv.ParseUint(c.Param("pr"), 10, 31)
	if err != nil || id == 0 {
		c.Fail(422, "Invalid pull_request_id.")
	}
	return c.need(c.DB.One("application_previews", "application_id=? AND pull_request_id=?", r.ID(), id), "Preview not found.")
}

func previewFields(p *store.Row) map[string]any {
	out := map[string]any{"uuid": p.UUID(), "pull_request_id": p.Int("pull_request_id"), "domains": p.Get("fqdn"), "domain_port_overrides": p.Get("domain_port_overrides"), "docker_compose_domains": nil}
	var entries map[string]map[string]any
	if json.Unmarshal([]byte(p.Str("docker_compose_domains")), &entries) == nil && entries != nil {
		list := []any{}
		for _, name := range slices.Sorted(maps.Keys(entries)) {
			item := entries[name]
			domain := item["domain"]
			if domain == "" {
				domain = nil
			}
			list = append(list, map[string]any{"name": name, "domain": domain, "redirect": item["redirect"]})
		}
		out["docker_compose_domains"] = list
	}
	return out
}
func formatPreview(p *store.Row) map[string]any {
	out := previewFields(p)
	for _, k := range strings.Fields("pull_request_html_url git_type status docker_registry_image_tag created_at updated_at") {
		out[k] = p.Get(k)
	}
	out["last_online_at"] = cookedTime(p, "last_online_at")
	if p.Blank("pull_request_html_url") {
		out["pull_request_html_url"] = nil
	}
	return out
}
func previewRules(c *Ctx, rules valid.Rules, missing ...string) {
	if c.Session != nil {
		c.Check(append(slices.Collect(maps.Keys(rules)), missing...), nil)
	}
	errs := valid.Check(c.In, rules)
	for _, k := range missing {
		if c.Has(k) {
			if errs == nil {
				errs = valid.Errors{}
			}
			errs.Add(k, "The "+strings.ReplaceAll(k, "_", " ")+" field must be missing.")
		}
	}
	if len(errs) > 0 {
		panic(app.InvalidAll(errs))
	}
}

func applicationPreviews(c *Ctx) (int, any) {
	r := c.Application(c.Param("uuid"))
	c.Authorize(map[string]string{"GET": "view", "PATCH": "update", "DELETE": "delete"}[c.R.Method], r)
	if c.Param("pr") == "" {
		out := []any{}
		for _, p := range c.DB.All("application_previews", "application_id=?", r.ID()) {
			out = append(out, formatPreview(p))
		}
		return 200, out
	}
	p := findPreview(c, r)
	audit := map[string]any{"team_id": c.Team, "application_uuid": r.UUID(), "pull_request_id": p.Int("pull_request_id")}
	switch c.R.Method {
	case "DELETE":
		cleanupPreview(c.R.Context(), c.App, c.DB, r, p)
		c.Audit("api.application.preview_deleted", audit)
		return 200, msg("Preview deletion request queued.")
	case "PATCH":
		if r.Str("build_pack") == "dockercompose" {
			previewRules(c, valid.Rules{"force_domain_override": {"boolean"}, "docker_compose_domains": {"present|array"}, "docker_compose_domains.*.name": {"required|string|distinct"}, "docker_compose_domains.*.domain": valid.Domains, "docker_compose_domains.*.redirect": {"nullable|in:www,non-www,both"}}, "domains")
			setPreviewServices(c, r, p)
		} else {
			previewRules(c, valid.Rules{"force_domain_override": {"boolean"}, "domains": append([]any{"present"}, valid.Domains...)}, "docker_compose_domains")
			p.Set("fqdn", valid.NormalizeDomains(c.Str("domains")))
		}
		if err := c.DB.Tx(func(d *store.DB) error {
			checkPreviewDomains(c, d, p)
			fqdn, ports := valid.SplitPorts(p.Str("fqdn"), nil)
			p.Set("fqdn", fqdn)
			if len(ports) == 0 {
				p.Set("domain_port_overrides", nil)
			} else {
				p.Set("domain_port_overrides", ports)
			}
			d.Save(p)
			return nil
		}); err != nil {
			panic(err)
		}
		c.Audit("api.application.preview_updated", audit)
		return 200, previewFields(p)
	}
	return 200, formatPreview(p)
}

func cleanupPreview(ctx context.Context, a *app.App, db *store.DB, r, p *store.Row) {
	db.Delete(p)
	pr := p.Int("pull_request_id")
	server := app.ServerOf(db, r)
	if server == nil || !app.Functional(db, server) {
		return
	}
	jobs := db.All("application_deployment_queues", "application_id=? AND pull_request_id=? AND status IN ('queued','in_progress')", r.ID(), pr)
	for _, job := range jobs {
		db.Update(job, map[string]any{"status": "cancelled-by-user"})
		remote.Try(ctx, a.Remote, server, "docker rm -f "+remote.Quote(job.Str("deployment_uuid")))
	}
	if len(jobs) > 0 {
		deploy.NextAfterCancel(a, server, r)
	}
	items, _ := appContainers(ctx, a, server, r, pr)
	for _, x := range items {
		remote.Try(ctx, a.Remote, server, "docker rm -f "+remote.Quote(x.ID))
	}
	a.Jobs.Push("delete_resource", map[string]any{"table": "application_previews", "id": p.ID()})
}

func previewDomain(r *store.Row, pr int64, source string) string {
	u := valid.SplitURL(source)
	host := strings.NewReplacer("{{random}}", store.NewID(), "{{domain}}", u.Host, "{{pr_id}}", strconv.FormatInt(pr, 10)).Replace(r.Str("preview_url_template"))
	if !strings.HasPrefix(host, "http://") && !strings.HasPrefix(host, "https://") {
		host = u.Scheme + "://" + host
	}
	if u.Path != "/" {
		host += u.Path
	}
	return host
}

func newPreview(db *store.DB, r *store.Row, values map[string]any) *store.Row {
	values["application_id"] = r.ID()
	values["last_online_at"] = store.Now()
	p := db.New("application_previews", values)
	ports := map[string]any{}
	generate := func(raw string) string {
		source, _, _ := strings.Cut(raw, ",")
		if source == "" {
			return ""
		}
		domain := previewDomain(r, p.Int("pull_request_id"), source)
		if port := r.Map("domain_port_overrides")[source]; port != nil {
			ports[domain] = port
		}
		return domain
	}
	if r.Str("build_pack") == "dockercompose" {
		compose.PreviewDomains(db, r, p)
		return p
	} else if !r.Blank("fqdn") {
		p.Set("fqdn", generate(r.Str("fqdn")))
	}
	if len(ports) > 0 {
		p.Set("domain_port_overrides", ports)
	}
	db.Save(p)
	return p
}

var previewCommit = regexp.MustCompile(`^[0-9a-fA-F]{7,40}$`)
var previewDockerTag = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)

func savePreview(c *Ctx) (int, any) {
	r := c.Application(c.Param("uuid"))
	c.Authorize("deploy", r)
	image := r.Str("build_pack") == "dockerimage"
	if !image && !r.Blank("dockerfile") {
		return 400, msg("Preview deployments need a Git based or Docker Image application.")
	}
	rules := valid.Rules{"pull_request_id": {"required|integer|min:1|max:2147483647"}, "pull_request_html_url": {"nullable|url|max:2048"}, "force": {"boolean"}, "instant_deploy": {"boolean"}}
	if image {
		rules["docker_tag"] = []any{"nullable|string", previewDockerTag}
		previewRules(c, rules, "commit", "git_type")
	} else {
		rules["git_type"] = []any{"nullable|string|in:github,gitlab,gitea,bitbucket"}
		rules["commit"] = []any{"nullable|string", previewCommit, "required_if:git_type,bitbucket"}
		previewRules(c, rules, "docker_tag")
	}
	id := store.ToInt(c.In["pull_request_id"])
	p := c.DB.One("application_previews", "application_id=? AND pull_request_id=?", r.ID(), id)
	values := map[string]any{}
	changed := p == nil || c.Filled("commit")
	for input, k := range map[string]string{"pull_request_html_url": "pull_request_html_url", "docker_tag": "docker_registry_image_tag", "git_type": "git_type"} {
		if c.Filled(input) {
			values[k] = c.In[input]
			changed = changed || p.Str(k) != c.Str(input)
		}
	}
	if image && !c.Filled("docker_tag") && (p == nil || p.Blank("docker_registry_image_tag")) {
		panic(app.Invalid("docker_tag", "The docker tag field is required for a new Docker Image preview."))
	}
	if !image && !c.Filled("git_type") && (p == nil || p.Blank("git_type")) {
		if s := app.Morph(c.DB, r, "source"); s != nil {
			values["git_type"] = strings.TrimSuffix(s.T.Name, "_apps")
		} else {
			panic(app.Invalid("git_type", "The git type field is required for applications without a GitHub, GitLab, or Gitea App source."))
		}
	}
	if changed {
		if c.Session == nil && !can(c.Actor.Token, "write") && !can(c.Actor.Token, "root") {
			return 403, msg("Missing required permissions: write. Opening a preview, changing its pull request URL, git type, or docker tag, or choosing a commit needs the write permission. The deploy permission only redeploys an existing preview.")
		}
		c.Authorize("update", r)
	}
	status, message := 200, "Preview updated."
	if p == nil {
		values["pull_request_id"] = id
		values["pull_request_html_url"] = c.Str("pull_request_html_url")
		p = newPreview(c.DB, r, values)
		status, message = 201, "Preview created."
		c.Audit("api.application.preview_created", map[string]any{"application_uuid": r.UUID(), "team_id": c.Team, "pull_request_id": id})
	} else {
		c.DB.Update(p, values)
		if changed {
			c.Audit("api.application.preview_updated", map[string]any{"application_uuid": r.UUID(), "team_id": c.Team, "pull_request_id": id})
		}
	}
	var uuid any
	if c.Bool("instant_deploy", true) {
		q := deploy.Queue(c.App, c.DB, r, deploy.Options{IsAPI: true, PullRequestID: id, GitType: p.Str("git_type"), DockerRegistryImageTag: p.Str("docker_registry_image_tag"), Commit: c.Str("commit"), ForceRebuild: c.Bool("force", false)})
		switch q.Status {
		case "queue_full":
			c.W.Header().Set("Retry-After", "60")
			return 429, msg(q.Message)
		case "skipped":
			message = q.Message
		default:
			message = "Preview deployment queued."
			uuid = q.DeploymentUUID
		}
	}
	return status, map[string]any{"message": message, "deployment_uuid": uuid, "preview": formatPreview(p)}
}

func checkPreviewDomains(c *Ctx, d *store.DB, p *store.Row) {
	urls := map[string]bool{}
	for _, raw := range valid.DomainList(p.Str("fqdn")) {
		domain := valid.WithoutPort(raw)
		if urls[domain] {
			field := "domains"
			if c.Has("docker_compose_domains") {
				field = "docker_compose_domains"
			}
			panic(app.Invalid(field, "The same domain cannot be configured more than once."))
		}
		urls[domain] = true
	}
	if len(urls) == 0 || c.Bool("force_domain_override", false) {
		return
	}
	checkApplicationDomains(c, d, p)
	const scope = `id!=? AND fqdn IS NOT NULL AND application_id IN
 (SELECT a.id FROM applications a JOIN environments e ON e.id=a.environment_id JOIN projects p ON p.id=e.project_id
 WHERE p.team_id=? AND a.deleted_at IS NULL)`
	for _, other := range d.All("application_previews", scope, p.ID(), c.Team) {
		for _, raw := range valid.DomainList(other.Str("fqdn")) {
			domain := valid.WithoutPort(raw)
			if !urls[domain] {
				continue
			}
			problem := app.Fail(409, "Domain conflicts detected. Use force_domain_override=true to proceed.")
			problem.Body["warning"] = "Using the same domain for multiple resources can cause routing conflicts and unpredictable behavior."
			problem.Body["conflicts"] = []any{map[string]any{"domain": domain, "resource_name": "Preview deployment #" + other.Str("pull_request_id"), "resource_uuid": other.UUID(), "resource_type": "application", "message": "Domain is already in use by another preview deployment."}}
			panic(problem)
		}
	}
}

func setPreviewServices(c *Ctx, r, p *store.Row) {
	const field = "docker_compose_domains"
	stack, err := doc.ParseMap(r.Str("docker_compose_raw"))
	if err != nil && !r.Blank("docker_compose_raw") {
		panic(app.Invalid(field, "The Docker Compose configuration could not be parsed."))
	}
	services := stack.Map("services")
	if services.Len() == 0 {
		panic(app.Invalid(field, "The Docker Compose configuration must define at least one service."))
	}
	var old map[string]map[string]any
	json.Unmarshal([]byte(p.Str(field)), &old)
	domains := map[string]map[string]any{}
	for _, name := range services.Keys() {
		if compose.IsDatabase(services.Map(name).Str("image")) {
			continue
		}
		entry := map[string]any{"domain": ""}
		if redirect := old[name]["redirect"]; redirect != nil {
			entry["redirect"] = redirect
		}
		domains[name] = entry
	}
	entries, _ := c.In[field].([]any)
	for _, item := range entries {
		entry, _ := item.(map[string]any)
		name := store.String(entry["name"])
		if domains[name] == nil {
			panic(app.Invalid(field, "One or more Docker Compose services are invalid."))
		}
		domains[name]["domain"] = valid.NormalizeDomains(store.String(entry["domain"]))
		if redirect, ok := entry["redirect"]; ok {
			domains[name]["redirect"] = redirect
		}
	}
	var urls []string
	for _, name := range services.Keys() {
		entry := domains[name]
		if entry == nil {
			continue
		}
		list := valid.DomainList(store.String(entry["domain"]))
		urls = append(urls, list...)
		for i, raw := range list {
			list[i] = valid.WithoutPort(raw)
		}
		entry["domain"] = strings.Join(list, ",")
	}
	raw, err := json.Marshal(domains)
	if err != nil {
		panic(err)
	}
	p.Set(field, string(raw))
	p.Set("fqdn", strings.Join(urls, ","))
}

func cookedTime(r *store.Row, key string) any {
	if r.Null(key) {
		return nil
	}
	return r.Time(key).Format("2006-01-02 15:04:05")
}
