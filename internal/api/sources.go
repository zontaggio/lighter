package api

import (
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/git"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

var requiredField = valid.Messages{"required": "This field is required."}

func (s *Server) sourceRoutes() {
	s.sourceActions()
	s.DB.On("github_apps", githubAppDeleting)
	s.UI("POST /sources/{provider}/{uuid}/{action}", Ready, s.startSourceSetup)
	for _, table := range []string{"github_apps", "gitlab_apps", "gitea_apps"} {
		path := "/" + strings.ReplaceAll(table, "_", "-")
		s.on("GET "+path, "read", func(c *Ctx) (int, any) {
			rows := c.DB.All(table, "team_id = ? OR is_system_wide = 1", c.Team)
			out := make([]store.Show, len(rows))
			for i, r := range rows {
				out[i] = showSource(c, r)
			}
			return 200, out
		})
		if table == "gitea_apps" {
			continue
		}
		save := func(c *Ctx) (int, any) { return saveSource(c, table) }
		s.on("POST "+path, "write", save)
		s.on("PATCH "+path+"/{id}", "write", save)
		s.on("DELETE "+path+"/{id}", "delete", func(c *Ctx) (int, any) {
			r := teamSource(c, table)
			c.Authorize("delete", r)
			name := sourceNames[table]
			if n := c.DB.Count("applications", "source_type = ? AND source_id = ?", app.Class(table), r.ID()); n > 0 {
				return 409, msg(fmt.Sprintf("This %s app is being used by %d application(s). Please delete all applications first.", name, n))
			}
			c.DB.Delete(r)
			auditSource(c, r, "deleted")
			return 200, msg(name + " app deleted successfully")
		})
	}
	s.on("GET /github-apps/{id}/repositories", "read", githubRepositories)
	s.on("GET /github-apps/{id}/repositories/{owner}/{repo}/branches", "read", githubRepositories)
}

var sourceNames = map[string]string{"github_apps": "GitHub", "gitlab_apps": "GitLab", "gitea_apps": "Gitea"}

func teamSource(c *Ctx, table string) *store.Row {
	return c.need(c.DB.One(table, "id = ? AND team_id = ?", c.Param("id"), c.Team), sourceNames[table]+" app not found.")
}
func auditSource(c *Ctx, r *store.Row, event string) {
	name := app.Snake(r.T.Name)
	c.Audit("api."+name+"."+event, map[string]any{"team_id": c.Team, name + "_uuid": r.UUID(), name + "_name": r.Str("name")})
}
func showSource(c *Ctx, r *store.Row) store.Show {
	switch r.T.Name {
	case "github_apps":
		r.With("type", "github")
	case "gitea_apps":
		r.With("is_connected", git.Connected(r))
	}
	out := c.Show(r, "app_secret")
	out.Secrets = c.Sensitive && r.Int("team_id") == c.Team
	return out
}

func sourceURL(c *Ctx, field string, private bool) valid.Func {
	return func(v any) []string {
		u, err := url.Parse(store.String(v))
		fail := func(reason string) []string {
			return []string{"The " + strings.ReplaceAll(field, "_", " ") + " " + reason}
		}
		if err != nil || u.Hostname() == "" || strings.ContainsAny(store.String(v), "{}") {
			return fail("must be a valid URL.")
		}
		if u.Scheme != "https" && u.Scheme != "http" {
			return fail("must use the http or https scheme.")
		}
		h := strings.ToLower(u.Hostname())
		if strings.HasSuffix(h, ".") {
			return fail("host must not end with a trailing dot.")
		}
		ip, _ := netip.ParseAddr(h)
		ip = ip.Unmap()
		if ip.IsLinkLocalUnicast() {
			return fail("must not point to link-local addresses.")
		}
		if h == "localhost" || strings.HasSuffix(h, ".localhost") || ip.IsValid() && (!git.SourceIP(ip) || !private && ip.IsPrivate()) || h == "metadata.google.internal" {
			scheme := "http"
			if c.R.TLS != nil {
				scheme = "https"
			}
			return fail("points to a local or private address that is not allowed. Configure allowed internal targets: " + scheme + "://" + c.R.Host + "/settings/advanced#endpoint-section")
		}
		return nil
	}
}

var organization = regexp.MustCompile(`^[^\s/?#]+$`)

func saveSource(c *Ctx, table string) (int, any) {
	create := c.R.Method == "POST"
	hub := table == "github_apps"
	var r *store.Row
	if create {
		c.AuthorizeCreate(table, nil)
		c.NeedJSON()
	} else {
		r = teamSource(c, table)
		c.Authorize("update", r)
	}
	rules := valid.Rules{"name": {"string|max:255"}, "html_url": {"string|url", sourceURL(c, "html_url", hub)}, "api_url": {"nullable|string|url", sourceURL(c, "api_url", hub)}, "custom_user": {"nullable|string|max:255"}, "custom_port": {"nullable|integer|min:1|max:65535"}, "client_id": {"nullable|string|max:255"}, "client_secret": {"nullable|string"}, "is_system_wide": {"boolean"}}
	required := []string{"name", "html_url"}
	if hub {
		if c.Filled("organization") {
			c.In["organization"] = strings.Trim(c.Str("organization"), "/ \t\n\r")
		}
		rules["organization"] = []any{"nullable|string|max:255", organization}
		rules["app_id"], rules["installation_id"] = []any{"integer"}, []any{"integer"}
		rules["webhook_secret"], rules["private_key_uuid"] = []any{"string"}, []any{"string"}
		required = append(required, "app_id", "installation_id", "webhook_secret", "private_key_uuid", "client_id", "client_secret")
	} else {
		rules["group_name"], rules["webhook_token"], rules["redirect_uri"] = []any{"nullable|string|max:255"}, []any{"nullable|string"}, []any{"nullable|string|url"}
	}
	allowed := slices.Collect(maps.Keys(rules))
	if create {
		for _, k := range required {
			rules[k] = append([]any{"required"}, rules[k]...)
		}
		c.Check(allowed, rules, requiredField)
	} else if errs := valid.Check(c.In, rules); errs != nil {
		return 422, map[string]any{"message": "Validation error", "errors": errs}
	}
	if c.Bool("is_system_wide", false) && !c.Actor.InstanceAdmin() {
		c.deny("This action is unauthorized.")
	}
	values := c.Only(allowed...)
	if !hub {
		for _, f := range []string{"html_url", "api_url"} {
			if c.Filled(f) {
				values[f] = strings.TrimRight(c.Str(f), "/")
			}
		}
	}
	if c.Filled("html_url") && !c.Filled("api_url") {
		values["api_url"] = strings.TrimRight(c.Str("html_url"), "/") + "/api/v4"
		if hub {
			values["api_url"] = git.GitHubAPI(c.Str("html_url"))
		}
	}
	if hub && c.Has("private_key_uuid") {
		key := c.DB.One("private_keys", "team_id = ? AND uuid = ?", c.Team, c.Str("private_key_uuid"))
		if key == nil {
			message := "Private key not found or does not belong to your team"
			if create {
				message += "."
			}
			return 404, msg(message)
		}
		delete(values, "private_key_uuid")
		values["private_key_id"] = key.ID()
	}
	if create {
		values["team_id"] = c.Team
		if hub {
			values["uuid"] = uuid.NewString()
		} else if !c.Filled("webhook_token") {
			values["webhook_token"] = app.Secret(32)
		}
		r = c.DB.Create(table, values)
		auditSource(c, r, "created")
		if !hub {
			return 201, showSource(c, r)
		}
		out := map[string]any{"type": "github", "team_id": strconv.FormatInt(c.Team, 10)}
		for _, f := range strings.Fields("name organization api_url html_url custom_user custom_port app_id installation_id client_id private_key_id is_public is_system_wide id uuid created_at updated_at") {
			out[f] = r.Get(f)
		}
		return 201, out
	}
	c.DB.Update(r, values)
	auditSource(c, r, "updated")
	shown := showSource(c, r)
	if hub {
		shown.Secrets = false
	}
	return 200, map[string]any{"message": sourceNames[table] + " app updated successfully", "data": shown}
}

var repoSegment = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

func githubRepositories(c *Ctx) (int, any) {
	if !c.Actor.CanTeam(access.Write, c.Team) {
		c.deny("You need write access on the whole team to use team credentials, such as private keys, git sources, and S3 storages.")
	}
	branches := c.Param("repo") != ""
	if branches {
		errs := valid.Errors{}
		for _, field := range []string{"owner", "repo"} {
			v := c.Param(field)
			if v == "." || v == ".." || !repoSegment.MatchString(v) {
				errs.Add(field, "The "+field+" is invalid.")
			}
		}
		if len(errs) > 0 {
			panic(app.InvalidAll(errs))
		}
	}
	r := teamSource(c, "github_apps")
	ctx := c.R.Context()
	token, err := git.Token(ctx, c.App, r, false)
	if err != nil {
		return 500, msg("Server Error")
	}
	repos := []any{}
	for page := 1; page <= 100; page++ {
		path := "/installation/repositories?per_page=100&page=" + strconv.Itoa(page)
		if branches {
			path = "/repos/" + c.Param("owner") + "/" + c.Param("repo") + "/branches"
		}
		res, err := git.Request(ctx, c.App, "GET", git.Base(r)+path, token, nil)
		if err != nil || res.Status != 200 {
			if res.Status == 0 {
				return 500, msg("GitHub API call failed.")
			}
			if branches {
				return res.Status, map[string]any{"message": "Error loading branches from GitHub.", "error": res.Get("message")}
			}
			if text, ok := res.Get("message").(string); ok {
				return res.Status, msg(text)
			}
			return res.Status, msg("Failed to load repositories")
		}
		if branches {
			return 200, map[string]any{"branches": res.Data}
		}
		items, _ := res.Get("repositories").([]any)
		if len(items) == 0 {
			break
		}
		repos = append(repos, items...)
	}
	slices.SortStableFunc(repos, func(a, b any) int {
		x, _ := valid.Get(a, "name")
		y, _ := valid.Get(b, "name")
		return strings.Compare(store.String(x), store.String(y))
	})
	return 200, map[string]any{"repositories": repos}
}

// The key may also belong to another installation, an SSH server or a deploy key.
func githubAppDeleting(db *store.DB, event store.Event, source *store.Row) {
	if event != store.Deleting {
		return
	}
	if db.Exists("github_runner_configs", "github_app_id=? AND is_enabled=1", source.ID()) || db.Exists("github_runner_executions", "github_app_id=? AND status IN ('provisioning','idle','running')", source.ID()) {
		panic(app.Fail(409, "You cannot delete this GitHub App because servers use it for GitHub Actions runners. Disable the runners on these servers and wait for running jobs to finish first."))
	}
	key := db.One("private_keys", "id=? AND team_id=?", source.Get("private_key_id"), source.Int("team_id"))
	if key == nil || db.Exists("github_apps", "private_key_id=? AND id!=?", key.ID(), source.ID()) {
		return
	}
	for _, table := range []string{"servers", "s3_storages", "applications", "gitlab_apps", "gitea_apps"} {
		if db.Exists(table, "private_key_id=?", key.ID()) {
			return
		}
	}
	db.Delete(key)
}

// The MCP tools identify sources by UUID and expose summaries of up to twenty pages.
func (c *Ctx) mcpGithub(id, owner, repo string, branches bool) (mcpResponse, string) {
	fail := func(message string) (mcpResponse, string) { return mcpResponse{}, message }
	if id == "" {
		return fail("github_app_uuid argument is required.")
	}
	path, key := "/installation/repositories", "repositories"
	out := card{"github_app_uuid": id}
	if branches {
		for _, field := range []string{"owner", "repo"} {
			v := owner
			kind := "login or organization"
			if field == "repo" {
				v = repo
				kind = "repository"
			}
			if v == "" {
				return fail(field + " argument is required.")
			}
			if !repoSegment.MatchString(v) || v == "." || strings.Contains(v, "..") {
				return fail(field + " must be a valid GitHub " + kind + " name.")
			}
			out[field] = v
		}
		path, key = "/repos/"+owner+"/"+repo+"/branches", "branches"
	}
	src := c.DB.One("github_apps", "uuid=? AND (team_id=? OR is_system_wide=1)", id, c.Team)
	if src == nil {
		return fail("GitHub app [" + id + "] not found.")
	}
	public := src.Bool("is_public")
	credentials := !src.Blank("app_id") && !src.Blank("installation_id") && !src.Null("private_key_id")
	if !branches && (public || !credentials) {
		return fail("This GitHub source is public or missing app installation credentials. list_github_repositories requires a configured GitHub App with installation access. Use list_github_apps to pick a non-public app, or list_github_branches with owner/repo for public repositories.")
	}
	if !public {
		if !c.Actor.CanTeam(access.Write, c.Team) {
			return fail("You need write access on the whole team to use team credentials, such as private keys, git sources, and S3 storages.")
		}
		if !credentials {
			return fail("This GitHub app is not public and is missing installation credentials. Configure the app, or use a public GitHub source.")
		}
	}
	rows := []card{}
	for page := 1; page <= 20; page++ {
		res, err := git.API(c.R.Context(), c.App, src, "GET", path+"?per_page=100&page="+strconv.Itoa(page), nil)
		if err != nil {
			if res.Status == 0 {
				return fail("Failed to load " + key + ": " + err.Error())
			}
			if branches && strings.HasPrefix(err.Error(), "GitHub API rate limit exceeded.") {
				return fail(err.Error())
			}
			message := "GitHub API request failed."
			switch res.Status {
			case 401, 403:
				message = "GitHub app credentials/installation invalid or missing permissions."
			case 404:
				message = "GitHub installation or endpoint not found."
				if branches {
					message = "Repository not found or not accessible to this GitHub app."
				}
			}
			return fail(fmt.Sprintf("%s (HTTP %d)", message, res.Status))
		}
		items, _ := res.Data.([]any)
		if !branches {
			items, _ = res.Get("repositories").([]any)
		}
		for _, item := range items {
			entry, _ := item.(card)
			row := card{"name": entry["name"]}
			if branches {
				row["protected"] = entry["protected"]
				row["commit_sha"], _ = valid.Get(entry, "commit.sha")
			} else {
				for _, k := range []string{"id", "full_name", "private", "html_url", "default_branch"} {
					row[k] = entry[k]
				}
			}
			rows = append(rows, row)
		}
		if len(items) < 100 {
			break
		}
	}
	out[key] = rows
	return mcpResponse{Data: out}, ""
}
