package api

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/account"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/git"
	"github.com/zontaggio/lighter/internal/store"
)

func (s *Server) startSourceSetup(c *Ctx) (int, any) {
	provider, action := c.Param("provider"), c.Param("action")
	if !(provider == "github" && (action == "manifest" || action == "install") || (provider == "gitlab" || provider == "gitea") && action == "oauth") {
		c.Fail(404, "Not found.")
	}
	source := c.need(c.DB.One(provider+"_apps", "uuid=? AND team_id=?", c.Param("uuid"), c.Team), "Source not found.")
	c.Authorize("update", source)
	state := s.SourceState(c.Actor.User.ID(), source, action)
	base := strings.TrimRight(source.Str("html_url"), "/")
	switch action {
	case "oauth":
		path, scope := "/oauth/authorize", "api read_user read_repository"
		if provider == "gitea" {
			path, scope = "/login/oauth/authorize", "read:user read:repository read:organization"
		}
		query := url.Values{"response_type": {"code"}, "scope": {scope}, "redirect_uri": {source.Str("redirect_uri")}, "client_id": {source.Str("client_id")}, "state": {state}}
		return 200, map[string]any{"redirect": base + path + "?" + query.Encode()}
	case "install":
		install, _ := git.GitHubPaths(source)
		if install == "" {
			c.Fail(422, "Invalid GitHub URL.")
		}
		return 200, map[string]any{"redirect": install + "?state=" + state}
	default:
		path := "/settings/apps/new"
		if !source.Blank("organization") {
			path = "/organizations/" + url.PathEscape(source.Str("organization")) + path
		}
		origin := account.BaseURL(c.App)
		hook := origin + "/webhooks/source/github/"
		permissions := map[string]string{"contents": "read", "metadata": "read", "emails": "read", "administration": "read"}
		events := []string{"push"}
		if c.Bool("previews", false) {
			permissions["pull_requests"] = "write"
			events = append(events, "pull_request")
		}
		if c.Bool("deployments", false) {
			permissions["deployments"] = "write"
		}
		if c.Bool("administration", false) {
			permissions["administration"] = "write"
		}
		if c.Bool("runners", false) && !source.Blank("organization") {
			permissions["organization_self_hosted_runners"] = "write"
			permissions["actions"] = "write"
			events = append(events, "workflow_job")
		}
		manifest := map[string]any{"name": source.Str("name"), "url": origin, "hook_attributes": map[string]any{"url": hook + "events", "active": true}, "redirect_url": hook + "redirect", "callback_urls": []string{origin + "/login/github/app"}, "setup_url": hook + "install", "setup_on_update": true, "request_oauth_on_install": false, "public": false, "default_permissions": permissions, "default_events": events}
		return 200, map[string]any{"action": base + path + "?state=" + state, "postFields": map[string]string{"manifest": string(store.AppendJSON(nil, manifest))}}
	}
}

// SourceState starts a manifest, install, or OAuth redirect for the authenticated user.
func (s *Server) SourceState(user int64, source *store.Row, action string) string {
	state := app.Secret(48)
	now := store.Now().Unix()
	s.DB.Exec("DELETE FROM source_states WHERE expires <= ?", now)
	s.DB.Exec("INSERT INTO source_states (digest,user_id,team_id,provider,source_id,action,expires) VALUES (?,?,?,?,?,?,?)", hash(state), user, source.Int("team_id"), strings.TrimSuffix(source.T.Name, "_apps"), source.ID(), action, now+600)
	return state
}

func (s *Server) sourceCallback(w http.ResponseWriter, r *http.Request, provider, action string) {
	c := s.Open(w, r)
	defer func() {
		if e := recover(); e != nil {
			c.write(problem(e))
		}
	}()
	s.SignIn(c)
	actor := c.Actor
	if actor.User == nil {
		c.Fail(401, "Unauthenticated.")
	}
	if why := c.Blocked(); why != "" {
		c.Fail(403, why)
	}
	if n, _ := s.Limits.Hit("git-callback:"+actor.User.Str("id"), time.Minute); n > 60 {
		c.Fail(429, "Too Many Attempts.")
	}
	q := r.URL.Query()
	code := q.Get("code")
	install := q.Get("installation_id")
	warning := ""
	redirect := func(source *store.Row) {
		path := "/sources"
		if source != nil {
			path = "/source/" + provider + "/" + source.UUID()
			if warning != "" {
				if c.Session.Data == nil {
					c.Session.Data = map[string]string{}
				}
				c.Session.Data["github_source"], c.Session.Data["github_warning"] = source.UUID(), warning
				s.Sessions.Save(c.Session)
			}
		}
		http.Redirect(w, r, path, http.StatusFound)
	}
	if provider == "github" {
		if action == "redirect" {
			action = "manifest"
			if strings.TrimSpace(code) == "" {
				c.Fail(422, "Missing GitHub App manifest code.")
			}
		} else {
			setup := q.Get("setup_action")
			if setup != "install" && setup != "update" {
				c.Fail(422, "Invalid GitHub App setup action.")
			}
			if _, err := strconv.ParseUint(install, 10, 63); err != nil {
				c.Fail(422, "Missing GitHub App installation id.")
			}
			if setup == "update" {
				if !actor.Member(c.Team) {
					c.Fail(403, "Forbidden")
				}
				redirect(s.DB.One("github_apps", "team_id=? AND installation_id=?", c.Team, install))
				return
			}
		}
	} else {
		action = "oauth"
		if code == "" || q.Get("state") == "" {
			redirect(nil)
			return
		}
	}
	var rows [][]any
	if err := s.DB.Tx(func(db *store.DB) error {
		digest := hash(q.Get("state"))
		rows = db.Rows("SELECT user_id,team_id,source_id FROM source_states WHERE digest=? AND provider=? AND action=? AND expires>?", digest, provider, action, store.Now().Unix())
		db.Exec("DELETE FROM source_states WHERE digest=?", digest)
		return nil
	}); err != nil {
		panic(err)
	}
	if len(rows) == 0 {
		if provider == "github" && strings.Contains(r.Header.Get("Accept"), "application/json") {
			c.Fail(404, "Not Found")
		}
		redirect(nil)
		return
	}
	team := store.ToInt(rows[0][1])
	if rows[0][0] == nil || rows[0][1] == nil || rows[0][2] == nil || store.ToInt(rows[0][0]) != actor.User.ID() || !actor.Member(team) || provider != "github" && c.Team != team {
		if provider != "github" {
			redirect(nil)
			return
		}
		c.Fail(403, "Forbidden")
	}
	source := s.DB.One(provider+"_apps", "id=? AND team_id=?", rows[0][2], team)
	if source == nil || !actor.Allow("update", source) {
		c.Fail(403, "Forbidden")
	}
	if team != c.Team {
		c.Team = team
		if why := c.Blocked(); why != "" {
			c.Fail(403, why)
		}
		c.SwitchTeam(team)
	}
	db := c.DB
	installationError := func(reason string) {
		message := "GitHub App installation could not be verified: " + reason
		if strings.Contains(r.Header.Get("Accept"), "application/json") {
			c.Fail(403, message)
		}
		warning = message
		redirect(source)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	switch action {
	case "oauth":
		path, expiry := "/oauth/token", int64(7200)
		if provider == "gitea" {
			path, expiry = "/login/oauth/access_token", 3600
		}
		form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {source.Str("redirect_uri")}, "client_id": {source.Str("client_id")}, "client_secret": {source.Str("client_secret")}}
		res, err := git.Request(ctx, s.App, "POST", strings.TrimRight(source.Str("html_url"), "/")+path, "", form)
		if err == nil && store.String(res.Get("access_token")) != "" && store.String(res.Get("refresh_token")) != "" {
			if seconds := store.ToInt(res.Get("expires_in")); seconds > 0 {
				expiry = seconds
			}
			db.Update(source, map[string]any{"access_token": res.Get("access_token"), "refresh_token": res.Get("refresh_token"), "expires_at": store.Now().Unix() + expiry})
		}
	case "manifest":
		for _, k := range strings.Fields("app_id client_id client_secret webhook_secret private_key_id") {
			if !source.Blank(k) {
				c.Fail(403, "GitHub App credentials are already configured.")
			}
		}
		res, err := git.Request(ctx, s.App, "POST", git.Base(source)+"/app-manifests/"+url.PathEscape(code)+"/conversions", "", nil)
		if err != nil {
			c.Fail(502, "GitHub App manifest conversion failed.")
		}
		for _, k := range strings.Fields("id slug client_id client_secret webhook_secret pem") {
			if store.String(res.Get(k)) == "" {
				c.Fail(422, "GitHub App manifest conversion response is incomplete.")
			}
		}
		if err := db.Tx(func(tx *store.DB) error {
			key := tx.Create("private_keys", map[string]any{"name": "github-app-" + store.String(res.Get("slug")), "team_id": team, "private_key": res.Get("pem"), "is_git_related": true})
			values := map[string]any{"name": res.Get("slug"), "app_id": res.Get("id"), "client_id": res.Get("client_id"), "client_secret": res.Get("client_secret"), "webhook_secret": res.Get("webhook_secret"), "private_key_id": key.ID()}
			if res.Get("owner.login") != nil {
				values["organization"] = nil
				if res.Get("owner.type") == "Organization" {
					values["organization"] = res.Get("owner.login")
				} else if res.Get("owner.type") == "User" && !source.Blank("organization") {
					warning = "GitHub registered this app on the personal account " + store.String(res.Get("owner.login")) + " instead of the organization " + source.Str("organization") + "."
				}
			}
			tx.Update(source, values)
			return nil
		}); err != nil {
			panic(err)
		}
	case "install":
		token, err := githubJWT(s.App, source)
		if err != nil || source.Blank("app_id") {
			installationError("The GitHub App ID or private key is missing.")
			return
		}
		base := git.Base(source) + "/app/installations/"
		res, err := git.Request(ctx, s.App, "GET", base+install, token, nil)
		if err != nil {
			reason := "Could not contact GitHub."
			if res.Status > 0 {
				reason = "HTTP " + strconv.Itoa(res.Status) + ": " + http.StatusText(res.Status)
			}
			if date, e := http.ParseTime(res.Header.Get("Date")); e == nil && store.Now().Sub(date).Abs() > 50*time.Second {
				reason = "System time is out of sync with GitHub API time. Synchronize the server clock and try again."
			}
			installationError(reason)
			return
		}
		if store.String(res.Get("app_id")) != source.Str("app_id") {
			installationError("The installation belongs to a different GitHub App.")
			return
		}
		if old := source.Str("installation_id"); old != "" && old != install {
			prior, err := git.Request(ctx, s.App, "GET", base+old, token, nil)
			if prior.Status != 404 && (err != nil || prior.Get("account.id") == nil || prior.Get("account.id") != res.Get("account.id")) {
				existing := db.One("github_apps", "team_id=? AND api_url=? AND app_id=? AND installation_id=?", team, source.Str("api_url"), source.Get("app_id"), install)
				if existing == nil {
					values := store.Show{Row: source, Secrets: true}.ToMap()
					for _, k := range strings.Fields("id uuid created_at updated_at installation_id installation_account deployments runner_group_id") {
						delete(values, k)
					}
					existing = db.New("github_apps", values)
				}
				source = existing
			}
		}
		source.Fill(map[string]any{"installation_id": install, "installation_account": res.Get("account.login"), "deployments": res.Get("permissions.deployments")})
		db.Save(source)
	}
	redirect(source)
}
