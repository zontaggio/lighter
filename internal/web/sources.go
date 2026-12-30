package web

import (
	"crypto/rand"
	"encoding/base64"
	"github.com/zontaggio/jangada/internal/account"
	"github.com/zontaggio/jangada/internal/api"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/deploy"
	"github.com/zontaggio/jangada/internal/dns"
	"github.com/zontaggio/jangada/internal/git"
	"github.com/zontaggio/jangada/internal/store"
	"net/netip"
	"net/url"
	"strings"
)

var gitProviders = []string{"github", "gitlab", "gitea"}
var gitNotes = map[string]string{
	"github": "Your repositories, with a deploy and a preview for each push",
	"gitlab": "GitLab.com or your own GitLab",
	"gitea":  "Your own Gitea or Forgejo",
}

var gitNames = map[string]string{"github": "GitHub", "gitlab": "GitLab", "gitea": "Gitea", "bitbucket": "Bitbucket"}

func publicWebhook(a *app.App) bool {
	if app.SentinelURL(a.Settings()) != nil {
		return true
	}
	u, err := url.Parse(a.URL)
	if err != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	if ip, err := netip.ParseAddr(h); err == nil {
		return dns.PublicAddress(ip)
	}
	return h != "" && h != "localhost" && !strings.HasSuffix(h, ".localhost")
}

func (s *Server) sourcePages() {
	s.page("/sources", s.sourcesPage)
	for _, provider := range gitProviders {
		for _, tab := range []string{"", "/permissions", "/resources", "/danger"} {
			s.page("/source/"+provider+"/{uuid}"+tab, func(c *api.Ctx) *Page { return s.sourcePage(c, provider, tab) })
		}
	}
	s.tab("application", config, "Git host keys", "git-host-keys", func(x *place) bool {
		return x.can("update") && x.Row.Str("build_pack") != "dockerimage" && x.Row.Blank("dockerfile")
	}, gitKeysTab)
	s.api.UI("POST /applications/{uuid}/git-host-keys/fetch", api.Ready, fetchGitKeys)
	s.api.UI("PATCH /applications/{uuid}/git-host-keys", api.Ready, saveGitKeys)
	s.api.UI("POST /applications/{uuid}/webhooks/{provider}", api.Ready, generateWebhookSecret)
	s.tab("application database service", config, "Webhooks", "webhooks", nil, resourceWebhooks)
}

func githubCredentials(c *api.Ctx, r *store.Row) []any {
	key := Field{Name: "private_key_uuid", Label: "Private key", Type: "select", Required: true}
	for _, k := range c.DB.All("private_keys", "team_id=? ORDER BY name", c.Team) {
		key.Options = append(key.Options, Option{Value: k.UUID(), Label: k.Str("name")})
		if r.Get("private_key_id") == k.ID() {
			key.Value = k.UUID()
		}
	}
	return []any{
		Field{Name: "app_id", Label: "App ID", Type: "number", Value: r.Get("app_id"), Required: true},
		Field{Name: "installation_id", Label: "Installation ID", Type: "number", Value: r.Get("installation_id"), Required: true}, key}
}

func sourceFields(c *api.Ctx, provider string, r *store.Row, manual bool) []any {
	group := "organization"
	if provider == "gitlab" {
		group = "group_name"
	}
	base := map[string]string{"github": "https://github.com", "gitlab": "https://gitlab.com", "gitea": "https://gitea.com"}[provider]
	fields := []any{Field{Name: "name", Label: "Name", Value: r.Str("name"), Required: true}}
	if !manual && c.Actor.InstanceAdmin() {
		fields = append(fields, Field{Name: "is_system_wide", Label: "System-wide", Type: "check", Value: r.Bool("is_system_wide")})
	}
	if !r.Stored || provider != "github" {
		if r.Stored {
			base = r.Str("html_url")
		}
		fields = append(fields, Field{Name: "html_url", Label: "Git host URL", Value: base, Required: true})
	}
	fields = append(fields, Field{Name: group, Value: r.Str(group)})
	if provider != "github" || manual {
		fields = append(fields, Field{Name: "client_id", Label: "Client ID", Value: r.Str("client_id"), Required: manual}, Field{Name: "client_secret", Label: "Client secret", Type: "password", Required: manual})
	}
	if manual {
		fields = append(fields, githubCredentials(c, r)...)
		fields = append(fields, Field{Name: "webhook_secret", Label: "Webhook secret", Type: "password", Required: true})
	}
	if r.Stored {
		fields = append(fields, Field{Name: "custom_user", Label: "SSH user", Value: r.Str("custom_user")}, Field{Name: "custom_port", Type: "number", Label: "SSH port", Value: r.Int("custom_port")})
		if provider != "github" || !r.Blank("app_id") {
			key := "webhook_secret"
			if provider == "gitlab" {
				key = "webhook_token"
			}
			fields = append(fields, Field{Name: key, Label: "Webhook secret", Type: "password", Value: r.Str(key)})
		}
	}
	return fields
}

func (s *Server) sourcesPage(c *api.Ctx) *Page {
	wholeTeam(c)
	p := &Page{Title: "Sources", Note: Text("Connect a Git provider to deploy private repositories.")}
	cards := Cards{}
	var add Tiles
	for _, provider := range gitProviders {
		table := provider + "_apps"
		for _, r := range c.DB.All(table, "(team_id=? OR is_system_wide=1) AND is_public=0 ORDER BY name", c.Team) {
			note := gitNames[provider]
			if provider == "github" && !r.Blank("app_id") && !r.Blank("installation_id") {
				note += " · Connected"
			}
			if provider == "gitea" && !r.Blank("organization") {
				note += " · " + r.Str("organization")
			}
			cards.Items = append(cards.Items, Card{Title: r.Str("name"), URL: "/source/" + provider + "/" + r.UUID(), Note: note + " · " + r.Str("html_url")})
		}
		if !admin(c) {
			continue
		}
		name := "Add " + gitNames[provider] + " App"
		add = append(add, Tile{Button: Button{Label: name, Opens: provider, Logo: kindLogo("private-" + provider + "-app")}, Note: gitNotes[provider]})
		dialog := Dialog{ID: provider, Title: name, Body: []any{Form{Action: "POST /ui/sources/" + provider, Fields: sourceFields(c, provider, c.DB.New(table), false), Submit: "Continue"}}}
		if provider == "github" {
			dialog.Body = append(dialog.Body, Form{Title: "Manual setup", Action: "POST /github-apps", Fields: sourceFields(c, provider, c.DB.New(table), true), Submit: "Add GitHub App", Then: "/source/github/{uuid}"})
		}
		p.Body = append(p.Body, dialog)
	}
	if len(cards.Items) > 0 {
		p.Body = append(p.Body, cards)
	} else if len(add) == 0 {
		p.Body = append(p.Body, Text("No Git sources found."))
	}
	add = append(add, Tile{Button: Button{Label: "Bitbucket and other Git hosts", URL: "/security/private-key", Logo: icon("key-round")}, Note: "Private keys: use a deploy key or HTTPS credentials when creating an application, and configure push events under Webhooks"})
	p.Body = append(p.Body, Section{Title: "Connect", Body: []any{add}})
	return p
}

func (s *Server) sourcePage(c *api.Ctx, provider, tab string) *Page {
	wholeTeam(c)
	r := c.DB.One(provider+"_apps", "uuid=? AND (team_id=? OR is_system_wide=1) AND is_public=0", c.Param("uuid"), c.Team)
	if r == nil {
		c.Fail(404, "Source not found.")
	}
	c.Authorize("view", r)
	edit := r.Int("team_id") == c.Team && c.Actor.Allow("update", r)
	path := "/source/" + provider + "/" + r.UUID()
	action := "/ui/sources/" + provider + "/" + r.UUID()
	p := &Page{Title: r.Str("name"), Note: gitNames[provider] + " · " + r.Str("html_url"), Crumbs: []Link{{Label: "Sources", URL: "/sources"}}}
	if provider == "github" && edit && c.Session.Data["github_source"] == r.UUID() {
		p.Body = append(p.Body, Alert{Kind: "warn", Text: c.Session.Data["github_warning"]})
		delete(c.Session.Data, "github_source")
		delete(c.Session.Data, "github_warning")
		s.api.Sessions.Save(c.Session)
	}
	for _, item := range []string{"", "/permissions", "/resources", "/danger"} {
		label := headline(strings.TrimPrefix(item, "/"))
		if item == "" {
			label = "General"
		}
		if item == "/danger" && !edit {
			continue
		}
		p.Tabs = append(p.Tabs, Link{label, path + item, item == tab})
	}
	switch tab {
	case "/resources":
		cards := Cards{Empty: "No applications use this source."}
		for _, a := range s.visible(c, "applications", "source_type=? AND source_id=? AND environment_id IN (SELECT e.id FROM environments e JOIN projects p ON p.id=e.project_id WHERE p.team_id=?)", app.Class(r.T.Name), r.ID(), c.Team) {
			e := c.DB.Find("environments", a.Int("environment_id"))
			project := c.DB.Find("projects", e.Int("project_id"))
			cards.Items = append(cards.Items, Card{Title: a.Str("name"), Note: project.Str("name") + " / " + e.Str("name"), URL: resourceURL(project, e, a)})
		}
		p.Body = append(p.Body, cards)
	case "/danger":
		if !edit {
			c.Fail(403, "Forbidden")
		}
		p.Body = append(p.Body, Section{Title: "Danger zone", Kind: "danger", Body: []any{Button{Label: "Delete source", Action: "DELETE " + action, Kind: "danger", Confirm: &Confirm{Title: "Delete source?", Text: r.Str("name"), Password: true}}}})
	case "/permissions":
		facts := Facts{}
		var notes []any
		missing := func(what string, list []string) any {
			return Alert{Text: "Not ready for " + what + ". Update the App on GitHub, then refresh the permissions. Missing: " + strings.Join(list, "; ") + "."}
		}
		if provider == "github" {
			for _, k := range strings.Fields("contents metadata pull_requests administration deployments actions organization_self_hosted_runners") {
				facts = append(facts, Fact{headline(k), r.Str(k)})
			}
			var events []string
			for _, event := range r.List("webhook_events") {
				events = append(events, store.String(event))
			}
			facts = append(facts, Fact{"Webhook events", strings.Join(events, ", ")})
			if !r.Blank("app_id") {
				_, permissions := git.GitHubPaths(r)
				p.Actions = append(p.Actions, Button{Label: "Update on GitHub", URL: permissions})
				if r.Str("deployments") != "write" {
					notes = append(notes, missing("GitHub deployments", []string{`Repository permission "Deployments": write`}))
				}
				if m := missingForRunners(r); len(m) > 0 {
					notes = append(notes, missing("runners", m))
				}
			}
			if edit && !r.Blank("app_id") {
				p.Actions = append(p.Actions, Button{Label: "Refresh permissions", Action: "POST " + action + "/refresh-permissions", Done: "Refresh queued."})
			}
		} else {
			facts = append(facts, Fact{"Connected", git.Connected(r)})
		}
		p.Body = append(append(p.Body, facts), notes...)
	default:
		facts := Facts{{"Webhook URL", account.BaseURL(c.App) + "/webhooks/source/" + provider + "/events"}}
		if provider != "github" {
			facts = append(facts, Fact{"Redirect URI", r.Str("redirect_uri")})
		} else {
			facts = append(facts, Fact{"Installation", r.Str("installation_account")})
		}
		p.Body = append(p.Body, facts)
		if edit {
			p.Body = append(p.Body, Form{Title: "General", Action: "PATCH " + action, Fields: sourceFields(c, provider, r, false), Submit: "Save", Done: "Source updated."})
			if provider == "github" && !publicWebhook(c.App) {
				p.Body = append(p.Body, Alert{Kind: "warn", Text: "Set a public domain or public IP address so GitHub can deliver webhooks."})
			}
			if provider == "github" && r.Blank("app_id") {
				p.Body = append(p.Body, Form{Title: "Register GitHub App", Action: "POST " + action + "/manifest", Submit: "Register now", Fields: []any{Field{Name: "previews", Type: "check", Label: "Preview deployments"}, Field{Name: "deployments", Type: "check", Label: "Deployment statuses"}, Field{Name: "administration", Type: "check", Label: "Repository administration"}, Field{Name: "runners", Type: "check", Label: "GitHub Actions runners"}}})
			} else if provider == "github" {
				p.Body = append(p.Body, Form{Title: "Installation credentials", Action: "PATCH /github-apps/" + r.Str("id"), Submit: "Save credentials", Fields: githubCredentials(c, r)})
				p.Actions = append(p.Actions, Button{Label: "Test connection", Action: "POST " + action + "/test", Done: "Connected."}, Button{Label: "Sync GitHub App name", Action: "POST " + action + "/sync-name", Confirm: &Confirm{Title: "Sync GitHub App name?", Text: "This also renames the selected private key."}})
				_, permissions := git.GitHubPaths(r)
				p.Actions = append(p.Actions, Button{Label: "GitHub permissions", URL: permissions})
				p.Actions = append(p.Actions, Button{Label: "Install GitHub App", Action: "POST " + action + "/install"})
			} else {
				if git.Connected(r) {
					p.Actions = append(p.Actions, Button{Label: "Test connection", Action: "POST " + action + "/test"})
				}
				p.Actions = append(p.Actions, Button{Label: "Connect " + gitNames[provider], Action: "POST " + action + "/oauth"})
			}
		}
	}
	return p
}

func resourceWebhooks(x *place) []any {
	base := account.BaseURL(x.App)
	parts := []any{Section{Title: "Deploy webhook", Note: Text("Send a POST request with a bearer token that has the deploy permission."), Body: []any{Text(base + "/api/v1/deploy?uuid=" + x.Row.UUID() + "&force=false")}}}
	parts = append(apiNotice(x.Ctx), parts...)
	if x.Kind != "application" || x.Row.Str("build_pack") == "dockerimage" || !x.Row.Blank("dockerfile") {
		return parts
	}
	if src := app.Morph(x.DB, x.Row, "source"); src != nil && !src.Bool("is_public") && x.Actor.Allow("view", src) {
		provider := strings.TrimSuffix(src.T.Name, "_apps")
		note := "Managed by your Git App"
		if provider != "github" {
			note = base + "/webhooks/source/" + provider + "/events"
		}
		parts = append(parts, Section{Title: gitNames[provider] + " App", Note: Text(note), Body: []any{Button{Label: "Source settings", URL: "/source/" + provider + "/" + src.UUID()}}})
	}
	for _, provider := range []string{"github", "gitlab", "gitea", "bitbucket"} {
		key := "manual_webhook_secret_" + provider
		section := Section{Title: gitNames[provider], Note: Text(base + "/webhooks/source/" + provider + "/events/manual")}
		if x.can("update") && x.can("viewSensitive") {
			section.Body = []any{Form{Action: "PATCH " + x.API, Fields: []any{Field{Name: key, Label: "Webhook secret", Value: x.Row.Str(key), Type: "password"}}, Submit: "Save"}, Button{Label: "Generate secret", Action: "POST /ui" + x.API + "/webhooks/" + provider, Confirm: &Confirm{Title: "Generate a new webhook secret?", Text: "Update the webhook at " + gitNames[provider] + " after replacing its secret."}}}
		}
		parts = append(parts, section)
	}
	return parts
}

func generateWebhookSecret(c *api.Ctx) (int, any) {
	r := c.Application(c.Param("uuid"))
	c.Authorize("update", r)
	c.Authorize("viewSensitive", r)
	provider := c.Param("provider")
	if gitNames[provider] == "" {
		c.Fail(422, "Unknown webhook provider.")
	}
	raw := make([]byte, 30)
	rand.Read(raw)
	c.DB.Update(r, body{"manual_webhook_secret_" + provider: base64.RawURLEncoding.EncodeToString(raw)})
	return 200, body{"toast": "New " + gitNames[provider] + " webhook secret generated and saved."}
}

func gitKeysTab(x *place) []any {
	path := "/ui" + x.API + "/git-host-keys"
	raw := x.Row.Str("git_ssh_known_hosts")
	keys := Table{Head: []string{"Host", "Type", "Fingerprint"}, Empty: "No saved SSH host keys."}
	for _, line := range append(git.KnownHosts(raw), git.ProviderKeys(x.DB)...) {
		parts := strings.Fields(line)
		keys.Rows = append(keys.Rows, Row{Cells: []any{parts[0], parts[1], git.Fingerprint(line)}})
	}
	return []any{keys, Button{Label: "Fetch current host key", Action: "POST " + path + "/fetch"}, Form{Title: "Saved keys", Note: "GitHub and Bitbucket publish their keys over HTTPS. For other hosts, verify fetched keys before saving. Reload this page to discard changes.", Action: "PATCH " + path, Fields: []any{Field{Name: "git_ssh_known_hosts", Label: "SSH known hosts", Type: "code", Value: raw}}, Submit: "Save trusted keys", Done: "SSH host keys saved."}}
}

func fetchGitKeys(c *api.Ctx) (int, any) {
	r := c.Application(c.Param("uuid"))
	c.Authorize("update", r)
	keys, err := deploy.GitHosts(c.R.Context(), c.App, r)
	if err != nil {
		c.Fail(422, err.Error())
	}
	if keys == "" {
		return 200, body{"toast": "Using published SSH host keys."}
	}
	var fingerprints []string
	for _, line := range git.KnownHosts(keys) {
		fingerprints = append(fingerprints, strings.Fields(line)[0]+" "+git.Fingerprint(line))
	}
	return 200, body{"knownHosts": keys, "toast": "Verify before saving: " + strings.Join(fingerprints, ", ")}
}

func saveGitKeys(c *api.Ctx) (int, any) {
	r := c.Application(c.Param("uuid"))
	c.Authorize("update", r)
	raw, ok := c.In["git_ssh_known_hosts"].(string)
	if !c.Has("git_ssh_known_hosts") || (!ok && c.In["git_ssh_known_hosts"] != nil) || len(raw) > 65536 {
		c.Fail(422, "Invalid SSH host keys.")
	}
	for line := range strings.SplitSeq(raw, "\n") {
		if strings.TrimSpace(line) != "" && len(git.KnownHosts(line)) == 0 {
			c.Fail(422, "Invalid SSH host key or a host with published keys.")
		}
	}
	c.DB.Update(r, body{"git_ssh_known_hosts": strings.Join(git.KnownHosts(raw), "\n")})
	return 200, body{}
}
