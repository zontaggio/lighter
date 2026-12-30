package api

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"jangada/internal/app"
	"jangada/internal/deploy"
	"jangada/internal/git"
	"jangada/internal/store"
	"jangada/internal/valid"
)

func (s *Server) applicationRoutes() {
	s.applicationActionRoutes()
	s.on("GET /applications", "read", listApplications)
	for _, kind := range strings.Fields("public private-github-app private-gitea-app private-deploy-key dockerfile dockerimage") {
		s.on("POST /applications/"+kind, "write", func(c *Ctx) (int, any) { return saveApplication(c, kind) })
	}
	s.on("GET /applications/{uuid}", "read", func(c *Ctx) (int, any) {
		r := c.Application(c.Param("uuid"))
		c.Authorize("view", r)
		return 200, showApplication(c, r, true)
	})
	s.on("PATCH /applications/{uuid}", "write", func(c *Ctx) (int, any) { return saveApplication(c, "") })
	s.on("DELETE /applications/{uuid}", "delete", deleteApplication)
}

func listApplications(c *Ctx) (int, any) {
	where, args := c.Actor.Visible("applications", c.Team)
	where = "environment_id IN (SELECT e.id FROM environments e JOIN projects p ON p.id=e.project_id WHERE p.team_id=?) AND " + where
	args = append([]any{c.Team}, args...)
	if c.Filled("tag") {
		where += " AND id IN (SELECT taggable_id FROM taggables JOIN tags ON tag_id=tags.id WHERE taggable_type=? AND tags.name=? AND tags.team_id=?)"
		args = append(args, app.Class("applications"), c.Str("tag"), c.Team)
	}
	out := []store.Show{}
	for _, r := range c.DB.All("applications", where, args...) {
		out = append(out, showApplication(c, r, false))
	}
	return 200, out
}

func showApplication(c *Ctx, r *store.Row, detail bool) store.Show {
	secrets := c.CanReadSecrets(r)
	out := c.Show(r, "id", "domain_port_overrides", "domain_dns_statuses")
	out.Secrets = secrets
	if !secrets {
		out.Except["private_key_id"] = true
	}
	if detail {
		r.With("settings", c.Show(c.DB.One("application_settings", "application_id = ?", r.ID()), "id", "application_id", "created_at", "updated_at"))
	}
	server := app.ServerOf(c.DB, r)
	if d := app.Morph(c.DB, r, "destination"); d != nil && server != nil {
		shown := c.Show(server)
		shown.Secrets = c.ServerSensitive
		settings := c.Show(app.SettingsOf(c.DB, server))
		settings.Secrets = c.ServerSensitive
		server.With("settings", settings)
		r.With("destination", d.With("server", shown))
	}
	extra := c.DB.All("servers", "id IN (SELECT server_id FROM additional_destinations WHERE application_id=?)", r.ID())
	r.With("additional_servers", c.ShowAll(extra)).With("additional_servers_count", len(extra)).With("additional_networks_count", len(extra)).With("server_status", server != nil && app.Functional(c.DB, server))
	if !strings.Contains(r.Str("status"), ":") {
		r.With("status", r.Str("status")+":unhealthy")
	}
	return out
}

func applicationPlacement(c *Ctx, r *store.Row) *store.Row {
	if !c.Filled("environment_uuid") && !c.Filled("environment_name") {
		c.Fail(422, "You need to provide at least one of environment_name or environment_uuid.")
	}
	project := c.Project(c.Str("project_uuid"))
	e := c.DB.One("environments", "project_id = ? AND name = ?", project.ID(), c.Str("environment_name"))
	if e == nil {
		e = c.need(c.DB.One("environments", "project_id = ? AND uuid = ?", project.ID(), c.Str("environment_uuid")), "Environment not found.")
	}
	c.AuthorizeCreate("applications", e)
	server := c.Server(c.Str("server_uuid"))
	c.Authorize("placeResource", server)
	if c.Bool("use_build_server", false) {
		c.Authorize("useBuildServers", e)
	}
	ss := app.SettingsOf(c.DB, server)
	if ss.Str("server_role") == "build" {
		panic(app.Invalid("server_uuid", "The specified server is configured as a build server and cannot host resources."))
	}
	table := "standalone_dockers"
	if ss.Bool("is_swarm_manager") {
		table = "swarm_dockers"
	}
	ds := c.DB.All(table, "server_id = ?", server.ID())
	if len(ds) == 0 {
		c.Fail(400, "Server has no destinations.")
	}
	dest := ds[0]
	if len(ds) > 1 {
		if !c.Has("destination_uuid") {
			c.Fail(400, "Server has multiple destinations and you do not set destination_uuid.")
		}
		i := slices.IndexFunc(ds, func(d *store.Row) bool { return d.UUID() == c.Str("destination_uuid") })
		if i < 0 {
			panic(app.Invalid("destination_uuid", "The selected destination does not belong to the specified server."))
		}
		dest = ds[i]
	}
	r.Fill(map[string]any{"environment_id": e.ID(), "destination_id": dest.ID(), "destination_type": app.Class(table)})
	return server
}

func checkApplication(c *Ctx, allowed []string, rules valid.Rules, custom bool) {
	messages := valid.Messages{}
	if custom {
		messages = requiredField
	}
	errs := c.Errors(allowed, rules, messages, valid.NameMessages)
	if errs != nil {
		if c.Has("fqdn") {
			errs["fqdn"] = []string{"Use the domains field to set application URLs."}
		}
		panic(app.InvalidAll(errs))
	}
}

var exposePort = regexp.MustCompile(`(?im)^\s*EXPOSE\s+([0-9]+)`)
var slugSep = regexp.MustCompile(`[^a-z0-9]+`)

func saveApplication(c *Ctx, kind string) (int, any) {
	create := kind != ""
	instant := c.Bool("instant_deploy", false)
	if instant && !can(c.Actor.Token, "deploy") && !can(c.Actor.Token, "root") {
		c.Fail(403, "Missing required permissions: deploy")
	}
	c.NeedJSON()
	var r, server *store.Row
	rules := applicationRules()
	if create {
		checkApplication(c, slices.Concat(applicationFields, applicationCreateFields), valid.Rules{"project_uuid": {"required|string"}, "server_uuid": {"required|string"}, "name": valid.OptionalName, "description": valid.Description, "environment_name": {"nullable|string"}, "environment_uuid": {"nullable|string"}, "destination_uuid": {"string"}, "autogenerate_domain": {"boolean"}, "tags": {"nullable|array"}, "tags.*": {"string|min:2"}}, true)
		if kind != "public" && (c.Has("git_https_username") || c.Has("git_https_password")) {
			panic(app.Invalid("git_https_password", "HTTPS credentials can only be used with a public or custom Git host repository (POST /applications/public)."))
		}
		r = c.DB.New("applications", map[string]any{"uuid": store.NewID(), "last_online_at": store.Now()})
		server = applicationPlacement(c, r)
		switch kind {
		case "dockerfile":
			rules["dockerfile"] = []any{"required|string"}
		case "dockerimage":
			rules["docker_registry_image_name"] = []any{"required|string|max:255"}
		default:
			rules["git_repository"] = []any{"required|string", func(v any) []string {
				if kind != "public" && repoPath.MatchString(store.String(v)) {
					return nil
				}
				return repositoryErrors(v)
			}}
			for _, k := range []string{"git_branch", "build_pack"} {
				rules[k] = append([]any{"required"}, rules[k]...)
			}
			if field := map[string]string{"private-github-app": "github_app_uuid", "private-gitea-app": "gitea_app_uuid", "private-deploy-key": "private_key_uuid"}[kind]; field != "" {
				rules[field] = []any{"required|string"}
			}
		}
		checkApplication(c, nil, rules, kind == "dockerfile" || kind == "dockerimage")
	} else {
		r = c.Application(c.Param("uuid"))
		c.Authorize("update", r)
		if instant {
			c.Authorize("deploy", r)
		}
		if c.Bool("use_build_server", false) {
			c.Authorize("useBuildServers", r)
		}
		if c.Has("redact_all_env_values_in_logs") || c.Has("include_coolify_default_variables") {
			c.Authorize("manageEnvironment", r)
		}
		server = app.ServerOf(c.DB, r)
		checkApplication(c, applicationFields, rules, false)
	}
	settings := map[string]any{}
	for k, v := range c.In {
		if k == "use_build_server" {
			k = "is_build_server_enabled"
		}
		switch {
		case k == "domains":
			r.Set("fqdn", valid.NormalizeDomains(c.Str(k)))
		case k == "docker_compose_domains":
			domains := map[string]any{}
			entries, _ := v.([]any)
			for _, item := range entries {
				entry, _ := item.(map[string]any)
				name := store.String(entry["name"])
				d := map[string]any{"domain": valid.NormalizeDomains(store.String(entry["domain"]))}
				if entry["redirect"] != nil {
					d["redirect"] = entry["redirect"]
				}
				domains[name] = d
			}
			r.Set(k, string(store.AppendJSON(nil, domains)))
		case k == "custom_labels" || k == "dockerfile" || k == "custom_nginx_configuration":
			if v == nil {
				r.Set(k, nil)
				continue
			}
			b, err := base64.StdEncoding.DecodeString(c.Str(k))
			if err != nil || !utf8.Valid(b) {
				panic(app.Invalid(k, "The "+k+" should be base64 encoded."))
			}
			r.Set(k, string(b))
		case r.Has(k):
			r.Set(k, v)
		case c.DB.Table("application_settings").Has(k):
			settings[k] = v
		}
	}
	if c.Filled("custom_internal_name") && !c.Has("is_consistent_container_name_enabled") {
		settings["is_consistent_container_name_enabled"] = true
	}
	if c.Filled("custom_container_name_prefix") {
		settings["custom_container_name_prefix"] = strings.Trim(slugSep.ReplaceAllString(strings.ToLower(c.Str("custom_container_name_prefix")), "-"), "-")
	}
	if kind == "dockerimage" || kind == "dockerfile" {
		r.Fill(map[string]any{"build_pack": kind, "git_repository": "coollabsio/coolify", "git_branch": "main"})
		if kind == "dockerimage" {
			name, tag := c.Str("docker_registry_image_name"), c.Str("docker_registry_image_tag")
			if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") && tag == "" {
				name, tag = name[:i], name[i+1:]
			}
			if tag == "" {
				tag = "latest"
			}
			if !valid.ImageNamePattern.MatchString(name) || !valid.ImageTagPattern.MatchString(tag) {
				panic(app.Invalid("docker_registry_image_name", "Invalid Docker image format."))
			}
			r.Set("docker_registry_image_name", name)
			r.Set("docker_registry_image_tag", tag)
		} else if !c.Filled("ports_exposes") {
			r.Set("ports_exposes", "80")
			if m := exposePort.FindStringSubmatch(r.Str("dockerfile")); m != nil {
				r.Set("ports_exposes", m[1])
			}
		}
	} else {
		applicationSource(c, r, kind)
	}
	if create && r.Blank("name") {
		name := strings.ToLower(path.Base(r.Str("git_repository")) + ":" + r.Str("git_branch"))
		if kind == "dockerimage" {
			name = "docker-image"
		} else if kind == "dockerfile" {
			name = "dockerfile"
		}
		r.Set("name", name+"-"+store.NewID())
	}
	if r.Str("build_pack") == "dockercompose" {
		if c.Has("domains") {
			panic(app.Invalid("domains", "Docker Compose applications use per-service domains. Use docker_compose_domains instead."))
		}
		if create {
			r.Set("ports_exposes", "80")
		}
	} else if c.Bool("is_raw_compose_deployment_enabled", false) {
		panic(app.Invalid("is_raw_compose_deployment_enabled", "Raw compose deployment can only be enabled for Docker Compose applications."))
	}
	if create && r.Blank("fqdn") && c.Bool("autogenerate_domain", true) && r.Str("build_pack") != "dockercompose" {
		wildcard := app.SettingsOf(c.DB, server).Str("wildcard_domain")
		if wildcard == "" {
			ip := server.Str("ip")
			if ip == "host.docker.internal" {
				ip = c.Settings().Str("public_ipv4")
				if ip == "" {
					ip = "127.0.0.1"
				}
			}
			wildcard = "http://" + strings.ReplaceAll(ip, ":", "-") + ".sslip.io"
		}
		u := valid.SplitURL(wildcard)
		u.Host = r.UUID() + "." + u.Host
		r.Set("fqdn", u.String())
	}
	if create && r.Null("custom_labels") {
		r.Set("custom_labels", "")
	}
	if err := c.DB.Tx(func(d *store.DB) error {
		d.Save(r)
		s := d.One("application_settings", "application_id = ?", r.ID())
		if len(settings) > 0 {
			d.Update(s, settings)
		}
		values := store.Show{Row: r, Secrets: true, Except: map[string]bool{"config_hash": true, "updated_at": true, "last_online_at": true}}.ToMap()
		values["settings"] = s
		d.Update(r, map[string]any{"config_hash": fmt.Sprintf("%x", sha256.Sum256(store.AppendJSON(nil, values)))})
		return nil
	}); err != nil {
		panic(err)
	}
	event := "updated"
	if create {
		event = "created"
	}
	c.Audit("api.application."+event, map[string]any{"team_id": c.Team, "application_uuid": r.UUID(), "application_name": r.Str("name"), "build_pack": r.Str("build_pack"), "instant_deploy": instant})
	if instant {
		result := deploy.Queue(c.App, c.DB, r, deploy.Options{IsAPI: true})
		if result.Status == "skipped" {
			return 200, msg(result.Message)
		}
	}
	if create {
		return 201, map[string]any{"uuid": r.UUID(), "domains": r.Get("fqdn")}
	}
	return 200, map[string]any{"uuid": r.UUID()}
}

func applicationSource(c *Ctx, r *store.Row, kind string) {
	repo := r.Str("git_repository")
	switch {
	case kind == "private-deploy-key":
		k := c.need(c.DB.One("private_keys", "uuid = ? AND team_id = ?", c.Str("private_key_uuid"), c.Team), "Private Key not found.")
		c.Authorize("useAsDeployKey", k)
		r.Set("private_key_id", k.ID())
	case kind == "private-github-app" || kind == "private-gitea-app" || kind == "" && (c.Filled("github_app_uuid") || c.Filled("gitea_app_uuid")):
		table, field, missing := "github_apps", "github_app_uuid", "Github App not found."
		if kind == "private-gitea-app" || kind == "" && c.Filled("gitea_app_uuid") {
			table, field, missing = "gitea_apps", "gitea_app_uuid", "Gitea App not found."
		}
		s := c.need(c.DB.One(table, "uuid = ? AND (team_id = ? OR is_system_wide=1)", c.Str(field), c.Team), missing)
		if table == "gitea_apps" && (s.Blank("refresh_token") || s.Blank("access_token")) {
			c.Fail(404, missing)
		}
		repo = git.RepositoryPath(repo)
		if !repoPath.MatchString(repo) || strings.Contains(repo, "..") {
			panic(app.Invalid("git_repository", "Invalid repository path."))
		}
		res, err := git.API(c.R.Context(), c.App, s, "GET", "/repos/"+repo, nil)
		if res.Status == 429 || err != nil && strings.Contains(err.Error(), "rate limit exceeded") {
			c.Fail(429, err.Error())
		}
		if res.Status == 403 || res.Status == 404 || table == "gitea_apps" && err == nil && !git.Allows(s, store.String(res.Get("owner.login"))) {
			c.Fail(404, "Repository not found or not accessible by the "+sourceNames[table]+" App.")
		}
		if err != nil {
			c.Fail(400, "Failed to verify repository access: "+err.Error())
		}
		r.Fill(map[string]any{"git_repository": repo, "source_type": app.Class(table), "source_id": s.ID(), "private_key_id": nil, "repository_project_id": res.Get("id")})
	case kind == "public":
		if sshRepo.MatchString(repo) {
			host, p, _ := strings.Cut(repo, ":")
			_, host, _ = strings.Cut(host, "@")
			repo = "https://" + host + "/" + p
		}
		u, err := url.Parse(repo)
		if err != nil {
			panic(app.Invalid("git_repository", "Invalid Git repository URL."))
		}
		if u.Scheme == "ssh" {
			u.Scheme = "https"
			u.User = nil
			u.Host = u.Hostname()
			repo = u.String()
		}
		r.Set("git_repository", repo)
		if c.Filled("git_https_username") && !c.Filled("git_https_password") {
			panic(app.Invalid("git_https_password", "The git_https_password is required with git_https_username."))
		}
		if u.Hostname() == "github.com" {
			if c.Filled("git_https_password") {
				panic(app.Invalid("git_https_password", "HTTPS credentials are not used for github.com. Use a GitHub App (POST /applications/private-github-app) for a private GitHub repository."))
			}
			parts := strings.Split(strings.Trim(u.Path, "/"), "/")
			r.Fill(map[string]any{"git_repository": strings.Join(parts[:min(2, len(parts))], "/"), "source_type": app.Class("github_apps"), "source_id": 0})
		}
	}
}

func deleteApplication(c *Ctx) (int, any) {
	r := c.Application(c.Param("uuid"))
	c.Authorize("delete", r)
	c.DB.Delete(r)
	args := map[string]any{"table": "applications", "id": r.ID()}
	for _, k := range strings.Fields("delete_volumes delete_connected_networks delete_configurations docker_cleanup delete_backups") {
		args[k] = c.Bool(k, k != "delete_backups")
	}
	c.Jobs.Push("delete_resource", args)
	c.Audit("api.application.deleted", map[string]any{"team_id": c.Team, "application_uuid": r.UUID(), "application_name": r.Str("name")})
	return 200, msg("Application deletion request queued.")
}
