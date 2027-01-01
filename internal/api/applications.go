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

	"encoding/json"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/compose"
	"github.com/zontaggio/lighter/internal/deploy"
	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/git"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

func (s *Server) applicationRoutes() {
	s.applicationActionRoutes()
	for _, kind := range strings.Fields("public private-github-app private-gitlab-app private-gitea-app private-deploy-key") {
		s.UI("POST /smart-scan/"+kind, Ready, func(c *Ctx) (int, any) { return applicationForm(c, kind, true) })
	}
	s.UI("POST /applications/private-gitlab-app", Ready, func(c *Ctx) (int, any) { return saveApplication(c, "private-gitlab-app") })
	s.webhookJobs()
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
	out, homes := []store.Show{}, map[string]home{}
	for _, r := range c.DB.All("applications", where+" ORDER BY name", args...) {
		out = append(out, showApplicationAt(c, r, false, homes))
	}
	return 200, out
}

func showApplication(c *Ctx, r *store.Row, detail bool) store.Show {
	return showApplicationAt(c, r, detail, map[string]home{})
}

// home is the destination that applications share, with its server.
type home struct {
	destination *store.Row
	healthy     bool
}

func homeOf(c *Ctx, r *store.Row) home {
	server, d := app.ServerOf(c.DB, r), app.Morph(c.DB, r, "destination")
	if d != nil && server != nil {
		d.With("server", c.nestedServer(server, true))
	} else {
		d = nil
	}
	return home{d, server != nil && app.Functional(c.DB, server)}
}

func showApplicationAt(c *Ctx, r *store.Row, detail bool, homes map[string]home) store.Show {
	secrets := c.CanReadSecrets(r)
	out := c.Show(r, "id", "domain_port_overrides", "domain_dns_statuses")
	out.Secrets = secrets
	if aliases := app.NetworkAliases(r); len(aliases) > 0 {
		r.With("custom_network_aliases", strings.Join(aliases, ","))
	}
	if !secrets {
		r.With("git_repository", withoutGitCredentials(r.Str("git_repository")))
		out.Except["private_key_id"] = true
	}
	if detail {
		r.With("settings", c.Show(c.DB.One("application_settings", "application_id = ?", r.ID()), "id", "application_id", "created_at", "updated_at"))
	}
	key := r.Str("destination_type") + r.Str("destination_id")
	at, known := homes[key]
	if !known {
		at = homeOf(c, r)
		homes[key] = at
	}
	if at.destination != nil {
		r.With("destination", at.destination)
	}
	extra, healthy := []store.Show{}, at.healthy
	pivots := c.DB.All("additional_destinations", "application_id=?", r.ID())
	for _, pivot := range pivots {
		host := c.DB.One("servers", "id=? AND team_id=?", pivot.Get("server_id"), c.Team)
		if host == nil {
			continue
		}
		healthy = healthy && app.Functional(c.DB, host)
		host.With("pivot", pick([]*store.Row{pivot}, "application_id", "server_id", "standalone_docker_id", "status")[0])
		extra = append(extra, c.nestedServer(host, false))
	}
	r.With("additional_servers", extra).With("additional_servers_count", len(extra)).With("additional_networks_count", len(extra)).With("server_status", healthy)
	r.With("status", statusOn(r, pivots))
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
		c.AuthorizeCreate("build_servers", e)
	}
	ss := app.SettingsOf(c.DB, server)
	if app.BuildOnly(ss) {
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
	if len(ds) > 1 || c.Has("destination_uuid") {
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
	return applicationForm(c, kind, false)
}

func applicationForm(c *Ctx, kind string, scan bool) (int, any) {
	create := kind != ""
	if c.Session != nil && kind == "private-deploy-key" {
		if dir, ok := c.In["base_directory"].(string); ok || c.In["base_directory"] == nil {
			c.In["base_directory"] = "/" + strings.Trim(strings.TrimSpace(dir), "/")
		}
	}
	var example string
	if create && c.Session != nil && c.Has("env_example") {
		example = c.Str("env_example")
		if len(example) > 65536 {
			panic(app.Invalid("env_example", "Example file is too large."))
		}
		delete(c.In, "env_example")
	}
	instant := c.Bool("instant_deploy", false)
	// PHP treats nonempty strings other than "0" as true before validating the request.
	flag, _ := c.In["instant_deploy"].(string)
	if (instant || flag != "" && flag != "0") && c.Session == nil && !can(c.Actor.Token, "deploy") && !can(c.Actor.Token, "root") {
		c.Fail(403, "Missing required permissions: deploy")
	}
	c.NeedJSON()
	var r, server *store.Row
	rules := applicationRules()
	if c.Session != nil {
		if c.Has("preview_url_template") {
			c.In["preview_url_template"] = strings.ReplaceAll(c.Str("preview_url_template"), " ", "")
			rules["preview_url_template"] = []any{"required|string"}
		}
		rules["health_check_host"] = []any{"string", valid.HealthCheckHost}
		rules["health_check_response_text"] = []any{"nullable|string|max:255", regexp.MustCompile(`^[^\x00-\x1f\x7f]*$`)}
		for _, k := range []string{"health_check_interval", "health_check_timeout", "health_check_retries"} {
			rules[k] = []any{"integer|min:1"}
		}
	}
	for _, provider := range strings.Fields("github gitlab gitea bitbucket") {
		field := "manual_webhook_secret_" + provider
		rules[field] = []any{"nullable|string", func(v any) []string {
			if r != nil && r.Stored && r.Str(field) == v {
				return nil
			}
			if text, ok := v.(string); ok && utf8.RuneCountInString(text) < 16 {
				return []string{"The " + strings.ReplaceAll(field, "_", " ") + " must be at least 16 characters."}
			}
			return nil
		}}
	}
	if create {
		allowed := slices.Concat(applicationFields, applicationCreateFields)
		if kind == "private-gitlab-app" {
			allowed = append(allowed, "gitlab_app_uuid")
		}
		checkApplication(c, allowed, valid.Rules{"project_uuid": {"required|string"}, "server_uuid": {"required|string"}, "name": valid.OptionalName, "description": valid.Description, "environment_name": {"nullable|string"}, "environment_uuid": {"nullable|string"}, "destination_uuid": {"string"}, "autogenerate_domain": {"boolean"}, "tags": {"nullable|array"}, "tags.*": {"string|min:2"}}, true)
		if kind != "public" && (c.Has("git_https_username") || c.Has("git_https_password")) {
			panic(app.Invalid("git_https_password", "HTTPS credentials can only be used with a public or custom Git host repository (POST /applications/public)."))
		}
		r = c.DB.New("applications", map[string]any{"uuid": store.NewID(), "last_online_at": store.Now()})
		server = applicationPlacement(c, r)
		if scan && !app.Functional(c.DB, server) {
			c.Fail(422, "Select a reachable, usable server.")
		}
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
			if field := map[string]string{"private-github-app": "github_app_uuid", "private-gitea-app": "gitea_app_uuid", "private-gitlab-app": "gitlab_app_uuid", "private-deploy-key": "private_key_uuid"}[kind]; field != "" {
				rules[field] = []any{"required|string"}
			}
		}
		checkApplication(c, nil, rules, kind == "dockerfile" || kind == "dockerimage")
		if c.Filled("docker_compose_raw") {
			m, err := doc.ParseMap(c.Str("docker_compose_raw"))
			if err != nil {
				panic(app.Invalid("docker_compose_raw", "Invalid Docker Compose file."))
			}
			if err := compose.Validate(m); err != nil {
				panic(app.Invalid("docker_compose_raw", err.Error()))
			}
		}
	} else {
		r = c.Application(c.Param("uuid"))
		c.Authorize("update", r)
		if instant {
			c.Authorize("deploy", r)
		}
		if c.Bool("use_build_server", false) && !c.DB.One("application_settings", "application_id=?", r.ID()).Bool("is_build_server_enabled") {
			c.AuthorizeCreate("build_servers", r)
		}
		if c.Has("redact_all_env_values_in_logs") || c.Has("include_coolify_default_variables") {
			c.Authorize("manageEnvironment", r)
		}
		server = app.ServerOf(c.DB, r)
		if c.Has("git_repository") && !c.CanReadSecrets(r) && c.Str("git_repository") == withoutGitCredentials(r.Str("git_repository")) {
			c.In["git_repository"] = r.Str("git_repository")
		}
		rules["github_app_uuid"] = []any{"string"}
		rules["gitea_app_uuid"] = []any{"string"}
		rules["git_repository"] = []any{"string", func(v any) []string {
			repo := store.String(v)
			if repo == r.Str("git_repository") || repoPath.MatchString(repo) && !strings.Contains(repo, "..") {
				return nil
			}
			return repositoryErrors(v)
		}}
		rules["name"] = valid.OptionalName[1:]
		// Settings forms can send unchanged commands saved before stricter validation.
		if c.Session != nil {
			for _, k := range []string{"install_command", "build_command", "start_command"} {
				if v, ok := c.In[k].(string); ok && v == r.Str(k) {
					delete(c.In, k)
				}
			}
		}
		allowed := applicationFields
		if c.Session != nil {
			allowed = slices.Concat(allowed, []string{"gitlab_app_uuid"})
			rules["gitlab_app_uuid"] = []any{"string"}
		}
		checkApplication(c, allowed, rules, false)
	}
	if c.Filled("ports_mappings") {
		seen := map[string]bool{}
		for _, mapping := range strings.Split(c.Str("ports_mappings"), ",") {
			binding, protocol, _ := strings.Cut(mapping, "/")
			i := strings.LastIndex(binding, ":")
			if i < 1 || binding[i-1] == ':' {
				continue
			}
			if protocol == "" {
				protocol = "tcp"
			}
			key := binding[:i] + "/" + protocol
			if seen[key] {
				panic(app.Invalid("ports_mappings", "Each host IP, port, and protocol can only be used once."))
			}
			seen[key] = true
		}
	}
	settings := map[string]any{}
	for k, v := range c.In {
		if k == "use_build_server" {
			k = "is_build_server_enabled"
		}
		switch {
		case k == "domains":
			if c.Session != nil {
				r.Set("domain_port_overrides", nil)
			}
			r.Set("fqdn", valid.NormalizeDomains(c.Str(k)))
		case k == "docker_compose_domains":
			var services *doc.Map
			var old map[string]map[string]any
			if !create {
				if r.Blank("docker_compose_raw") {
					panic(app.Invalid(k, "Cannot set docker_compose_domains without docker_compose_raw. Reload the compose file from the git repository first."))
				}
				stack, err := doc.ParseMap(r.Str("docker_compose_raw"))
				if err != nil {
					panic(app.Invalid(k, "The Docker Compose configuration could not be parsed."))
				}
				services = stack.Map("services")
				json.Unmarshal([]byte(r.Str(k)), &old)
			}
			domains := map[string]any{}
			entries, _ := v.([]any)
			for _, item := range entries {
				entry, _ := item.(map[string]any)
				name := store.String(entry["name"])
				d := map[string]any{"domain": valid.NormalizeDomains(store.String(entry["domain"]))}
				if !create && !services.Has(name) {
					continue
				}
				redirect, provided := entry["redirect"]
				if !provided {
					redirect = old[name]["redirect"]
				}
				if redirect != nil {
					d["redirect"] = redirect
				}
				domains[name] = d
			}
			r.Set(k, strings.ReplaceAll(string(store.AppendJSON(nil, domains)), "/", `\/`))
		case k == "custom_labels" || k == "dockerfile" || k == "custom_nginx_configuration":
			if !create && k == "dockerfile" && r.Blank(k) {
				panic(app.Invalid(k, "The dockerfile can only be updated for applications created from a Dockerfile."))
			}
			if v == nil {
				r.Set(k, nil)
				continue
			}
			if k == "custom_labels" {
				labels, ok := app.DecodeLabels(c.Str(k))
				if !ok {
					panic(app.Invalid(k, "The "+k+" should be base64 encoded."))
				}
				r.Set(k, base64.StdEncoding.EncodeToString([]byte(labels)))
				continue
			}
			b, err := base64.StdEncoding.DecodeString(c.Str(k))
			if err != nil || !utf8.Valid(b) || k == "dockerfile" && strings.TrimSpace(string(b)) == "" {
				panic(app.Invalid(k, "The "+k+" should be base64 encoded."))
			}
			r.Set(k, string(b))
		case r.Has(k):
			r.Set(k, v)
		case c.DB.Table("application_settings").Has(k):
			settings[k] = v
		}
	}
	if c.Has("dockerfile") {
		deploy.DockerHealth(r, r.Str("dockerfile"))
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
			if strings.Contains(name, ":sha256:") {
				panic(app.Invalid("docker_registry_image_name", "Invalid Docker image format."))
			}
			if digestSuffix.MatchString("@sha256:" + tag) {
				name = strings.TrimSuffix(name, "@sha256") + "@sha256:" + tag
			} else if tag != "" {
				name += ":" + tag
			}
			parsed := deploy.ParseImage(name)
			name, tag = parsed.Repository(), parsed.Tag
			if parsed.Digest {
				// A pinned digest takes precedence over an optional human-readable tag.
				if i := strings.LastIndexByte(name, ':'); i > strings.LastIndexByte(name, '/') {
					if !valid.ImageTagPattern.MatchString(name[i+1:]) || strings.Contains(name[i+1:], "$") || len(name[i+1:]) > 128 {
						panic(app.Invalid("docker_registry_image_name", "Invalid Docker image format."))
					}
					name = name[:i]
				}
				name = strings.TrimSuffix(name, "@sha256") + "@sha256"
			}
			if !valid.ImageNamePattern.MatchString(name) || !valid.ImageTagPattern.MatchString(tag) || len(tag) > 128 || !parsed.Digest && strings.Contains(name, "@") {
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
	if scan {
		result, err := git.Detect(c.R.Context(), c.App, r, server, r.Str("base_directory"))
		if err != nil || result.EnvFiles == nil {
			c.Fail(422, "Could not scan the repository. Check the branch, base directory and credentials.")
		}
		c.W.Header().Set("Cache-Control", "no-store")
		return 200, map[string]any{"build_pack": result.BuildPack(), "dockerfiles": result.Dockerfiles, "compose": result.DockerComposeFiles, "ports": result.DockerfilePorts, "examples": result.EnvFiles}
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
			panic(app.Invalid("domains", "The domains field cannot be used for dockercompose applications. Use docker_compose_domains instead to set domains for individual services."))
		}
		if create {
			r.Set("ports_exposes", "80")
		}
	} else if c.Bool("is_raw_compose_deployment_enabled", false) {
		panic(app.Invalid("is_raw_compose_deployment_enabled", "Raw compose deployment can only be enabled for Docker Compose applications."))
	}
	if c.Session != nil && c.Has("redirect") && c.Str("redirect") != "both" && !r.Blank("fqdn") {
		paired := redirectPair(r.Str("fqdn"))
		if errs := valid.DomainErrors(paired); len(errs) > 0 {
			panic(app.Invalid("domains", errs[0]))
		}
		r.Set("fqdn", paired)
	}
	if create && r.Blank("fqdn") && c.Bool("autogenerate_domain", true) && r.Str("build_pack") != "dockercompose" {
		r.Set("fqdn", GeneratedDomain(c, server, r.UUID()))
	}
	if create && r.Null("custom_labels") {
		r.Set("custom_labels", "")
	}
	resourceChanged := r.Dirty()
	var changed []string
	if err := c.DB.Tx(func(d *store.DB) error {
		if (create || r.Dirty("build_pack", "docker_registry_image_name")) && deploy.ImageOutsideAccess(d, c.Actor, c.Team, r) {
			c.Fail(403, "A resource that you cannot change uses the Docker image "+r.Str("docker_registry_image_name")+". Set a different Docker image name.")
		}
		if create || r.Dirty("docker_registry_image_name") || r.Dirty("build_pack") {
			if other := deploy.ImageBuilder(d, r, c.Team); other != nil {
				owner := "Another application of this team"
				if c.Actor.Allow("view", other) {
					owner = "The application " + other.Str("name")
				}
				return app.Invalid("docker_registry_image_name", owner+" also builds the Docker image "+r.Str("docker_registry_image_name")+". Set a different Docker image name for each application.")
			}
		}
		checkApplicationDomains(c, d, r)
		checkContainerNames(d, r, server, settings)
		d.Save(r)
		if example != "" {
			tx := *c
			tx.DB = d
			for _, line := range strings.Split(example, "\n") {
				key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
				key = strings.TrimSpace(strings.TrimPrefix(key, "export "))
				if !ok || !valid.EnvKeyPattern.MatchString(key) {
					continue
				}
				value = strings.TrimSpace(value)
				if len(value) >= 2 && (value[0] == '\'' || value[0] == '"') && value[0] == value[len(value)-1] {
					value = value[1 : len(value)-1]
				} else {
					value, _, _ = strings.Cut(value, " #")
				}
				tx.saveVariable(r, map[string]any{"key": key, "value": value}, true)
			}
		}
		if create {
			c.creationTags(d, r)
		}
		s := d.One("application_settings", "application_id = ?", r.ID())
		if len(settings) > 0 {
			count, ids := s.Str("gpu_count"), s.Str("gpu_device_ids")
			if c.Has("gpu_count") {
				count = c.Str("gpu_count")
			}
			if c.Has("gpu_device_ids") {
				ids = c.Str("gpu_device_ids")
			}
			if count != "" && ids != "" && (count != s.Str("gpu_count") || ids != s.Str("gpu_device_ids")) {
				panic(app.Invalid("gpu_count", "Set either GPU count or device IDs."))
			}
			s.Fill(settings)
			if !create && c.Session != nil && s.Dirty("is_spa") && !c.Has("custom_nginx_configuration") && c.Actor.Allow("viewSensitive", r) {
				d.Update(r, map[string]any{"custom_nginx_configuration": deploy.NginxConfig(s.Bool("is_spa"))})
			}
			for k := range settings {
				if s.Dirty(k) {
					changed = append(changed, k)
				}
			}
			d.Save(s)
		}
		if !create && s.Bool("is_container_label_readonly_enabled") && server != nil && server.Map("proxy")["type"] != "NONE" {
			for _, key := range strings.Fields("domains noindex_domains ports_exposes redirect is_force_https_enabled is_gzip_enabled is_stripprefix_enabled is_permanent_redirect_enabled traefik_certificate_resolver is_container_label_readonly_enabled is_http_basic_auth_enabled http_basic_auth_username http_basic_auth_password http_basic_auth_hash_algorithm http_basic_auth_bcrypt_cost http_basic_auth_argon2id_memory_cost http_basic_auth_argon2id_time_cost") {
				if c.Has(key) {
					if dest := app.Morph(d, r, "destination"); dest != nil {
						d.Update(r, map[string]any{"custom_labels": deploy.ApplicationLabels(d, r, dest)})
					}
					break
				}
			}
		}
		values := store.Show{Row: r, Secrets: true, Except: map[string]bool{"config_hash": true, "updated_at": true, "last_online_at": true}}.ToMap()
		values["settings"] = s
		d.Update(r, map[string]any{"config_hash": fmt.Sprintf("%x", sha256.Sum256(store.AppendJSON(nil, values)))})
		return nil
	}); err != nil {
		panic(err)
	}
	if !create && len(changed) > 0 {
		slices.Sort(changed)
		c.Audit("api.application.settings_updated", map[string]any{"application_uuid": r.UUID(), "team_id": c.Team, "changed_fields": changed})
	}
	event := "updated"
	if create {
		event = "created"
	}
	if create || resourceChanged || len(changed) > 0 || c.Session == nil {
		c.Audit("api.application."+event, map[string]any{"team_id": c.Team, "application_uuid": r.UUID(), "application_name": r.Str("name"), "build_pack": r.Str("build_pack"), "instant_deploy": instant})
	}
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

func withoutGitCredentials(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil || u.Scheme != "http" && u.Scheme != "https" {
		return raw
	}
	u.User = nil
	return u.String()
}
func gitHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return strings.ToLower(u.Scheme + "://" + u.Host)
}

func applicationSource(c *Ctx, r *store.Row, kind string) {
	if kind == "" {
		if c.Has("gitlab_app_uuid") && (c.Has("github_app_uuid") || c.Has("gitea_app_uuid")) {
			panic(app.Invalid("gitlab_app_uuid", "Select only one Git source."))
		}
		if c.Has("github_app_uuid") && c.Has("gitea_app_uuid") {
			panic(app.Invalid("gitea_app_uuid", "Send only one of github_app_uuid or gitea_app_uuid."))
		}
		for _, key := range []string{"github_app_uuid", "gitea_app_uuid", "gitlab_app_uuid"} {
			if c.Has(key) && (r.Str("build_pack") == "dockerimage" || !r.Blank("dockerfile") || !r.Null("private_key_id")) {
				panic(app.Invalid(key, "The "+key+" can only be changed for applications deployed from a Git source or public repository."))
			}
		}
		if c.Has("git_https_username") || c.Has("git_https_password") {
			if !r.Null("source_id") || !r.Null("private_key_id") {
				panic(app.Invalid("git_https_password", "HTTPS credentials can only be used by applications that clone a repository without a Git source or deploy key."))
			}
			if c.Has("git_https_password") && !c.Filled("git_https_password") {
				r.Set("git_https_password", nil).Set("git_https_username", nil)
			} else if c.Filled("git_https_username") && r.Blank("git_https_password") {
				panic(app.Invalid("git_https_password", "The git_https_password is required with git_https_username."))
			}
		}
		// A stored password is only for the host that it was entered for.
		if r.Dirty("git_repository") && !c.Filled("git_https_password") && !r.Blank("git_https_password") && gitHost(store.String(r.Original("git_repository"))) != gitHost(r.Str("git_repository")) {
			r.Set("git_https_password", nil).Set("git_https_username", nil)
		}
		if r.Dirty("git_repository") && !c.Has("github_app_uuid") && !c.Has("gitea_app_uuid") && !c.Has("gitlab_app_uuid") {
			if s := app.Morph(c.DB, r, "source"); s != nil && !s.Bool("is_public") {
				verifySourceRepository(c, r, s)
				return
			}
		}
	}
	repo := r.Str("git_repository")
	switch {
	case kind == "private-deploy-key":
		k := c.need(c.DB.One("private_keys", "uuid = ? AND team_id = ?", c.Str("private_key_uuid"), c.Team), "Private Key not found.")
		c.AuthorizeCreate("credentials", r)
		c.Authorize("useAsDeployKey", k)
		r.Set("private_key_id", k.ID())
	case kind == "private-gitlab-app" || kind == "private-github-app" || kind == "private-gitea-app" || kind == "" && (c.Filled("github_app_uuid") || c.Filled("gitea_app_uuid") || c.Filled("gitlab_app_uuid")):
		table, field, missing := "github_apps", "github_app_uuid", "Github App not found."
		if kind == "private-gitlab-app" || kind == "" && c.Filled("gitlab_app_uuid") {
			table, field, missing = "gitlab_apps", "gitlab_app_uuid", "GitLab App not found."
		}
		if kind == "private-gitea-app" || kind == "" && c.Filled("gitea_app_uuid") {
			table, field, missing = "gitea_apps", "gitea_app_uuid", "Gitea App not found."
		}
		s := c.need(c.DB.One(table, "uuid = ? AND (team_id = ? OR is_system_wide=1)", c.Str(field), c.Team), missing)
		if table == "gitea_apps" && (s.Blank("refresh_token") || s.Blank("access_token")) {
			c.Fail(404, missing)
		}
		if kind == "" && table == "github_apps" && !s.Bool("is_public") && (s.Blank("app_id") || s.Blank("installation_id")) {
			c.Fail(404, missing)
		}
		if kind != "" || r.Str("source_type") != app.Class(table) || r.Int("source_id") != s.ID() {
			c.AuthorizeCreate("credentials", r)
		}
		verifySourceRepository(c, r, s)
	case kind == "public":
		if sshRepo.MatchString(repo) {
			repo, _ = git.Convert(repo)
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
		if c.Session != nil {
			if project, tree, ok := strings.Cut(u.Path, "/tree/"); ok && tree != "" {
				repoPath := strings.Trim(project, "/")
				if !hookRepo.MatchString(repoPath) || len(branchErrors(tree)) > 0 {
					panic(app.Invalid("git_repository", "Invalid repository path."))
				}
				branch, dir := tree, "/"
				if u.Hostname() == "github.com" && strings.Count(repoPath, "/") == 1 {
					branch, dir = gitHubTree(tree, func(ref string) int {
						res, err := git.Request(c.R.Context(), c.App, "GET", "https://api.github.com/repos/"+repoPath+"/branches/"+url.PathEscape(ref), "", nil)
						if err != nil && res.Status == 0 {
							return 0
						}
						return res.Status
					})
				}
				if !valid.FilePathPattern.MatchString(dir) && dir != "/" {
					panic(app.Invalid("base_directory", "Invalid base directory."))
				}
				r.Set("git_branch", branch).Set("base_directory", dir)
				u.Path = project
				repo = u.String()
			}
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

func verifySourceRepository(c *Ctx, r, s *store.Row) {
	table := s.T.Name
	raw := r.Str("git_repository")
	repo := git.RepositoryPath(raw)
	if strings.Contains(raw, "://") || sshRepo.MatchString(raw) {
		host, err := url.Parse(s.Str("html_url"))
		if err != nil {
			panic(app.Invalid("git_repository", "The repository URL must use the Git source host."))
		}
		remote := ""
		if m := sshRepo.FindStringSubmatch(raw); m != nil {
			remote = m[1]
		} else if u, err := url.Parse(raw); err == nil {
			remote = u.Hostname()
		}
		if !strings.EqualFold(host.Hostname(), remote) {
			panic(app.Invalid("git_repository", "The repository URL must use the Git source host."))
		}
		if prefix := strings.Trim(host.Path, "/"); prefix != "" {
			repo = strings.TrimPrefix(repo, prefix+"/")
		}
	}
	parts := strings.Split(repo, "/")
	if !hookRepo.MatchString(repo) || table != "gitlab_apps" && len(parts) != 2 || slices.Contains(parts, ".") || slices.Contains(parts, "..") {
		panic(app.Invalid("git_repository", "Enter the repository path with its owner or group."))
	}
	path := "/repos/" + repo
	if table == "gitlab_apps" {
		path = "/projects/" + url.PathEscape(repo)
	}
	res, err := git.API(c.R.Context(), c.App, s, "GET", path, nil)
	if res.Status == 429 || err != nil && strings.Contains(err.Error(), "rate limit exceeded") {
		c.Fail(429, sourceNames[table]+" API rate limit exceeded.")
	}
	if res.Status == 403 || res.Status == 404 || table == "gitlab_apps" && err == nil && !git.Allows(s, store.String(res.Get("namespace.full_path"))) || table == "gitea_apps" && err == nil && !git.Allows(s, store.String(res.Get("owner.login"))) {
		c.Fail(404, "Repository not found or not accessible by the "+sourceNames[table]+" App.")
	}
	if err != nil {
		c.Fail(400, "Failed to verify repository access.")
	}
	if id, ok := res.Get("id").(int64); !ok || id < 1 {
		c.Fail(400, "The Git source did not return a valid repository ID.")
	}
	r.Fill(map[string]any{"git_repository": repo, "source_type": app.Class(table), "source_id": s.ID(), "private_key_id": nil, "repository_project_id": res.Get("id")})
}

func deleteApplication(c *Ctx) (int, any) {
	r := c.Application(c.Param("uuid"))
	c.Authorize("delete", r)
	c.NeedPassword()
	c.DB.Delete(r)
	args := map[string]any{"table": "applications", "id": r.ID()}
	for _, k := range strings.Fields("delete_volumes delete_connected_networks delete_configurations docker_cleanup delete_backups") {
		args[k] = c.Bool(k, k != "delete_backups")
	}
	c.Jobs.Push("delete_resource", args)
	c.Audit("api.application.deleted", map[string]any{"team_id": c.Team, "application_uuid": r.UUID(), "application_name": r.Str("name")})
	return 200, msg("Application deletion request queued.")
}

func GeneratedDomain(c *Ctx, server *store.Row, prefix string) string {
	wildcard := app.SettingsOf(c.DB, server).Str("wildcard_domain")
	if wildcard == "" {
		wildcard = app.SSLip(server.Str("ip"), c.Settings().Str("public_ipv4"))
	}
	u := valid.SplitURL(wildcard)
	u.Host = prefix + "." + u.Host
	return u.String()
}

func applicationStatus(db *store.DB, r *store.Row) string {
	return statusOn(r, db.All("additional_destinations", "application_id=?", r.ID()))
}

// statusOn joins the status of an application on its server with those on the additional ones.
func statusOn(r *store.Row, rows []*store.Row) string {
	state, health, ok := strings.Cut(r.Str("status"), ":")
	if !ok {
		health = "unhealthy"
		if len(rows) > 0 {
			health = state
		}
	}
	main, initial := state, health
	for _, dest := range rows {
		status, h, has := strings.Cut(dest.Str("status"), ":")
		if status != main {
			state = "degraded"
		}
		if has && h != initial {
			health = "unhealthy"
		}
	}
	return state + ":" + health
}

// GitHub tree links do not delimit the branch and directory. Prefer the
// longest matching branch and stop on any response except a missing ref.
func gitHubTree(tree string, status func(string) int) (string, string) {
	candidate := tree
	for range 10 {
		switch status(candidate) {
		case 200:
			return candidate, "/" + strings.TrimPrefix(strings.TrimPrefix(tree, candidate), "/")
		case 404:
		default:
			return tree, "/"
		}
		i := strings.LastIndexByte(candidate, '/')
		if i < 0 {
			break
		}
		candidate = candidate[:i]
	}
	return tree, "/"
}
