package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/imagescan"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/server"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

func (s *Server) registryRoutes() {
	s.UI("POST /registries", Ready, func(c *Ctx) (int, any) {
		if !c.Actor.Admin(c.Team) {
			c.Fail(403, "Access denied.")
		}
		c.Check(nil, valid.Rules{"servers": {"required", "array", "min:1"}, "servers.*": {"required", "string"}})
		ids, ok := c.In["servers"].([]any)
		if !ok || len(ids) == 0 {
			panic(app.Invalid("servers", "Select at least one server."))
		}
		sub := *c
		sub.In = maps.Clone(c.In)
		delete(sub.In, "servers")
		// Check ownership and reachability of every target before sending credentials.
		targets := map[string]bool{}
		for _, id := range ids {
			uuid := store.String(id)
			sub.params = map[string]string{"uuid": uuid}
			if !app.Functional(c.DB, managedServer(&sub)) {
				c.Fail(400, "The server is not reachable. Validate the server first.")
			}
			targets[uuid] = true
		}
		for uuid := range targets {
			sub.params = map[string]string{"uuid": uuid}
			registries(&sub)
		}
		return 200, msg("Registry login completed.")
	})

	s.on("GET /servers/{uuid}/registries", "read:sensitive", registries)
	s.on("POST /servers/{uuid}/registries", "write", registries)
	s.on("POST /servers/{uuid}/registries/{registry}/check", "write", registries)
	s.on("DELETE /servers/{uuid}/registries/{registry}", "delete", registries)
}

var registryHost = regexp.MustCompile(`^(?:[a-z0-9]([a-z0-9.-]*[a-z0-9])?|\[[0-9a-f:.]+\])(:[0-9]{1,5})?$`)

func RegistryRows(raw string) []any {
	var config struct {
		Auths       map[string]struct{ Auth, Username string }
		CredHelpers map[string]string
	}
	json.Unmarshal([]byte(raw), &config)
	byHost := map[string]any{}
	add := func(name, source string, user any) {
		host := imagescan.NormalizeRegistry(name)
		if registryHost.MatchString(host) && byHost[host] == nil {
			byHost[host] = map[string]any{"registry": host, "username": user, "logged_in": true, "source": source, "used_by": []any{}}
		}
	}
	for name, entry := range config.Auths {
		var user any
		if b, e := base64.StdEncoding.DecodeString(entry.Auth); e == nil {
			if u, _, ok := strings.Cut(string(b), ":"); ok {
				user = u
			}
		}
		if entry.Username != "" {
			user = entry.Username
		}
		add(name, "auths", user)
	}
	for name := range config.CredHelpers {
		add(name, "credHelpers", nil)
	}
	rows := []any{}
	for _, name := range slices.Sorted(maps.Keys(byHost)) {
		rows = append(rows, byHost[name])
	}
	return rows
}
func registries(c *Ctx) (int, any) {
	if c.R.Method == "POST" {
		requireServerDeploy(c, "")
	}
	name := imagescan.NormalizeRegistry(c.Param("registry"))
	const invalid = "Enter a registry host, for example ghcr.io or registry.example.com:5000."
	if c.R.Method == "POST" && c.Param("registry") == "" {
		c.NeedJSON()
		name = imagescan.NormalizeRegistry(c.Str("registry"))
		if _, ok := c.In["registry"].(string); ok {
			c.In["registry"] = name
		}
		c.Check([]string{"registry", "username", "password"}, valid.Rules{"registry": {"required", "string", "max:255", registryHost}, "username": {"required", "string", "max:255", regexp.MustCompile(`^\S+$`)}, "password": {"required", "string", "max:20000"}}, valid.Messages{"registry.required": "This field is required.", "username.required": "This field is required.", "password.required": "This field is required.", "registry.regex": invalid})
	} else if c.R.Method != "GET" && (len(name) > 255 || !registryHost.MatchString(name)) {
		panic(app.Invalid("registry", invalid))
	}
	s := managedServer(c)
	ctx := c.R.Context()
	if c.R.Method == "GET" {
		var reason any
		rows := []any{}
		if !app.Functional(c.DB, s) {
			reason = "The server is not reachable. Validate the server to read its registry logins."
		} else if raw, e := remote.Run(ctx, c.Remote, s, `cat "$HOME/.docker/config.json" 2>/dev/null || true`); e != nil {
			reason = "Could not read the Docker configuration on this server."
		} else {
			rows = RegistryRows(raw)
		}
		return 200, map[string]any{"registries": registryUsage(c, s, rows), "error": reason}
	}
	if !app.Functional(c.DB, s) {
		c.Fail(400, "The server is not reachable. Validate the server first.")
	}
	docker := `docker --config "$HOME/.docker" `
	if user := s.Str("user"); user != "" && user != "root" {
		docker = "sudo " + docker
	}
	arg := " " + remote.Quote(name)
	if name == "docker.io" {
		arg = ""
	}
	var err error
	var message, action, failure string
	switch {
	case c.R.Method == "DELETE":
		_, err = remote.RunRaw(ctx, c.Remote, s, docker+"logout"+arg)
		action, failure = "logout", "Logout failed"
		message = "Logged out from " + name + "."
	case c.Param("registry") != "":
		_, err = remote.RunRaw(ctx, c.Remote, s, docker+"login"+arg+" </dev/null")
		failure = "Login check failed"
		message = "The login for " + name + " works."
	default:
		err = remote.Input(ctx, c.Remote, s, docker+"login --username "+remote.Quote(c.Str("username"))+" --password-stdin"+arg, c.Str("password")+"\n")
		action, failure = "login", "Login failed"
		message = "Logged in to " + name + "."
	}
	if action != "" {
		outcome, level := "success", "info"
		if err != nil {
			outcome, level = "failed", "warning"
		}
		c.Audit("api.server.registry_"+action, card{"team_id": c.Team, "server_uuid": s.UUID(), "server_name": s.Str("name"), "registry": name, "outcome": outcome}, level)
	}
	if err != nil {
		detail := "Registry command failed."
		var exit *remote.Error
		if errors.As(err, &exit) {
			var lines, dockerErrors []string
			raw := exit.Message
			if password := c.Str("password"); password != "" {
				raw = strings.NewReplacer(base64.StdEncoding.EncodeToString([]byte(password)), "***", password, "***").Replace(raw)
			}
			for line := range strings.SplitSeq(raw, "\n") {
				line = strings.TrimSpace(strings.TrimPrefix(line, "Login did not succeed, error:"))
				if line == "" || strings.HasPrefix(line, "WARNING!") || strings.Contains(line, "credential-stores") || strings.HasPrefix(line, "Info ->") || strings.HasPrefix(line, "Authenticating with existing credentials") || strings.Contains(strings.ToLower(line), "cannot perform an interactive login") || strings.HasPrefix(line, "Control socket connect") || strings.HasPrefix(line, "ControlSocket ") || strings.HasPrefix(line, "Warning: Permanently added") {
					continue
				}
				lines = append(lines, line)
				if strings.HasPrefix(line, "Error") {
					dockerErrors = append(dockerErrors, line)
				}
			}
			if len(dockerErrors) > 0 {
				lines = dockerErrors
			}
			if len(lines) > 0 {
				detail = strings.Join(lines, " ")
			} else if action == "" {
				detail = "There is no saved login for " + name + " on this server."
			}
		}
		c.Fail(400, failure+": "+detail)
	}
	return 200, msg(message)
}

func registryUsage(c *Ctx, h *store.Row, rows []any) []any {
	byHost := map[string]map[string]any{}
	for _, entry := range rows {
		r := entry.(map[string]any)
		byHost[store.String(r["registry"])] = r
	}
	seen := map[string]bool{}
	add := func(r *store.Row, kind, image string) {
		image = strings.TrimSpace(image)
		if image == "" {
			return
		}
		host := "docker.io"
		if first, _, ok := strings.Cut(image, "/"); ok && (strings.ContainsAny(first, ".:") || first == "localhost") {
			host = imagescan.NormalizeRegistry(first)
		}
		id := host + "|" + kind + "|" + r.UUID()
		if seen[id] {
			return
		}
		seen[id] = true
		if byHost[host] == nil {
			byHost[host] = map[string]any{"registry": host, "logged_in": false, "source": nil, "username": nil, "used_by": []any{}}
		}
		var link any
		path := strings.ToLower(kind)
		if kind == "Build" {
			path = "application"
		}
		if env := c.DB.Find("environments", r.Int("environment_id")); env != nil {
			if p := c.DB.Find("projects", env.Int("project_id")); p != nil {
				link = strings.TrimRight(c.App.URL, "/") + "/project/" + p.UUID() + "/environment/" + env.UUID() + "/" + path + "/" + r.UUID()
			}
		}
		byHost[host]["used_by"] = append(byHost[host]["used_by"].([]any), map[string]any{"name": r.Str("name"), "type": kind, "link": link})
	}
	for _, r := range server.Resources(c.DB, h, "applications") {
		add(r, "Application", r.Str("docker_registry_image_name"))
	}
	for _, table := range access.DatabaseTables {
		for _, r := range server.Resources(c.DB, h, table) {
			add(r, "Database", r.Str("image"))
		}
	}
	for _, svc := range server.Resources(c.DB, h, "services") {
		for _, t := range []string{"service_applications", "service_databases"} {
			for _, part := range c.DB.All(t, "service_id=?", svc.ID()) {
				add(svc, "Service", part.Str("image"))
			}
		}
	}
	if app.SettingsOf(c.DB, h).Bool("is_build_server") {
		for _, r := range c.DB.All("applications", "environment_id IN (SELECT e.id FROM environments e JOIN projects p ON p.id=e.project_id WHERE p.team_id=?) AND docker_registry_image_name IS NOT NULL AND build_pack NOT IN ('dockercompose','dockerimage') ORDER BY name", h.Int("team_id")) {
			other := app.ServerOf(c.DB, r)
			if other != nil && other.ID() != h.ID() && (app.SettingsOf(c.DB, other).Str("server_role") == "deployment" || c.DB.Exists("application_settings", "application_id=? AND is_build_server_enabled=1", r.ID())) {
				add(r, "Build", r.Str("docker_registry_image_name"))
			}
		}
	}
	result := []any{}
	for _, name := range slices.Sorted(maps.Keys(byHost)) {
		result = append(result, byHost[name])
	}
	return result
}
