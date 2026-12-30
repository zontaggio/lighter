package api

import (
	"encoding/base64"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strings"

	"jangada/internal/access"
	"jangada/internal/app"
	"jangada/internal/remote"
	"jangada/internal/server"
	"jangada/internal/store"
	"jangada/internal/valid"
)

func (s *Server) registryRoutes() {
	s.on("GET /servers/{uuid}/registries", "read:sensitive", registries)
	s.on("POST /servers/{uuid}/registries", "write", registries)
	s.on("POST /servers/{uuid}/registries/{registry}/check", "write", registries)
	s.on("DELETE /servers/{uuid}/registries/{registry}", "delete", registries)
}

var registryHost = regexp.MustCompile(`^(?:[a-z0-9]([a-z0-9.-]*[a-z0-9])?|\[[0-9a-f:.]+\])(:[0-9]{1,5})?$`)

func normalizeRegistry(raw string) string {
	name := strings.ToLower(strings.TrimSpace(raw))
	if _, rest, ok := strings.Cut(name, "://"); ok {
		name = rest
	}
	name, _, _ = strings.Cut(name, "/")
	switch name {
	case "index.docker.io", "registry-1.docker.io", "registry.hub.docker.com":
		return "docker.io"
	}
	return name
}
func registryRows(raw string) []any {
	var config struct {
		Auths       map[string]struct{ Auth, Username string }
		CredHelpers map[string]string
	}
	json.Unmarshal([]byte(raw), &config)
	byHost := map[string]any{}
	add := func(name, source string, user any) {
		host := normalizeRegistry(name)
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
	name := normalizeRegistry(c.Param("registry"))
	const invalid = "Enter a registry host, for example ghcr.io or registry.example.com:5000."
	if c.R.Method == "POST" && c.Param("registry") == "" {
		c.NeedJSON()
		name = normalizeRegistry(c.Str("registry"))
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
		} else if raw, e := remote.RunRaw(ctx, c.Remote, s, `cat "$HOME/.docker/config.json" 2>/dev/null || true`); e != nil {
			reason = "Could not read the Docker configuration on this server."
		} else {
			rows = registryRows(raw)
		}
		return 200, map[string]any{"registries": registryUsage(c, s, rows), "error": reason}
	}
	if !app.Functional(c.DB, s) {
		c.Fail(400, "The server is not reachable. Validate the server first.")
	}
	const docker = `docker --config "$HOME/.docker" `
	arg := " " + remote.Quote(name)
	if name == "docker.io" {
		arg = ""
	}
	var err error
	var message string
	switch {
	case c.R.Method == "DELETE":
		_, err = remote.RunRaw(ctx, c.Remote, s, docker+"logout"+arg)
		message = "Logged out from " + name + "."
	case c.Param("registry") != "":
		_, err = remote.RunRaw(ctx, c.Remote, s, docker+"login"+arg+" </dev/null")
		message = "The login for " + name + " works."
	default:
		err = remote.Input(ctx, c.Remote, s, docker+"login --username "+remote.Quote(c.Str("username"))+" --password-stdin"+arg, c.Str("password")+"\n")
		message = "Logged in to " + name + "."
	}
	if err != nil {
		c.Fail(400, "Registry command failed.")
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
			host = normalizeRegistry(first)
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
