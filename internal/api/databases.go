package api

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/database"
	"github.com/zontaggio/lighter/internal/env"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/resource"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

var DatabaseFields = map[string]string{
	"postgresql": "postgres_user postgres_password postgres_db postgres_initdb_args postgres_host_auth_method postgres_conf",
	"mysql":      "mysql_root_password mysql_password mysql_user mysql_database mysql_conf",
	"mariadb":    "mariadb_root_password mariadb_password mariadb_user mariadb_database mariadb_conf",
	"mongodb":    "mongo_initdb_root_username mongo_initdb_root_password mongo_initdb_database mongo_conf",
	"redis":      "redis_password redis_conf", "keydb": "keydb_password keydb_conf", "dragonfly": "dragonfly_password", "clickhouse": "clickhouse_admin_user clickhouse_admin_password", "sqlite": "sqlite_databases",
}

const dbCommon = "name description image instant_deploy limits_memory limits_memory_swap limits_memory_swappiness limits_memory_reservation limits_cpus limits_cpuset limits_cpu_shares"
const dbPublic = "is_public public_port public_port_timeout"
const dbPlacement = "project_uuid environment_name environment_uuid server_uuid destination_uuid tags"

func (s *Server) databaseRoutes() {
	for _, route := range []string{"POST /databases/{uuid}/imports/uploads", "POST /databases/{uuid}/imports", "GET /databases/{uuid}/imports/{activity}"} {
		ability := "write"
		if strings.HasPrefix(route, "GET") {
			ability = "read"
		}
		s.on(route, ability, func(c *Ctx) (int, any) { return DatabaseImport(c, c.Database(c.Param("uuid"))) })
	}
	for _, table := range access.DatabaseTables {
		k := strings.TrimPrefix(app.Snake(table), "standalone_")
		s.on("POST /databases/"+k, "write", func(c *Ctx) (int, any) { return createDatabase(c, k, table) })
	}
	s.on("GET /databases", "read", listDatabases)
	s.on("GET /databases/{uuid}", "read", func(c *Ctx) (int, any) {
		r := c.Database(c.Param("uuid"))
		c.Authorize("view", r)
		return 200, c.showDatabase(r, database.LoadURLVariables(c.DB, []*store.Row{r}))
	})
	s.on("PATCH /databases/{uuid}", "write", updateDatabase)
	s.on("DELETE /databases/{uuid}", "delete", deleteDatabase)
	s.on("GET /databases/{uuid}/logs", "read:sensitive", databaseLogs)
	for _, action := range []string{"start", "restart", "stop"} {
		path := "/databases/{uuid}/" + action
		s.on("GET "+path, "deploy", func(c *Ctx) (int, any) {
			c.W.Header().Set("Allow", "POST")
			return 405, msg("This endpoint has changed to a POST request.")
		})
		s.on("POST "+path, "deploy", func(c *Ctx) (int, any) {
			r := c.Database(c.Param("uuid"))
			c.Authorize("deploy", r)
			if action == "start" && strings.Contains(r.Str("status"), "running") {
				c.Fail(400, "Database is already running.")
			}
			if action == "stop" && (strings.Contains(r.Str("status"), "stopped") || strings.Contains(r.Str("status"), "exited")) {
				c.Fail(400, "Database is already stopped.")
			}
			c.queueDatabase(r, action)
			if action == "stop" {
				return 200, msg("Database stopping request queued.")
			}
			return 200, msg("Database " + action + "ing request queued.")
		})
	}
}
func (c *Ctx) queueDatabase(r *store.Row, action string) {
	args := map[string]any{"table": r.T.Name, "id": r.ID()}
	if action == "stop" {
		args["docker_cleanup"] = c.Bool("docker_cleanup", true)
		c.Jobs.Push("database_stop", args)
		return
	}
	if err := c.startDatabase(r, action); err != nil {
		panic(err)
	}
}
func (c *Ctx) startDatabase(r *store.Row, action string) error {
	if err := database.StartBlocked(c.R.Context(), c.App, r); err != nil {
		return err
	}
	return database.QueueStart(c.App, c.DB, r, action)
}
func (c *Ctx) databaseResource(r, server *store.Row, vars database.URLVariables) store.Show {
	r.With("database_type", "standalone-"+database.Type(r))
	if !strings.Contains(r.Str("status"), ":") {
		r.With("status", r.Str("status")+":unhealthy")
	}
	show := c.Show(r, "legacy_password_quoting")
	show.Secrets = c.CanReadSecrets(r)
	if show.Secrets && database.Type(r) != "sqlite" {
		internal, external := vars.URLs(c.DB, r, server, c.Actor)
		r.With("internal_db_url", internal).With("external_db_url", external)
	}
	return show
}
func (c *Ctx) showDatabase(r *store.Row, vars database.URLVariables) store.Show {
	server := app.ServerOf(c.DB, r)
	r.With("server_status", server != nil && app.Functional(c.DB, server))
	if dest := app.Morph(c.DB, r, "destination"); dest != nil && server != nil {
		shown := c.nestedServer(server, true)
		dest.With("server", shown)
		r.With("destination", dest)
	}
	shown := c.databaseResource(r, server, vars)
	shown.Except["id"] = true
	return shown
}
func listDatabases(c *Ctx) (int, any) {
	out := []store.Show{}
	for _, project := range c.DB.All("projects", "team_id = ?", c.Team) {
		for _, table := range access.DatabaseTables {
			where, args := c.Actor.Visible(table, c.Team)
			rows := c.DB.All(table, "environment_id IN (SELECT id FROM environments WHERE project_id = ?) AND "+where, append([]any{project.ID()}, args...)...)
			vars := database.LoadURLVariables(c.DB, rows)
			for _, r := range rows {
				r.With("backup_configs", c.backupConfigs(r, true))
				out = append(out, c.showDatabase(r, vars))
			}
		}
	}
	return 200, out
}

var sqliteNames = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(,[A-Za-z0-9][A-Za-z0-9._-]*)*$`)
var digestSuffix = regexp.MustCompile(`(?i)@sha256:[a-f0-9]{64}$`)

func databaseInput(c *Ctx, k string, create bool) map[string]any {
	allowed := strings.Fields(dbCommon + " " + DatabaseFields[k])
	if k != "sqlite" {
		allowed = append(allowed, strings.Fields(dbPublic)...)
	}
	rules := valid.Rules{"name": valid.Name[1:], "description": valid.Description, "image": {"string", "max:255"}, "instant_deploy": {"boolean"}, "public_port": {"numeric", "nullable"}, "is_public": {"boolean"}, "public_port_timeout": {"integer", "nullable", "min:1"}, "limits_memory": {"string"}, "limits_memory_swap": {"string"}, "limits_memory_swappiness": {"numeric"}, "limits_memory_reservation": {"string"}, "limits_cpus": valid.CPULimit, "limits_cpuset": append([]any{"nullable"}, valid.CPUSet...), "limits_cpu_shares": {"numeric"}}
	if create {
		allowed = append(allowed, strings.Fields(dbPlacement)...)
		rules["tags"] = []any{"nullable", "array"}
		rules["tags.*"] = []any{"string", "min:2"}
		for _, key := range []string{"limits_memory", "limits_memory_swap", "limits_memory_reservation", "limits_cpus", "limits_cpuset"} {
			if c.Filled(key) {
				switch c.In[key].(type) {
				case bool, []any, map[string]any:
					panic(app.Invalid(key, "The "+key+" field must be a string or number."))
				}
				c.In[key] = c.Str(key)
			}
		}
	} else {
		if c.Session != nil && k == "sqlite" && c.Filled("sqlite_databases") {
			names := strings.Split(c.Str("sqlite_databases"), ",")
			for i := range names {
				names[i] = strings.TrimSpace(names[i])
			}
			c.In["sqlite_databases"] = strings.Join(names, ",")
		}
		if c.Session != nil && c.Has("custom_docker_run_options") {
			allowed = append(allowed, "custom_docker_run_options")
			rules["custom_docker_run_options"] = []any{"nullable|string|max:2000", valid.ShellSafePattern}
		}
		rules["public_port"] = append(rules["public_port"], "between:1024,65535")
		for _, key := range strings.Fields("health_check_interval health_check_timeout health_check_retries health_check_start_period") {
			allowed = append(allowed, key)
			min := "min:1"
			if key == "health_check_start_period" {
				min = "min:0"
			}
			rules[key] = []any{"integer", min}
		}
		for _, key := range strings.Fields("health_check_enabled is_log_drain_enabled include_coolify_default_variables redact_all_env_values_in_logs") {
			allowed = append(allowed, key)
			rules[key] = []any{"boolean"}
		}
	}
	for _, key := range strings.Fields(DatabaseFields[k]) {
		switch {
		case strings.HasSuffix(key, "password"):
			rules[key] = valid.DBPassword
		case key == "sqlite_databases":
			rules[key] = []any{"string", "max:255", sqliteNames}
		case strings.HasSuffix(key, "_conf") || key == "postgres_initdb_args" || key == "postgres_host_auth_method":
			rules[key] = []any{"string"}
		default:
			rules[key] = valid.DBIdentifier
		}
	}
	c.Check(allowed, rules, valid.NameMessages)
	if image := c.Str("image"); c.Has("image") {
		if strings.Contains(image, ":sha256:") {
			panic(app.Invalid("image", "The image must use @ before sha256 digest (e.g., image@sha256:hash, not image:sha256:hash)."))
		}
		name := digestSuffix.ReplaceAllString(image, "")
		tag := ""
		if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
			tag = name[i+1:]
			name = name[:i]
		}
		if !valid.ImageNamePattern.MatchString(name) || strings.HasSuffix(image, ":") || tag != "" && (!valid.ImageTagPattern.MatchString(tag) || strings.Contains(tag, "$") || len(tag) > 128) {
			panic(app.Invalid("image", "The image format is invalid. Use image:tag or image@sha256:hash format."))
		}
	}
	if p := store.ToInt(c.In["public_port"]); create && p != 0 && (p < 1024 || p > 65535) {
		panic(app.Invalid("public_port", "The public port should be between 1024 and 65535."))
	}
	v := c.Only(allowed...)
	for key := range v {
		if strings.HasSuffix(key, "_conf") {
			data, err := base64.StdEncoding.DecodeString(c.Str(key))
			if err != nil || !utf8.Valid(data) {
				panic(app.Invalid(key, "The "+key+" should be base64 encoded."))
			}
			v[key] = string(data)
		}
	}
	for _, key := range strings.Fields(dbPlacement + " instant_deploy redis_password") {
		delete(v, key)
	}
	return v
}

func (c *Ctx) checkPort(server, r *store.Row) {
	if !c.Bool("is_public", false) || !c.Filled("public_port") {
		return
	}
	for _, t := range access.DatabaseTables {
		if t == "standalone_sqlites" {
			continue
		}
		for _, other := range c.DB.All(t, "is_public = 1 AND public_port = ?", c.In["public_port"]) {
			if r != nil && other.T.Name == r.T.Name && other.ID() == r.ID() {
				continue
			}
			if host := app.ServerOf(c.DB, other); host != nil && host.ID() == server.ID() {
				c.Fail(400, "Public port already used by another database.")
			}
		}
	}
}
func createDatabase(c *Ctx, k, table string) (int, any) {
	if c.Bool("instant_deploy", false) {
		c.requireDatabaseDeploy()
	}
	c.NeedJSON()
	submission := ""
	if c.Session != nil && c.Has("submission") {
		submission = c.Str("submission")
		if len(submission) != 24 || c.Bool("instant_deploy", false) {
			panic(app.Invalid("submission", "Invalid database creation request."))
		}
		delete(c.In, "submission")
	}
	all := strings.Fields(dbCommon + " " + dbPublic + " " + dbPlacement)
	for _, v := range DatabaseFields {
		all = append(all, strings.Fields(v)...)
	}
	var bad []string
	for key := range c.In {
		if !slices.Contains(all, key) {
			bad = append(bad, key)
		}
	}
	if len(bad) > 0 {
		slices.Sort(bad)
		return 422, map[string]any{"message": "Validation failed.", "errors": bad}
	}
	if !c.Filled("environment_name") && !c.Filled("environment_uuid") {
		c.Fail(422, "You need to provide at least one of environment_name or environment_uuid.")
	}
	p := c.Project(c.Str("project_uuid"))
	e := c.Environment(p, c.Str("environment_name"))
	if e == nil {
		e = c.Environment(p, c.Str("environment_uuid"))
	}
	if e == nil {
		c.Fail(422, "You need to provide a valid environment_name or environment_uuid.")
	}
	c.AuthorizeCreate("databases", e)
	server := c.Server(c.Str("server_uuid"))
	c.Authorize("placeResource", server)
	if app.BuildOnly(app.SettingsOf(c.DB, server)) {
		panic(app.Invalid("server_uuid", "The specified server is configured as a build server and cannot host resources."))
	}
	dests := append(c.DB.All("standalone_dockers", "server_id = ?", server.ID()), c.DB.All("swarm_dockers", "server_id = ?", server.ID())...)
	if len(dests) == 0 {
		c.Fail(400, "Server has no destinations.")
	}
	dest := dests[0]
	if len(dests) > 1 {
		if !c.Has("destination_uuid") {
			c.Fail(400, "Server has multiple destinations and you do not set destination_uuid.")
		}
		i := slices.IndexFunc(dests, func(d *store.Row) bool { return d.UUID() == c.Str("destination_uuid") })
		if i < 0 {
			panic(app.Invalid("destination_uuid", "Provided destination_uuid does not belong to the specified server."))
		}
		dest = dests[i]
	}
	if c.Bool("is_public", false) && !c.Filled("public_port") {
		c.In["is_public"] = false
	}
	c.checkPort(server, nil)
	v := databaseInput(c, k, true)
	id := store.NewID()
	if submission != "" {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%d/%d/%d/%s/%s", c.Team, c.Session.User, e.ID(), k, submission)))
		id = fmt.Sprintf("%x", sum[:12])
	}
	v["uuid"], v["environment_id"], v["destination_type"], v["destination_id"], v["status"] = id, e.ID(), app.Class(dest.T.Name), dest.ID(), "exited"
	if v["name"] == nil {
		v["name"] = k + "-database-" + id
	}
	if k == "sqlite" && v["image"] == nil {
		v["image"] = "peakimages/sqlite:3.54.1-v0.2.0"
	}
	if k == "postgresql" && v["postgres_user"] == nil && strings.Contains(c.Str("image"), "supabase/postgres:") {
		v["postgres_user"] = "supabase_admin"
	}
	for _, key := range strings.Fields(DatabaseFields[k]) {
		if strings.HasSuffix(key, "password") && key != "redis_password" && v[key] == nil {
			v[key] = app.Secret(64)
		}
	}
	var r *store.Row
	if err := c.DB.Tx(func(db *store.DB) error {
		if submission != "" {
			if existing := db.ByUUID(table, id); existing != nil {
				if existing.Int("environment_id") != e.ID() || existing.Int("destination_id") != dest.ID() || existing.Str("destination_type") != app.Class(dest.T.Name) || c.Filled("image") && existing.Str("image") != c.Str("image") {
					return app.Invalid("submission", "This choice has already been used for another database.")
				}
				r = existing
				return nil
			}
		}
		r = db.Create(table, v)
		if k == "redis" {
			password := c.Str("redis_password")
			if password == "" {
				password = app.Secret(64)
			}
			for _, pair := range [][2]string{{"REDIS_PASSWORD", password}, {"REDIS_USERNAME", "default"}} {
				db.Create("environment_variables", map[string]any{"key": pair[0], "value": pair[1], "resourceable_type": app.Class(table), "resourceable_id": r.ID()})
			}
		}
		c.creationTags(db, r)
		return nil
	}); err != nil {
		panic(err)
	}
	if c.Bool("instant_deploy", false) {
		c.queueDatabase(r, "start")
	}
	payload := map[string]any{"uuid": id}
	if c.CanReadSecrets(r) && k != "sqlite" && k != "dragonfly" {
		internal, external := database.URLs(c.DB, r, server, c.Actor)
		payload["internal_db_url"] = internal
		if external != nil {
			payload["external_db_url"] = external
		}
	}
	return 201, payload
}
func (c *Ctx) requireDatabaseDeploy() {
	if !can(c.Actor.Token, "root") && !can(c.Actor.Token, "deploy") {
		c.Fail(403, "Missing required permissions: deploy")
	}
}

// Initial credentials on these engines are set only on the first start.
func DatabaseReadOnly(r *store.Row, key string) bool {
	return r.Has("started_at") && !r.Null("started_at") && slices.Contains([]string{"keydb_password", "dragonfly_password", "clickhouse_admin_user", "clickhouse_admin_password"}, key)
}
func updateDatabase(c *Ctx) (int, any) {
	c.NeedJSON()
	r := c.Database(c.Param("uuid"))
	c.Authorize("update", r)
	k := database.Type(r)
	if c.Session != nil {
		for key := range c.In {
			if DatabaseReadOnly(r, key) {
				delete(c.In, key)
			}
		}
		if c.Has("custom_docker_run_options") {
			if !r.Has("custom_docker_run_options") {
				c.Fail(422, "This database does not support custom options.")
			}
			c.Authorize("viewSensitive", r)
		}
	}
	v := databaseInput(c, k, false)
	if c.Bool("instant_deploy", false) {
		c.requireDatabaseDeploy()
		c.Authorize("deploy", r)
	}
	if c.Has("redact_all_env_values_in_logs") || c.Has("include_coolify_default_variables") {
		c.Authorize("manageEnvironment", r)
	}
	server := app.ServerOf(c.DB, r)
	if c.Bool("is_log_drain_enabled", false) {
		settings := app.SettingsOf(c.DB, server)
		if !settings.Bool("is_logdrain_axiom_enabled") && !settings.Bool("is_logdrain_newrelic_enabled") && !settings.Bool("is_logdrain_custom_enabled") && !settings.Bool("is_logdrain_cloudwatch_enabled") {
			panic(app.Invalid("is_log_drain_enabled", "Log drain is not enabled on the server. Enable it on the server first."))
		}
	}
	public := c.Bool("is_public", r.Bool("is_public"))
	changed := public != r.Bool("is_public")
	if changed {
		if !can(c.Actor.Token, "root") && !can(c.Actor.Token, "deploy") {
			c.Fail(403, "Missing required permissions: deploy. Making a database public or private starts or stops its proxy on the server, so it needs a token with the deploy permission.")
		}
		c.Authorize("deploy", r)
	}
	if public && (c.Has("is_public") || c.Has("public_port")) && (!c.Filled("public_port") && (c.Has("public_port") || r.Blank("public_port"))) {
		panic(app.Invalid("public_port", "A public port is required when the database is public."))
	}
	c.checkPort(server, r)
	c.DB.Update(r, v)
	if k == "redis" && c.Filled("redis_password") {
		varRow := c.DB.One("environment_variables", "resourceable_type = ? AND resourceable_id = ? AND key = 'REDIS_PASSWORD'", app.Class(r.T.Name), r.ID())
		if varRow == nil {
			varRow = c.DB.New("environment_variables", map[string]any{"resourceable_type": app.Class(r.T.Name), "resourceable_id": r.ID(), "key": "REDIS_PASSWORD"})
		}
		c.DB.Update(varRow, map[string]any{"value": c.Str("redis_password")})
	}
	if changed {
		kind := "stop_database_proxy"
		if public {
			kind = "start_database_proxy"
		}
		c.Jobs.Push(kind, map[string]any{"table": r.T.Name, "id": r.ID()})
	}
	if c.Bool("instant_deploy", false) {
		c.queueDatabase(r, "restart")
	}
	return 200, msg("Database updated.")
}
func deleteDatabase(c *Ctx) (int, any) {
	r := c.Database(c.Param("uuid"))
	c.Authorize("delete", r)
	c.NeedPassword()
	checkSQLiteUsers(c, r)
	c.DB.Delete(r)
	args := map[string]any{"table": r.T.Name, "id": r.ID()}
	for _, key := range strings.Fields("delete_volumes delete_connected_networks delete_configurations docker_cleanup delete_backups") {
		args[key] = c.Bool(key, key != "delete_backups")
	}
	c.Jobs.Push("delete_resource", args)
	return 200, msg("Database deletion request queued.")
}

func databaseLogs(c *Ctx) (int, any) {
	r := c.Database(c.Param("uuid"))
	c.Authorize("viewSensitive", r)
	server := app.ServerOf(c.DB, r)
	id := remote.Try(c.R.Context(), c.Remote, server, "docker ps -a --filter "+remote.Quote("label=coolify.databaseUuid="+r.UUID())+" --format '{{.ID}}'")
	if c.mcpOrigin && !valid.ContainerPattern.MatchString(id) && valid.ContainerPattern.MatchString(r.UUID()) && remote.Try(c.R.Context(), c.Remote, server, "docker inspect --format '{{json .State}}' -- "+remote.Quote(r.UUID())) != "" {
		id = r.UUID()
	}
	if !valid.ContainerPattern.MatchString(id) {
		c.Fail(400, "Database is not running.")
	}
	cmd := serviceLogCommand(id, c.Str("lines"), c.Str("since"), c.Str("until"), c.Bool("show_timestamps", false), app.SettingsOf(c.DB, server).Bool("is_swarm_manager"))
	logs, err := remote.Run(c.R.Context(), c.Remote, server, cmd)
	if err != nil {
		c.Fail(500, "Failed to get database logs.")
	}
	known, locked := env.New(c.DB, r).LogSecrets(c.DB.All("environment_variables", "resourceable_type = ? AND resourceable_id = ?", app.Class(r.T.Name), r.ID()), true)
	return 200, map[string]any{"logs": env.RedactText(logs, known, locked)}
}

func checkSQLiteUsers(c *Ctx, r *store.Row) {
	var names []string
	for _, a := range resource.SQLiteUsers(c.App, c.DB, r) {
		if !c.Actor.Allow("view", a) {
			names = []string{"another application"}
			break
		}
		names = append(names, a.Str("name"))
	}
	if len(names) > 0 {
		c.Fail(422, "This database volume is mounted by "+strings.Join(names, ", ")+". Remove those mounts before deleting the database.")
	}
}
