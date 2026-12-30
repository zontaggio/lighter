package web

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"jangada/internal/api"
	"jangada/internal/app"
	"jangada/internal/database"
	"jangada/internal/store"
)

var initFilename = regexp.MustCompile(`^[a-zA-Z0-9_.-]+$`)

func (s *Server) databasePages() {
	s.page("/settings/backup", s.instanceBackupPage)
	s.page("/settings/backup/{execution}", downloadInstanceBackup)
	s.api.UI("PATCH /settings/downloads", api.Ready, saveDownloads)
	s.api.UI("PATCH /settings/backup", api.Ready, saveInstanceBackup)
	s.api.UI("POST /settings/backup", api.Ready, saveInstanceBackup)
	s.tab("database", config, "General", "", nil, databaseGeneral)
	s.tab("database", config, "Connect Application", "connections", func(x *place) bool { return database.Type(x.Row) == "sqlite" && x.can("update") }, s.sqliteConnections)
	s.api.UI("POST /databases/{uuid}/connections", api.Ready, sqliteConnection)
	s.api.UI("DELETE /databases/{uuid}/connections/{application}", api.Ready, sqliteConnection)
	s.tab("database", config, "Healthcheck", "healthcheck", nil, func(x *place) []any {
		return []any{Form{Title: "Healthcheck", Action: "PATCH " + x.API, Submit: "Save", Fields: dbFields(x.Row, "health_check_enabled:check health_check_interval:number health_check_timeout:number health_check_retries:number health_check_start_period:number is_log_drain_enabled:check")}}
	})
	s.tab("database", config, "Import", "import", func(x *place) bool {
		return x.can("update") && x.can("deploy") && slices.Contains(strings.Fields("postgresql mysql mariadb mongodb sqlite"), database.Type(x.Row))
	}, importTab)
	s.tab("database", config, "Backups", "backups", func(x *place) bool {
		return !slices.Contains(strings.Fields("redis keydb dragonfly"), database.Type(x.Row))
	}, backupTab)
	s.tab("service", config, "Database Backups", "database-backups", nil, serviceBackupTab)
	s.tab("database application service", config, "Volume Backups", "volume-backups", nil, volumeTab)
	s.api.UI("PATCH /databases/{uuid}/settings", api.Ready, dbSettings)
	s.api.UI("POST /databases/{uuid}/operation/{operation}", api.Ready, dbOperation)
	s.page("/storages", storageList)
	s.page("/storages/{uuid}", storagePage)
	s.api.UI("PATCH /storages/{uuid}/backups", api.Ready, replaceBackupStorage)
}
func dbFields(r *store.Row, names string) []any {
	var fields []any
	for _, spec := range strings.Fields(names) {
		name, kind, _ := strings.Cut(spec, ":")
		if !r.Has(name) {
			continue
		}
		if strings.HasSuffix(name, "password") || name == "secret" {
			kind = "password"
		}
		if strings.HasSuffix(name, "_conf") {
			kind = "code"
		}
		f := Field{Name: name, Type: kind, Value: r.Get(name), ReadOnly: api.DatabaseReadOnly(r, name)}
		if kind == "check" {
			f.Value = r.Bool(name)
		}
		fields = append(fields, f)
	}
	return fields
}
func databaseGeneral(x *place) []any {
	r := x.Row
	k := database.Type(r)
	main := "name description image"
	if k != "sqlite" {
		main += " is_public:check public_port:number public_port_timeout:number"
	}
	sensitive := x.can("viewSensitive")
	var advanced []any
	if sensitive {
		if r.Has("custom_docker_run_options") {
			main += " custom_docker_run_options"
		}
		for _, name := range strings.Fields(api.DatabaseFields[k]) {
			if strings.HasSuffix(name, "_conf") {
				advanced = append(advanced, dbFields(r, name)...)
			} else {
				main += " " + name
			}
		}
		if r.Has("enable_ssl") {
			advanced = append(advanced, dbFields(r, "enable_ssl:check ssl_mode")...)
		}
		if r.Has("init_scripts") {
			raw, _ := json.MarshalIndent(r.List("init_scripts"), "", "  ")
			advanced = append(advanced, Field{Name: "init_scripts", Label: "Initialization scripts", Type: "code", Value: string(raw), Help: "JSON array of filename and content pairs."})
		}
	}
	fields := dbFields(r, main)
	form := Form{Title: headline(k), Fields: fields, Action: "PATCH " + x.API, Locked: !x.can("update")}
	parts := []any{form}
	if sensitive && x.can("update") {
		if a := x.DB.One("activity_log", "subject_type=? AND subject_id=? AND event='inline' ORDER BY id DESC", app.Class(r.T.Name), r.ID()); a != nil && database.ActivityOf(a, r, x.Team) {
			p := a.Map("properties")
			if p["operation"] == "database-start" {
				status := store.String(p["status"])
				var entries []struct{ Output string }
				var lines strings.Builder
				if json.Unmarshal([]byte(a.Str("description")), &entries) == nil {
					for _, entry := range entries {
						lines.WriteString(entry.Output)
					}
				}
				if lines.Len() == 0 {
					lines.WriteString(store.String(p["output"]))
				}
				if p["exitCode"] == nil && (status == "queued" || status == "in_progress") {
					parts = append(parts, HTML(`<span data-poll="2" hidden></span>`))
					if lines.Len() == 0 {
						lines.WriteString("Waiting for output.")
					}
				}
				parts = append(parts, Log{Label: "Database start · " + status, Text: lines.String()})
			}
		}
	}
	if !sensitive {
		return parts
	}
	in, out := database.URLs(x.DB, r, app.ServerOf(x.DB, r))
	if in != nil {
		parts = append(parts, Section{Title: "Connection URLs", Body: []any{Field{Label: "Internal URL", Type: "password", Value: in, ReadOnly: true}, Field{Label: "External URL", Type: "password", Value: out, ReadOnly: true}}})
	}
	if !x.can("update") {
		return parts
	}
	if len(advanced) > 0 {
		parts = append(parts, Form{Title: "Database configuration", Fields: advanced, Action: "PATCH /ui" + x.API + "/settings", Submit: "Save"})
	}
	if x.can("deploy") {
		for _, op := range []struct {
			show        bool
			name, label string
		}{{r.Has("enable_ssl") && r.Bool("enable_ssl"), "certificate", "Regenerate SSL certificate"}, {r.Bool("is_public"), "proxy", "Restart proxy"}, {slices.Contains([]string{"redis", "keydb", "dragonfly"}, k), "flush", "Flush database"}} {
			if op.show {
				parts = append(parts, Button{Label: op.label, Action: "POST /ui" + x.API + "/operation/" + op.name, Confirm: &Confirm{Title: op.label + "?", Password: true, Button: op.label}})
			}
		}
	}
	if r.Bool("is_public") {
		parts = append(parts, logOf("Proxy logs", "/logs?server="+app.ServerOf(x.DB, r).UUID()+"&container="+r.UUID()+"-proxy"))
	}
	return parts
}
func dbSettings(c *api.Ctx) (int, any) {
	r := c.Database(c.Param("uuid"))
	c.Authorize("update", r)
	c.Authorize("viewSensitive", r)
	v := body{}
	for key := range c.In {
		switch {
		case key == "enable_ssl" && r.Has(key):
			v[key] = c.Bool(key, false)
		case key == "ssl_mode" && r.Has(key):
			if !slices.Contains(strings.Fields("require verify-ca verify-full REQUIRED VERIFY_CA VERIFY_IDENTITY"), c.Str(key)) {
				c.Fail(422, "Invalid SSL mode.")
			}
			v[key] = c.Str(key)
		case key == "init_scripts" && r.Has(key):
			var scripts []map[string]string
			if json.Unmarshal([]byte(c.Str(key)), &scripts) != nil {
				c.Fail(422, "Invalid scripts.")
			}
			seen := map[string]bool{}
			for _, script := range scripts {
				n := script["filename"]
				if seen[n] {
					c.Fail(422, "A script with this filename already exists.")
				}
				seen[n] = true
				if !initFilename.MatchString(n) || strings.Contains(n, "..") || n == "." {
					c.Fail(422, "Invalid script filename.")
				}
			}
			v[key] = scripts
		case strings.HasSuffix(key, "_conf") && r.Has(key) && slices.Contains(strings.Fields(api.DatabaseFields[database.Type(r)]), key):
			v[key] = c.Str(key)
		default:
			c.Fail(422, "Unknown setting.")
		}
	}
	c.DB.Update(r, v)
	return 200, body{"toast": "Configuration saved. Restart to apply changes."}
}
func dbOperation(c *api.Ctx) (int, any) {
	r := c.Database(c.Param("uuid"))
	c.Authorize("update", r)
	c.Authorize("deploy", r)
	c.Authorize("viewSensitive", r)
	c.NeedPassword()
	kind := ""
	switch c.Param("operation") {
	case "certificate":
		if r.Has("enable_ssl") && r.Bool("enable_ssl") {
			c.DB.Exec("DELETE FROM ssl_certificates WHERE resource_type=? AND resource_id=?", app.Class(r.T.Name), r.ID())
			c.DB.Update(r, body{"enable_ssl": true})
			return 200, body{"toast": "A new certificate will be generated on restart."}
		}
	case "flush":
		if slices.Contains([]string{"redis", "keydb", "dragonfly"}, database.Type(r)) {
			kind = "database_flush"
		}
	case "proxy":
		if r.Bool("is_public") {
			kind = "start_database_proxy"
		}
	}
	if kind == "" {
		c.Fail(422, "Operation unavailable.")
	}
	c.Jobs.Push(kind, body{"table": r.T.Name, "id": r.ID()})
	return 200, body{}
}

func importTab(x *place) []any {
	kind, _ := database.Target(x.DB, x.Row)
	var parts []any
	for _, source := range []string{"upload", "server", "s3"} {
		f := Form{Action: "POST " + x.API + "/imports", Extra: body{"source": source}, Title: map[string]string{"upload": "Upload a backup", "server": "Server file", "s3": "Restore from S3"}[source], Submit: "Import", All: true}
		switch source {
		case "upload":
			f.Upload = "/api/v1" + x.API + "/imports/uploads"
			f.Fields = []any{Field{Name: "file", Label: "Backup file", Type: "file", Required: true}}
		case "s3":
			f.Fields = append(f.Fields, Field{Name: "s3_storage_uuid", Type: "select", Label: "Storage", Options: storageOptions(x.Ctx), Required: true})
			fallthrough
		case "server":
			f.Fields = append(f.Fields, Field{Name: "path", Label: "Path", Required: true})
		}
		for _, key := range strings.Fields(map[string]string{"postgresql": "dump_all keep_owners", "mysql": "restore_mysql_users", "mariadb": "restore_mysql_users", "mongodb": "replace_existing", "sqlite": "replace_existing"}[kind]) {
			f.Fields = append(f.Fields, Field{Name: key, Type: "check"})
		}
		if kind == "sqlite" && x.Row.Has("sqlite_databases") {
			f.Fields = append(f.Fields, Field{Name: "sqlite_database", Label: "SQLite database", Value: strings.Split(x.Row.Str("sqlite_databases"), ",")[0]})
		}
		parts = append(parts, f)
	}
	for _, a := range x.DB.All("activity_log", "subject_type=? AND subject_id=? AND description='Database import' ORDER BY id DESC LIMIT 10", app.Class(x.Row.T.Name), x.Row.ID()) {
		p := a.Map("properties")
		if !database.ActivityOf(a, x.Row, x.Team) {
			continue
		}
		log := Log{Label: "Import · " + store.String(p["status"])}
		if x.can("viewSensitive") {
			log.Text = store.String(p["output"])
		}
		parts = append(parts, log)
	}
	return parts
}
