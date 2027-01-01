package web

import (
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/database"
	"github.com/zontaggio/lighter/internal/env"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

var initFilename = regexp.MustCompile(`^[a-zA-Z0-9_.-]+$`)

func (s *Server) databasePages() {
	s.api.UI("POST /backups/{kind}/{uuid}/{schedule}/{execution}/prepare", api.Ready, s.prepareBackup)
	s.api.UI("POST /backups/volume/{schedule}/{execution}/recover", api.Ready, retryVolumeRecovery)
	s.page("/settings/backup", s.instanceBackupPage)
	s.api.UI("POST /databases/{uuid}/check-file", api.Ready, api.CheckImportFile)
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
	for _, suffix := range []string{"", "/executions", "/danger", "/s3", "/retention"} {
		s.tab("database", config, "", "backups/{scheduled_backup_uuid}"+suffix, nil, func(x *place) []any {
			if !x.DB.Exists("scheduled_database_backups", "team_id=? AND database_type=? AND database_id=? AND uuid=?", x.Team, app.Class(x.Row.T.Name), x.Row.ID(), x.Param("scheduled_backup_uuid")) {
				x.Fail(404, "Schedule not found.")
			}
			goTo(x.URL + "/backups?schedule=" + url.QueryEscape(x.Param("scheduled_backup_uuid")))
			return nil
		})
		s.tab("application", config, "", "backups/{schedule}"+suffix, nil, volumeTab)
	}
	s.tab("application", config, "", "backups", nil, volumeTab)
	s.tab("service", config, "", "storage-backups", nil, volumeTab)
	s.tab("service", config, "Database Backups", "database-backups", nil, serviceBackupTab)
	s.tab("database application service", config, "Volume Backups", "volume-backups", nil, volumeTab)
	s.api.UI("POST /databases/{uuid}/scripts", api.Ready, dbScript)
	s.api.UI("PATCH /databases/{uuid}/settings", api.Ready, dbSettings)
	s.api.UI("POST /databases/{uuid}/operation/{operation}", api.Ready, dbOperation)
	s.page("/storages", storageList)
	s.page("/storages/{uuid}", storagePage)
	s.api.UI("POST /storages/{uuid}/reset-host-key", api.Ready, func(c *api.Ctx) (int, any) {
		wholeTeam(c)
		r := c.DB.One("s3_storages", "team_id=? AND uuid=? AND type='sftp'", c.Team, c.Param("uuid"))
		if r == nil {
			c.Fail(404, "Storage not found.")
		}
		c.Authorize("update", r)
		c.DB.Update(r, body{"sftp_host_key": nil, "is_usable": false})
		return 200, body{"toast": "Host key reset. Validate the connection to trust the new key."}
	})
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
	fields := databaseFields(x)
	name := database.AnonymousVolume(x.R.Context(), x.App, x.Row)
	if name == "" {
		return fields
	}
	out := []any{Alert{Kind: "bad", Text: "The current data is not in the data volume. In older versions a file mount removed the data volume, so this database keeps its data in the unnamed Docker volume " + name + ". A start or restart is blocked, because it would use the data volume and the current data would seem lost."}}
	if x.can("update") {
		out = append(out, Button{Label: "Keep current data", Action: "POST /ui/databases/" + x.Row.UUID() + "/operation/keep-data", Confirm: &Confirm{Title: "Keep current data?", Points: []string{"The unnamed volume " + name + " becomes the data volume of this database.", "Starts and restarts are allowed again and keep the current data.", "The previous data volume stays on the server and is not used any more."}, Button: "Keep current data"}})
	}
	return append(out, fields...)
}

func databaseFields(x *place) []any {
	r := x.Row
	k := database.Type(r)
	main := "name description image"
	if k != "sqlite" {
		main += " is_public:check public_port:number public_port_timeout:number"
	}
	sensitive := x.can("viewSensitive")
	var advanced []any
	if sensitive {
		for _, name := range strings.Fields(api.DatabaseFields[k]) {
			if strings.HasSuffix(name, "_conf") {
				advanced = append(advanced, dbFields(r, name)...)
			} else {
				main += " " + name
			}
		}
		advanced = append(advanced, dbFields(r, "custom_docker_run_options")...)
		if r.Has("enable_ssl") {
			disabled := strings.HasPrefix(r.Str("status"), "running")
			advanced = append(advanced, Field{Name: "enable_ssl", Type: "check", Label: "Enable SSL", Help: "Encryption settings can only be changed while the database is stopped.", Value: r.Bool("enable_ssl"), Disabled: disabled})
			if r.Has("ssl_mode") {
				mode := appSelect("ssl_mode", "SSL mode", r.Str("ssl_mode"), sslModes(r))
				mode.Disabled = disabled
				mode.When = "enable_ssl=true"
				advanced = append(advanced, mode)
			}
		}

	}
	fields := dbFields(r, main)
	if sensitive && k == "redis" {
		v := x.DB.One("environment_variables", "resourceable_type=? AND resourceable_id=? AND key='REDIS_PASSWORD' AND is_runtime=1", app.Class(r.T.Name), r.ID())
		if v != nil && !env.New(x.DB, r).Locked(v) {
			fields = append(fields, Field{Name: "redis_password", Type: "password", Label: "Redis password", Value: v.Str("value")})
		}
	}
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
				if status == "error" {
					message := store.String(p["error"])
					if message == "" && lines.Len() == 0 {
						message = "Job permanently failed"
					}
					if message != "" && !strings.Contains(lines.String(), message) {
						if lines.Len() > 0 {
							lines.WriteByte('\n')
						}
						lines.WriteString(message)
					}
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
	in, out := database.URLs(x.DB, r, app.ServerOf(x.DB, r), x.Actor)
	if in != nil {
		parts = append(parts, Section{Title: "Connection URLs", Body: []any{Field{Label: "Internal URL", Type: "password", Value: in, ReadOnly: true}, Field{Label: "External URL", Type: "password", Value: out, ReadOnly: true}}})
	}
	if !x.can("update") {
		return parts
	}
	if r.Has("init_scripts") {
		action := "POST /ui" + x.API + "/scripts"
		section := Section{Title: "Initialization scripts"}
		for _, item := range append(slices.Clone(r.List("init_scripts")), body{}) {
			script, _ := item.(map[string]any)
			name := store.String(script["filename"])
			form := Form{Action: action, All: true, Extra: body{"original": name}, Submit: "Save", Fields: []any{Field{Name: "filename", Label: "Filename", Value: name}, Field{Name: "content", Label: "Content", Type: "code", Value: script["content"]}}}
			if name == "" {
				form.Submit = "Add script"
			}
			section.Body = append(section.Body, form)
			if name != "" {
				section.Body = append(section.Body, Button{Label: "Remove " + name, Action: action, Body: body{"original": name, "remove": true}, Confirm: &Confirm{Title: "Remove script?"}})
			}
		}
		parts = append(parts, section)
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

func dbScript(c *api.Ctx) (int, any) {
	r := c.Database(c.Param("uuid"))
	c.Authorize("update", r)
	c.Authorize("viewSensitive", r)
	if !r.Has("init_scripts") {
		c.Fail(422, "Initialization scripts unavailable.")
	}
	name, original := c.Str("filename"), c.Str("original")
	remove := c.Bool("remove", false)
	if !remove && (!initFilename.MatchString(name) || name == "." || valid.Filename(name, "init script filename") != nil || len(name) > 255 || !c.Filled("content")) {
		c.Fail(422, "Provide a valid script filename and content.")
	}
	err := c.DB.Tx(func(d *store.DB) error {
		row := d.Find(r.T.Name, r.ID())
		scripts := slices.Clone(row.List("init_scripts"))
		index := len(scripts)
		for i, item := range scripts {
			script, _ := item.(map[string]any)
			if script["filename"] == original {
				index = i
			} else if !remove && script["filename"] == name {
				return app.Fail(422, "Duplicate filename.")
			}
		}
		if (original != "" || remove) && index == len(scripts) {
			return app.Fail(404, "Script not found.")
		}
		if remove {
			scripts = slices.Delete(scripts, index, index+1)
		} else {
			if index == len(scripts) {
				scripts = append(scripts, nil)
			}
			scripts[index] = body{"filename": name, "content": c.Str("content")}
		}
		d.Update(row, body{"init_scripts": scripts})
		return nil
	})
	if err != nil {
		panic(err)
	}
	return 200, body{}
}
func sslModes(r *store.Row) string {
	if r.T.Name == "standalone_mysqls" {
		return "REQUIRED VERIFY_CA VERIFY_IDENTITY"
	}
	return "require verify-ca verify-full"
}

func dbSettings(c *api.Ctx) (int, any) {
	r := c.Database(c.Param("uuid"))
	c.Authorize("update", r)
	c.Authorize("viewSensitive", r)
	if strings.HasPrefix(r.Str("status"), "running") && (c.Has("enable_ssl") && c.Bool("enable_ssl", false) != r.Bool("enable_ssl") || c.Has("ssl_mode") && c.Str("ssl_mode") != r.Str("ssl_mode")) {
		c.Fail(422, "Encryption settings can only be changed while the database is stopped.")
	}
	v := body{}
	for key := range c.In {
		switch {
		case key == "custom_docker_run_options" && r.Has(key):
			if opts := c.Str(key); opts != "" && (len(opts) > 2000 || !valid.ShellSafePattern.MatchString(opts)) {
				c.Fail(422, "Invalid Docker run options.")
			}
			v[key] = c.Str(key)
		case key == "enable_ssl" && r.Has(key):
			v[key] = c.Bool(key, false)
		case key == "ssl_mode" && r.Has(key):
			if !slices.Contains(strings.Fields(sslModes(r)), c.Str(key)) {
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
	if c.Param("operation") == "keep-data" {
		if !database.KeepAnonymousVolume(c.R.Context(), c.App, c.DB, r) {
			return 200, body{"toast": "This database already uses its data volume."}
		}
		return 200, body{"toast": "The current data volume is now the data volume of this database. You can restart it safely."}
	}
	c.Authorize("deploy", r)
	c.Authorize("viewSensitive", r)
	c.NeedPassword()
	kind := ""
	switch c.Param("operation") {
	case "certificate":
		if r.Has("enable_ssl") && r.Bool("enable_ssl") {
			if err := database.RegenerateCertificate(c.App, r); err != nil {
				c.Fail(422, err.Error())
			}
			return 200, body{"toast": "Certificate regenerated. Restart to load the new files."}
		}
	case "flush":
		if slices.Contains([]string{"redis", "keydb", "dragonfly"}, database.Type(r)) {
			if err := database.Flush(c.R.Context(), c.App, r); err != nil {
				c.Fail(422, err.Error())
			}
			c.Audit("ui.database.flushed", body{"team_id": c.Team, "database_uuid": r.UUID(), "database_name": r.Str("name")})
			return 200, body{"toast": "Database flushed."}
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
	if x.Kind == "database" {
		parts = append(parts, Form{Action: "POST /ui/databases/" + x.Row.UUID() + "/check-file", Title: "Check a file on the server", Fields: []any{Field{Name: "path", Label: "Server path", Required: true}}, Submit: "Check file", Done: "Backup file found.", Then: "-"},
			Form{Action: "POST /ui/databases/" + x.Row.UUID() + "/check-file", Extra: body{"source": "s3"}, Title: "Check a file in backup storage", Fields: []any{Field{Name: "s3_storage_uuid", Type: "select", Label: "Storage", Options: storageOptions(x.Ctx), Required: true}, Field{Name: "path", Label: "Path", Required: true}}, Submit: "Check S3 file", Then: "-"})
	}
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
		if kind != "sqlite" {
			f.Fields = append(f.Fields, Field{Name: "dump_all", Type: "check", Label: "Backup contains all databases"})
		}
		switch kind {
		case "postgresql":
			f.Fields = append(f.Fields, Field{Name: "replace_existing", Type: "check", Label: "Replace objects that already exist", When: "dump_all=false", Help: "Drop matching objects before restoring the archive."},
				Field{Name: "keep_owners", Type: "check", Label: "Keep owners and privileges", When: "dump_all=false"})
		case "mysql", "mariadb":
			f.Fields = append(f.Fields, Field{Name: "restore_mysql_users", Type: "check", Label: "Restore users and privileges", When: "dump_all=true", Help: "This replaces passwords, including the root password. Update the database configuration after restoring."})
		case "mongodb":
			f.Fields = append(f.Fields, Field{Name: "replace_existing", Type: "check", Label: "Replace collections that already exist"})
		}
		if kind == "sqlite" && x.Row.Has("sqlite_databases") {
			options := []Option{{Value: "", Label: "The file that the backup is named after, or the first one"}}
			for _, name := range strings.Split(x.Row.Str("sqlite_databases"), ",") {
				name = strings.TrimSpace(name)
				options = append(options, Option{Value: name, Label: name})
			}
			f.Fields = append(f.Fields, Field{Name: "sqlite_database", Label: "SQLite database", Type: "select", Options: options})
		}
		parts = append(parts, f)
	}
	forms := len(parts)
	active := false
	for _, a := range x.DB.All("activity_log", "subject_type=? AND subject_id=? AND description='Database import' ORDER BY id DESC LIMIT 10", app.Class(x.Row.T.Name), x.Row.ID()) {
		p := a.Map("properties")
		if !database.ActivityOf(a, x.Row, x.Team) {
			continue
		}
		active = active || p["status"] == "queued" || p["status"] == "in_progress"
		log := Log{Label: "Import · " + store.String(p["status"])}
		if x.can("viewSensitive") {
			log.Text = store.String(p["output"])
		}
		parts = append(parts, log)
	}
	if active {
		return append(parts[forms:], HTML(`<span data-poll="2" hidden></span>`))
	}
	return parts
}
