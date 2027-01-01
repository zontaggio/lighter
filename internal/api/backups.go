package api

import (
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/database"
	"github.com/zontaggio/lighter/internal/env"
	"github.com/zontaggio/lighter/internal/notify"
	"github.com/zontaggio/lighter/internal/schedule"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

func (s *Server) backupRoutes() {
	const servicePath = "/services/{uuid}/databases/{part}/backups"
	for _, base := range []string{servicePath, "/databases/{uuid}/backups"} {
		s.UI("DELETE "+base+"/{scheduled_backup_uuid}/history/{filter}", Ready, cleanupHistory)
	}
	s.UI("DELETE /databases/{uuid}/backups/history/{filter}", Ready, cleanupHistory)
	s.UI("POST "+servicePath, Ready, saveBackup)
	s.UI("PATCH "+servicePath+"/{scheduled_backup_uuid}", Ready, saveBackup)
	s.UI("DELETE "+servicePath+"/{scheduled_backup_uuid}", Ready, deleteBackup)
	s.UI("DELETE "+servicePath+"/{scheduled_backup_uuid}/executions/{execution_uuid}", Ready, deleteBackup)
	s.on("GET /s3-storages", "read", func(c *Ctx) (int, any) {
		out := []store.Show{}
		for _, v := range c.DB.All("s3_storages", "team_id = ? ORDER BY name", c.Team) {
			out = append(out, c.storageView(v))
		}
		return 200, out
	})
	s.on("POST /s3-storages", "write", saveBackupStorage)
	s.on("PATCH /s3-storages/{uuid}", "write", saveBackupStorage)
	s.on("GET /s3-storages/{uuid}", "read", func(c *Ctx) (int, any) { return 200, c.storageView(c.backupStorage("view")) })
	s.on("DELETE /s3-storages/{uuid}", "delete", func(c *Ctx) (int, any) {
		v := c.backupStorage("delete")
		c.NeedPassword()
		c.DB.Delete(v)
		return 200, msg("S3 storage deleted.")
	})
	s.on("POST /s3-storages/{uuid}/validate", "write", func(c *Ctx) (int, any) {
		v := c.backupStorage("validateConnection")
		if c.Session != nil && len(c.In) > 0 && v.Str("type") == "s3" {
			return saveBackupStorage(c)
		}
		err := database.ValidateStorage(c.R.Context(), c.App, v)
		c.Audit("api.s3_storage.validated", card{"team_id": c.Team, "storage_uuid": v.UUID(), "valid": err == nil})
		label := map[string]string{"s3": "S3", "sftp": "SFTP", "ftps": "FTPS", "webdav": "WebDAV"}[v.Str("type")]
		message := label + " storage connection is valid."
		if err != nil {
			message = err.Error()
		}
		return 200, map[string]any{"valid": err == nil, "message": message}
	})
	path := "/databases/{uuid}/backups"
	s.on("GET "+path, "read", func(c *Ctx) (int, any) {
		r := c.Database(c.Param("uuid"))
		c.Authorize("view", r)
		return 200, c.backupConfigs(r, false)
	})
	s.on("POST "+path, "write", saveBackup)
	path += "/{scheduled_backup_uuid}"
	s.on("PATCH "+path, "write", saveBackup)
	s.on("DELETE "+path, "delete", deleteBackup)
	s.on("GET "+path+"/executions", "read", backupExecutions)
	s.on("DELETE "+path+"/executions/{execution_uuid}", "delete", deleteBackup)
	for _, area := range []string{"applications", "services", "databases"} {
		path := "/" + area + "/{uuid}/storages/{storage_uuid}/backups"
		h := func(c *Ctx) (int, any) { return c.volumeBackup(area) }
		s.on("PUT "+path, "write", h)
		s.on("GET "+path+"/executions", "read", h)
		s.on("POST "+path+"/run", "write", h)
		s.on("DELETE "+path, "delete", h)
	}
}
func (c *Ctx) backupStorage(ability string) *store.Row {
	r := c.need(c.DB.One("s3_storages", "team_id = ? AND uuid = ?", c.Team, c.Param("uuid")), "S3 storage not found.")
	c.Authorize(ability, r)
	return r
}
func (c *Ctx) storageView(v *store.Row) store.Show {
	if v.Str("type") == "sftp" {
		v.With("private_key_uuid", c.DB.Value("SELECT uuid FROM private_keys WHERE id = ? AND team_id = ?", v.Get("private_key_id"), c.Team))
	}
	return c.Show(v, "id", "private_key_id")
}

var backupMessages = valid.Messages{"required": "This field is required."}

func saveBackupStorage(c *Ctx) (int, any) {
	test := c.Session != nil && strings.HasSuffix(c.R.URL.Path, "/validate")
	create := c.R.Method == "POST" && !test
	var r *store.Row
	kind := c.Str("type")
	if create {
		c.AuthorizeCreate("s3_storages", nil)
		if kind == "" {
			kind = "s3"
		}
	} else {
		r = c.backupStorage("update")
		kind = r.Str("type")
	}
	c.NeedJSON()
	if c.Session != nil && kind == "s3" && c.Filled("endpoint") {
		c.In["endpoint"] = database.S3Endpoint(c.Str("endpoint"))
	}
	allowed := strings.Fields("name description is_usable endpoint key secret")
	rules := valid.Rules{"name": valid.OptionalName, "description": valid.Description, "is_usable": {"boolean"}}
	required := "sometimes"
	if create {
		allowed = append(allowed, "type")
		rules["name"] = valid.Name
		rules["type"] = []any{"in:s3,sftp,ftps,webdav"}
		required = "required"
	}
	for _, key := range []string{"endpoint", "key", "secret"} {
		rules[key] = []any{required, "string", "max:255"}
	}
	switch kind {
	case "sftp":
		if !create && (c.In["secret"] == nil || strings.TrimSpace(c.Str("secret")) == "") {
			delete(c.In, "secret")
		}
		allowed = append(allowed, "private_key_uuid")
		rules["private_key_uuid"] = []any{"nullable", "string"}
		if create {
			rules["secret"] = []any{"required_without:private_key_uuid", "nullable", "string", "max:255"}
		}
	case "ftps", "webdav":
	default:
		allowed = append(allowed, "bucket", "region", "use_path_style_endpoint", "skip_tls_verification")
		rules["bucket"] = []any{required}
		if c.Session != nil && c.Has("bucket") {
			rules["bucket"] = []any{"required", "string"}
		}
		rules["region"] = []any{required, "string", "max:255"}
		rules["use_path_style_endpoint"] = []any{"boolean"}
		rules["skip_tls_verification"] = []any{"boolean"}
	}
	errs := c.Errors(allowed, rules, backupMessages, valid.NameMessages)
	if errs == nil {
		errs = valid.Errors{}
	}
	if b := c.Str("bucket"); c.Filled("bucket") && !valid.Bucket(b) {
		errs.Add("bucket", "The bucket must be a valid S3 bucket name: 3-63 letters, numbers, dots, or hyphens; start and end with a letter or number; no consecutive dots, dot-hyphen pairs, or IP address format.")
	}
	endpoint, err := url.Parse(c.Str("endpoint"))
	if c.Filled("endpoint") {
		switch {
		case err != nil || endpoint.Hostname() == "":
			errs.Add("endpoint", "The endpoint must be a valid URL.")
		case endpoint.User != nil:
			errs.Add("endpoint", "The endpoint must not contain a username or password. Enter the credentials in their own fields.")
		case strings.IndexFunc(endpoint.Path, unicode.IsControl) >= 0:
			errs.Add("endpoint", "The endpoint path must not contain control characters.")
		case kind == "sftp" || kind == "ftps":
			if endpoint.Scheme != kind {
				errs.Add("endpoint", "The endpoint must use the "+kind+" scheme.")
			}
		case endpoint.Scheme != "http" && endpoint.Scheme != "https":
			errs.Add("endpoint", "The endpoint must use the https or http scheme.")
		}
		if err == nil && endpoint.User == nil && endpoint.Hostname() != "" && len(errs["endpoint"]) == 0 {
			if why := notify.Validate(c.App, "endpoint", "https://"+endpoint.Host); why != "" {
				errs.Add("endpoint", why)
			}
		}
	}
	if len(errs) > 0 {
		panic(app.InvalidAll(errs))
	}
	v := c.Only(allowed...)
	delete(v, "private_key_uuid")
	if test {
		r.Fill(v)
		if err := database.CheckStorage(c.R.Context(), c.App, r, false); err != nil {
			c.Fail(422, err.Error())
		}
		return 200, map[string]any{"valid": true, "toast": "S3 storage connection is valid."}
	}
	if kind == "sftp" {
		if c.Filled("private_key_uuid") {
			key := c.DB.One("private_keys", "uuid = ? AND team_id = ? AND is_git_related = 0", c.Str("private_key_uuid"), c.Team)
			if key == nil {
				panic(app.Invalid("private_key_uuid", "The selected private key uuid is invalid."))
			}
			v["private_key_id"], v["secret"] = key.ID(), ""
		} else if c.Filled("secret") {
			v["private_key_id"] = nil
		} else if c.Has("private_key_uuid") && r != nil && r.Blank("secret") {
			panic(app.Invalid("secret", "Send a password (secret) to log in without a private key."))
		}
		if r != nil && c.Filled("endpoint") {
			old, err := url.Parse(r.Str("endpoint"))
			port := func(u *url.URL) string {
				if u.Port() == "" {
					return "22"
				}
				return u.Port()
			}
			if err != nil || !strings.EqualFold(old.Hostname(), endpoint.Hostname()) || port(old) != port(endpoint) {
				if !r.Blank("sftp_host_key") {
					v["is_usable"] = false
				}
				v["sftp_host_key"] = nil
			}
		}
	}
	if create {
		v["team_id"], v["type"] = c.Team, kind
		if kind == "s3" && !c.Has("use_path_style_endpoint") {
			v["use_path_style_endpoint"] = database.PathStyle(endpoint.Hostname())
		}
		r = c.DB.Create("s3_storages", v)
		return 201, map[string]any{"uuid": r.UUID()}
	}
	c.DB.Update(r, v)
	return 200, map[string]any{"uuid": r.UUID()}
}

func (c *Ctx) backupConfigs(r *store.Row, latest bool) []store.Show {
	backups := c.DB.All("scheduled_database_backups", "team_id = ? AND database_type = ? AND database_id = ?", c.Team, app.Class(r.T.Name), r.ID())
	for _, b := range backups {
		var primary any
		ids := []string{}
		for _, s := range database.Destinations(c.DB, b) {
			if s.ID() == b.Int("s3_storage_id") {
				primary = s.UUID()
			}
			ids = append(ids, s.UUID())
		}
		b.With("s3_storage_uuid", primary).With("s3_storage_uuids", ids)
		if latest {
			row := c.DB.One("scheduled_database_backup_executions", "scheduled_database_backup_id = ? ORDER BY created_at DESC, id DESC", b.ID())
			if row != nil {
				c.redactBackup(r, row)
				b.With("latest_log", c.Show(row, "worker_host"))
			} else {
				b.With("latest_log", nil)
			}
		} else {
			rows := c.DB.All("scheduled_database_backup_executions", "scheduled_database_backup_id = ? ORDER BY created_at DESC, id DESC", b.ID())
			for _, x := range rows {
				c.redactBackup(r, x)
			}
			b.With("executions", c.ShowAll(rows, "worker_host"))
		}
	}
	return c.ShowAll(backups)
}
func (c *Ctx) redactBackup(r, x *store.Row) {
	if !c.Sensitive {
		x.Set("message", nil)
		return
	}
	if x.Null("message") {
		return
	}
	known, locked := env.New(c.DB, r).LogSecrets(c.DB.All("environment_variables", "resourceable_type = ? AND resourceable_id = ?", app.Class(r.T.Name), r.ID()), false)
	x.Set("message", env.RedactText(x.Str("message"), known, locked))
}
func (c *Ctx) backupConfig(r *store.Row) *store.Row {
	message := "Backup configuration not found."
	if c.R.Method == "PATCH" {
		message = "Backup config not found."
	}
	return c.need(c.DB.One("scheduled_database_backups", "team_id = ? AND database_type = ? AND database_id = ? AND uuid = ?", c.Team, app.Class(r.T.Name), r.ID(), c.Param("scheduled_backup_uuid")), message)
}
func backupExecutions(c *Ctx) (int, any) {
	r := c.Database(c.Param("uuid"))
	c.Authorize("view", r)
	b := c.backupConfig(r)
	out := []any{}
	for _, x := range c.DB.All("scheduled_database_backup_executions", "scheduled_database_backup_id = ? ORDER BY created_at DESC, id DESC", b.ID()) {
		c.redactBackup(r, x)
		if c.mcpOrigin {
			out = append(out, mcpFields(x, "uuid filename size created_at updated_at message status"))
			continue
		}
		out = append(out, map[string]any{"uuid": x.UUID(), "filename": x.Get("filename"), "size": x.Get("size"), "created_at": x.Time("created_at").Format("2006-01-02T15:04:05-07:00"), "message": x.Get("message"), "status": x.Get("status")})
	}
	return 200, map[string]any{"executions": out}
}
func (c *Ctx) backupOwner() *store.Row {
	if c.Param("part") != "" {
		return c.serviceDatabase()
	}
	return c.Database(c.Param("uuid"))
}
func cleanupHistory(c *Ctx) (int, any) {
	r := c.backupOwner()
	c.Authorize("delete", r)
	var where string
	switch c.Param("filter") {
	case "failed":
		where = "status='failed'"
	case "deleted":
		where = `local_storage_deleted=1 AND status!='running'
 AND NOT EXISTS (SELECT 1 FROM database_backup_s3_replicas WHERE execution_id=x.id AND s3_uploaded=1 AND s3_storage_deleted=0)
 AND (COALESCE(s3_uploaded,0)=0 OR s3_storage_deleted=1 OR EXISTS (SELECT 1 FROM database_backup_s3_replicas WHERE execution_id=x.id))`
	default:
		c.Fail(404, "Unknown history filter.")
	}
	const prefix = "DELETE FROM scheduled_database_backup_executions AS x WHERE scheduled_database_backup_id"
	if c.Param("scheduled_backup_uuid") != "" {
		c.DB.Exec(prefix+"=? AND "+where, c.backupConfig(r).ID())
	} else {
		c.DB.Exec(prefix+" IN (SELECT id FROM scheduled_database_backups WHERE team_id=? AND database_type=? AND database_id=?) AND "+where, c.Team, app.Class(r.T.Name), r.ID())
	}
	return 200, msg("Backup history cleaned up.")
}
func deleteBackup(c *Ctx) (int, any) {
	c.NeedPassword()
	r := c.backupOwner()
	c.Authorize("delete", r)
	b := c.backupConfig(r)
	if uuid := c.Param("execution_uuid"); uuid != "" {
		x := c.need(c.DB.One("scheduled_database_backup_executions", "scheduled_database_backup_id = ? AND uuid = ?", b.ID(), uuid), "Backup execution not found.")
		if err := database.DeleteArchive(c.R.Context(), c.App, app.ServerOf(c.DB, r), b, x, c.Bool("delete_s3", false)); err != nil {
			c.Fail(500, "Failed to delete backup execution.")
		}
		c.DB.Delete(x)
		return 200, msg("Backup execution deleted.")
	}
	for _, x := range c.DB.All("scheduled_database_backup_executions", "scheduled_database_backup_id = ?", b.ID()) {
		if err := database.DeleteArchive(c.R.Context(), c.App, app.ServerOf(c.DB, r), b, x, c.Bool("delete_s3", false)); err != nil {
			c.Fail(500, "Failed to delete backup configuration.")
		}
	}
	c.DB.Delete(b)
	c.Audit("api.database.backup_schedule_deleted", map[string]any{"team_id": c.Team, "database_uuid": r.UUID(), "backup_uuid": b.UUID()})
	return 200, msg("Backup configuration and all executions deleted.")
}

func backupFrequency(s string) bool { _, err := schedule.Parse(s); return err == nil }
func (c *Ctx) backupInput(volume, create bool) map[string]any {
	rules := valid.Rules{"frequency": {"string"}, "enabled": {"boolean"}, "save_s3": {"boolean"}, "disable_local_backup": {"boolean"}, "s3_storage_uuid": {"nullable", "string"}, "s3_storage_uuids": {"array"}, "s3_storage_uuids.*": {"string", "distinct"}, "timeout": {"integer", "min:60", "max:36000"}, "missing_backup_notification_days": {"integer", "min:0", "max:365"}}
	if create {
		rules["frequency"] = []any{"required", "string"}
	}
	prefix := "database_backup_"
	if volume {
		prefix = ""
		rules["stop_during_backup"] = []any{"boolean"}
		rules["frequency"] = append(rules["frequency"], "max:255")
	} else {
		rules["dump_all"] = []any{"boolean"}
		rules["backup_now"] = []any{"nullable", "boolean"}
		rules["databases_to_backup"] = []any{"nullable", "string"}
	}
	for _, where := range []string{"locally", "s3"} {
		for key, limit := range map[string]string{"amount": "10000", "days": "2147483647", "max_storage": "9999999999"} {
			typ := "integer"
			if key == "max_storage" {
				typ = "numeric"
			}
			rule := []any{typ, "min:0"}
			if volume {
				rule = append(rule, "max:"+limit)
			}
			rules[prefix+"retention_"+key+"_"+where] = rule
		}
	}
	fields := []string{}
	for k := range rules {
		if !strings.Contains(k, ".") {
			fields = append(fields, k)
		}
	}
	c.Check(fields, rules, backupMessages)
	v := c.Only(fields...)
	for _, k := range []string{"s3_storage_uuid", "s3_storage_uuids", "backup_now"} {
		delete(v, k)
	}
	return v
}

// The dashboard can enable offsite copies before choosing a destination.
func (c *Ctx) browserDestinations(v map[string]any) {
	if c.Session == nil {
		return
	}
	ids, _ := c.In["s3_storage_uuids"].([]any)
	if c.Has("s3_storage_uuids") && len(ids) == 0 && c.Bool("save_s3", false) {
		panic(app.Invalid("s3_storage_uuids", "Choose at least one backup destination."))
	}
	if c.Bool("save_s3", false) && len(ids) == 0 && !c.Filled("s3_storage_uuid") {
		for _, s := range c.DB.All("s3_storages", "team_id=? AND is_usable=1 ORDER BY name,id", c.Team) {
			if c.Actor.Allow("view", s) {
				c.In["s3_storage_uuids"] = []any{s.UUID()}
				return
			}
		}
		c.In["save_s3"] = false
		v["save_s3"] = false
	}
	if c.Has("save_s3") && !c.Bool("save_s3", false) {
		for _, k := range []string{"save_s3", "disable_local_backup"} {
			c.In[k] = false
			v[k] = false
		}
	}
}

func (c *Ctx) destinations(volume bool, current *store.Row) []*store.Row {
	input, list := c.In["s3_storage_uuids"].([]any)
	primary := c.Str("s3_storage_uuid")
	key := "s3_storage_uuid"
	if list {
		key += "s"
	} else if primary != "" {
		input = []any{primary}
	}
	if !volume && primary != "" && !c.DB.Exists("s3_storages", "uuid = ?", primary) {
		panic(app.Invalid("s3_storage_uuid", "The selected s3 storage uuid is invalid."))
	}
	if primary != "" && !slices.Contains(input, any(primary)) {
		panic(app.Invalid("s3_storage_uuid", "The s3_storage_uuid must be one of the s3_storage_uuids."))
	}
	if len(input) == 0 {
		if volume {
			panic(app.Invalid(key, "Select a usable S3 storage owned by your team."))
		}
		return nil
	}
	out := []*store.Row{}
	for _, uuid := range input {
		v := c.DB.One("s3_storages", "team_id = ? AND uuid = ?", c.Team, uuid)
		if c.Session != nil && list && v == nil && uuid != primary {
			continue
		}
		if volume && (v == nil || !v.Bool("is_usable")) {
			// The browser submits the complete form even for an unrelated edit.
			if c.Session == nil || current == nil || !slices.ContainsFunc(database.Destinations(c.DB, current), func(old *store.Row) bool { return old.UUID() == uuid }) {
				panic(app.Invalid(key, "Select a usable S3 storage owned by your team."))
			}
		}
		if v == nil {
			panic(app.Invalid(key, "The selected S3 storage is invalid for this team."))
		}
		if v.UUID() == primary {
			out = append([]*store.Row{v}, out...)
		} else {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		panic(app.Invalid(key, "Choose a backup destination owned by your team."))
	}
	return out
}
func (c *Ctx) SyncBackup(b *store.Row, v map[string]any, targets []*store.Row, replace bool) []string {
	key := strings.TrimSuffix(b.T.Name, "s")
	var fields []string
	var old []*store.Row
	has := func(rows []*store.Row, r *store.Row) bool {
		return slices.ContainsFunc(rows, func(x *store.Row) bool { return x.ID() == r.ID() })
	}
	if replace {
		v["s3_storage_id"] = nil
		if len(targets) > 0 {
			v["s3_storage_id"] = targets[0].ID()
		}
		if b.ID() != 0 {
			old = database.Destinations(c.DB, b)
			if len(old) != len(targets) || slices.ContainsFunc(old, func(x *store.Row) bool { return !has(targets, x) }) {
				fields = append(fields, "s3_storages")
			}
		}
	}
	b.Fill(v)
	// Keeping a destination that is in use needs no right to the team's credentials.
	if b.T.Name != "scheduled_database_backups" || b.Bool("save_s3") && b.Dirty("save_s3") {
		old = nil
	}
	if replace && slices.ContainsFunc(targets, func(x *store.Row) bool { return !has(old, x) }) {
		c.AuthorizeCreate("credentials", nil)
	}
	for _, col := range b.T.Cols {
		if b.Dirty(col.Name) {
			fields = append(fields, col.Name)
		}
	}
	c.DB.Tx(func(d *store.DB) error {
		d.Save(b)
		if replace {
			d.Exec("DELETE FROM "+key+"_s3_storage WHERE "+key+"_id = ?", b.ID())
			for _, s := range targets {
				d.Create(key+"_s3_storage", map[string]any{key + "_id": b.ID(), "s3_storage_id": s.ID()})
			}
		}
		return nil
	})
	return fields
}

// SaveInstanceSchedule shares retention validation and destination synchronization
// with database backups. Only instance administrators can configure it.
func (c *Ctx) SaveInstanceSchedule(b *store.Row) {
	if c.Team != 0 || b.Int("team_id") != 0 || b.Str("database_type") != "instance" {
		c.Fail(403, "Instance administrators only.")
	}
	ids, ok := c.In["s3_storage_uuids"].([]any)
	if c.Has("s3_storage_uuids") && !ok {
		panic(app.Invalid("s3_storage_uuids", "Choose a list of storage destinations."))
	}
	for _, key := range []string{"destination", "s3_storage_uuid"} {
		if c.Filled(key) {
			ids = append(ids, c.Str(key))
		}
		delete(c.In, key)
	}
	delete(c.In, "s3_storage_uuids")
	v := c.backupInput(false, true)
	var targets []*store.Row
	seen := map[string]bool{}
	for _, id := range ids {
		uuid, ok := id.(string)
		if !ok || seen[uuid] {
			continue
		}
		seen[uuid] = true
		if s := c.DB.One("s3_storages", "team_id=0 AND uuid=? AND type='s3' AND is_usable=1 AND endpoint LIKE 'https://%'", uuid); s != nil {
			targets = append(targets, s)
		}
	}
	if len(ids) > 0 && len(targets) == 0 {
		c.Fail(422, "Choose usable HTTPS S3 destinations.")
	}
	v["save_s3"] = len(targets) > 0
	if c.Bool("disable_local_backup", false) && len(targets) == 0 {
		c.Fail(422, "Choose a destination before disabling local copies.")
	}
	create := b.ID() == 0
	fields := c.SyncBackup(b, v, targets, true)
	if create || len(fields) > 0 {
		event := "updated"
		if create {
			event = "created"
		}
		c.Audit("ui.database.backup_schedule_"+event, card{"team_id": c.Team, "backup_uuid": b.UUID(), "changed_fields": fields})
	}
}

func saveBackup(c *Ctx) (int, any) {
	c.NeedJSON()
	create := c.R.Method == "POST"
	v := c.backupInput(false, create)
	r := c.backupOwner()
	if create {
		c.Authorize("manageBackups", r)
	} else {
		c.Authorize("update", r)
	}
	if c.Session != nil && c.Bool("backup_now", false) {
		c.Authorize("deploy", r)
		if status, _, _ := strings.Cut(r.Str("status"), ":"); status != "running" {
			c.Fail(422, "The database must be running to start a backup.")
		}
	}
	if c.Bool("backup_now", false) && !can(c.Actor.Token, "deploy") && !can(c.Actor.Token, "root") {
		c.Fail(403, "Missing required permissions: deploy. A backup that runs now copies the database on the server, so it needs a token with the deploy permission.")
	}
	k, _ := database.Target(c.DB, r)
	if create && slices.Contains([]string{"redis", "keydb", "dragonfly"}, k) {
		c.Fail(422, "Scheduled backups are not supported for this database type.")
	}
	if c.Filled("frequency") && !backupFrequency(c.Str("frequency")) {
		panic(app.Invalid("frequency", "Invalid cron expression or frequency format."))
	}
	if c.Session != nil && (create || !c.Bool("save_s3", false) || c.Has("s3_storage_uuids") || len(database.Destinations(c.DB, c.backupConfig(r))) == 0) {
		c.browserDestinations(v)
	}
	targets := c.destinations(false, nil)
	replace := c.Has("s3_storage_uuids") || c.Filled("s3_storage_uuid")
	var b *store.Row
	if create {
		b = c.DB.New("scheduled_database_backups", map[string]any{"team_id": c.Team, "database_type": app.Class(r.T.Name), "database_id": r.ID(), "save_s3": false, "dump_all": database.DefaultDumpAll(c.DB, r)})
		if !c.Filled("databases_to_backup") {
			if key := map[string]string{"postgresql": "postgres_db", "mysql": "mysql_database", "mariadb": "mariadb_database", "clickhouse": "clickhouse_db"}[k]; key != "" && r.Has(key) {
				v["databases_to_backup"] = r.Str(key)
			}
		}
	} else {
		b = c.backupConfig(r)
		old := database.Destinations(c.DB, b)
		if !replace {
			targets = old
		} else if !c.Has("s3_storage_uuids") && len(targets) > 0 {
			if i := slices.IndexFunc(old, func(s *store.Row) bool { return s.ID() == targets[0].ID() }); i >= 0 {
				targets = append(targets, slices.Delete(old, i, i+1)...)
			}
		}
	}
	save := c.Bool("save_s3", b.Bool("save_s3"))
	if save && !b.Bool("save_s3") && !replace {
		c.AuthorizeCreate("credentials", nil)
	}
	if save && len(targets) == 0 {
		panic(app.Invalid("s3_storage_uuid", "The s3_storage_uuid or s3_storage_uuids field is required when save_s3 is true."))
	}
	if !save && c.Bool("disable_local_backup", false) {
		panic(app.Invalid("disable_local_backup", "Local backups can only be disabled when save_s3 is true."))
	}
	if !save {
		v["disable_local_backup"] = false
	}
	if input := store.String(v["databases_to_backup"]); input != "" {
		for _, entry := range strings.Split(input, "|") {
			name, collections, _ := strings.Cut(entry, ":")
			if err := valid.ShellPath(name, "database name"); err != nil {
				panic(app.Invalid("databases_to_backup", err.Error()))
			}
			if err := valid.ShellPath(collections, "collection name"); err != nil {
				panic(app.Invalid("databases_to_backup", err.Error()))
			}
		}
	}
	fields := c.SyncBackup(b, v, targets, replace)
	if create || len(fields) > 0 {
		event := "updated"
		if create {
			event = "created"
		}
		c.Audit("api.database.backup_schedule_"+event, map[string]any{"team_id": c.Team, "database_uuid": r.UUID(), "backup_uuid": b.UUID(), "changed_fields": fields})
	}
	if c.Bool("backup_now", false) {
		c.Jobs.Push("database_backup", map[string]any{"id": b.ID()})
		c.Audit("api.database.backup_started", map[string]any{"team_id": c.Team, "database_uuid": r.UUID(), "schedule_uuid": b.UUID()})
	}
	if create {
		return 201, map[string]any{"uuid": b.UUID(), "message": "Backup configuration created successfully."}
	}
	return 200, msg("Database backup configuration updated")
}

func (c *Ctx) volumeBackup(area string) (int, any) {
	method := c.R.Method
	if method == "PUT" {
		c.NeedJSON()
	}
	if method == "POST" {
		c.requireDatabaseDeploy()
	}
	if method == "GET" {
		c.Check(nil, valid.Rules{"page": {"integer", "min:1"}, "per_page": {"integer", "min:1", "max:100"}})
	}
	tables := []string{area}
	if area == "databases" {
		tables = access.DatabaseTables
	}
	r := c.find(c.Param("uuid"), tables...)
	if r == nil {
		if method == "GET" || method == "DELETE" {
			c.Fail(404, "Resource not found.")
		}
		c.Fail(404, app.Headline(strings.TrimSuffix(area, "s"))+" not found.")
	}
	ability := map[string]string{"PUT": "update", "POST": "update", "GET": "view", "DELETE": "delete"}[method]
	c.Authorize(ability, r)
	if c.Bool("stop_during_backup", false) && !can(c.Actor.Token, "deploy") && !can(c.Actor.Token, "root") {
		c.Fail(403, "Missing required permissions: deploy. A backup that stops the containers needs a token with the deploy permission.")
	}
	var storage *store.Row
	for _, table := range []string{"local_persistent_volumes", "local_file_volumes"} {
		v := c.DB.One(table, "uuid = ?", c.Param("storage_uuid"))
		if v == nil {
			continue
		}
		owner := app.Morph(c.DB, v, "resource")
		if owner != nil && (owner.T.Name == r.T.Name && owner.ID() == r.ID() || area == "services" && (owner.T.Name == "service_applications" || owner.T.Name == "service_databases") && owner.Int("service_id") == r.ID()) {
			storage = v
			break
		}
	}
	if storage == nil {
		c.Fail(404, "Storage not found.")
	}
	b := c.DB.One("scheduled_volume_backups", "backupable_id = ? AND backupable_type = ? AND team_id = ?", storage.ID(), app.Class(storage.T.Name), c.Team)
	if method == "POST" && b == nil && c.Session != nil {
		c.Authorize("deploy", r)
		if storage.T.Name == "local_file_volumes" && (!storage.Bool("is_directory") || storage.Bool("is_host_file")) {
			c.Fail(422, "Only directory file storages can be backed up.")
		}
		c.DB.Tx(func(d *store.DB) error {
			b = d.One("scheduled_volume_backups", "backupable_id=? AND backupable_type=? AND team_id=?", storage.ID(), app.Class(storage.T.Name), c.Team)
			if b == nil {
				b = d.Create("scheduled_volume_backups", map[string]any{"backupable_type": app.Class(storage.T.Name), "backupable_id": storage.ID(), "team_id": c.Team, "frequency": "daily", "enabled": false, "save_s3": false})
			}
			return nil
		})
	}
	if method != "PUT" && b == nil {
		c.Fail(404, "Storage backup schedule not found.")
	}
	switch method {
	case "PUT":
		v := c.backupInput(true, true)
		if !backupFrequency(c.Str("frequency")) {
			panic(app.Invalid("frequency", "The frequency must be a valid cron or human expression."))
		}
		c.browserDestinations(v)
		if c.Bool("disable_local_backup", false) && !c.Bool("save_s3", false) {
			panic(app.Invalid("disable_local_backup", "Local backups can only be disabled when S3 backups are enabled."))
		}
		var targets []*store.Row
		if selected, _ := c.In["s3_storage_uuids"].([]any); c.Bool("save_s3", false) || c.Session != nil && len(selected) > 0 {
			targets = c.destinations(true, b)
		}
		kind := "persistent"
		if storage.T.Name == "local_file_volumes" {
			kind = "directory"
			if !storage.Bool("is_directory") || storage.Bool("is_host_file") {
				panic(app.Invalid("storage_uuid", "Only directory file storages can be backed up."))
			}
		}
		status, message := 200, "Storage backup schedule updated."
		if b == nil {
			status, message = 201, "Storage backup schedule created."
			b = c.DB.New("scheduled_volume_backups", map[string]any{"backupable_type": app.Class(storage.T.Name), "backupable_id": storage.ID(), "team_id": c.Team})
		}
		for _, key := range strings.Fields("enabled save_s3 disable_local_backup stop_during_backup") {
			v[key] = c.Bool(key, key == "enabled")
		}
		for _, where := range []string{"locally", "s3"} {
			for _, part := range []string{"amount", "days", "max_storage"} {
				key := "retention_" + part + "_" + where
				if !c.Has(key) {
					v[key] = 0
					if part == "amount" {
						v[key] = 7
					}
				}
			}
		}
		fields := c.SyncBackup(b, v, targets, true)
		if status == 201 || len(fields) > 0 {
			c.Audit("api.volume_backup.schedule_set", card{"team_id": c.Team, "resource_type": resourceKind(r), "resource_uuid": r.UUID(), "storage_uuid": storage.UUID(), "backup_uuid": b.UUID(), "created": status == 201, "changed_fields": fields})
		}
		delete(v, "s3_storage_id")
		v["uuid"], v["message"], v["storage_type"], v["storage_uuid"] = b.UUID(), message, kind, storage.UUID()
		v["timeout"], v["missing_backup_notification_days"] = b.Int("timeout"), b.Int("missing_backup_notification_days")
		if status == 201 && !c.Has("timeout") {
			v["timeout"] = nil
		}
		ids := []string{}
		for _, t := range targets {
			ids = append(ids, t.UUID())
		}
		v["s3_storage_uuid"], v["s3_storage_uuids"] = nil, ids
		if len(ids) > 0 {
			v["s3_storage_uuid"] = ids[0]
		}
		return status, v
	case "DELETE":
		c.NeedPassword()
		local, offsite := true, true
		if c.Session != nil {
			local, offsite = c.Bool("delete_local", true), c.Bool("delete_s3", true)
		}
		if err := database.DeleteVolumeSchedule(c.R.Context(), c.App, app.ServerOf(c.DB, r), b, local, offsite); err != nil {
			c.Fail(409, err.Error())
		}
		c.Audit("api.volume_backup.schedule_deleted", card{"team_id": c.Team, "resource_type": resourceKind(r), "resource_uuid": r.UUID(), "storage_uuid": storage.UUID(), "backup_uuid": b.UUID()})
		if !local || !offsite {
			return 200, msg("Storage backup schedule deleted.")
		}
		return 200, msg("Storage backup schedule and archives deleted.")
	case "POST":
		id := store.NewID()
		c.Jobs.Push("volume_backup", map[string]any{"id": b.ID(), "execution_uuid": id})
		return 200, map[string]any{"uuid": b.UUID(), "message": "Storage backup queued.", "execution_uuid": id}
	}
	page, per := max(1, store.ToInt(c.In["page"])), store.ToInt(c.In["per_page"])
	if per == 0 {
		per = 50
	}
	rows := c.DB.All("scheduled_volume_backup_executions", "scheduled_volume_backup_id = ? ORDER BY created_at DESC, id DESC", b.ID())
	out := []any{}
	for i, x := range rows {
		if int64(i)/per != page-1 {
			continue
		}
		item := map[string]any{}
		for _, k := range strings.Fields("uuid status size filename s3_uploaded local_storage_deleted s3_storage_deleted") {
			item[k] = x.Get(k)
		}
		for _, k := range []string{"created_at", "finished_at"} {
			item[k] = nil
			if !x.Null(k) {
				item[k] = x.Time(k).Format("2006-01-02T15:04:05-07:00")
			}
		}
		if c.Sensitive {
			item["message"] = nil
			if !x.Null("message") {
				item["message"] = env.RedactText(x.Str("message"), nil, nil)
			}
		}
		out = append(out, item)
	}
	return 200, map[string]any{"uuid": b.UUID(), "storage_uuid": storage.UUID(), "message_included": c.Sensitive, "executions": out, "page": page, "per_page": per, "total": len(rows)}
}
