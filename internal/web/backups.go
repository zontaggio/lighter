package web

import (
	"math"
	"mime"
	"net/http"
	"net/url"
	pathpkg "path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"jangada/internal/api"
	"jangada/internal/app"
	"jangada/internal/database"
	"jangada/internal/store"
)

func storageOptions(c *api.Ctx) []Option {
	var options []Option
	for _, s := range c.DB.All("s3_storages", "team_id=? AND is_usable=1 ORDER BY name", c.Team) {
		if c.Actor.Allow("view", s) {
			options = append(options, Option{Value: s.UUID(), Label: s.Str("name")})
		}
	}
	return options
}
func storageEndpoint(r *store.Row) string {
	raw := r.Str("endpoint")
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	if u.User == nil {
		return raw
	}
	u.User = nil
	return u.String()
}
func storageList(c *api.Ctx) *Page {
	wholeTeam(c)
	p := &Page{Title: "Storages", Live: true}
	cards := Cards{Empty: "No backup storages yet."}
	for _, s := range c.DB.All("s3_storages", "team_id=? ORDER BY name", c.Team) {
		if c.Actor.Allow("view", s) {
			cards.Items = append(cards.Items, Card{Title: s.Str("name"), URL: "/storages/" + s.UUID(), Note: storageEndpoint(s), Badges: []any{storageState(s)}})
		}
	}
	p.Body = []any{cards}
	if c.Actor.Admin(c.Team) {
		for _, k := range strings.Fields("s3 sftp ftps webdav") {
			p.Actions = append(p.Actions, Button{Label: "New " + strings.ToUpper(k), Opens: "new-" + k})
			p.Body = append(p.Body, Dialog{ID: "new-" + k, Title: "New " + strings.ToUpper(k) + " Storage", Body: []any{storageForm(c, c.DB.New("s3_storages", body{"type": k, "region": "us-east-1"}), true)}})
		}
	}
	return p
}
func storageState(r *store.Row) Badge {
	if r.Bool("is_usable") {
		return Badge{"Usable", "ok"}
	}
	return Badge{"Not validated", "warn"}
}
func storageForm(c *api.Ctx, r *store.Row, create bool) Form {
	f := Form{Action: "PATCH /s3-storages/" + r.UUID(), Submit: "Save"}
	if create {
		f.Action = "POST /s3-storages"
		f.Extra = body{"type": r.Str("type")}
		f.Then = "/storages/{uuid}"
		f.Submit = "Create"
	}
	f.Fields = append(dbFields(r, "name description"), Field{Name: "endpoint", Label: "Endpoint", Value: storageEndpoint(r), Required: true})
	f.Fields = append(f.Fields, dbFields(r, "key secret")...)
	if r.Str("type") == "s3" {
		f.Fields = append(f.Fields, dbFields(r, "bucket region use_path_style_endpoint:check skip_tls_verification:check")...)
	}
	if r.Str("type") == "sftp" {
		keys := []Option{{Label: "Password"}}
		var selected string
		for _, k := range c.DB.All("private_keys", "team_id=? AND is_git_related=0", c.Team) {
			keys = append(keys, Option{Label: k.Str("name"), Value: k.UUID()})
			if k.ID() == r.Int("private_key_id") {
				selected = k.UUID()
			}
		}
		f.Fields = append(f.Fields, Field{Name: "private_key_uuid", Label: "Private key", Type: "select", Options: keys, Value: selected})
	}
	return f
}
func storagePage(c *api.Ctx) *Page {
	wholeTeam(c)
	r := c.DB.One("s3_storages", "team_id=? AND uuid=?", c.Team, c.Param("uuid"))
	if r == nil {
		c.Fail(404, "Storage not found.")
	}
	c.Authorize("view", r)
	p := &Page{Title: r.Str("name"), Crumbs: []Link{{Label: "Storages", URL: "/storages"}}, Note: storageState(r), Live: true}
	path := "/s3-storages/" + r.UUID()
	if c.Actor.Allow("update", r) && c.Actor.Admin(c.Team) {
		f := storageForm(c, r, false)
		validate := Button{Label: "Validate", Action: "POST " + path + "/validate"}
		if r.Str("type") == "s3" {
			f.Fields = append(f.Fields, validate)
		} else {
			p.Actions = []any{validate}
		}
		p.Body = append(p.Body, f)
	}
	targets := []Option{{Label: "Choose a change"}, {Label: "Remove this storage", Value: "remove"}}
	if c.Actor.Allow("update", r) {
		for _, dest := range c.DB.All("s3_storages", "team_id=? AND id<>? AND is_usable=1 ORDER BY name", c.Team, r.ID()) {
			if c.Actor.Allow("update", dest) {
				targets = append(targets, Option{Label: "Move to " + dest.Str("name"), Value: dest.UUID()})
			}
		}
	}
	table := Table{Head: []string{"Resource", "Frequency", "Destination"}, Empty: "No scheduled backups use this storage."}
	for _, name := range []string{"scheduled_database_backups", "scheduled_volume_backups"} {
		for _, b := range c.DB.All(name, "team_id=? AND save_s3=1", c.Team) {
			for _, d := range database.Destinations(c.DB, b) {
				if d.ID() != r.ID() {
					continue
				}
				if name == "scheduled_database_backups" && b.Str("database_type") == "instance" {
					if c.Team == 0 && c.Actor.InstanceAdmin() {
						table.Rows = append(table.Rows, Row{Cells: []any{Link{Label: "Instance Backup", URL: "/settings/backup"}, b.Str("frequency"), nil}})
					}
					continue
				}
				var res *store.Row
				if name == "scheduled_volume_backups" {
					if volume := app.Morph(c.DB, b, "backupable"); volume != nil {
						res = app.Morph(c.DB, volume, "resource")
					}
				} else {
					res = app.Morph(c.DB, b, "database")
				}
				if res != nil && c.Actor.Allow("view", res) {
					label := res.Str("name")
					kind := "database"
					if name == "scheduled_volume_backups" {
						kind = "volume"
						volume := app.Morph(c.DB, b, "backupable")
						if volume.Has("name") {
							label += " / Volume " + volume.Str("name")
						} else {
							label += " / Directory " + volume.Str("fs_path")
						}
					}
					var action any
					if c.Actor.Allow("update", r) {
						action = Form{Action: "PATCH /ui/storages/" + r.UUID() + "/backups", All: true, Fields: []any{Field{Name: "kind", Type: "hidden", Value: kind}, Field{Name: "schedule", Type: "hidden", Value: b.UUID()}, Field{Name: "destination", Label: "Destination", Type: "select", Options: targets, Required: true}}, Submit: "Apply"}
					}
					table.Rows = append(table.Rows, Row{Cells: []any{label, b.Str("frequency"), action}})
				}
			}
		}
	}
	p.Body = append(p.Body, Section{Title: "Resources", Body: []any{table}})
	if c.Actor.Allow("delete", r) {
		p.Body = append(p.Body, Button{Label: "Delete", Action: "DELETE " + path, Kind: "danger", Then: "/storages", Confirm: &Confirm{Title: "Delete storage?", Password: true}})
	}
	return p
}
func backupForm(x *place, b *store.Row, action string, volume bool) Form {
	prefix := "database_backup_"
	extra := "dump_all:check databases_to_backup"
	if volume {
		prefix = ""
		extra = "stop_during_backup:check"
	}
	fields := dbFields(b, "enabled:check frequency timeout:number missing_backup_notification_days:number "+extra+" save_s3:check disable_local_backup:check")
	var selected []string
	if b.ID() > 0 {
		for _, d := range database.Destinations(x.DB, b) {
			selected = append(selected, d.UUID())
		}
	}
	fields = append(fields, Field{Name: "s3_storage_uuids", Label: "Backup destinations", Type: "many", Options: storageOptions(x.Ctx), Value: selected})
	for _, dest := range []string{"locally", "s3"} {
		var values []any
		for _, key := range []string{"amount", "days", "max_storage"} {
			values = append(values, dbFields(b, prefix+"retention_"+key+"_"+dest+":number")...)
		}
		fields = append(fields, Fold{Label: "Retention " + dest, Fields: values})
	}
	return Form{Action: action, Submit: "Save", All: volume, Fields: fields}
}
func backupTab(x *place) []any {
	path := x.API + "/backups"
	if x.Kind == "service" {
		path = "/ui" + path
	}
	var parts []any
	if x.can("update") {
		b := x.DB.New("scheduled_database_backups", body{"frequency": "daily", "save_s3": false, "enabled": true})
		parts = append(parts, Button{Label: "New Backup", Opens: "backup-" + x.Row.UUID()}, Dialog{ID: "backup-" + x.Row.UUID(), Title: "New Backup", Body: []any{backupForm(x, b, "POST "+path, false)}})
	}
	for _, b := range x.DB.All("scheduled_database_backups", "database_type=? AND database_id=? AND team_id=?", app.Class(x.Row.T.Name), x.Row.ID(), x.Team) {
		parts = append(parts, backupSection(x, b, path+"/"+b.UUID(), false))
	}
	return parts
}
func volumeTab(x *place) []any {
	var parts []any
	for _, table := range []string{"local_persistent_volumes", "local_file_volumes"} {
		where := "resource_type=? AND resource_id=?"
		if x.Kind == "service" {
			where = "(" + where + ") OR (resource_type='App\\Models\\ServiceApplication' AND resource_id IN (SELECT id FROM service_applications WHERE service_id=" + x.Row.Str("id") + ")) OR (resource_type='App\\Models\\ServiceDatabase' AND resource_id IN (SELECT id FROM service_databases WHERE service_id=" + x.Row.Str("id") + "))"
		}
		for _, v := range x.DB.All(table, where, app.Class(x.Row.T.Name), x.Row.ID()) {
			path := x.API + "/storages/" + v.UUID() + "/backups"
			b := x.DB.One("scheduled_volume_backups", "backupable_type=? AND backupable_id=? AND team_id=?", app.Class(table), v.ID(), x.Team)
			if b == nil {
				if !x.can("update") {
					continue
				}
				b = x.DB.New("scheduled_volume_backups", body{"frequency": "daily", "save_s3": false, "enabled": true})
			}
			section := backupSection(x, b, path, true)
			section.Title = v.Str("mount_path")
			parts = append(parts, section)
		}
	}
	if len(parts) == 0 {
		return []any{Text("No persistent storage.")}
	}
	return parts
}
func backupSection(x *place, b *store.Row, path string, volume bool) Section {
	section := Section{Title: b.Str("frequency")}
	if x.can("update") {
		action := "PATCH " + path
		if volume {
			action = "PUT " + path
		}
		section.Body = append(section.Body, backupForm(x, b, action, volume))
	}
	if b.ID() == 0 {
		return section
	}
	if x.can("update") && x.can("deploy") {
		btn := Button{Label: "Backup Now", Action: "PATCH " + path, Body: body{"backup_now": true}}
		if volume {
			btn.Action = "POST " + path + "/run"
			btn.Body = nil
		}
		section.Body = append(section.Body, btn)
	}
	key := strings.TrimSuffix(b.T.Name, "s")
	logs := Table{Head: []string{"Created", "Status", "Size", "Archive", "Actions"}, Empty: "No executions yet."}
	for _, e := range x.DB.All(key+"_executions", key+"_id=? ORDER BY id DESC LIMIT 100", b.ID()) {
		var actions []any
		if x.can("viewSensitive") && e.Str("status") == "success" && (!e.Bool("local_storage_deleted") || database.HasReplica(x.DB, b, e)) {
			actions = append(actions, Button{Label: "Download", URL: "/backups/" + x.Kind + "/" + pathpkg.Base(x.URL) + "/" + b.UUID() + "/" + e.UUID()})
		}
		if !volume && x.can("delete") {
			actions = append(actions, Button{Label: "Delete", Action: "DELETE " + path + "/executions/" + e.UUID(), Confirm: &Confirm{Title: "Delete backup?", Password: true}})
		}
		logs.Rows = append(logs.Rows, Row{Cells: []any{e.Str("created_at"), e.Str("status"), backupSize(e.Int("size")), e.Str("filename"), actions}})
	}
	section.Body = append(section.Body, logs)
	if x.can("delete") {
		section.Body = append(section.Body, Button{Label: "Delete schedule", Action: "DELETE " + path, Kind: "danger", Confirm: &Confirm{Title: "Delete schedule and archives?", Password: true}})
	}
	return section
}

func (s *Server) archivePage(c *api.Ctx) *Page {
	kind := c.Param("kind")
	if kind != "application" && kind != "database" && kind != "service" {
		c.Fail(404, "Resource not found.")
	}
	x := s.placeOf(c, kind)
	c.Authorize("viewSensitive", x.Row)
	for _, key := range []string{"scheduled_database_backup", "scheduled_volume_backup"} {
		b := c.DB.One(key+"s", "team_id=? AND uuid=?", c.Team, c.Param("schedule"))
		if b == nil {
			continue
		}
		var owner *store.Row
		if key == "scheduled_database_backup" {
			owner = app.Morph(c.DB, b, "database")
		} else {
			owner = app.Morph(c.DB, app.Morph(c.DB, b, "backupable"), "resource")
		}
		if owner == nil {
			continue
		}
		if owner.T.Name == "service_applications" || owner.T.Name == "service_databases" {
			owner = c.DB.Find("services", owner.Get("service_id"))
		}
		if owner == nil || owner.T.Name != x.Row.T.Name || owner.ID() != x.Row.ID() {
			continue
		}
		e := c.DB.One(key+"_executions", key+"_id=? AND uuid=? AND status='success'", b.ID(), c.Param("execution"))
		if e == nil {
			continue
		}
		file := e.Str("filename")
		if filepath.Clean(file) != file || !strings.HasPrefix(file, filepath.Clean(c.BasePath)+"/backups/") {
			continue
		}
		if e.Bool("local_storage_deleted") {
			if n, _ := c.Limits.Hit("download:"+c.Actor.User.Str("id"), time.Minute); n > 30 {
				c.Fail(429, "Too many downloads.")
			}
			ok, err := database.StreamReplica(c.R.Context(), c.App, app.ServerOf(c.DB, x.Row), b, e, func(size int64) {
				h := c.W.Header()
				h.Set("Content-Type", "application/octet-stream")
				h.Set("Cache-Control", "private, no-store")
				h.Set("Content-Length", strconv.FormatInt(size, 10))
				h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filepath.Base(file)}))
			}, c.W)
			if err != nil {
				panic(http.ErrAbortHandler)
			}
			if ok {
				return nil
			}
			continue
		}
		return sendArchive(c, app.ServerOf(c.DB, x.Row), "", file, false)
	}
	c.Fail(404, "Backup not found.")
	return nil
}

func serviceBackupTab(x *place) []any {
	var parts []any
	for _, r := range x.DB.All("service_databases", "service_id=? ORDER BY name", x.Row.ID()) {
		kind, _ := database.Target(x.DB, r)
		if !slices.Contains([]string{"postgresql", "mysql", "mariadb", "mongodb", "clickhouse"}, kind) {
			continue
		}
		child := *x
		child.Row = r
		child.API += "/databases/" + r.UUID()
		content := backupTab(&child)
		if kind != "clickhouse" && x.can("update") && x.can("deploy") {
			content = append(content, importTab(&child)...)
		}
		parts = append(parts, Section{Title: r.Str("name"), Body: content})
	}
	if len(parts) == 0 {
		return []any{Text("No supported database found.")}
	}
	return parts
}

func replaceBackupStorage(c *api.Ctx) (int, any) {
	wholeTeam(c)
	lookup := func(uuid string) *store.Row {
		r := c.DB.One("s3_storages", "team_id=? AND uuid=?", c.Team, uuid)
		if r == nil {
			c.Fail(404, "Storage not found.")
		}
		c.Authorize("update", r)
		return r
	}
	source := lookup(c.Param("uuid"))
	table, event := "scheduled_database_backups", "ui.database.backup_schedule_updated"
	if c.Str("kind") == "volume" {
		table, event = "scheduled_volume_backups", "ui.volume_backup.schedule_set"
	} else if c.Str("kind") != "database" {
		c.Fail(422, "Invalid backup kind.")
	}
	b := c.DB.One(table, "team_id=? AND uuid=? AND save_s3=1", c.Team, c.Str("schedule"))
	if b == nil || b.Has("database_type") && b.Str("database_type") == "instance" {
		c.Fail(404, "Backup not found.")
	}
	var dest *store.Row
	if c.Str("destination") != "remove" {
		dest = lookup(c.Str("destination"))
		if !dest.Bool("is_usable") || dest.ID() == source.ID() {
			c.Fail(422, "Choose another usable storage.")
		}
	}
	var targets []*store.Row
	found := false
	seen := map[int64]bool{}
	for _, item := range database.Destinations(c.DB, b) {
		if item.ID() == source.ID() {
			found = true
			item = dest
		}
		if item != nil && !seen[item.ID()] {
			targets = append(targets, item)
			seen[item.ID()] = true
		}
	}
	if !found {
		c.Fail(404, "Backup not found.")
	}
	fields := []string{"s3_storages"}
	v := body{}
	if len(targets) == 0 || targets[0].ID() != b.Int("s3_storage_id") {
		fields = append(fields, "s3_storage_id")
	}
	if len(targets) == 0 {
		fields = append(fields, "save_s3")
		v["save_s3"] = false
		if b.Bool("disable_local_backup") {
			v["disable_local_backup"] = false
			fields = append(fields, "disable_local_backup")
		}
	}
	c.SyncBackup(b, v, targets, true)
	c.Audit(event, body{"backup_uuid": b.UUID(), "changed_fields": fields})
	return 200, body{}
}

func backupSize(size int64) string {
	v := float64(size)
	for _, unit := range []string{"B", "KB", "MB", "GB", "TB"} {
		if v < 1024 || unit == "TB" {
			return strconv.FormatFloat(math.Round(v*100)/100, 'f', -1, 64) + " " + unit
		}
		v /= 1024
	}
	return ""
}
