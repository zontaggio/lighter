package web

import (
	"fmt"
	"mime"
	"net/http"
	"net/url"
	pathpkg "path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/database"
	"github.com/zontaggio/lighter/internal/env"
	"github.com/zontaggio/lighter/internal/store"

	"golang.org/x/crypto/ssh"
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

// storageKinds holds the icon and the note of each kind of storage.
var storageKinds = map[string][2]string{
	"s3":     {"archive", "Amazon S3, Cloudflare R2, MinIO, and others like them"},
	"sftp":   {"key-round", "A directory on any server with SSH"},
	"ftps":   {"lock", "A file server with TLS"},
	"webdav": {"cloud", "Nextcloud, ownCloud, and others"},
}

func storageList(c *api.Ctx) *Page {
	wholeTeam(c)
	p := &Page{Title: "Storages", Live: true}
	cards := Cards{}
	for _, s := range c.DB.All("s3_storages", "team_id=? ORDER BY name", c.Team) {
		if c.Actor.Allow("view", s) {
			cards.Items = append(cards.Items, Card{Title: s.Str("name"), URL: "/storages/" + s.UUID(), Note: storageEndpoint(s), Badges: []any{storageState(s)}})
		}
	}
	p.Note = Text("Where backups are kept away from the server.")
	if len(cards.Items) > 0 {
		p.Body = []any{cards}
	} else {
		p.Body = []any{Text("No backup storages yet.")}
	}
	if c.Actor.Admin(c.Team) {
		var add Tiles
		for _, k := range strings.Fields("s3 sftp ftps webdav") {
			add = append(add, Tile{Button: Button{Label: "New " + strings.ToUpper(k), Opens: "new-" + k, Logo: icon(storageKinds[k][0])}, Note: storageKinds[k][1]})
			p.Body = append(p.Body, Dialog{ID: "new-" + k, Title: "New " + strings.ToUpper(k) + " Storage", Body: []any{storageForm(c, c.DB.New("s3_storages", body{"type": k, "region": "us-east-1"}), true)}})
		}
		p.Body = append(p.Body, Section{Title: "Add a storage", Body: []any{add}})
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
	if r.Str("type") == "sftp" && !r.Blank("sftp_host_key") {
		if key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(r.Str("sftp_host_key"))); err == nil {
			p.Body = append(p.Body, Text("Host key fingerprint: "+ssh.FingerprintSHA256(key)))
		}
	}
	if c.Actor.Allow("update", r) && c.Actor.Admin(c.Team) {
		f := storageForm(c, r, false)
		validate := Button{Label: "Validate", Action: "POST " + path + "/validate"}
		if r.Str("type") == "s3" {
			f.Fields = append(f.Fields, validate)
		} else {
			p.Actions = []any{validate}
			if r.Str("type") == "sftp" && !r.Blank("sftp_host_key") {
				p.Actions = append(p.Actions, Button{Label: "Reset host key", Action: "POST /ui/storages/" + r.UUID() + "/reset-host-key", Confirm: &Confirm{Title: "Reset the trusted SFTP host key?"}})
			}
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
					if b.Str("database_type") == "instance" {
						table.Rows = append(table.Rows, Row{Cells: []any{"Instance", b.Str("frequency")}})
						continue
					}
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
	extra := "dump_all:check"
	if volume {
		prefix = ""
		extra = "stop_during_backup:check"
	}
	fields := dbFields(b, "enabled:check frequency timeout:number missing_backup_notification_days:number "+extra+" save_s3:check disable_local_backup:check")
	done := ""
	if !volume {
		if kind, _ := database.Target(x.DB, x.Row); x.Kind != "service" || kind != "mongodb" {
			fields = append(fields, Field{Name: "databases_to_backup", Label: "Databases to back up", Value: b.Get("databases_to_backup")})
		}
		if b.ID() > 0 {
			done = "Backup updated successfully."
		}
	}
	options := storageOptions(x.Ctx)
	if len(options) == 0 && b.Bool("save_s3") {
		fields = append(fields, Alert{Kind: "warn", Text: "No validated S3 storage is available."})
	}
	var selected []string
	if b.ID() > 0 {
		for _, d := range database.Destinations(x.DB, b) {
			selected = append(selected, d.UUID())
			if !d.Bool("is_usable") && x.Actor.Allow("view", d) {
				options = append(options, Option{Value: d.UUID(), Label: d.Str("name") + " (unavailable)"})
			}
		}
	}
	if (volume || b.ID() > 0) && len(selected) == 0 && len(options) > 0 {
		selected = append(selected, options[0].Value)
	}
	fields = append(fields, Field{Name: "s3_storage_uuids", Label: "Backup destinations", Type: "many", Options: options, Value: selected})
	return Form{Action: action, Submit: "Save", Done: done, Auto: b.ID() > 0, All: volume, Fields: retentionFields(fields, b, prefix)}
}
func retentionFields(fields []any, b *store.Row, prefix string) []any {
	for _, dest := range []string{"locally", "s3"} {
		var values []any
		for _, key := range []string{"amount", "days", "max_storage"} {
			values = append(values, dbFields(b, prefix+"retention_"+key+"_"+dest+":number")...)
		}
		fields = append(fields, Fold{Label: map[string]string{"locally": "Retention on this server", "s3": "Retention on S3"}[dest], Fields: values})
	}
	return fields
}
func backupTab(x *place) []any {
	path := x.API + "/backups"
	if x.Kind == "service" {
		path = "/ui" + path
	}
	var parts []any
	if x.can("update") {
		b := x.DB.New("scheduled_database_backups", body{"frequency": "daily", "save_s3": false, "enabled": true, "dump_all": database.DefaultDumpAll(x.DB, x.Row)})
		parts = append(parts, Button{Label: "New Backup", Opens: "backup-" + x.Row.UUID()}, Dialog{ID: "backup-" + x.Row.UUID(), Title: "New Backup", Body: []any{backupForm(x, b, "POST "+path, false)}})
	}
	summaries := map[int64]Text{}
	for _, row := range x.DB.Rows(`SELECT b.id, count(e.id),
 (SELECT status FROM scheduled_database_backup_executions WHERE scheduled_database_backup_id=b.id ORDER BY created_at DESC,id DESC LIMIT 1)
 FROM scheduled_database_backups b JOIN scheduled_database_backup_executions e ON e.scheduled_database_backup_id=b.id
 WHERE b.database_type=? AND b.database_id=? AND b.team_id=? GROUP BY b.id`, app.Class(x.Row.T.Name), x.Row.ID(), x.Team) {
		summaries[store.ToInt(row[0])] = Text(fmt.Sprintf("Executions: %v · Latest: %v", row[1], row[2]))
	}
	if x.Kind == "database" && len(summaries) > 1 && x.R.URL.Query().Get("schedule") == "" && x.can("delete") {
		for _, filter := range []string{"failed", "deleted"} {
			label := "Clear " + filter + " entries across all schedules"
			parts = append(parts, Button{Label: label, Action: "DELETE /ui" + path + "/history/" + filter, Confirm: &Confirm{Title: label + "?"}})
		}
	}
	for _, b := range x.DB.All("scheduled_database_backups", "database_type=? AND database_id=? AND team_id=?", app.Class(x.Row.T.Name), x.Row.ID(), x.Team) {
		if id := x.R.URL.Query().Get("schedule"); id != "" && id != b.UUID() {
			continue
		}
		section := backupSection(x, b, path+"/"+b.UUID(), false)
		if note, ok := summaries[b.ID()]; ok {
			section.Note = note
		}
		parts = append(parts, section)
	}
	return parts
}
func volumeTab(x *place) []any {
	var targets []Section
	for _, table := range []string{"local_persistent_volumes", "local_file_volumes"} {
		where := "resource_type=? AND resource_id=?"
		if x.Kind == "service" {
			where = "(" + where + ") OR (resource_type='App\\Models\\ServiceApplication' AND resource_id IN (SELECT id FROM service_applications WHERE service_id=" + x.Row.Str("id") + ")) OR (resource_type='App\\Models\\ServiceDatabase' AND resource_id IN (SELECT id FROM service_databases WHERE service_id=" + x.Row.Str("id") + "))"
		}
		for _, v := range x.DB.All(table, where, app.Class(x.Row.T.Name), x.Row.ID()) {
			if table == "local_file_volumes" && (!v.Bool("is_directory") || v.Bool("is_host_file")) {
				continue
			}
			if id := x.R.URL.Query().Get("storage"); id != "" && id != v.UUID() {
				continue
			}
			path := x.API + "/storages/" + v.UUID() + "/backups"
			b := x.DB.One("scheduled_volume_backups", "backupable_type=? AND backupable_id=? AND team_id=?", app.Class(table), v.ID(), x.Team)
			if id := x.Param("schedule"); id != "" && (b == nil || id != b.UUID()) {
				continue
			}
			if b == nil {
				if !x.can("update") {
					continue
				}
				b = x.DB.New("scheduled_volume_backups", body{"frequency": "daily", "save_s3": false, "enabled": true})
			}
			section := backupSection(x, b, path, true)
			section.Title = v.Str("mount_path")
			if table == "local_persistent_volumes" && !v.Blank("name") {
				section.Title = v.Str("name") + " · " + section.Title
			}
			if x.Kind == "application" && b.ID() > 0 && x.Param("schedule") == "" {
				section.Body = append(section.Body, Link{Label: "Schedule settings", URL: x.URL + "/backups/" + b.UUID()}, Link{Label: "Executions", URL: x.URL + "/backups/" + b.UUID() + "/executions"})
			}
			targets = append(targets, section)
		}
	}
	if len(targets) == 0 {
		if x.Param("schedule") != "" {
			x.Fail(404, "Schedule not found.")
		}
		return []any{Text("No persistent storage.")}
	}
	slices.SortStableFunc(targets, func(a, b Section) int { return strings.Compare(a.Title, b.Title) })
	next := "desc"
	if x.R.URL.Query().Get("target") == "desc" {
		slices.Reverse(targets)
		next = "asc"
	}
	parts := []any{Button{Label: "Sort by target", URL: x.R.URL.Path + "?target=" + next}}
	for _, section := range targets {
		parts = append(parts, section)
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
		if volume && x.can("update") && x.can("deploy") {
			section.Body = append(section.Body, Button{Label: "Backup Now", Action: "POST " + path + "/run"})
		}
		return section
	}
	if !b.Bool("save_s3") {
		section.Body = append(section.Body, Text("Local only"))
	} else if len(database.Destinations(x.DB, b)) == 0 {
		section.Body = append(section.Body, Alert{Kind: "warn", Text: "Unavailable"})
	}
	if x.can("update") && x.can("deploy") {
		btn := Button{Label: "Backup Now", Action: "PATCH " + path, Body: body{"backup_now": true}}
		if volume {
			btn.Action = "POST " + path + "/run"
			btn.Body = nil
		} else if status, _, _ := strings.Cut(x.Row.Str("status"), ":"); status != "running" {
			btn.Off = "Start the database before running a backup."
		}
		section.Body = append(section.Body, btn)
	}
	key := strings.TrimSuffix(b.T.Name, "s")
	logs := Table{Head: []string{"Created", "Finished", "Status", "Size", "Archive", "Copies", "Output", "Actions"}, Empty: "No executions yet."}
	zone := time.UTC
	if server := app.ServerOf(x.DB, x.Row); server != nil {
		if st := app.SettingsOf(x.DB, server); st != nil {
			if loc, err := time.LoadLocation(st.Str("server_timezone")); err == nil {
				zone = loc
			}
		}
	}
	canRead := x.can("viewSensitive")
	var known, locked []string
	if canRead {
		known, locked = env.New(x.DB, x.Row).LogSecrets(x.DB.All("environment_variables", "resourceable_type=? AND resourceable_id=?", app.Class(x.Row.T.Name), x.Row.ID()), false)
	}
	const limit = 25
	q := x.R.URL.Query()
	page := 1
	if q.Get("schedule") == b.UUID() {
		page = max(1, min(1000000, int(store.ToInt(q.Get("page")))))
	}
	rows := x.DB.All(key+"_executions", key+"_id=? ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?", b.ID(), limit+1, (page-1)*limit)
	reps := map[int64][]*store.Row{}
	storages := map[int64]*store.Row{}
	if len(rows) > 0 {
		table := strings.TrimPrefix(key, "scheduled_") + "_s3_replicas"
		for _, copy := range x.DB.All(table, "execution_id IN (SELECT id FROM "+key+"_executions WHERE "+key+"_id=? ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?) ORDER BY id", b.ID(), limit, (page-1)*limit) {
			id := copy.Int("execution_id")
			reps[id] = append(reps[id], copy)
			if sid := copy.Int("s3_storage_id"); sid > 0 && storages[sid] == nil {
				if s := x.DB.One("s3_storages", "id=? AND team_id=?", sid, x.Team); s != nil {
					storages[sid] = s
					locked = append(locked, s.Str("key"), s.Str("secret"))
				}
			}
		}
	}
	for _, e := range rows[:min(len(rows), limit)] {
		var actions []any
		if x.can("manageBackups") && e.Str("status") == "success" && (!e.Bool("local_storage_deleted") || database.HasReplica(x.DB, b, e) || len(reps[e.ID()]) == 0 && e.Bool("s3_uploaded") && !e.Bool("s3_storage_deleted")) {
			button := Button{Label: "Download", URL: "/backups/" + x.Kind + "/" + pathpkg.Base(x.URL) + "/" + b.UUID() + "/" + e.UUID()}
			if !e.Bool("local_storage_deleted") && x.Settings().Int("file_download_s3_storage_id") > 0 && e.Int("size") <= 5<<30 {
				button.Action, button.URL = "POST /ui"+button.URL+"/prepare", ""
			}
			actions = append(actions, button)
		}
		if !volume && x.can("delete") {
			actions = append(actions, Button{Label: "Delete", Action: "DELETE " + path + "/executions/" + e.UUID(), Confirm: &Confirm{Title: "Delete backup?", Password: true}})
		}
		message := ""
		if canRead {
			message = env.RedactText(e.Str("message"), known, locked)
		}
		var copies []any
		for _, rep := range reps[e.ID()] {
			name := "Deleted storage"
			if s := storages[rep.Int("s3_storage_id")]; s != nil {
				name = s.Str("name")
			}
			state := "Failed"
			switch {
			case rep.Bool("s3_storage_deleted"):
				state = "Deleted"
			case rep.Bool("s3_uploaded"):
				state = "Uploaded"
			case rep.Null("s3_uploaded"):
				state = "Pending"
			case canRead && !rep.Blank("message"):
				state += " · " + env.RedactText(rep.Str("message"), known, locked)
			}
			copies = append(copies, Text(name+" · "+state))
		}
		finished := ""
		if !e.Null("finished_at") {
			end := e.Time("finished_at")
			finished = end.In(zone).Format("2006-01-02 15:04:05 MST")
			age := store.Now().Sub(end)
			for _, unit := range []struct {
				duration time.Duration
				name     string
			}{{24 * time.Hour, "day"}, {time.Hour, "hour"}, {time.Minute, "minute"}, {time.Second, "second"}} {
				if age >= unit.duration {
					finished += " (" + plural(int64(age/unit.duration), unit.name) + " ago)"
					break
				}
			}
		}
		if volume && e.Bool("recovery_needs_attention") {
			label := map[string]string{"s3_auth": "S3 credentials", "s3_bucket": "S3 bucket", "remote_command": "remote command"}[e.Str("recovery_error")]
			if label == "" {
				label = "recovery failed"
			}
			actions = append(actions, Text("Needs attention ("+label+")"))
			if x.can("deploy") && x.can("update") {
				actions = append(actions, Button{Label: "Retry recovery", Action: "POST /ui/backups/volume/" + b.UUID() + "/" + e.UUID() + "/recover", Confirm: &Confirm{Title: "Retry volume recovery?", Password: true}})
			}
		}
		logs.Rows = append(logs.Rows, Row{Cells: []any{e.Time("created_at").In(zone).Format("2006-01-02 15:04:05 MST"), finished, e.Str("status"), formatBytes(e.Int("size"), 2), e.Str("filename"), copies, message, actions}})
	}
	section.Body = append(section.Body, logs)
	if !volume && x.can("delete") && len(rows) > 0 {
		for _, filter := range []string{"failed", "deleted"} {
			label := "Clear " + filter + " entries"
			section.Body = append(section.Body, Button{Label: label, Action: "DELETE /ui" + strings.TrimPrefix(path, "/ui") + "/history/" + filter, Confirm: &Confirm{Title: label + "?"}})
		}
	}
	for _, link := range []struct {
		label string
		n     int
		show  bool
	}{{"Newer", page - 1, page > 1}, {"Older", page + 1, len(rows) > limit}} {
		if link.show {
			q.Set("schedule", b.UUID())
			q.Set("page", strconv.Itoa(link.n))
			section.Body = append(section.Body, Button{Label: link.label, URL: x.R.URL.Path + "?" + q.Encode()})
		}
	}
	if x.can("delete") {
		confirm := &Confirm{Title: "Delete schedule and archives?", Password: true}
		if volume {
			confirm.Checks = []Field{{Name: "delete_local", Label: "Delete local archives", Value: true}, {Name: "delete_s3", Label: "Delete offsite archives", Value: true}}
		}
		section.Body = append(section.Body, Button{Label: "Delete schedule", Action: "DELETE " + path, Kind: "danger", Confirm: confirm})
	}
	return section
}

func (s *Server) archive(c *api.Ctx) (*store.Row, *store.Row, *store.Row) {
	kind := c.Param("kind")
	if kind != "application" && kind != "database" && kind != "service" {
		c.Fail(404, "Resource not found.")
	}
	// Check the owning team's policy without changing the session for a download.
	var schedule *store.Row
	for _, table := range []string{"scheduled_database_backups", "scheduled_volume_backups"} {
		if b := c.DB.ByUUID(table, c.Param("schedule")); b != nil {
			schedule = b
			team := b.Int("team_id")
			if !c.Actor.Member(team) {
				c.Fail(404, "Backup not found.")
			}
			c.Team = team
			if c.NeedsTwoFactor() {
				c.Fail(403, "This team requires two-factor authentication.")
			}
			break
		}
	}
	if schedule == nil {
		c.Fail(404, "Backup not found.")
	}
	x := s.placeOf(c, kind)
	c.Authorize("manageBackups", x.Row)
	b := schedule
	key := strings.TrimSuffix(b.T.Name, "s")
	var owner *store.Row
	if key == "scheduled_database_backup" {
		owner = app.Morph(c.DB, b, "database")
	} else {
		owner = app.Morph(c.DB, app.Morph(c.DB, b, "backupable"), "resource")
	}
	if owner == nil {
		c.Fail(404, "Backup not found.")
	}
	if owner.T.Name == "service_applications" || owner.T.Name == "service_databases" {
		owner = c.DB.Find("services", owner.Get("service_id"))
	}
	if owner == nil || owner.T.Name != x.Row.T.Name || owner.ID() != x.Row.ID() {
		c.Fail(404, "Backup not found.")
	}
	e := c.DB.One(key+"_executions", key+"_id=? AND uuid=? AND status='success'", b.ID(), c.Param("execution"))
	if e == nil {
		c.Fail(404, "Backup not found.")
	}
	file := e.Str("filename")
	if filepath.Clean(file) != file || !strings.HasPrefix(file, filepath.Clean(c.BasePath)+"/backups/") {
		c.Fail(404, "Backup not found.")
	}
	return app.ServerOf(c.DB, x.Row), b, e
}

func (s *Server) prepareBackup(c *api.Ctx) (int, any) {
	server, b, e := s.archive(c)
	requireArchiveKey(c, server)
	path := "/backups/" + c.Param("kind") + "/" + c.Param("uuid") + "/" + b.UUID() + "/" + e.UUID()
	if e.Bool("local_storage_deleted") || e.Int("size") > 5<<30 || c.Settings().Int("file_download_s3_storage_id") == 0 {
		return 200, body{"redirect": path}
	}
	file := e.Str("filename")
	if n, ok := archiveSize(c.R.Context(), c, server, file); !ok || n > 5<<30 {
		return 200, body{"redirect": path}
	}
	id := s.queueDownload(c, body{"server_id": server.ID(), "path": file, "download_name": filepath.Base(file), "archive": b.UUID() + "/" + e.UUID()})
	return 200, body{"redirect": path + "?download=" + id}
}

func (s *Server) archivePage(c *api.Ctx) *Page {
	server, b, e := s.archive(c)
	file := e.Str("filename")
	if id := c.R.URL.Query().Get("download"); id != "" {
		c.W.Header().Set("Cache-Control", "private, no-store")
		d := database.FileDownload(c.App, c.Actor.User.ID(), id)
		if d == nil {
			return &Page{Title: "Preparing download", Live: true, Body: []any{Button{Label: "Check download", URL: c.R.URL.RequestURI()}}}
		}
		if d.Archive != b.UUID()+"/"+e.UUID() {
			c.Fail(404, "Backup not found.")
		}
		if d.URL == "" {
			return &Page{Title: "Download failed", Body: []any{Alert{Kind: "bad", Text: d.Message}, Button{Label: "Download directly", URL: c.R.URL.Path}}}
		}
		http.Redirect(c.W, c.R, d.URL, http.StatusFound)
		return nil
	}
	if e.Bool("local_storage_deleted") {
		if n, _ := c.Limits.Hit("download:"+c.Actor.User.Str("id"), time.Minute); n > 30 {
			c.Fail(429, "Too many downloads.")
		}
		if link := database.ArchiveURL(c.App, b, e); link != "" {
			c.W.Header().Set("Cache-Control", "private, no-store")
			http.Redirect(c.W, c.R, link, http.StatusFound)
			return nil
		}

		requireArchiveKey(c, server)
		ok, err := database.StreamReplica(c.R.Context(), c.App, server, b, e, func(size int64) {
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
		if b.T.Name == "scheduled_volume_backups" {
			c.Fail(404, "Backup not found locally on the server.")
		}
		c.Fail(404, "Backup not available locally, but available on S3.")
	}
	return sendArchive(c, server, "", file, false)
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

func retryVolumeRecovery(c *api.Ctx) (int, any) {
	b := c.DB.One("scheduled_volume_backups", "team_id=? AND uuid=?", c.Team, c.Param("schedule"))
	if b == nil {
		c.Fail(404, "Schedule not found.")
	}
	v := app.Morph(c.DB, b, "backupable")
	if v == nil {
		c.Fail(404, "Storage not found.")
	}
	r := app.Morph(c.DB, v, "resource")
	if r != nil && (r.T.Name == "service_applications" || r.T.Name == "service_databases") {
		r = c.DB.Find("services", r.Get("service_id"))
	}
	if r == nil {
		c.Fail(404, "Resource not found.")
	}
	c.Authorize("update", r)
	c.Authorize("deploy", r)
	c.NeedPassword()
	e := c.DB.One("scheduled_volume_backup_executions", "scheduled_volume_backup_id=? AND uuid=? AND recovery_needs_attention=1", b.ID(), c.Param("execution"))
	if e == nil {
		c.Fail(404, "Execution not found.")
	}
	c.Jobs.PushOnce("volume-recovery:"+e.UUID(), "volume_backup_recovery", body{"id": e.ID()})
	return 200, body{}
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
	v := body{}
	if len(targets) == 0 {
		v["save_s3"], v["disable_local_backup"] = false, false
	}
	fields := c.SyncBackup(b, v, targets, true)
	meta := body{"team_id": c.Team, "backup_uuid": b.UUID(), "changed_fields": fields}
	if table == "scheduled_volume_backups" {
		if storage := app.Morph(c.DB, b, "backupable"); storage != nil {
			meta["storage_uuid"] = storage.UUID()
			r := app.Morph(c.DB, storage, "resource")
			if r != nil && (r.T.Name == "service_applications" || r.T.Name == "service_databases") {
				r = c.DB.Find("services", r.Int("service_id"))
			}
			if r != nil {
				meta["resource_uuid"], meta["resource_type"] = r.UUID(), "database"
				if r.T.Name == "applications" || r.T.Name == "services" {
					meta["resource_type"] = strings.TrimSuffix(r.T.Name, "s")
				}
			}
		}
	}
	c.Audit(event, meta)
	return 200, body{}
}
