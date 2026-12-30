package web

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"

	"github.com/zontaggio/jangada/internal/api"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/database"
	"github.com/zontaggio/jangada/internal/schedule"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

func instanceSchedule(c *api.Ctx) *store.Row {
	needInstanceAdmin(c)
	b := c.DB.One("scheduled_database_backups", "team_id=0 AND database_type='instance' AND database_id=0")
	if b == nil {
		b = c.DB.New("scheduled_database_backups", body{"team_id": 0, "database_type": "instance", "database_id": 0, "enabled": false, "frequency": "daily", "save_s3": false})
	}
	return b
}
func (s *Server) instanceBackupPage(c *api.Ctx) *Page {
	b := instanceSchedule(c)
	opts := []Option{{Label: "Local only"}}
	var selected []string
	downloads := ""
	if b.ID() > 0 {
		for _, d := range database.Destinations(c.DB, b) {
			selected = append(selected, d.UUID())
		}
	}
	downloadID := c.Settings().Int("file_download_s3_storage_id")
	for _, d := range c.DB.All("s3_storages", "team_id=0 AND type='s3' AND is_usable=1 AND endpoint LIKE 'https://%'") {
		opts = append(opts, Option{Value: d.UUID(), Label: d.Str("name")})
		if d.ID() == downloadID {
			downloads = d.UUID()
		}
	}
	fields := append(dbFields(b, "enabled:check frequency disable_local_backup:check"), Field{Name: "s3_storage_uuids", Label: "Additional S3 copies", Type: "many", Value: selected, Options: opts[1:]})
	fields = retentionFields(fields, b, "database_backup_")
	p := &Page{Live: true, Body: []any{Alert{Kind: "warn", Text: "The archive includes APP_KEY and private SSH keys. Keep backups private and grant access only to instance administrators."}, Form{Title: "Instance Backup", Action: "PATCH /ui/settings/backup", All: true, Fields: fields, Submit: "Save"}, Button{Label: "Backup Now", Action: "POST /ui/settings/backup", Confirm: &Confirm{Title: "Back up the instance?", Password: true}}}}
	p.Body = append(p.Body, Form{Title: "Updates", Action: "PATCH /ui/settings/backup", Auto: true, Fields: []any{Field{Name: "is_backup_before_update_enabled", Label: "Backup before update", Type: "check", Value: c.Settings().Bool("is_backup_before_update_enabled"), Help: "An enabled instance backup must finish successfully before the update starts."}}})
	p.Body = append(p.Body, Form{Title: "File browser downloads", Action: "PATCH /ui/settings/downloads", Note: "Use a private S3 bucket to stage downloads. Saving adds a one-day expiration rule for temporary objects.", Submit: "Save", All: true, Fields: []any{Field{Name: "destination", Label: "Storage", Type: "select", Options: opts, Value: downloads}}})
	logs := Table{Head: []string{"Created", "Status", "Archive", "Size", "S3", "Message"}, Empty: "No backups yet."}
	if b.ID() != 0 {
		for _, e := range c.DB.All("scheduled_database_backup_executions", "scheduled_database_backup_id=? ORDER BY id DESC LIMIT 50", b.ID()) {
			var archive any = filepath.Base(e.Str("filename"))
			// A restore into a new directory keeps the history, not the files.
			if _, err := os.Stat(e.Str("filename")); err == nil && e.Int("size") > 0 && !e.Bool("local_storage_deleted") {
				archive = Link{Label: "Download " + filepath.Base(e.Str("filename")), URL: "/settings/backup/" + e.UUID()}
			}
			logs.Rows = append(logs.Rows, Row{Cells: []any{e.Str("created_at"), e.Str("status"), archive, formatBytes(e.Int("size"), 2), e.Bool("s3_uploaded"), e.Str("message")}})
		}
	}
	p.Body = append(p.Body, logs, Section{Title: "Restore the instance", Body: []any{Text("Stop Jangada. Preserve the existing data directory and unpack the archive into a new private directory. Set DATA_DIR to that directory and APP_KEY to the contents of the archived APP_KEY file. Remove that file after securely storing the key. Start the same Jangada version and verify sign-in and SSH connectivity. Never reuse WAL or SHM files from the old database.")}})
	return s.settingsTabs(c, p)
}
func saveInstanceBackup(c *api.Ctx) (int, any) {
	b := instanceSchedule(c)
	if c.R.Method == "PATCH" && c.Has("is_backup_before_update_enabled") {
		const k = "is_backup_before_update_enabled"
		c.Check([]string{k}, valid.Rules{k: {"required", "boolean"}})
		c.UpdateSettings(c.Only(k))
		return 200, body{}
	}
	c.NeedPassword()
	if c.R.Method == "PATCH" {
		if _, err := schedule.Parse(c.Str("frequency")); err != nil {
			panic(app.Invalid("frequency", "Invalid schedule."))
		}
		c.SaveInstanceSchedule(b)
	} else {
		if b.ID() == 0 {
			c.DB.Save(b)
		}
		c.Jobs.PushOnce("scheduled-backup:"+b.Str("id"), "database_backup", body{"id": b.ID()})
		return 200, body{"toast": "Backup queued. It will be available in a few minutes."}
	}
	return 200, body{}
}

func saveDownloads(c *api.Ctx) (int, any) {
	needInstanceAdmin(c)
	c.NeedPassword()
	var id any
	if uuid := c.Str("destination"); uuid != "" {
		s := c.DB.One("s3_storages", "uuid=? AND team_id=0 AND type='s3' AND is_usable=1", uuid)
		if s == nil {
			c.Fail(422, "Choose a usable S3 storage.")
		}
		if err := database.ConfigureDownloads(c.R.Context(), c.App, s); err != nil {
			c.Fail(422, err.Error())
		}
		id = s.ID()
	}
	c.UpdateSettings(body{"file_download_s3_storage_id": id})
	return 200, body{}
}

var instanceArchive = regexp.MustCompile(`^jangada-[0-9]{8}T[0-9]{6}Z-[a-zA-Z0-9_-]+\.tar\.gz$`)

func downloadInstanceBackup(c *api.Ctx) *Page {
	b := instanceSchedule(c)
	e := c.DB.One("scheduled_database_backup_executions", "scheduled_database_backup_id=? AND uuid=? AND size>0", b.ID(), c.R.PathValue("execution"))
	if b.ID() == 0 || e == nil {
		c.Fail(404, "Archive not found.")
	}
	dir := filepath.Join(c.DataDir, "backups")
	name := filepath.Base(e.Str("filename"))
	if !instanceArchive.MatchString(name) || filepath.Join(dir, name) != e.Str("filename") {
		c.Fail(404, "Archive not found.")
	}
	f, err := os.OpenInRoot(dir, name)
	if err != nil {
		c.Fail(404, "Archive not found.")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != e.Int("size") {
		c.Fail(404, "Archive not found.")
	}
	c.W.Header().Set("Content-Disposition", "attachment; filename="+name)
	c.W.Header().Set("Cache-Control", "private, no-store")
	c.W.Header().Set("Content-Type", "application/gzip")
	http.ServeContent(c.W, c.R, name, info.ModTime(), f)
	return nil
}
