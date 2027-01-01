package database

import (
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/store"
)

func (w *backup) activeNames() map[string]bool {
	b := w.schedule
	if b.T.Name == volumes {
		return nil
	}
	names, sep := b.Str("databases_to_backup"), ","
	switch {
	case w.resource != nil && w.resource.ID() == 0:
		names = "coolify"
	case w.kind == "mongodb":
		sep = "|"
		if names == "" {
			names = "all"
		}
	case w.kind == "sqlite" && names == "":
		names = w.resource.Str("sqlite_databases")
	case b.Bool("dump_all") && (w.kind == "postgresql" || w.kind == "mysql" || w.kind == "mariadb"):
		names = "all"
	case names == "":
		names = store.String(w.DB.Value("SELECT database_name FROM "+executionTable(b)+" WHERE "+scheduleKey(b)+"=? AND database_name IS NOT NULL ORDER BY created_at DESC,id DESC LIMIT 1", b.ID()))
	}
	active := map[string]bool{}
	for _, name := range strings.Split(names, sep) {
		if w.kind == "mongodb" {
			name, _, _ = strings.Cut(name, ":")
			if name == "*" {
				name = "all"
			}
		}
		active[strings.TrimSpace(name)] = true
	}
	return active
}

// Database age is measured from the last successful dump of that database.
// Volume age uses the current time. Each remote destination has its own history.
func expired(rows []*store.Row, b *store.Row, where string, active map[string]bool) []*store.Row {
	prefix := "retention_"
	volume := b.T.Name == volumes
	if !volume {
		prefix = "database_backup_" + prefix
	}
	amount, days := b.Int(prefix+"amount_"+where), b.Int(prefix+"days_"+where)
	gb, _ := strconv.ParseFloat(b.Str(prefix+"max_storage_"+where), 64)
	if amount == 0 && days == 0 && gb == 0 {
		return nil
	}
	count := map[string]int64{}
	newest := map[string]time.Time{}
	var size int64
	var remove []*store.Row
	for i, x := range rows {
		index, since := int64(i), store.Now()
		if !volume {
			name := x.Str("database_name")
			if active[name] {
				index = count[name]
				if index == 0 {
					newest[name] = x.Time("created_at")
				}
				since = newest[name]
				count[name]++
			} else {
				since = rows[0].Time("created_at")
			}
		}
		protected := index == 0 && (volume || active[x.Str("database_name")])
		if volume || !protected {
			size += x.Int("size")
		}
		if amount > 0 && index >= amount || days > 0 && x.Time("created_at").Before(since.AddDate(0, 0, -int(days))) || gb > 0 && !protected && float64(size) > gb*(1<<30) {
			remove = append(remove, x)
		}
	}
	return remove
}

func (w *backup) retention() error {
	b := w.schedule
	active := w.activeNames()
	instance := b.T.Name == schedules && b.Str("database_type") == "instance"
	table, reps := executionTable(b), replicaTable(b)
	query := scheduleKey(b) + "=? AND status='success'"
	if b.T.Name == volumes {
		query += " AND stop_recovery_pending=0 AND s3_cleanup_pending=0"
	}
	order := " ORDER BY created_at DESC,id DESC"
	live := "s3_uploaded=1 AND s3_storage_deleted=0"
	copies := "SELECT execution_id FROM " + reps + " WHERE " + live
	local := query + " AND local_storage_deleted=0"
	if b.T.Name == schedules && b.Bool("disable_local_backup") {
		local += " AND id IN (" + copies + ")"
	}
	var failures []error
	var history []*store.Row
	if b.T.Name != volumes || b.Int("retention_amount_locally") != 0 || b.Int("retention_days_locally") != 0 || store.String(b.Get("retention_max_storage_locally")) != "0" {
		history = w.DB.All(table, local+order, b.ID())
	}
	for _, x := range expired(history, b, "locally", active) {
		if !x.Blank("filename") {
			var err error
			if instance {
				err = removeInstance(w.App, x)
			} else {
				err = removeArchive(w.ctx, w.App, w.server, x, false, b)
			}
			if err != nil {
				failures = append(failures, err)
			}
		}
	}
	if b.Bool("save_s3") {
		groups := map[int64][]*store.Row{}
		byID := map[int64]*store.Row{}
		for _, x := range w.DB.All(table, query+" AND id IN ("+copies+")"+order, b.ID()) {
			for _, rep := range w.DB.All(reps, "execution_id=? AND "+live, x.ID()) {
				id := rep.Int("s3_storage_id")
				groups[id] = append(groups[id], x)
			}
			byID[x.ID()] = x
		}
		for id, rows := range groups {
			s := w.DB.One("s3_storages", "team_id=? AND id=?", b.Int("team_id"), id)
			if s != nil {
				rows = expired(rows, b, "s3", active)
			}
			for _, x := range rows {
				file := x.Str("filename")
				if s != nil && instance {
					if err := instanceObject(w.ctx, w.App, s, "DELETE", file); err != nil {
						failures = append(failures, err)
						continue
					}
				} else if s != nil {
					if !strings.HasPrefix(filepath.Clean(file), filepath.Clean(w.BasePath)+"/backups/") {
						continue
					}
					if err := transfer(w.ctx, w.App, w.server, s, "delete", "", file); err != nil {
						failures = append(failures, err)
						continue
					}
				}
				w.DB.Exec("UPDATE "+reps+" SET s3_storage_deleted=1 WHERE execution_id=? AND COALESCE(s3_storage_id,0)=? AND s3_uploaded=1", x.ID(), id)
			}
		}
		for _, x := range byID {
			if !w.DB.Exists(reps, "execution_id=? AND "+live, x.ID()) {
				w.DB.Update(x, map[string]any{"s3_storage_deleted": true})
			}
		}
	}
	gone := scheduleKey(b) + "=? AND local_storage_deleted=1 AND id NOT IN (" + copies + ") AND (COALESCE(s3_uploaded,0)=0 OR s3_storage_deleted=1)"
	if b.T.Name == volumes {
		gone += " AND stop_recovery_pending=0 AND s3_cleanup_pending=0"
	}
	w.DB.Exec("DELETE FROM "+table+" WHERE "+gone, b.ID())
	return errors.Join(failures...)
}
