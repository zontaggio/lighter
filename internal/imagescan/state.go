package imagescan

import (
	"encoding/json"
	"time"

	"github.com/zontaggio/lighter/internal/store"
)

// saveState keeps what must outlive a restart: the builds that wait for a start, the days on which the rescan of a
// server failed, why the last scan of a resource failed, and the end dates of ignores that a digest named.
func saveState(d *store.DB, name string, v any, until time.Time) {
	raw, _ := json.Marshal(v)
	d.Exec("DELETE FROM image_scan_state WHERE until < ? OR name = ?", store.Now().Unix(), name)
	d.Exec("INSERT INTO image_scan_state (name, value, until) VALUES (?, ?, ?)", name, string(raw), until.Unix())
}

func loadState(d *store.DB, name string, v any) bool {
	raw := d.Value("SELECT value FROM image_scan_state WHERE name = ? AND until >= ?", name, store.Now().Unix())
	return raw != nil && json.Unmarshal([]byte(store.String(raw)), v) == nil
}

func forget(d *store.DB, name string) { d.Exec("DELETE FROM image_scan_state WHERE name = ?", name) }

// failures counts the days in a row on which the rescan of a server failed. Named: a digest told the team.
type failures struct {
	Days  int
	Last  string
	Named bool
}

func failuresOf(d *store.DB, on *store.Row) (f failures) {
	loadState(d, key("rescan", on), &f)
	return f
}

func recordRescan(d *store.DB, on *store.Row, ok bool) {
	if ok {
		forget(d, key("rescan", on))
		return
	}
	f, now := failuresOf(d, on), store.Now()
	switch f.Last {
	case now.Format(time.DateOnly):
		return
	case now.AddDate(0, 0, -1).Format(time.DateOnly):
	default:
		f = failures{}
	}
	f.Days, f.Last = f.Days+1, now.Format(time.DateOnly)
	saveState(d, key("rescan", on), f, now.AddDate(0, 0, 7))
}
