package deploy

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/store"
)

func hasLimitedWriter(d *store.DB, r *store.Row, team int64) bool {
	for _, m := range d.All("team_user", "team_id = ? AND role = 'member'", team) {
		actor := access.Actor{DB: d, User: d.Find("users", m.Get("user_id"))}
		if actor.User != nil && actor.Can(access.Write, r) && !actor.CanTeam(access.Write, team) {
			return true
		}
	}
	return false
}

func needsApproval(a *app.App, d *store.DB, r *store.Row, team int64) bool {
	if !hasLimitedWriter(d, r, team) {
		return false
	}
	last := d.One(queues, "application_id = ? AND status = 'finished' AND pull_request_id = 0 AND build_server_id IS NOT NULL AND rollback = 0 ORDER BY created_at DESC, id DESC", r.ID())
	return last == nil || reachesBuilder(last.Map("configuration_snapshot"), Snapshot(a, d, r))
}

func digest(value any) string {
	raw, _ := json.Marshal(value)
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

func sameSource(r, q *store.Row) bool {
	prev := items(q.Map("configuration_snapshot"))
	for _, f := range snapshotFields {
		if f.section == "source" {
			v := r.Get(f.key)
			if v == "" {
				v = nil
			}
			if digest(prev["source."+f.key]["compare_value"]) != digest(v) {
				return false
			}
		}
	}
	return len(prev) > 0
}
func fields(r *store.Row, names string) map[string]any {
	values := map[string]any{}
	for _, k := range strings.Fields(names) {
		values[k] = r.Get(k)
	}
	return values
}
