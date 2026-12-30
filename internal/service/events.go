package service

import (
	"strings"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/store"
)

func expectedKey(part *store.Row) string {
	return "resource-stop-expected:" + part.T.Name + ":" + part.UUID()
}
func expectStop(a *app.App, part *store.Row) {
	key := expectedKey(part)
	a.Limits.Clear(key)
	a.Limits.Hit(key, 330*time.Second)
}

func registerStatus(a *app.App) {
	for _, table := range []string{"service_applications", "service_databases"} {
		a.DB.On(table, func(d *store.DB, event store.Event, part *store.Row) {
			if event != store.Updated || !part.Dirty("status") {
				return
			}
			r := d.Find("services", part.Int("service_id"))
			team, ok := a.TeamOf(d, r)
			if !ok {
				return
			}
			d.AfterCommit(func() { a.Events.Send(app.Message{Team: team, UUID: r.UUID(), Type: "service_status_changed"}) })
			previous := store.String(part.Original("status"))
			if previous == "" || strings.HasPrefix(previous, "exited") || !strings.HasPrefix(part.Str("status"), "exited") || a.Limits.Left(expectedKey(part)) > 0 || !a.Jobs.Has("notify") {
				return
			}
			a.Jobs.Enqueue(d, store.Now().Add(120*time.Second), "", "confirm_service_stop", map[string]any{"table": table, "id": part.ID(), "team": team})
		})
	}
	a.Jobs.Register("confirm_service_stop", app.Kind{Run: func(j app.Job) error {
		part := a.DB.Find(j.Str("table"), j.Int("id"))
		if part == nil || !strings.HasPrefix(part.Str("status"), "exited") || part.Bool("restart_limit_reached") || a.Limits.Left(expectedKey(part)) > 0 {
			return nil
		}
		if team, ok := a.TeamOf(a.DB, part); ok && team == j.Int("team") && a.Jobs.Has("notify") {
			a.Jobs.Push("notify", map[string]any{"team": team, "event": "status_changed", strings.TrimSuffix(part.T.Name, "s"): part.ID()})
		}
		return nil
	}})
}
