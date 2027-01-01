package dns

import (
	"context"
	"errors"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/store"
)

func Register(a *app.App) {
	a.Jobs.Register("check_domain_dns", app.Kind{Timeout: 30 * time.Second, Run: func(j app.Job) error { return checkJob(a, j) }})
	a.Jobs.Register("configure_dns_record", app.Kind{Tries: 3, Backoff: 10 * time.Second, Run: func(j app.Job) error {
		table, id := j.Str("table"), j.Int("id")
		r := a.DB.Find(table, id)
		if r == nil {
			return nil
		}
		team, ok := a.TeamOf(a.DB, r)
		if !ok || team != j.Int("team_id") {
			return nil
		}
		host := j.Str("hostname")
		zones := Zones(a.DB, team, host)
		if len(zones) != 1 || zones[0].Zone.ID() != j.Int("zone_id") || !zones[0].Automatic() || len(Users(a.DB, r)[host]) == 0 {
			return nil
		}
		_, err := Change(j.Context, a, r, team, Request{Host: host, Address: j.Str("content"), Token: zones[0].Token.UUID(), Automatic: true, Restricted: j.Bool("only_unused_hostname")})
		data := map[string]any{"hostname": host, "successful": err == nil, "provider": zones[0].Token.Str("name")}
		if err != nil {
			data["message"] = err.Error()
		}
		a.Events.Send(app.Message{Team: team, Type: "dns_record_configuration_finished", UUID: r.UUID(), Data: data})
		if p, ok := err.(*app.Problem); ok && p.Status == 423 {
			return err
		}
		return nil
	}})
	for _, kind := range []string{"release_managed_dns_records", "release_removed_dns_hostnames", "release_orphaned_records"} {
		a.Jobs.Register(kind, app.Kind{Tries: 3, Backoff: time.Minute, Run: func(j app.Job) error {
			var users []*store.Row
			where := "created_at <= ? OR EXISTS (SELECT 1 FROM managed_dns_record_references ref WHERE ref.managed_dns_record_id = managed_dns_records.id)"
			args := []any{store.Now().Add(-time.Hour)}
			if kind != "release_orphaned_records" {
				table, id := j.Str("table"), j.Int("id")
				users = []*store.Row{a.DB.New(table, map[string]any{"id": id})}
				where = "id IN (SELECT managed_dns_record_id FROM managed_dns_record_references WHERE resource_type = ? AND resource_id = ?)"
				args = []any{app.Class(table), id}
			}
			var failed error
			for _, record := range a.DB.All("managed_dns_records", where, args...) {
				_, err := release(j.Context, a, record, users, true)
				failed = errors.Join(failed, err)
			}
			return failed
		}})
	}
	for _, table := range domainTables {
		a.DB.On(table, func(d *store.DB, event store.Event, r *store.Row) {
			if event != store.Deleting && event != store.Created && event != store.Updated {
				return
			}
			if event == store.Updated && !r.Dirty("fqdn") && (!r.Has("docker_compose_domains") || !r.Dirty("docker_compose_domains")) {
				return
			}
			id := r.ID()
			if event != store.Created && d.Exists("managed_dns_record_references", "resource_type = ? AND resource_id = ?", app.Class(table), id) {
				kind := "release_removed_dns_hostnames"
				if event == store.Deleting {
					kind = "release_managed_dns_records"
				}
				d.AfterCommit(func() { a.Jobs.Push(kind, map[string]any{"table": table, "id": id}) })
			}
			if event == store.Deleting || !d.Exists("dns_provider_zones", "") {
				return
			}
			team, ok := a.TeamOf(d, r)
			if !ok {
				return
			}
			old := d.New(table)
			if event == store.Updated {
				old.Set("fqdn", r.Original("fqdn"))
				if r.Has("docker_compose_domains") {
					old.Set("docker_compose_domains", r.Original("docker_compose_domains"))
				}
			}
			previous := Users(d, old)
			for host, users := range Users(d, r) {
				if previous[host] != nil {
					continue
				}
				zones := Zones(d, team, host)
				if len(zones) != 1 || !zones[0].Automatic() || len(otherUsers(d, host, users)) != 0 {
					continue
				}
				args := map[string]any{"team_id": team, "zone_id": zones[0].Zone.ID(), "table": table, "id": id, "hostname": host, "only_unused_hostname": true}
				d.AfterCommit(func() {
					owner := a.DB.Find(table, id)
					if owner != nil && len(Addresses(context.Background(), a, app.ServerOf(a.DB, owner))) > 0 {
						a.Jobs.Push("configure_dns_record", args)
					}
				})
			}
		})
	}
}
