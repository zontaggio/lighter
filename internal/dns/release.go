package dns

import (
	"context"
	"net/url"
	"strings"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/store"
)

var Messages = map[string]string{
	"deleted":            "The DNS record was deleted.",
	"already_gone":       "The DNS record no longer existed.",
	"not_owned":          "Lighter did not create the DNS record, so it was kept.",
	"changed_externally": "The DNS record changed outside Lighter, so it was kept.",
	"kept":               "The DNS record was kept: another resource uses the hostname, or delete_record was false.",
}
var domainTables = []string{"applications", "application_previews", "service_applications"}

func reference(d *store.DB, record, u *store.Row) {
	d.Exec("INSERT OR IGNORE INTO managed_dns_record_references (managed_dns_record_id,resource_type,resource_id,created_at,updated_at) VALUES (?,?,?,?,?)", record.ID(), app.Class(u.T.Name), u.ID(), store.Now(), store.Now())
}
func included(users []*store.Row, table string, id int64) bool {
	for _, u := range users {
		if u.T.Name == table && u.ID() == id {
			return true
		}
	}
	return false
}
func hasOtherRefs(d *store.DB, record *store.Row, users []*store.Row) bool {
	for _, ref := range d.All("managed_dns_record_references", "managed_dns_record_id = ?", record.ID()) {
		if !included(users, app.TableOf(ref.Str("resource_type")), ref.Int("resource_id")) {
			return true
		}
	}
	return false
}
func otherUsers(d *store.DB, name string, except []*store.Row) []*store.Row {
	var out []*store.Row
	for _, table := range domainTables {
		where := "lower(fqdn) LIKE ?1"
		if table != "service_applications" {
			where += " OR lower(docker_compose_domains) LIKE ?1"
		}
		if table == "applications" {
			where += " OR (custom_labels IS NOT NULL AND id IN (SELECT application_id FROM application_settings WHERE is_container_label_readonly_enabled = 0))"
		}
		for _, r := range d.All(table, "("+where+")", "%"+name+"%") {
			if included(except, table, r.ID()) {
				continue
			}
			if len(Users(d, r)[name]) > 0 {
				out = append(out, r)
				continue
			}
			if table == "applications" {
				labels := r.Str("custom_labels")
				if decoded, ok := app.DecodeLabels(labels); ok {
					labels = decoded
				}
				if strings.Contains(strings.ToLower(labels), name) {
					out = append(out, r)
				}
			}
		}
	}
	return out
}

func Release(ctx context.Context, a *app.App, r *store.Row, team int64, name string, remove bool) (string, error) {
	host := Normalize(name)
	if len(Users(a.DB, r)[host]) > 0 {
		return "", app.Invalid("hostname", "The resource still uses "+host+". Remove the domain first; its DNS record is then released.")
	}
	users := models(a.DB, r)
	result := ""
	for _, rec := range a.DB.All("managed_dns_records", "team_id = ? AND name = ?", team, host) {
		found := false
		for _, u := range users {
			if a.DB.Exists("managed_dns_record_references", "managed_dns_record_id = ? AND resource_type = ? AND resource_id = ?", rec.ID(), app.Class(u.T.Name), u.ID()) {
				found = true
				break
			}
		}
		if !found {
			continue
		}
		value, err := release(ctx, a, rec, users, remove)
		if err != nil {
			return "", err
		}
		if result == "" || result == "kept" || value == "changed_externally" {
			result = value
		}
	}
	if result == "" {
		return "", app.Fail(404, "No managed DNS record of this resource for "+name+".")
	}
	return result, nil
}

func release(ctx context.Context, a *app.App, rec *store.Row, users []*store.Row, remove bool) (string, error) {
	result, err := releaseRecord(ctx, a, rec, users, remove)
	if err != nil || a.DB.Find("managed_dns_records", rec.ID()) != nil {
		return result, err
	}
	switch result {
	case "deleted":
		audit(ctx, a, "deleted", rec, users, "")
	case "already_gone":
		audit(ctx, a, "already_deleted", rec, users, "")
	case "kept":
		if !remove {
			result = "kept_by_user"
		}
		audit(ctx, a, "delete_skipped", rec, nil, result)
		result = "kept"
	default:
		audit(ctx, a, "delete_skipped", rec, nil, result)
	}
	return result, nil
}

func audit(ctx context.Context, a *app.App, action string, rec *store.Row, users []*store.Row, reason string) {
	details := map[string]any{"team_id": rec.Int("team_id"), "hostname": rec.Str("name"), "provider": "cloudflare"}
	if zone := a.DB.Find("dns_provider_zones", rec.Get("dns_provider_zone_id")); zone != nil {
		details["zone"] = zone.Str("name")
	}
	level := "info"
	if reason != "" {
		details["reason"], level = reason, "warning"
	} else {
		kind := "dns_record"
		if len(users) > 0 {
			kind = app.Snake(users[0].T.Name)
			details[kind+"_uuid"] = users[0].UUID()
			if users[0].Has("name") {
				details[kind+"_name"] = users[0].Str("name")
			}
		}
		details["resource"] = kind
	}
	a.AuditFrom(ctx, "dns_record."+action, details, level)
}

// Preserve references on temporary errors so a retry can still find the record.
func releaseRecord(ctx context.Context, a *app.App, rec *store.Row, users []*store.Row, remove bool) (string, error) {
	team, host := rec.Int("team_id"), rec.Str("name")
	unlock, err := lock(team, host)
	if err != nil {
		return "", err
	}
	defer unlock()
	d := a.DB
	rec = d.Find("managed_dns_records", rec.ID())
	if rec == nil || rec.Str("name") != host {
		return "kept", nil
	}
	live := false
	var stale []*store.Row
	for _, ref := range d.All("managed_dns_record_references", "managed_dns_record_id = ?", rec.ID()) {
		table, id := app.TableOf(ref.Str("resource_type")), ref.Int("resource_id")
		if table == "" {
			live = true
			continue
		}
		u := d.Find(table, id)
		if u == nil || included(users, table, id) && len(Users(d, u)[host]) == 0 {
			stale = append(stale, ref)
		} else {
			live = true
		}
	}
	if !live {
		others := otherUsers(d, host, nil)
		for _, u := range others {
			if owner, ok := a.TeamOf(d, u); ok && owner == team {
				reference(d, rec, u)
				live = true
			}
		}
		if !live && len(others) > 0 {
			d.Delete(rec)
			return "kept", nil
		}
	}
	if live {
		for _, ref := range stale {
			d.Delete(ref)
		}
		return "kept", nil
	}
	if !rec.Bool("owned") {
		d.Delete(rec)
		return "not_owned", nil
	}
	if !remove {
		d.Delete(rec)
		return "kept", nil
	}
	z := Zone{d.Find("dns_provider_zones", rec.Int("dns_provider_zone_id")), d.Find("integration_tokens", rec.Int("integration_token_id"))}
	if z.Token.Int("team_id") != team || z.Zone.Int("integration_token_id") != z.Token.ID() {
		return "", app.Fail(403, teamAccess)
	}
	path := z.path() + "/" + url.PathEscape(rec.Str("provider_record_id"))
	var reply struct{ Result *remoteRecord }
	status, err := z.call(ctx, a, "GET", path, nil, &reply)
	failed := app.Fail(502, "Cloudflare did not respond. The record was left untouched; try again.")
	if status == 404 {
		d.Delete(rec)
		return "already_gone", nil
	}
	if err != nil || reply.Result == nil {
		return "", failed
	}
	v := reply.Result
	if strings.ToLower(v.Name) != host || v.Type != rec.Str("type") || !same(v.Content, rec.Str("content")) || v.Comment != comment(rec.UUID()) {
		d.Delete(rec)
		return "changed_externally", nil
	}
	status, err = z.call(ctx, a, "DELETE", path, nil, nil)
	if err != nil && status != 404 {
		return "", failed
	}
	d.Delete(rec)
	if status == 404 {
		return "already_gone", nil
	}
	return "deleted", nil
}

// Park keeps an archived server from deleting records now used on another instance.
func Park(d *store.DB, server *store.Row) []any {
	var ids []any
	for _, rec := range d.All("managed_dns_records", "team_id = ?", server.Int("team_id")) {
		refs := d.All("managed_dns_record_references", "managed_dns_record_id = ?", rec.ID())
		var local []*store.Row
		for _, ref := range refs {
			table := app.TableOf(ref.Str("resource_type"))
			switch table {
			case "applications", "application_previews", "service_applications", "servers":
			default:
				continue
			}
			if owner := d.Find(table, ref.Int("resource_id")); owner != nil {
				if host := app.ServerOf(d, owner); host != nil && host.ID() == server.ID() {
					local = append(local, ref)
				}
			}
		}
		if len(local) == 0 {
			continue
		}
		if len(local) != len(refs) {
			for _, ref := range local {
				d.Delete(ref)
			}
			continue
		}
		if rec.Bool("owned") {
			d.Update(rec, map[string]any{"owned": false})
			ids = append(ids, rec.ID())
		}
	}
	return ids
}
