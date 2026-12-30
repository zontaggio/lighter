package server

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	"jangada/internal/app"
	"jangada/internal/store"
)

func FinishState(h *store.Row) payload {
	return object(object(h.Map("server_metadata")["transfer"])["finish"])
}

func newChecklist(db *store.DB, h *store.Row) payload {
	items := []any{}
	seen := map[string]bool{}
	add := func(kind, id, label string) {
		key := kind + ":" + id
		if seen[key] {
			return
		}
		seen[key] = true
		items = append(items, payload{"key": key, "type": kind, "subject": id, "label": label, "status": "pending", "message": nil, "checked_at": nil})
	}
	add("server_connection", "server", "Connection to the server")
	add("sentinel", "server", "Sentinel sends its data to this instance")
	add("previous_ssh_key", "server", "Remove the SSH key of the previous instance from the server")
	rows := Resources(db, h, "applications")
	for _, svc := range Resources(db, h, "services") {
		rows = append(rows, db.All("service_applications", "service_id=?", svc.ID())...)
	}
	for _, r := range rows {
		if r.T.Name == "applications" {
			if !r.Null("source_id") {
				add("git_source", r.UUID(), "Git source for "+r.Str("name"))
				if table := app.TableOf(r.Str("source_type")); table == "github_apps" || table == "gitlab_apps" {
					src := db.One(table, "id=? AND team_id=? AND is_public=0 AND is_system_wide=0", r.Int("source_id"), h.Int("team_id"))
					if src != nil && table == "github_apps" {
						add("github_app_webhook", src.UUID(), "GitHub webhook for "+src.Str("name"))
						add("github_app_urls", src.UUID(), "Setup and callback URLs of "+src.Str("name"))
					} else if src != nil {
						add("gitlab_webhook", src.UUID(), "GitLab webhook for "+src.Str("name"))
					}
				}
			}
			for _, p := range strings.Fields("github gitlab gitea bitbucket") {
				if key := "manual_webhook_secret_" + p; r.Has(key) && !r.Blank(key) {
					add("manual_webhook", r.UUID(), "Manual webhook for "+r.Str("name"))
				}
			}
		}
		for _, address := range strings.Split(r.Str("fqdn"), ",") {
			if u, err := url.Parse(strings.TrimSpace(address)); err == nil && u.Hostname() != "" {
				add("domain", u.Hostname(), "DNS for "+u.Hostname())
			}
		}
	}
	for _, r := range append(rows, h) {
		for _, record := range db.All("managed_dns_records", "team_id=? AND id IN (SELECT managed_dns_record_id FROM managed_dns_record_references WHERE resource_type=? AND resource_id=?)", h.Int("team_id"), app.Class(r.T.Name), r.ID()) {
			add("dns_record", record.UUID(), "Managed record for "+record.Str("name"))
		}
	}
	return payload{"started_at": store.Now().UTC().Format(time.RFC3339Nano), "finished_at": nil, "finished_by": nil, "skipped": []any{}, "items": items}
}

func checkItem(ctx context.Context, a *app.App, h *store.Row, item payload) (string, string) {
	typ, subject := store.String(item["type"]), store.String(item["subject"])
	switch typ {
	case "server_connection":
		if err := checkConnection(ctx, a, h); err != nil {
			return "action", "SSH connection failed."
		}
		return "ok", "SSH connection verified."
	case "sentinel":
		if h.Time("sentinel_updated_at").After(store.ParseTime(store.String(FinishState(h)["started_at"]))) {
			return "ok", "Received data from Sentinel."
		}
		return "action", "Waiting for data from Sentinel."
	case "domain", "dns_record":
		address := h.Str("ip")
		if typ == "dns_record" {
			record := a.DB.One("managed_dns_records", "team_id=? AND uuid=?", h.Int("team_id"), subject)
			if record == nil {
				return "action", "DNS record not found."
			}
			subject, address = record.Str("name"), record.Str("content")
		}
		ips, err := net.DefaultResolver.LookupHost(ctx, subject)
		if err == nil {
			for _, ip := range ips {
				if ip == address {
					return "ok", "DNS resolves to the expected address."
				}
			}
		}
		return "action", "Verify the DNS address."
	case "git_source":
		for _, r := range Resources(a.DB, h, "applications") {
			if r.UUID() == subject {
				table := app.TableOf(r.Str("source_type"))
				if (table == "github_apps" || table == "gitlab_apps" || table == "gitea_apps") && a.DB.Exists(table, "id=? AND (team_id=? OR is_system_wide=1)", r.Int("source_id"), h.Int("team_id")) {
					return "ok", "Source configured."
				}
			}
		}
		return "action", "Configure the Git source."
	}
	return "unchecked", "Verify this step and mark it done."
}

// Update only the selected item on the latest row. Network checks run before
// taking the database lock so simultaneous checks can complete independently.
func FinishStep(ctx context.Context, a *app.App, h *store.Row, key, operation string, user int64) error {
	state := FinishState(h)
	if state == nil || state["finished_at"] != nil {
		return errors.New("No open transfer.")
	}
	status, message := "done", "Marked as done."
	if operation != "finish" {
		var item payload
		for _, v := range list(state["items"]) {
			if object(v)["key"] == key {
				item = object(v)
				break
			}
		}
		if item == nil {
			return errors.New("Unknown transfer step.")
		}
		switch operation {
		case "check":
			status, message = checkItem(ctx, a, h, item)
		case "fix":
			kind := map[string]string{"server_connection": "validate_and_install_server", "sentinel": "start_sentinel"}[store.String(item["type"])]
			if kind == "" {
				return errors.New("This step requires manual configuration.")
			}
			queueCheck(a, h, kind)
			status, message = "pending", "Queued."
		case "done":
		default:
			return errors.New("Unknown action.")
		}
	}
	return a.DB.Tx(func(db *store.DB) error {
		current := db.Find("servers", h.ID())
		if current == nil {
			return errors.New("Server not found.")
		}
		finish := maps.Clone(FinishState(current))
		if finish == nil || finish["started_at"] != state["started_at"] || finish["finished_at"] != nil {
			return errors.New("Transfer has changed.")
		}
		now := store.Now().UTC().Format(time.RFC3339Nano)
		skipped := []string{}
		items := slices.Clone(list(finish["items"]))
		finish["items"] = items
		for index, v := range items {
			item := maps.Clone(object(v))
			items[index] = item
			if operation == "finish" {
				if item["status"] != "ok" && item["status"] != "done" {
					skipped = append(skipped, fmt.Sprint(item["key"]))
				}
			} else if item["key"] == key {
				item["status"] = status
				item["message"] = message
				item["checked_at"] = now
			}
		}
		if operation == "finish" {
			finish["finished_at"] = now
			finish["finished_by"] = user
			finish["skipped"] = skipped
		}
		meta := maps.Clone(current.Map("server_metadata"))
		meta["transfer"] = maps.Clone(object(meta["transfer"]))
		object(meta["transfer"])["finish"] = finish
		db.Update(current, payload{"server_metadata": meta})
		return nil
	})
}
