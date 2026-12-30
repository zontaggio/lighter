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

	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/dns"
	"github.com/zontaggio/jangada/internal/git"
	"github.com/zontaggio/jangada/internal/store"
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
	runners := db.One("github_runner_configs", "server_id=?", h.ID())
	source := func(table string, id any) {
		src := db.One(table, "id=? AND team_id=? AND is_public=0 AND is_system_wide=0", id, h.Int("team_id"))
		if src != nil && table == "github_apps" {
			add("github_app_webhook", src.UUID(), "GitHub webhook for "+src.Str("name"))
			add("github_app_urls", src.UUID(), "Setup and callback URLs of "+src.Str("name"))
		} else if src != nil && table == "gitlab_apps" {
			add("gitlab_webhook", src.UUID(), "GitLab webhook for "+src.Str("name"))
		}
	}
	if runners != nil {
		source("github_apps", runners.Get("github_app_id"))
		add("github_runners", runners.UUID(), "GitHub runners on this server")
	}
	// Applications that used a system-wide source of the other instance, or one that this instance lacks.
	lost := list(object(h.Map("server_metadata")["transfer"])["git_source_applications"])
	rows := Resources(db, h, "applications")
	for _, svc := range Resources(db, h, "services") {
		rows = append(rows, db.All("service_applications", "service_id=?", svc.ID())...)
	}
	for _, r := range rows {
		if r.T.Name == "applications" {
			if !r.Null("source_id") {
				source(app.TableOf(r.Str("source_type")), r.Get("source_id"))
			}
			if slices.Contains(lost, any(r.UUID())) {
				add("git_source", r.UUID(), "Git source for "+r.Str("name"))
			} else if manualWebhook(db, r) {
				add("manual_webhook", r.UUID(), "Manual webhook for "+r.Str("name"))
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
	backupChecks(db, h, add)
	return payload{"started_at": store.Now().UTC().Format(time.RFC3339Nano), "finished_at": nil, "finished_by": nil, "skipped": []any{}, "items": items}
}

func checkItem(ctx context.Context, a *app.App, h *store.Row, item payload) (string, string) {
	typ, subject := store.String(item["type"]), store.String(item["subject"])
	receipt := func(kind string) (string, string) {
		started := store.ParseTime(store.String(FinishState(h)["started_at"]))
		if !started.IsZero() && a.DB.Value("SELECT 1 FROM transfer_webhooks WHERE kind=? AND uuid=? AND seen_at>?", kind, subject, started.Unix()) != nil {
			return "ok", "A webhook arrived after the transfer."
		}
		return "action", "No webhook arrived since the transfer."
	}
	switch typ {
	case "github_runners":
		if a.DB.Exists("github_runner_configs", "server_id=? AND is_enabled=1", h.ID()) {
			return "ok", "GitHub runners are enabled."
		}
		return "action", "Disabled after the transfer. Enable them when the GitHub App sends its webhooks here."
	case "manual_webhook":
		return receipt("application")
	case "gitlab_webhook":
		return receipt("gitlab_app")
	case "github_app_webhook":
		ok, err := githubWebhook(ctx, a, h, subject, false)
		if err != nil {
			if !a.DB.Exists("github_apps", "uuid=? AND team_id=?", subject, h.Int("team_id")) {
				return "unchecked", "The GitHub App no longer exists."
			}
			return receipt("github_app")
		}
		if ok {
			return "ok", "GitHub sends webhooks to this instance."
		}
		return "action", "GitHub sends webhooks to another URL."
	case "s3_storage":
		storage := a.DB.One("s3_storages", "team_id=? AND uuid=?", h.Int("team_id"), subject)
		if storage == nil || a.ValidateStorage == nil {
			return "unchecked", "Backup storage unavailable."
		}
		if err := a.ValidateStorage(ctx, a, storage); err != nil {
			return "action", "Cannot use the backup storage."
		}
		return "ok", "Backup storage verified."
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
			if !record.Bool("owned") {
				return "action", "Verify and claim this managed DNS record."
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
				if table == "github_apps" || table == "gitlab_apps" {
					src := a.DB.One(table, "id=? AND (team_id=? OR is_system_wide=1)", r.Int("source_id"), h.Int("team_id"))
					if src == nil {
						break
					}
					if table == "github_apps" && !src.Bool("is_public") {
						if _, err := git.Token(ctx, a, src, false); err != nil {
							return "action", "GitHub cannot access the repository."
						}
					}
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
			id := store.String(item["subject"])
			if item["type"] == "github_app_webhook" {
				ok, err := githubWebhook(ctx, a, h, id, true)
				if err != nil {
					return err
				}
				if !ok {
					return errors.New("GitHub did not confirm the new URL.")
				}
				status, message = "ok", "Webhook URL updated."
				break
			}
			if item["type"] == "dns_record" {
				record := a.DB.One("managed_dns_records", "team_id=? AND uuid=?", h.Int("team_id"), id)
				if record == nil {
					return errors.New("DNS record not found.")
				}
				if err := dns.AdoptRecord(ctx, a, record, ""); err != nil {
					return err
				}
				status, message = "ok", "Record ownership verified."
				break
			}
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
		db.AfterCommit(func() {
			a.Events.Send(app.Message{Team: h.Int("team_id"), Type: "server_transfer_updated", UUID: h.UUID()})
		})
		return nil
	})
}

func githubWebhook(ctx context.Context, a *app.App, h *store.Row, id string, fix bool) (bool, error) {
	src := a.DB.One("github_apps", "team_id=? AND uuid=? AND is_system_wide=0 AND is_public=0", h.Int("team_id"), id)
	if src == nil {
		return false, errors.New("GitHub App not found.")
	}
	k := a.DB.One("private_keys", "team_id=? AND id=?", h.Int("team_id"), src.Get("private_key_id"))
	if k == nil {
		return false, errors.New("GitHub App key not found.")
	}
	token, err := git.JWT(k.Str("private_key"), src.Str("app_id"))
	if err != nil {
		return false, errors.New("Cannot sign requests with this GitHub App key.")
	}
	target := strings.TrimRight(a.URL, "/") + "/webhooks/source/github/events"
	method := "GET"
	var data any
	if fix {
		method = "PATCH"
		data = payload{"url": target}
	}
	res, err := git.Request(ctx, a, method, git.Base(src)+"/app/hook/config", token, data)
	if err != nil || res.Status/100 != 2 {
		return false, errors.New("Cannot verify the GitHub App webhook.")
	}
	return strings.TrimRight(store.String(res.Get("url")), "/") == target, nil
}

func backupChecks(db *store.DB, h *store.Row, add func(string, string, string)) {
	for _, kind := range []string{"database", "volume"} {
		base, link := backupTables(kind == "volume")
		for _, schedule := range db.All(base+"s", "team_id=? AND save_s3=1", h.Int("team_id")) {
			resource := schedule
			field := link
			table := app.TableOf(schedule.Str(link + "_type"))
			if kind == "volume" {
				if table != "local_file_volumes" && table != "local_persistent_volumes" {
					continue
				}
				volume := db.Find(table, schedule.Get(link+"_id"))
				if volume == nil {
					continue
				}
				table = app.TableOf(volume.Str("resource_type"))
				if !slices.Contains(access.ResourceTables, table) && table != "service_applications" && table != "service_databases" {
					continue
				}
				resource = volume
				field = "resource"
			} else if !slices.Contains(access.DatabaseTables, table) && table != "service_databases" {
				continue
			}
			r := db.Find(table, resource.Get(field+"_id"))
			if r == nil {
				continue
			}
			owner := app.ServerOf(db, r)
			if owner == nil || owner.ID() != h.ID() {
				continue
			}
			for _, storage := range db.All("s3_storages", "team_id=? AND (id=? OR id IN (SELECT s3_storage_id FROM "+base+"_s3_storage WHERE "+base+"_id=?))", h.Int("team_id"), schedule.Get("s3_storage_id"), schedule.ID()) {
				add("s3_storage", storage.UUID(), "Backup storage "+storage.Str("name"))
			}
		}
	}
}
