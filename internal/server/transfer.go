package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/dns"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/store"
	"maps"
	"net/url"
	"strings"
	"time"
)

func MarkTransferred(a *app.App, s *store.Row, target, export string, marker bool) {
	meta := maps.Clone(s.Map("server_metadata"))
	if meta == nil {
		meta = map[string]any{}
	}
	t, _ := meta["transfer"].(map[string]any)
	t = maps.Clone(t)
	if t == nil {
		t = map[string]any{}
	}
	t["status"] = "transferred"
	t["target_instance_url"] = target
	t["claimed_by_marker"] = marker
	t["transferred_at"] = store.Now().UTC().Format(time.RFC3339)
	if export != "" {
		t["export_id"] = export
	}
	delete(t, "finish")
	delete(t, "taken_back_at")
	delete(t, "owner_marker_conflict")
	delete(t, "transfer_back")
	meta["transfer"] = t
	a.DB.Tx(func(db *store.DB) error {
		t["parked_dns_record_ids"] = append(list(t["parked_dns_record_ids"]), dns.Park(db, s)...)
		db.Update(app.SettingsOf(db, s), map[string]any{"force_disabled": true, "is_sentinel_enabled": false})
		db.Update(s, map[string]any{"server_metadata": meta})
		return nil
	})
	a.DropConnection(s.ID())
}

// released stops the management here when the ownership file on the server names a newer claim of another instance.
// Whoever can write files on the server can write that file, so an older or invalid claim is only reported.
func released(a *app.App, s *store.Row, raw string) bool {
	t := object(s.Map("server_metadata")["transfer"])
	var m payload
	if s.ID() == 0 || t["status"] != "claimed" || json.Unmarshal([]byte(raw), &m) != nil {
		return false
	}
	claim := object(t["claim"])
	id, _ := m["claim_id"].(string)
	if id == "" {
		return false
	}
	if id == claim["claim_id"] {
		if t["owner_marker_conflict"] != nil {
			ownerConflict(a.DB, s, nil)
		}
		return false
	}
	address, _ := m["instance_url"].(string)
	u, e := url.Parse(address)
	ours := store.ParseTime(store.String(claim["claimed_at"]))
	theirs := store.ParseTime(store.String(m["claimed_at"]))
	if e != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || ours.IsZero() || !theirs.After(ours) {
		if object(t["owner_marker_conflict"])["claim_id"] != id {
			if r := []rune(address); len(r) > 255 {
				address = string(r[:255])
			}
			ownerConflict(a.DB, s, payload{"claim_id": id, "instance_url": address, "seen_at": store.Now().UTC().Format(time.RFC3339)})
		}
		return false
	}
	address = strings.TrimRight(address, "/")
	MarkTransferred(a, s, address, "", true)
	if a.Jobs.Has("notify") {
		a.Jobs.Push("notify", payload{"team": s.Int("team_id"), "event": "general_notification", "message": fmt.Sprintf("Server '%s' is now managed by %s. This instance stopped managing it.", s.Str("name"), address)})
	}
	return true
}

func ownerConflict(db *store.DB, s *store.Row, conflict payload) {
	meta := maps.Clone(s.Map("server_metadata"))
	t := maps.Clone(object(meta["transfer"]))
	if conflict == nil {
		delete(t, "owner_marker_conflict")
	} else {
		t["owner_marker_conflict"] = conflict
	}
	meta["transfer"] = t
	db.Update(s, payload{"server_metadata": meta})
}

func Archive(db *store.DB, team int64, uuid string) *store.Row {
	h := db.One("servers", "uuid=? AND team_id=? AND id<>0", uuid, team)
	if h != nil && Transferred(h) {
		return h
	}
	return nil
}

// Deleting the local archive must never enqueue removal of containers on the host.
func replaceArchive(db *store.DB, h *store.Row) {
	for _, table := range access.ResourceTables {
		for _, r := range serverResources(db, h, table, true) {
			db.Exec("DELETE FROM managed_dns_record_references WHERE resource_type=? AND resource_id=?", app.Class(table), r.ID())
			if table == "services" {
				db.Exec("DELETE FROM managed_dns_record_references WHERE resource_type=? AND resource_id IN (SELECT id FROM service_applications WHERE service_id=?)", app.Class("service_applications"), r.ID())
			}
			app.PurgeResource(db, r)
		}
	}
	db.Exec("DELETE FROM managed_dns_record_references WHERE resource_type=? AND resource_id=?", app.Class("servers"), h.ID())
	db.Exec("DELETE FROM additional_destinations WHERE server_id=?", h.ID())
	db.Purge(h)
}

func Claim(ctx context.Context, a *app.App, h *store.Row) (map[string]any, error) {
	if h.ID() == 0 {
		return nil, errors.New("Cannot claim the Jangada host itself.")
	}
	address := instanceAddress(a)
	if address == "" {
		return nil, errors.New("Instance URL (FQDN or APP_URL) must be set before claiming a server.")
	}
	meta := maps.Clone(h.Map("server_metadata"))
	if meta == nil {
		meta = map[string]any{}
	}
	t := maps.Clone(object(meta["transfer"]))
	if t == nil {
		t = map[string]any{}
	}
	now := store.Now().UTC().Format(time.RFC3339)
	claim := map[string]any{"claim_id": store.NewID(), "instance_url": address, "server_uuid": h.UUID(), "claimed_at": now}
	marker, _ := json.Marshal(claim)
	claim["export_id"] = t["export_id"]
	claim["team_id"] = h.Int("team_id")
	claim["schema_version"] = 1
	if err := remote.WriteOwnership(ctx, a.Remote, h, string(marker)); err != nil {
		return nil, err
	}
	parked := list(t["parked_dns_record_ids"])
	delete(t, "parked_dns_record_ids")
	t["status"] = "claimed"
	t["finish"] = newChecklist(a.DB, h)
	t["claimed_at"] = now
	t["claim"] = claim
	delete(t, "owner_marker_conflict")
	delete(t, "claimed_by_marker")
	delete(t, "transfer_back")
	meta["transfer"] = t
	err := a.DB.Tx(func(db *store.DB) error {
		token := app.NewSentinelToken(db, h)
		db.Update(app.SettingsOf(db, h), map[string]any{"sentinel_custom_url": address, "sentinel_token": token, "is_sentinel_enabled": true, "force_disabled": false})
		db.Update(h, map[string]any{"server_metadata": meta})
		db.Exec("DELETE FROM personal_access_tokens WHERE team_id=? AND name=?", h.Int("team_id"), TransferBackToken(h.UUID()))
		return nil
	})
	if err != nil {
		return nil, err
	}
	var pending []any
	for _, id := range parked {
		if r := a.DB.One("managed_dns_records", "id = ? AND team_id = ? AND owned = 0", id, h.Int("team_id")); r != nil {
			if err := dns.AdoptRecord(ctx, a, r, ""); err != nil {
				pending = append(pending, r.UUID())
			}
		}
	}
	return map[string]any{"server_uuid": h.UUID(), "claim": claim, "message": "This Jangada instance now manages the server.", "unclaimed_dns_records": pending}, nil
}
