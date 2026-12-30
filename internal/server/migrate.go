package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"jangada/internal/app"
	"jangada/internal/remote"
	"jangada/internal/store"
)

func migrationCheck(db *store.DB, h *store.Row) error {
	if h.ID() == 0 {
		return errors.New("The Jangada host (localhost) cannot be transferred between instances.")
	}
	if Transferred(h) {
		return errors.New("This server was already transferred to another instance.")
	}
	if n := db.Count("application_deployment_queues", "server_id=? AND status IN ('queued','in_progress')", h.ID()); n != 0 {
		return fmt.Errorf("%d deployment(s) on this server are queued or running. Wait until they finish or cancel them, then transfer the server.", n)
	}
	if db.Exists("additional_destinations", "server_id=?", h.ID()) {
		return errors.New("Remove additional destinations before transferring this server.")
	}
	return nil
}

// Resolve at connection time and dial the checked address. Never forward a transfer token on a redirect.
func transferRequest(ctx context.Context, a *app.App, endpoint, token string, bundle map[string]any) (map[string]any, error) {
	method := "GET"
	var body io.Reader
	if bundle != nil {
		method = "POST"
		data, e := json.Marshal(map[string]any{"bundle": bundle, "adopt_mode": true, "preserve_uuids": true})
		if e != nil {
			return nil, e
		}
		body = bytes.NewReader(data)
	}
	req, e := http.NewRequestWithContext(ctx, method, endpoint, body)
	if e != nil || req.URL.Scheme != "https" || req.URL.User != nil || req.URL.Hostname() == "" || strings.ContainsAny(token, "\r\n") {
		return nil, errors.New("Invalid transfer target.")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	client := *a.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if client.Transport == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.Proxy = nil
		defer tr.CloseIdleConnections()
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, e := net.SplitHostPort(addr)
			if e != nil {
				return nil, e
			}
			ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if e != nil {
				return nil, e
			}
			for _, ip := range ips {
				ip = ip.Unmap()
				if !ip.IsGlobalUnicast() || ip.IsPrivate() || !ip.Is4() {
					continue
				}
				return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			}
			return nil, errors.New("The target must have a public IPv4 address.")
		}
		client.Transport = tr
	}
	response, e := app.Do(&client, req)
	if e != nil {
		return nil, errors.New("Could not reach the target instance.")
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("The target instance returned HTTP %d.", response.StatusCode)
	}
	var result map[string]any
	if json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(&result) != nil || result == nil {
		return nil, errors.New("Invalid response from the target instance.")
	}
	return result, nil
}
func StartMigration(ctx context.Context, a *app.App, h *store.Row, target, token string) (map[string]any, error) {
	target = strings.TrimRight(target, "/")
	if e := migrationCheck(a.DB, h); e != nil {
		return nil, e
	}
	if object(h.Map("server_metadata")["migration"])["status"] == "running" {
		return nil, errors.New("A transfer of this server is already running.")
	}
	if uptime, err := remote.RunRaw(ctx, a.Remote, h, "uptime"); err != nil || uptime == "" {
		return nil, errors.New("This instance cannot reach the server over SSH.")
	}
	q := url.Values{"ip": {h.Str("ip")}, "port": {h.Str("port")}, "server_uuid": {h.UUID()}, "schema_version": {"1"}}
	check, e := transferRequest(ctx, a, target+"/api/v1/servers/import/check?"+q.Encode(), token, nil)
	if e == nil {
		if len(list(check["checks"])) == 0 {
			e = errors.New("The target did not return transfer checks.")
		}
		for _, v := range list(check["checks"]) {
			if object(v)["ok"] != true {
				e = errors.New("The target cannot import this server.")
				break
			}
		}
	}
	checkErr := e
	now := store.Now().UTC().Format(time.RFC3339)
	migration := map[string]any{"status": "running", "target_url": target, "started_at": now, "log": []any{map[string]any{"at": now, "level": "info", "message": "All checks passed. The transfer is queued."}}}
	if checkErr != nil {
		migration = map[string]any{"status": "failed", "finished_at": now, "error": checkErr.Error()}
	}
	e = a.DB.Tx(func(db *store.DB) error {
		current := db.Find("servers", h.ID())
		if current == nil || current.UUID() != h.UUID() {
			return errors.New("Server not found.")
		}
		meta := maps.Clone(current.Map("server_metadata"))
		if meta == nil {
			meta = map[string]any{}
		}
		if object(meta["migration"])["status"] == "running" {
			return errors.New("A transfer of this server is already running.")
		}
		meta["migration"] = migration
		db.Update(current, map[string]any{"server_metadata": meta})
		return nil
	})
	if e != nil {
		return nil, e
	}
	if checkErr != nil {
		return nil, checkErr
	}
	a.Jobs.Push("migrate_server_to_instance", map[string]any{"server": h.ID(), "target_url": target, "target_token": a.DB.Crypt().Encrypt(token), "started_at": now})
	return migration, nil
}

func migrateHost(a *app.App, j app.Job, h *store.Row) (err error) {
	migration := maps.Clone(object(h.Map("server_metadata")["migration"]))
	if migration["status"] != "running" || migration["target_url"] != j.Str("target_url") || migration["started_at"] != j.Str("started_at") {
		return nil
	}
	defer func() {
		migration["finished_at"] = store.Now().UTC().Format(time.RFC3339)
		migration["status"] = "succeeded"
		if err != nil {
			migration["status"] = "failed"
			migration["error"] = err.Error()
		}
		current := a.DB.Find("servers", h.ID())
		if current == nil || current.UUID() != h.UUID() {
			return
		}
		meta := maps.Clone(current.Map("server_metadata"))
		if m := object(meta["migration"]); m["started_at"] != migration["started_at"] || m["target_url"] != migration["target_url"] {
			return
		}
		meta["migration"] = migration
		a.DB.Update(current, map[string]any{"server_metadata": meta})
	}()
	if err = migrationCheck(a.DB, h); err != nil {
		return err
	}
	token, e := a.DB.Crypt().Decrypt(j.Str("target_token"))
	if e != nil {
		return errors.New("The migration token is unavailable.")
	}
	key := a.DB.One("private_keys", "id=? AND team_id=?", h.Int("private_key_id"), h.Int("team_id"))
	if key == nil {
		return errors.New("Private key not found.")
	}
	fields := func(r *store.Row, keys string) map[string]any {
		out := map[string]any{}
		for _, k := range strings.Fields(keys) {
			out[k] = r.Get(k)
		}
		return out
	}
	payload := fields(h, "uuid name description ip port user proxy")
	st := app.SettingsOf(a.DB, h)
	payload["server_role"] = st.Str("server_role")
	payload["settings"] = fields(st, transferSettings)
	destinations := []any{}
	for _, kind := range []string{"standalone", "swarm"} {
		for _, d := range a.DB.All(kind+"_dockers", "server_id=?", h.ID()) {
			item := fields(d, "uuid name network")
			item["type"] = kind
			destinations = append(destinations, item)
		}
	}
	export := store.NewID()
	b := map[string]any{"schema_version": 1, "coolify_version": app.Version, "export_id": export, "exported_at": store.Now().UTC().Format(time.RFC3339), "server": payload, "private_key": fields(key, "uuid name description private_key"), "destinations": destinations, "projects": []any{}}
	if e := exportWorkloads(a.DB, h, b); e != nil {
		return e
	}
	migration["export_id"] = export
	if err := a.DB.Tx(func(db *store.DB) error {
		current := db.Find("servers", h.ID())
		if current == nil || current.UUID() != h.UUID() || Transferred(current) {
			return errors.New("Server changed during transfer.")
		}
		meta := maps.Clone(current.Map("server_metadata"))
		m := object(meta["migration"])
		if m["status"] != "running" || m["started_at"] != migration["started_at"] || m["target_url"] != migration["target_url"] {
			return errors.New("Transfer changed before export.")
		}
		meta["migration"] = migration
		db.Update(current, map[string]any{"server_metadata": meta})
		*h = *current
		return nil
	}); err != nil {
		return err
	}
	result, e := transferRequest(j.Context, a, j.Str("target_url")+"/api/v1/servers/import", token, b)
	if e != nil {
		return e
	}
	if result["claimed"] != true || result["server_uuid"] != h.UUID() || result["export_id"] != export {
		return errors.New("The target did not confirm ownership. This instance still manages the server.")
	}
	MarkTransferred(a, h, j.Str("target_url"), export, false)
	return nil
}
