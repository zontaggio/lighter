package dns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/store"
)

const teamAccess = "You need write access on the whole team to change a DNS record that Jangada did not create or that other resources use."

var unavailable = app.Fail(400, "Cloudflare DNS records could not be checked.")

type Request struct {
	Host, Token, Address, RecordID, Current string
	Restricted, Automatic                   bool
}
type remoteRecord struct{ ID, Type, Name, Content, Comment string }

// OwnershipComment marks a record at the provider as made by this instance.
func OwnershipComment(id string) string { return comment(id) }

func comment(id string) string {
	instance := os.Getenv("APP_ID")
	if instance == "" {
		instance = "default"
	}
	return "managed-by: coolify " + instance[:min(40, len(instance))] + "/" + id
}

func (z Zone) call(ctx context.Context, a *app.App, method, path string, body, result any) (int, error) {
	return z.cloudflare(ctx, a, method, "/zones"+path, body, result)
}
func (z Zone) cloudflare(ctx context.Context, a *app.App, method, path string, body, result any) (int, error) {
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			return 0, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://api.cloudflare.com/client/v4"+path, &buf)
	if err != nil {
		return 0, unavailable
	}
	req.Header.Set("Authorization", "Bearer "+z.Token.Str("token"))
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.HTTP.Do(req)
	if err != nil && method == "GET" && ctx.Err() == nil {
		resp, err = a.HTTP.Do(req.Clone(ctx))
	}
	if err != nil {
		return 0, app.Fail(502, "Could not connect to the Cloudflare API. Check the network connection of Jangada and try again.")
	}
	defer resp.Body.Close()
	if resp.StatusCode == 403 {
		return 403, app.Fail(400, "The Cloudflare token needs the Zone → DNS → Edit permission.")
	}
	if resp.StatusCode/100 != 2 {
		return resp.StatusCode, unavailable
	}
	if result != nil && json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(result) != nil {
		return resp.StatusCode, unavailable
	}
	return resp.StatusCode, nil
}

func (z Zone) path() string {
	return "/" + url.PathEscape(z.Zone.Str("provider_zone_id")) + "/dns_records"
}

func (z Zone) records(ctx context.Context, a *app.App, host, kind string) ([]remoteRecord, error) {
	var response struct{ Result []remoteRecord }
	query := url.Values{"name": {host}, "per_page": {"100"}}
	if kind != "" {
		query.Set("type", kind)
	}
	_, err := z.call(ctx, a, "GET", z.path()+"?"+query.Encode(), nil, &response)
	if err != nil {
		return nil, err
	}
	if response.Result == nil {
		return nil, unavailable
	}
	return response.Result, nil
}

type lockKey struct {
	team int64
	host string
}

var locks sync.Map

func lock(team int64, host string) (func(), error) {
	key := lockKey{team, host}
	if _, busy := locks.LoadOrStore(key, true); busy {
		return nil, app.Fail(423, "Another DNS change for "+host+" is in progress. Try again in a few seconds.")
	}
	return func() { locks.Delete(key) }, nil
}

func Change(ctx context.Context, a *app.App, r *store.Row, team int64, req Request) (*store.Row, error) {
	host := Normalize(req.Host)
	unlock, err := lock(team, host)
	if err != nil {
		return nil, err
	}
	defer unlock()
	d := a.DB
	users := Users(d, r)[host]
	if len(users) == 0 {
		return nil, app.Invalid("hostname", host+" is not a domain of this resource.")
	}
	if req.Restricted && len(otherUsers(d, host, users)) > 0 {
		return nil, app.Fail(403, teamAccess)
	}
	addresses := Addresses(ctx, a, app.ServerOf(d, r))
	if len(addresses) == 0 {
		return nil, app.Invalid("address", "The server has no public IP address; add the DNS record manually.")
	}
	content := ""
	for _, ip := range addresses {
		if req.Address == "" || same(ip, req.Address) {
			content = ip
			break
		}
	}
	if content == "" {
		return nil, app.Invalid("address", "The address must be a public address of the server: "+strings.Join(addresses, ", ")+".")
	}
	var z Zone
	var ids []string
	for _, zone := range Zones(d, team, host) {
		if req.Token == "" || zone.Token.UUID() == req.Token {
			z = zone
			ids = append(ids, z.Token.UUID())
		}
	}
	if len(ids) == 0 {
		return nil, app.Invalid("integration_token_uuid", "No connected DNS provider of the team manages "+host+".")
	}
	if len(ids) > 1 {
		return nil, app.Invalid("integration_token_uuid", "Several DNS providers manage "+host+". Set integration_token_uuid to one of: "+strings.Join(ids, ", ")+".")
	}
	kind := "A"
	if strings.Contains(content, ":") {
		kind = "AAAA"
	}
	return z.changeRecord(ctx, a, req, users, kind, content)
}

// TunnelRecord points the SSH hostname at a Cloudflare tunnel. Unlike a
// resource address, it must be proxied and is not an IP of the server.
func (z Zone) TunnelRecord(ctx context.Context, a *app.App, h *store.Row, req Request, id string) error {
	if remote.Transferred(h) || remote.Transferred(a.DB.Find("servers", h.ID())) {
		return errors.New("cannot change a transferred tunnel")
	}
	unlock, err := lock(h.Int("team_id"), req.Host)
	if err != nil {
		return err
	}
	defer unlock()
	_, err = z.changeRecord(ctx, a, req, []*store.Row{h}, "CNAME", id+".cfargotunnel.com")
	return err
}
func (z Zone) changeRecord(ctx context.Context, a *app.App, req Request, users []*store.Row, kind, content string) (*store.Row, error) {
	d, team, host := a.DB, z.Token.Int("team_id"), Normalize(req.Host)
	filter := kind
	if kind == "CNAME" {
		filter = ""
	}
	remote, err := z.records(ctx, a, host, filter)
	if err != nil {
		return nil, err
	}
	var current remoteRecord
	for _, entry := range remote {
		if entry.ID == "" || Normalize(entry.Name) != host || entry.Type != kind && kind != "CNAME" {
			return nil, unavailable
		}
		current = entry
		if req.RecordID == "" && same(entry.Content, content) {
			break
		}
	}
	match := same(current.Content, content)
	if len(remote) > 1 && (!match || req.RecordID != "") {
		return nil, app.Fail(400, "Several DNS records already exist for "+host+". Update them in Cloudflare.")
	}
	var record *store.Row
	if current.ID != "" {
		record = d.One("managed_dns_records", "dns_provider_zone_id = ? AND provider_record_id = ?", z.Zone.ID(), current.ID)
	}
	owned := record != nil && record.Bool("owned") && comment(record.UUID()) == current.Comment
	uuid := store.NewID()
	action := "adopted"
	switch {
	case req.RecordID != "" || req.Automatic && current.ID != "" && !match && owned:
		if req.RecordID != "" && (current.ID != req.RecordID || !same(req.Current, current.Content)) {
			return nil, app.Fail(400, "The DNS conflict is no longer available. Check the record again.")
		}
		if (req.Restricted || req.Automatic) && (!owned || len(otherUsers(d, host, users)) > 0 || hasOtherRefs(d, record, users)) {
			return nil, app.Fail(403, teamAccess)
		}
		patch := map[string]any{"content": content}
		if kind == "CNAME" {
			patch["type"] = "CNAME"
			patch["proxied"] = true
		}
		action = "replaced"
		_, err = z.call(ctx, a, "PATCH", z.path()+"/"+url.PathEscape(current.ID), patch, nil)
		if err != nil {
			return nil, err
		}
	case current.ID == "":
		action = "created"
		var reply struct{ Result remoteRecord }
		body := map[string]any{"name": host, "type": kind, "content": content, "ttl": 1, "proxied": kind == "CNAME" || z.Proxied(), "comment": comment(uuid)}
		_, err = z.call(ctx, a, "POST", z.path(), body, &reply)
		if err != nil {
			return nil, err
		}
		if reply.Result.ID == "" {
			return nil, app.Fail(400, "Cloudflare could not create the DNS record.")
		}
		current.ID = reply.Result.ID
		owned = true
	case !match:
		conflict := app.Fail(409, "DNS record already points to "+current.Content+".")
		conflict.Body["conflict"] = map[string]any{"record_id": current.ID, "current": current.Content, "proposed": content}
		return nil, conflict
	}
	values := map[string]any{"team_id": team, "integration_token_id": z.Token.ID(), "dns_provider_zone_id": z.Zone.ID(), "provider_record_id": current.ID, "type": kind, "name": host, "content": content, "owned": owned}
	known := record != nil
	err = d.Tx(func(tx *store.DB) error {
		if record == nil {
			values["uuid"] = uuid
			record = tx.Create("managed_dns_records", values)
		} else {
			tx.Update(record, values)
		}
		for _, u := range users {
			reference(tx, record, u)
		}
		return nil
	})
	if err == nil && (!known || action != "adopted") { // A record that is known and right already is no event.
		audit(ctx, a, action, record, users, "")
	}
	return record, err
}

// SyncZones reads the zones of a token and stores them.
func SyncZones(ctx context.Context, a *app.App, token *store.Row) (int, error) {
	all, err := ListZones(ctx, a, token)
	if err != nil {
		return 0, err
	}
	count := len(all)
	a.DB.Tx(func(d *store.DB) error { SaveZones(d, token, all); return nil })
	return count, nil
}

type RemoteZone struct {
	ID, Name string
	Account  struct{ ID, Name string }
}

func ListZones(ctx context.Context, a *app.App, token *store.Row) (map[string]RemoteZone, error) {
	if token.Str("provider") != "cloudflare" {
		return nil, errors.New("not a Cloudflare token")
	}
	all := map[string]RemoteZone{}
	for page := 1; ; page++ {
		var reply struct {
			Result []RemoteZone
			Info   struct {
				Pages int `json:"total_pages"`
			} `json:"result_info"`
		}
		_, err := (Zone{Token: token}).call(ctx, a, "GET", fmt.Sprintf("?page=%d&per_page=50", page), nil, &reply)
		if err != nil {
			return nil, err
		}
		if reply.Result == nil {
			return nil, unavailable
		}
		for _, v := range reply.Result {
			if v.ID != "" && v.Name != "" {
				all[v.ID] = v
			}
		}
		if page >= reply.Info.Pages {
			return all, nil
		}
	}
}

func SaveZones(d *store.DB, token *store.Row, all map[string]RemoteZone) {
	for _, old := range d.All("dns_provider_zones", "integration_token_id = ?", token.ID()) {
		id := old.Str("provider_zone_id")
		if v, ok := all[id]; ok {
			d.Update(old, map[string]any{"name": Normalize(v.Name), "account_id": v.Account.ID, "account_name": v.Account.Name})
			delete(all, id)
		} else if !d.Exists("managed_dns_records", "dns_provider_zone_id = ?", old.ID()) {
			d.Delete(old)
		}
	}
	for id, v := range all {
		d.Create("dns_provider_zones", map[string]any{"integration_token_id": token.ID(), "provider_zone_id": id, "name": Normalize(v.Name), "account_id": v.Account.ID, "account_name": v.Account.Name})
	}
}

// AdoptRecord claims a transferred record only if the remote identity and the
// source instance's ownership comment still match the transfer manifest.
// An empty previous comment requests recovery by the local record UUID.
func AdoptRecord(ctx context.Context, a *app.App, record *store.Row, previous string) error {
	team, host := record.Int("team_id"), record.Str("name")
	unlock, err := lock(team, host)
	if err != nil {
		return err
	}
	defer unlock()
	r := a.DB.One("managed_dns_records", "id = ? AND team_id = ? AND name = ?", record.ID(), team, host)
	if r == nil {
		return app.Fail(404, "DNS record not found.")
	}
	token := a.DB.One("integration_tokens", "id = ? AND team_id = ? AND provider = 'cloudflare'", r.Int("integration_token_id"), team)
	zone := a.DB.One("dns_provider_zones", "id = ? AND integration_token_id = ?", r.Int("dns_provider_zone_id"), r.Int("integration_token_id"))
	if token == nil || zone == nil {
		return unavailable
	}
	z := Zone{zone, token}
	path := z.path() + "/" + url.PathEscape(r.Str("provider_record_id"))
	var reply struct{ Result remoteRecord }
	if _, err = z.call(ctx, a, "GET", path, nil, &reply); err != nil {
		return err
	}
	current := reply.Result
	if previous == "" {
		owner, marked := strings.CutPrefix(current.Comment, "managed-by: coolify ")
		instance, id, ok := strings.Cut(owner, "/")
		if !marked || !ok || id != r.UUID() || instance == "" || strings.ContainsAny(instance, " \t\n\r") {
			return app.Fail(409, "Cannot verify DNS record ownership.")
		}
		previous = current.Comment
	}
	if current.Comment != previous || current.Type != r.Str("type") || strings.ToLower(current.Name) != host || !same(current.Content, r.Str("content")) {
		return app.Fail(409, "The DNS record changed since it was transferred.")
	}
	if current.Comment != comment(r.UUID()) {
		if _, err = z.call(ctx, a, "PATCH", path, map[string]any{"comment": comment(r.UUID())}, nil); err != nil {
			return err
		}
	}
	a.DB.Update(r, map[string]any{"owned": true})
	audit(ctx, a, "ownership_adopted", r, nil, "")
	return nil
}

func Referenced(d *store.DB, r, record *store.Row) bool {
	for _, m := range models(d, r) {
		if d.Exists("managed_dns_record_references", "managed_dns_record_id = ? AND resource_type = ? AND resource_id = ?", record.ID(), app.Class(m.T.Name), m.ID()) {
			return true
		}
	}
	return false
}

func (z Zone) Tunnel(ctx context.Context, a *app.App, method, path string, body any) (any, error) {
	var reply struct {
		Result  any
		Success *bool
	}
	account := z.Zone.Str("account_id")
	if account == "" {
		return nil, errors.New("Missing Cloudflare account.")
	}
	status, err := z.cloudflare(ctx, a, method, "/accounts/"+url.PathEscape(account)+"/cfd_tunnel"+path, body, &reply)
	if status == 403 {
		return nil, errors.New("Cloudflare Tunnel Edit permission is required.")
	}
	if status == 404 && method == "DELETE" {
		return nil, nil
	}
	if err != nil || reply.Success != nil && !*reply.Success {
		return nil, errors.New("Cloudflare tunnel request failed.")
	}
	return reply.Result, nil
}
