package server

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/sshkey"
	"github.com/zontaggio/lighter/internal/store"
)

func RemoveServerKey(ctx context.Context, a *app.App, h *store.Row) error {
	key := a.DB.One("private_keys", "id=? AND team_id=?", h.Int("private_key_id"), h.Int("team_id"))
	if !canEditKeys(a, h) || key == nil {
		return errors.New("Server cannot be reached.")
	}
	body := sshkey.Public(key.Str("private_key"))
	if body == "" {
		return errors.New("Invalid SSH key.")
	}
	if sharedKeyOnOtherHost(ctx, a, h, body) {
		return nil
	}
	_, err := remote.RunRaw(ctx, a.Remote, h, lockKeys+"rc=0\ngrep -vF -- "+remote.Quote(body)+` "$f" > "$tmp" || rc=$?
test "$rc" -le 1
mv -f "$tmp" "$f"`)
	return err
}
func CloudDeletionToken(db *store.DB, h *store.Row) (*store.Row, error) {
	for _, p := range []string{"hetzner", "vultr", "digitalocean", "hostinger"} {
		if h.Blank(providers[p].field + "_id") {
			continue
		}
		token := db.One("cloud_provider_tokens", "team_id=? AND provider=? ORDER BY (id=?) DESC", h.Int("team_id"), p, h.Get("cloud_provider_token_id"))
		if token == nil {
			return nil, fmt.Errorf("No %s token found for this team. Add one before deleting the server from the cloud provider.", providerName[p])
		}
		return token, nil
	}
	return nil, errors.New("Server is not linked to a cloud provider.")
}
func deleteHost(a *app.App, j app.Job) error {
	h := a.DB.One("servers", "id=? AND deleted_at IS NOT NULL", j.Int("server"))
	if h == nil || h.ID() == 0 {
		return nil
	}
	cloud := j.Bool("delete_from_provider") && !Transferred(h)
	local := Transferred(h) || cloud || j.Bool("local_only") || j.Args["remove_resources_from_server"] != nil && !j.Bool("remove_resources_from_server")
	pending := false
	for _, table := range access.ResourceTables {
		for _, r := range serverResources(a.DB, h, table, true) {
			pending = true
			if r.Null("deleted_at") {
				a.DB.Delete(r)
			}
			a.Jobs.PushOnce(fmt.Sprintf("delete-host:%s:%d", table, r.ID()), "delete_resource", map[string]any{"table": table, "id": r.ID(), "delete_from_coolify_only": local, "docker_cleanup": false})
		}
	}
	if pending {
		if j.Int("attempt") >= 60 {
			return errors.New("Server resources could not be deleted.")
		}
		j.Args["attempt"] = j.Int("attempt") + 1
		a.Jobs.PushAt(store.Now().Add(10*time.Second), "", "delete_server", j.Args)
		return nil
	}
	if !Transferred(h) && (!cloud || !h.Blank("hostinger_virtual_machine_id")) && app.Functional(a.DB, h) {
		// It would go on sending its reports for a server that no longer exists.
		remote.Try(j.Context, a.Remote, h, "docker rm -f coolify-sentinel")
	}
	if cloud {
		token, err := CloudDeletionToken(a.DB, h)
		if err != nil {
			if !h.Blank("hetzner_server_id") && a.Jobs.Has("notify") {
				a.Jobs.Push("notify", payload{"team": h.Int("team_id"), "event": "hetzner_deletion_failed", "server": h.ID()})
			}
			return err
		}
		p := token.Str("provider")
		api := providers[p]
		id := h.Str(api.field + "_id")
		if strings.ContainsAny(id, "./") || id == "" {
			return errors.New("Invalid provider server ID.")
		}
		path := api.machines + "/" + url.PathEscape(id)
		if p == "hostinger" {
			machine, _, err := cloudRequest(j.Context, a, p, token.Str("token"), "GET", path, nil)
			if err != nil {
				return err
			}
			subscription := store.String(object(machine)["subscription_id"])
			if !networkName.MatchString(subscription) {
				return errors.New("Hostinger subscription not found.")
			}
			path = "/api/billing/v1/subscriptions/" + subscription + "/auto-renewal/disable"
		}
		_, status, err := cloudRequest(j.Context, a, p, token.Str("token"), "DELETE", path, nil)
		if err != nil && (status != 404 || p == "hostinger") {
			if p == "hetzner" && a.Jobs.Has("notify") {
				a.Jobs.Push("notify", payload{"team": h.Int("team_id"), "event": "hetzner_deletion_failed", "server": h.ID()})
			}
			return err
		}
	}
	a.DB.Purge(h)
	return nil
}
