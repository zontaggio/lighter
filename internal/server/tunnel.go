package server

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/dns"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

const connectorDir = "/data/coolify/cloudflared"

var tunnelHost = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
var connectorToken = regexp.MustCompile(`^[A-Za-z0-9_+/=.-]+$`)

func UpdateTunnel(ctx context.Context, a *app.App, h *store.Row) error {
	if h.ID() == 0 || Transferred(h) {
		return errors.New("Cannot update this server.")
	}
	dir := remote.Try(ctx, a.Remote, h, `for dir in /data/coolify/cloudflared /tmp/cloudflared; do if [ -f "$dir/docker-compose.yml" ]; then echo "$dir"; break; fi; done`)
	if dir != connectorDir && dir != "/tmp/cloudflared" {
		return errors.New("The cloudflared configuration was not found on the server.")
	}
	compose := "docker compose -f " + dir + "/docker-compose.yml "
	_, err := remote.Run(ctx, a.Remote, h, compose+"pull", "sh -c "+remote.Quote(`nohup setsid sh -c "sleep 2; `+compose+`up -d --force-recreate --remove-orphans" > /dev/null 2>&1 < /dev/null &`))
	return err
}

func InstallTunnel(ctx context.Context, a *app.App, h *store.Row, req dns.Request, token string) error {
	req.Host = dns.Normalize(req.Host)
	if h.ID() == 0 || Transferred(h) || !a.DB.Exists("servers", "id=? AND uuid=? AND team_id=?", h.ID(), h.UUID(), h.Int("team_id")) || !app.Functional(a.DB, h) {
		return errors.New("Select a reachable remote server.")
	}
	if !tunnelHost.MatchString(req.Host) || len(req.Host) > 253 {
		return errors.New("Invalid SSH hostname.")
	}
	if req.Token != "" {
		var zone dns.Zone
		for _, z := range dns.Zones(a.DB, h.Int("team_id"), req.Host) {
			if z.Token.UUID() == req.Token && slices.Contains(z.Token.List("capabilities"), any("tunnel")) {
				zone = z
				break
			}
		}
		if zone.Token == nil {
			return errors.New("Select a tunnel token for this DNS zone.")
		}
		var err error
		token, err = provisionTunnel(ctx, a, h, zone, req)
		if err != nil {
			return err
		}
	}
	if !connectorToken.MatchString(token) {
		return errors.New("Invalid tunnel token.")
	}
	compose := `services:
  coolify-cloudflared:
    container_name: coolify-cloudflared
    image: cloudflare/cloudflared:latest
    restart: unless-stopped
    network_mode: host
    command: tunnel run
    environment:
      - TUNNEL_TOKEN=` + token + `
      - TUNNEL_METRICS=127.0.0.1:60123
    healthcheck:
      test: [CMD, cloudflared, tunnel, --metrics, '127.0.0.1:60123', ready]
      interval: 5s
      timeout: 30s
      retries: 5
      start_period: 120s
`
	if _, err := remote.Run(ctx, a.Remote, h, "mkdir -p "+connectorDir, "chmod 700 "+connectorDir); err != nil {
		return err
	}
	file := connectorDir + "/docker-compose.yml"
	if err := remote.Write(ctx, a.Remote, h, file, compose); err != nil {
		return errors.New("Cannot write connector configuration.")
	}
	cmd := "docker compose -f " + file
	if _, err := remote.Run(ctx, a.Remote, h, "chmod 600 "+file, cmd+" pull", "docker rm -f coolify-cloudflared || true", cmd+" up --wait --wait-timeout 180 --remove-orphans"); err != nil {
		return errors.New("Could not start cloudflared.")
	}
	for attempt := range 3 {
		if attempt > 0 {
			a.Remote.Sleep(5 * time.Second)
		}
		if remote.Try(ctx, a.Remote, h, "docker inspect --format '{{.State.Health.Status}}' coolify-cloudflared") == "healthy" {
			return a.DB.Tx(func(db *store.DB) error {
				current := db.Find("servers", h.ID())
				if current == nil || current.UUID() != h.UUID() || current.Int("team_id") != h.Int("team_id") || Transferred(current) {
					return errors.New("Server changed while configuring the tunnel.")
				}
				db.Update(app.SettingsOf(db, current), payload{"is_cloudflare_tunnel": true})
				db.Update(current, payload{"ip": req.Host})
				return nil
			})
		}
	}
	return errors.New("The connector is not healthy. SSH settings were not changed.")
}

func provisionTunnel(ctx context.Context, a *app.App, h *store.Row, z dns.Zone, req dns.Request) (string, error) {
	name := "coolify-" + h.UUID()
	found, err := z.Tunnel(ctx, a, "GET", "?is_deleted=false&name="+url.QueryEscape(name), nil)
	if err != nil {
		return "", err
	}
	existing, ok := found.([]any)
	if !ok {
		return "", errors.New("Cloudflare did not return a tunnel list.")
	}
	var id, token string
	for _, row := range existing {
		if object(row)["name"] == name {
			id = store.String(object(row)["id"])
			break
		}
	}
	created := id == ""
	if created {
		response, err := z.Tunnel(ctx, a, "POST", "", payload{"name": name, "config_src": "cloudflare"})
		if err != nil {
			return "", err
		}
		id = store.String(object(response)["id"])
		token = store.String(object(response)["token"])
	} else if networkName.MatchString(id) {
		response, err := z.Tunnel(ctx, a, "GET", "/"+id+"/token", nil)
		if err != nil {
			return "", err
		}
		token = store.String(response)
	}
	if created && networkName.MatchString(id) && !connectorToken.MatchString(token) {
		_, _ = z.Tunnel(ctx, a, "DELETE", "/"+id, nil)
	}
	if !networkName.MatchString(id) || !connectorToken.MatchString(token) {
		return "", errors.New("Cloudflare returned no tunnel token.")
	}
	ingress := []payload{{"hostname": req.Host, "service": fmt.Sprintf("ssh://localhost:%d", h.Int("port"))}, {"service": "http_status:404"}}
	_, err = z.Tunnel(ctx, a, "PUT", "/"+id+"/configurations", payload{"config": payload{"ingress": ingress}})
	if err == nil {
		err = z.TunnelRecord(ctx, a, h, req, id)
	}
	if err != nil {
		if created {
			_, _ = z.Tunnel(ctx, a, "DELETE", "/"+id, nil)
		}
		return "", err
	}
	a.DB.Update(app.SettingsOf(a.DB, h), payload{"cloudflare_tunnel_id": id, "cloudflare_tunnel_account_id": z.Zone.Str("account_id"), "cloudflare_tunnel_integration_token_id": z.Token.ID()})
	return token, nil
}

func DisableTunnel(ctx context.Context, a *app.App, h *store.Row) (string, error) {
	if h.ID() == 0 || Transferred(h) {
		return "", errors.New("Cannot disable the tunnel on this server.")
	}
	st := app.SettingsOf(a.DB, h)
	id := st.Str("cloudflare_tunnel_id")
	if id == "" && !st.Bool("is_cloudflare_tunnel") {
		return "", errors.New("This server has no active tunnel.")
	}
	remote.Try(ctx, a.Remote, h, `sh -c 'nohup setsid sh -c "sleep 2; docker rm -f coolify-cloudflared" > /dev/null 2>&1 < /dev/null &'`)
	var warnings []string
	if id != "" {
		for _, record := range a.DB.All("managed_dns_records", "team_id=? AND type='CNAME' AND content=?", h.Int("team_id"), id+".cfargotunnel.com") {
			if !dns.Referenced(a.DB, h, record) {
				continue
			}
			if _, err := dns.Release(ctx, a, h, h.Int("team_id"), record.Str("name"), true); err != nil {
				warnings = append(warnings, "Check the DNS record for "+record.Str("name")+".")
			}
		}
		token := a.DB.One("integration_tokens", "id=? AND team_id=? AND provider='cloudflare'", st.Get("cloudflare_tunnel_integration_token_id"), h.Int("team_id"))
		deleted := false
		if token != nil && networkName.MatchString(id) {
			zone := a.DB.One("dns_provider_zones", "integration_token_id=? AND account_id=?", token.ID(), st.Str("cloudflare_tunnel_account_id"))
			if zone != nil {
				z := dns.Zone{Zone: zone, Token: token}
				for attempt := range 3 {
					if attempt > 0 {
						a.Remote.Sleep(2 * time.Second)
					}
					_, _ = z.Tunnel(ctx, a, "DELETE", "/"+id+"/connections", nil)
					if _, err := z.Tunnel(ctx, a, "DELETE", "/"+id, nil); err == nil {
						deleted = true
						break
					}
				}
			}
		}
		if !deleted {
			warnings = append(warnings, "Delete the tunnel coolify-"+h.UUID()+" in Cloudflare.")
		}
	}
	a.DB.Update(st, payload{"is_cloudflare_tunnel": false, "cloudflare_tunnel_id": nil, "cloudflare_tunnel_account_id": nil, "cloudflare_tunnel_integration_token_id": nil})
	if h.Blank("ip_previous") {
		warnings = append(warnings, "Update the SSH address to the server IP.")
	} else {
		a.DB.Update(h, payload{"ip": h.Str("ip_previous")})
	}
	return strings.Join(warnings, " "), nil
}
