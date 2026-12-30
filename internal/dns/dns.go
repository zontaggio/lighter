// Package dns manages Cloudflare records and their references to resources.
package dns

import (
	"context"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

type Zone struct{ Zone, Token *store.Row }

func (z Zone) Automatic() bool { return z.Token.Map("metadata")["automatic_dns"] != false }
func (z Zone) Proxied() bool   { return z.Token.Map("metadata")["proxied_dns"] == true }

func Zones(d *store.DB, team int64, host string) []Zone {
	var out []Zone
	longest := 0
	for _, z := range d.All("dns_provider_zones", "integration_token_id IN (SELECT id FROM integration_tokens WHERE team_id = ? AND provider = 'cloudflare') ORDER BY name", team) {
		name := z.Str("name")
		if host != "" {
			if len(name) < longest || host != name && !strings.HasSuffix(host, "."+name) {
				continue
			}
			if len(name) > longest {
				out = nil
				longest = len(name)
			}
		}
		out = append(out, Zone{z, d.Find("integration_tokens", z.Int("integration_token_id"))})
	}
	return out
}

func Normalize(name string) string {
	return strings.ToLower(strings.TrimRight(strings.TrimSpace(name), "."))
}
func Users(d *store.DB, r *store.Row) map[string][]*store.Row {
	users := map[string][]*store.Row{}
	for _, m := range models(d, r) {
		seen := map[string]bool{}
		for _, domain := range app.Domains(m) {
			if !strings.Contains(domain, "://") {
				domain = "http://" + domain
			}
			if host := Normalize(valid.SplitURL(domain).Host); host != "" && !seen[host] {
				users[host] = append(users[host], m)
				seen[host] = true
			}
		}
	}
	return users
}
func models(d *store.DB, r *store.Row) []*store.Row {
	if r.T.Name == "services" {
		return d.All("service_applications", "service_id = ?", r.ID())
	}
	return []*store.Row{r}
}

func PublicAddress(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() {
		return false
	}
	if ip.Is4() {
		b := ip.As4()
		return b[0] != 0 && b[0] < 240 && !(b[0] == 100 && b[1]&192 == 64)
	}
	return !netip.MustParsePrefix("2001:db8::/32").Contains(ip)
}
func Addresses(ctx context.Context, a *app.App, server *store.Row) []string {
	out := []string{}
	if server == nil || remote.Transferred(server) {
		return out
	}
	settings := app.SettingsOf(a.DB, server)
	tunnel := settings != nil && settings.Bool("is_cloudflare_tunnel")
	if server.ID() == 0 {
		settings = a.Settings()
	}
	var ips [2]string
	if settings != nil {
		ips = [2]string{settings.Str("public_ipv4"), settings.Str("public_ipv6")}
	}
	if !tunnel && (ips[0] == "" || ips[1] == "") {
		host := strings.Trim(server.Str("ip"), "[]")
		ip, err := netip.ParseAddr(host)
		if err != nil && server.ID() != 0 && host != "" {
			key := "resolved-ip:" + strings.ToLower(host)
			type cached struct {
				ip    netip.Addr
				until time.Time
			}
			if value, ok := a.ServerProgress.Load(key); ok && store.Now().Before(value.(cached).until) {
				ip = value.(cached).ip
			} else {
				ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
				defer cancel()
				values, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
				for _, candidate := range values {
					ip = candidate.Unmap()
					if ip.Is4() {
						break
					}
				}
				if ip.IsValid() {
					a.ServerProgress.Store(key, cached{ip, store.Now().Add(time.Minute)})
				}
			}
		}
		if ip.Is4() && ips[0] == "" {
			ips[0] = ip.String()
		}
		if ip.Is6() && ips[1] == "" {
			ips[1] = ip.String()
		}
	}
	for _, raw := range ips {
		if ip, err := netip.ParseAddr(raw); err == nil && PublicAddress(ip) {
			out = append(out, raw)
		}
	}
	return out
}
func same(a, b string) bool {
	if a == b {
		return true
	}
	x, e := netip.ParseAddr(a)
	y, f := netip.ParseAddr(b)
	return e == nil && f == nil && x == y
}

func Record(d *store.DB, r *store.Row) map[string]any {
	t := d.Find("integration_tokens", r.Int("integration_token_id"))
	return map[string]any{"uuid": r.UUID(), "hostname": r.Str("name"), "type": r.Str("type"), "address": r.Str("content"), "owned": r.Bool("owned"), "integration_token_uuid": t.UUID()}
}
func Status(ctx context.Context, a *app.App, r *store.Row, team int64) map[string]any {
	addresses := Addresses(ctx, a, app.ServerOf(a.DB, r))
	var first any
	if len(addresses) > 0 {
		first = addresses[0]
	}
	users := Users(a.DB, r)
	hosts := []any{}
	for _, host := range slices.Sorted(maps.Keys(users)) {
		providers, records := []any{}, []any{}
		for _, z := range Zones(a.DB, team, host) {
			providers = append(providers, map[string]any{"integration_token_uuid": z.Token.UUID(), "integration_token_name": z.Token.Str("name"), "zone": z.Zone.Str("name"), "automatic_dns": z.Automatic(), "proxied_dns": z.Proxied()})
		}
		for _, record := range a.DB.All("managed_dns_records", "team_id = ? AND name = ?", team, host) {
			records = append(records, Record(a.DB, record))
		}
		hosts = append(hosts, map[string]any{"hostname": host, "providers": providers, "records": records})
	}
	return map[string]any{"default_address": first, "public_addresses": addresses, "hostnames": hosts}
}
