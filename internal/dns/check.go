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
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

const directQueryTimeout = 5 * time.Second

// CheckDomainDNS shares a single timeout across every hostname and resolver.
func CheckDomainDNS(ctx context.Context, a *app.App, entries map[string]string, server *store.Row, expected string, multiple bool, timeout time.Duration) map[string]any {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out := map[string]any{}
	settings := a.Settings()
	var address any
	if expected != "" {
		address = expected
	}
	for key, raw := range entries {
		var status, message string
		switch {
		case !settings.Bool("is_dns_validation_enabled"):
			status, message = "skipped", "DNS validation is disabled in instance settings."
		case server == nil:
			status, message, address = "skipped", "No server available for DNS validation.", nil
		case multiple:
			status, message = "skipped", "DNS check skipped for multi-server applications."
		default:
			status, message = check(ctx, a, server, valid.SplitURL(raw).Host, expected, settings.Str("custom_dns_servers"), LookupIP)
		}
		out[key] = map[string]any{"status": status, "message": message, "expected_ip": address, "checked_at": store.Now().Format(time.RFC3339)}
	}
	return out
}

func dnsTarget(expected string) (netip.Addr, string, string) {
	target, err := netip.ParseAddr(expected)
	network, kind := "ip4", "A"
	if target.Is6() {
		network, kind = "ip6", "AAAA"
	}
	guidance := "DNS validation failed. Check your DNS records."
	if err == nil {
		guidance = "Required DNS record type " + kind + " pointing to " + expected
	}
	return target, network, guidance
}

func check(ctx context.Context, a *app.App, server *store.Row, host, expected, servers string, lookup func(context.Context, string, string, string) []netip.Addr) (string, string) {
	const failed = "Could not validate DNS for this domain."
	if host == "" {
		return "failed", failed
	}
	if strings.Contains(host, "sslip.io") {
		return "ok", "DNS looks correct."
	}
	target, network, guidance := dnsTarget(expected)
	received := false
	for _, ns := range append(strings.FieldsFunc(servers, func(r rune) bool { return r == ',' || r == ' ' }), "") {
		if ctx.Err() != nil {
			return "failed", failed
		}
		if ns == "" && received {
			break
		}
		if ns != "" {
			ns = strings.Trim(ns, "[]")
			if _, err := netip.ParseAddr(ns); err != nil {
				continue
			}
		}
		query, cancel := context.WithTimeout(ctx, directQueryTimeout)
		ips := lookup(query, network, host, ns)
		cancel()
		if len(ips) == 0 {
			continue
		}
		received = true
		for i := range ips {
			ips[i] = ips[i].Unmap()
		}
		if !slices.Contains(ips, target) {
			if !slices.ContainsFunc(ips, app.Cloudflare) {
				continue
			}
			if anotherServer(ctx, a, server, host, expected) {
				return "failed", "Cloudflare sends " + host + " to another server. " + guidance
			}
		}
		if expected == "" {
			return "ok", "DNS looks correct."
		}
		label := expected
		if ssh := server.Str("ip"); ssh != "" && ssh != expected && net.ParseIP(ssh) == nil {
			label += " (" + ssh + ")"
		}
		return "ok", "DNS points to " + label + " (or Cloudflare)."
	}
	return "failed", guidance
}

// LookupIP uses the system resolver when ns is empty.
func LookupIP(ctx context.Context, network, host, ns string) []netip.Addr {
	resolver := net.DefaultResolver
	if ns != "" {
		resolver = directResolver(net.JoinHostPort(ns, "53"))
	}
	ips, _ := resolver.LookupNetIP(ctx, network, host)
	return ips
}

func anotherServer(ctx context.Context, a *app.App, server *store.Row, host, expected string) bool {
	zones := Zones(a.DB, server.Int("team_id"), host)
	if len(zones) == 0 {
		return false
	}
	zone := zones[0]
	addresses := Addresses(ctx, a, server)
	if expected != "" {
		addresses = append(addresses, expected)
	}
	if len(addresses) == 0 {
		return false
	}
	suffix := zone.Zone.Str("name")
	for name := host; ; {
		records, err := zone.records(ctx, a, name, "")
		if err != nil {
			return false
		}
		found := false
		for _, r := range records {
			if r.Type == "CNAME" {
				return false
			}
			if r.Type != "A" && r.Type != "AAAA" {
				continue
			}
			found = true
			for _, address := range addresses {
				if same(address, r.Content) {
					return false
				}
			}
		}
		if found {
			return true
		}
		_, parent, _ := strings.Cut(strings.TrimPrefix(name, "*."), ".")
		if parent != suffix && !strings.HasSuffix(parent, "."+suffix) {
			return false
		}
		name = "*." + parent
	}
}

// QueueCheck records the request and its job together. A slower, earlier check
// must not overwrite a newer result for the same URL.
func QueueCheck(a *app.App, d *store.DB, r, server *store.Row, key, raw, expected string, multiple bool) {
	id := store.NewID()
	d.Tx(func(tx *store.DB) error {
		current := tx.Find(r.T.Name, r.ID())
		if current == nil {
			return nil
		}
		statuses := maps.Clone(current.Map("domain_dns_statuses"))
		if statuses == nil {
			statuses = map[string]any{}
		}
		statuses[key] = map[string]any{"status": "checking", "check_id": id, "expected_ip": expected}
		tx.Update(current, map[string]any{"domain_dns_statuses": statuses})
		args := map[string]any{"table": r.T.Name, "id": r.ID(), "status_key": key, "url": raw, "expected_ip": expected, "check_id": id, "multiple": multiple}
		if server != nil {
			args["server_id"] = server.ID()
		}
		a.Jobs.Enqueue(tx, time.Now(), "", "check_domain_dns", args)
		return nil
	})
}

func checkJob(a *app.App, j app.Job) error {
	var server *store.Row
	if j.Args["server_id"] != nil {
		server = a.DB.Find("servers", j.Int("server_id"))
	}
	key := j.Str("status_key")
	results := CheckDomainDNS(j.Context, a, map[string]string{key: j.Str("url")}, server, j.Str("expected_ip"), j.Bool("multiple"), 25*time.Second)
	return a.DB.Tx(func(d *store.DB) error {
		r := d.Find(j.Str("table"), j.Int("id"))
		if r == nil {
			return nil
		}
		statuses := maps.Clone(r.Map("domain_dns_statuses"))
		entry, _ := statuses[key].(map[string]any)
		if entry["status"] == "checking" && entry["check_id"] == j.Str("check_id") {
			statuses[key] = results[key]
			d.Update(r, map[string]any{"domain_dns_statuses": statuses})
		}
		return nil
	})
}

func directResolver(address string) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: directQueryTimeout}).DialContext(ctx, network, address)
	}}
}
