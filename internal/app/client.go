package app

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// InList tells whether the address is in a comma-separated list of addresses and networks.
func InList(ip, list string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, item := range strings.Split(list, ",") {
		item = strings.TrimSpace(item)
		if item == "0.0.0.0" {
			return true
		}
		if p, err := netip.ParsePrefix(item); err == nil && p.Contains(addr) {
			return true
		}
		if a, err := netip.ParseAddr(item); err == nil && a.Unmap() == addr {
			return true
		}
	}
	return false
}

// localNetworks are the networks of this machine or container. A proxy on them can set X-Forwarded-For.
var localNetworks = sync.OnceValue(func() []netip.Prefix {
	out := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Bits() > 0 {
			out = append(out, p.Masked())
		}
	}
	return out
})

// ClientIP returns the address of the client, behind a local reverse proxy too.
func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	trusted := func(a netip.Addr) bool {
		return slices.ContainsFunc(localNetworks(), func(p netip.Prefix) bool { return p.Contains(a) })
	}
	peer = peer.Unmap()
	if trusted(peer) {
		// The last address that is not one of our proxies is the client.
		hops := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
		for _, hop := range slices.Backward(hops) {
			a, err := netip.ParseAddr(strings.TrimSpace(hop))
			if err != nil {
				break
			}
			peer = a.Unmap()
			if !trusted(peer) {
				break
			}
		}
	}
	if client, err := netip.ParseAddr(r.Header.Get("CF-Connecting-IP")); err == nil && client.Zone() == "" && Cloudflare(peer) {
		return client.Unmap().String()
	}
	return peer.String()
}

// Secure tells whether the browser uses HTTPS, also in front of a local reverse proxy.
func Secure(r *http.Request) bool {
	return r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
}

// Cloudflare reports whether a connection comes from a Cloudflare edge.
func Cloudflare(ip netip.Addr) bool {
	for _, s := range strings.Fields("173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32") {
		if netip.MustParsePrefix(s).Contains(ip) {
			return true
		}
	}
	return false
}

// NormalizeHost stores IPv6 in canonical form without URL brackets.
func NormalizeHost(host string) string {
	host = strings.TrimSpace(host)
	raw := host
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		raw = host[1 : len(host)-1]
	}
	if ip, err := netip.ParseAddr(raw); err == nil && ip.Zone() == "" && (raw == host || ip.Is6()) {
		return ip.String()
	}
	return host
}

func URLHost(host string) string {
	host = NormalizeHost(host)
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() {
		return "[" + host + "]"
	}
	return host
}

// SSLip resolves a hostname for the generated domain, preferring an IPv4 address.
func SSLip(host, publicIP string) string {
	if host == "host.docker.internal" {
		host = publicIP
		if host == "" {
			host = "127.0.0.1"
		}
	}
	host = NormalizeHost(host)
	if net.ParseIP(host) == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		addresses, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		for _, addr := range addresses {
			addr = addr.Unmap() // Linux gives IPv4 addresses as ::ffff:127.0.0.1
			host = addr.String()
			if addr.Is4() {
				break
			}
		}
	}
	label := strings.ReplaceAll(host, ":", "-")
	if strings.HasPrefix(label, "-") {
		label = "0" + label
	}
	if strings.HasSuffix(label, "-") {
		label += "0"
	}
	return "http://" + label + ".sslip.io"
}

// Do retries a failed dial once. Never replay a submission or a request
// that may already have reached its destination.
func Do(client *http.Client, r *http.Request) (*http.Response, error) {
	res, err := client.Do(r)
	if err == nil || (r.Body != nil && r.Body != http.NoBody) || r.Context().Err() != nil || !slices.Contains([]string{"GET", "HEAD", "DELETE", "OPTIONS"}, r.Method) {
		return res, err
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		return client.Do(r.Clone(r.Context()))
	}
	return res, err
}

// PublicIPs resolves each address family independently. The settings page
// explicitly refreshes both, while startup only fills missing addresses.
func (a *App) PublicIPs(ctx context.Context, missingOnly bool) map[string]any {
	return a.publicIPs(missingOnly, func(network string) string {
		client := *a.HTTP
		client.Timeout = 10 * time.Second
		if client.Transport == nil {
			client.Transport = &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, network, addr)
			}}
		}
		req, _ := http.NewRequestWithContext(ctx, "GET", "https://ifconfig.io", nil)
		res, err := client.Do(req)
		if err != nil {
			return ""
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return ""
		}
		raw, err := io.ReadAll(io.LimitReader(res.Body, 128))
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(raw))
	})
}

func (a *App) publicIPs(missingOnly bool, lookup func(string) string) map[string]any {
	settings := a.Settings()
	results := map[string]any{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for field, network := range map[string]string{"public_ipv4": "tcp4", "public_ipv6": "tcp6"} {
		if missingOnly && !settings.Blank(field) {
			continue
		}
		wg.Go(func() {
			ip, err := netip.ParseAddr(lookup(network))
			if err != nil || ip.Zone() != "" || ip.Is4() != (network == "tcp4") {
				return
			}
			mu.Lock()
			results[field] = ip.String()
			mu.Unlock()
		})
	}
	wg.Wait()
	return results
}

func (a *App) InitPublicIPs(ctx context.Context) {
	values := a.PublicIPs(ctx, true)
	if len(values) == 0 {
		return
	}
	for key, ip := range values {
		a.DB.Exec("UPDATE instance_settings SET "+key+"=? WHERE id=0 AND ("+key+" IS NULL OR "+key+"='')", ip)
	}
	a.settings.Store(nil)
}
