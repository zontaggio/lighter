package app

import (
	"context"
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
	return peer.String()
}

// Secure tells whether the browser uses HTTPS, also in front of a local reverse proxy.
func Secure(r *http.Request) bool {
	return r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
}

// SSLip resolves a hostname for the generated domain, preferring an IPv4 address.
func SSLip(host, publicIP string) string {
	if host == "host.docker.internal" {
		host = publicIP
		if host == "" {
			host = "127.0.0.1"
		}
	}
	host = strings.Trim(host, "[]")
	if net.ParseIP(host) == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		addresses, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		for _, addr := range addresses {
			host = addr.String()
			if addr.Is4() {
				break
			}
		}
	}
	return "http://" + strings.ReplaceAll(host, ":", "-") + ".sslip.io"
}
