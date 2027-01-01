// Package notify delivers team notifications and transactional mail.
package notify

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/dns"
)

var hostname = regexp.MustCompile("^[a-zA-Z0-9-]+$")

func HostError(s string) string {
	switch {
	case len(s) > 253:
		return "must not exceed 253 characters."
	case strings.HasPrefix(s, ".") || strings.HasSuffix(s, "."):
		return "cannot start or end with a dot."
	case strings.Contains(s, ".."):
		return "cannot contain consecutive dots."
	}
	for _, l := range strings.Split(s, ".") {
		switch {
		case len(l) > 63 || l == "":
			return "contains an invalid label. Each segment must be 1-63 characters."
		case l[0] == '-' || l[len(l)-1] == '-':
			return "contains an invalid label. Labels cannot start or end with a hyphen."
		case !hostname.MatchString(l):
			return "contains invalid characters. Only letters (a-z, A-Z), numbers (0-9), hyphens (-), and dots (.) are allowed."
		}
	}
	return ""
}

func inRanges(ip netip.Addr, ranges string) bool {
	for _, s := range strings.Fields(ranges) {
		if netip.MustParsePrefix(s).Contains(ip) {
			return true
		}
	}
	return false
}

const metadata = "100.100.100.200/32 168.63.129.16/32 fd00:ec2::/32 fd20:ce::254/128 fd00:c1::a9fe:a9fe/128 fd00:42::42/128 fd00:a9fe:a9fe::1/128"
const reserved = "0.0.0.0/8 100.64.0.0/10 192.0.0.0/24 192.0.2.0/24 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 240.0.0.0/4 ::/96 64:ff9b::/96 64:ff9b:1::/48 100::/64 2001::/23 2001:db8::/32 2002::/16"

func smtpHost(raw string) string {
	host := strings.ToLower(strings.TrimSpace(raw))
	if len(host) > 2 && host[0] == '[' && host[len(host)-1] == ']' {
		if ip, err := netip.ParseAddr(host[1 : len(host)-1]); err == nil && ip.Is6() {
			return ip.String()
		}
	}
	return strings.TrimSuffix(host, ".")
}

func resolve(ctx context.Context, a *app.App, host string, private bool) ([]netip.Addr, string) {
	if private {
		return resolveHost(ctx, a, host, private, "", net.DefaultResolver.LookupNetIP)
	}
	return resolveHTTP(ctx, a, host, "")
}

func resolveHTTP(ctx context.Context, a *app.App, host, endpoint string) ([]netip.Addr, string) {
	if net.ParseIP(host) != nil {
		return resolveHost(ctx, a, host, false, "", net.DefaultResolver.LookupNetIP)
	}
	return resolveHost(ctx, a, host, false, endpoint, func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		return webhookIPs(ctx, host, a.Settings().Str("custom_dns_servers"), dns.LookupIP), nil
	})
}

func webhookIPs(ctx context.Context, host, servers string, lookup func(context.Context, string, string, string) []netip.Addr) []netip.Addr {
	var ips []netip.Addr
	for _, ns := range strings.Fields(strings.ReplaceAll(servers, ",", " ")) {
		ns = strings.Trim(ns, "[]")
		if net.ParseIP(ns) == nil {
			continue
		}
		query, cancel := context.WithTimeout(ctx, time.Second)
		ips = append(ips, lookup(query, "ip", host, ns)...)
		cancel()
	}
	if len(ips) == 0 {
		return lookup(ctx, "ip", host, "")
	}
	return ips
}

func resolveHost(ctx context.Context, a *app.App, host string, private bool, endpoint string, lookup func(context.Context, string, string) ([]netip.Addr, error)) ([]netip.Addr, string) {
	host = strings.ToLower(host)
	checked := host
	if private {
		// Docker service names used by existing SMTP configurations can contain underscores.
		checked = strings.ReplaceAll(host, "_", "a")
	}
	literal, err := netip.ParseAddr(host)
	if err != nil && HostError(checked) != "" || literal.Zone() != "" {
		return nil, "must be a valid hostname or IP address."
	}
	settings := a.Settings()
	trusted := false
	var allowed []netip.Prefix
	for _, v := range settings.List("webhook_allowed_internal_hosts") {
		s, _ := v.(string)
		s = strings.TrimSuffix(strings.TrimSpace(strings.ToLower(s)), ".")
		trusted = trusted || s == host || endpoint != "" && s == endpoint
		if p, e := netip.ParsePrefix(s); e == nil {
			allowed = append(allowed, p)
		} else if ip, e := netip.ParseAddr(s); e == nil {
			allowed = append(allowed, netip.PrefixFrom(ip, ip.BitLen()))
		}
	}
	blocked := "points to a local or private address that is not allowed. Configure allowed internal targets: " + strings.TrimRight(a.URL, "/") + "/settings/advanced#endpoint-section"
	if !trusted && (host == "localhost" || !private && (strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".local"))) {
		return nil, blocked
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := lookup(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, "could not be resolved."
	}
	for _, addr := range ips {
		ip := addr.Unmap()
		if ip.IsLinkLocalUnicast() {
			if literal.IsValid() {
				return nil, "must not point to link-local addresses."
			}
			return nil, "must not resolve to a link-local address."
		}
		if inRanges(ip, metadata) || ip.IsLoopback() && !settings.Bool("webhook_allow_localhost") {
			return nil, blocked
		}
		if ip.IsGlobalUnicast() && !ip.IsPrivate() && !inRanges(ip, reserved) {
			continue
		}
		if private && (ip.IsPrivate() || inRanges(ip, "100.64.0.0/10")) {
			continue
		}
		ok := trusted && (ip.IsPrivate() || ip.IsLoopback())
		for _, p := range allowed {
			ok = ok || p.Contains(ip)
		}
		if !ok {
			return nil, blocked
		}
	}
	return ips, ""
}

// CheckedAddress returns an address from the same lookup that validated
// every result. Callers must pin it while retaining the hostname for TLS.
func CheckedAddress(ctx context.Context, a *app.App, host string) (netip.Addr, error) {
	ips, why := resolve(ctx, a, host, false)
	if why != "" {
		return netip.Addr{}, invalidTarget("The endpoint " + why)
	}
	return ips[0].Unmap(), nil
}

func Validate(a *app.App, field, value string) string {
	if field == "smtp_ehlo_domain" {
		value = strings.TrimSpace(value)
		if value == "" {
			return ""
		}
		if why := HostError(value); why != "" {
			return "The smtp ehlo domain " + why
		}
		return ""
	}
	if field == "smtp_host" {
		_, why := resolve(context.Background(), a, smtpHost(value), true)
		if why != "" {
			return "The SMTP host " + why
		}
		return ""
	}
	prefix := "The " + strings.ReplaceAll(field, "_", " ") + " "
	u, e := url.Parse(value)
	switch {
	case e != nil || u.Hostname() == "" || u.User != nil || strings.ContainsAny(value, "{} \t\n"):
		return prefix + "must be a valid URL."
	case u.Scheme != "https" && u.Scheme != "http":
		return prefix + "must use the http or https scheme."
	case strings.HasSuffix(u.Hostname(), "."):
		return prefix + "host must not end with a trailing dot."
	}
	_, why := resolve(context.Background(), a, u.Hostname(), false)
	if why == "could not be resolved." {
		why = "host " + why
	}
	if why != "" {
		return prefix + why
	}
	return ""
}

type invalidTarget string

func (e invalidTarget) Error() string { return string(e) }

// Pin the checked addresses at dial time. The request still carries the original Host and TLS server name.
func Do(a *app.App, r *http.Request) (*http.Response, error) {
	return DoWithTimeout(a, r, a.HTTP.Timeout)
}

// DoWithTimeout applies a provider deadline without changing the shared client.
func DoWithTimeout(a *app.App, r *http.Request, timeout time.Duration) (*http.Response, error) {
	return doRequest(a, r, timeout, "")
}

// DoBucket extends an explicit endpoint name entry only to its exact virtual-hosted bucket.
func DoBucket(a *app.App, r *http.Request, endpoint, bucket string) (*http.Response, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" || u.User != nil {
		return nil, invalidTarget("invalid endpoint")
	}
	alias := ""
	if bucket != "" && net.ParseIP(u.Hostname()) == nil && strings.EqualFold(r.URL.Host, bucket+"."+u.Host) && u.Scheme == r.URL.Scheme {
		alias = strings.ToLower(u.Hostname())
	}
	return doRequest(a, r, a.HTTP.Timeout, alias)
}

func doRequest(a *app.App, r *http.Request, timeout time.Duration, endpoint string) (*http.Response, error) {
	if r.URL.User != nil || r.URL.Scheme != "https" && r.URL.Scheme != "http" {
		return nil, invalidTarget("invalid endpoint")
	}
	if ip, e := netip.ParseAddr(r.URL.Hostname()); e == nil {
		if _, why := resolve(r.Context(), a, ip.String(), false); why != "" {
			return nil, invalidTarget(why)
		}
	}
	client := *a.HTTP
	client.Timeout = timeout
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	tr, standard := client.Transport.(*http.Transport)
	if client.Transport == nil || standard {
		if tr == nil {
			tr = http.DefaultTransport.(*http.Transport)
		}
		tr = tr.Clone()
		tr.Proxy = nil
		tr.DialTLSContext = nil
		tr.DialTLS = nil
		tr.DisableKeepAlives = true
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, why := resolveHTTP(ctx, a, host, endpoint)
			if why != "" {
				return nil, invalidTarget(why)
			}
			for _, ip := range ips {
				var c net.Conn
				c, err = (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return c, nil
				}
			}
			return nil, err
		}
		client.Transport = tr
	}
	response, err := app.Do(&client, r)
	if err == nil {
		response.Body = http.MaxBytesReader(nil, response.Body, 10<<20)
	}
	return response, err
}
