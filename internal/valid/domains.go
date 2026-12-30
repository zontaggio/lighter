package valid

import (
	"net/url"
	"slices"
	"strings"
)

// URLParts are the pieces of a domain URL. Path includes the query and the fragment.
type URLParts struct{ Scheme, Host, Port, Path string }

func SplitURL(raw string) URLParts {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return URLParts{Scheme: "https"}
	}
	p := URLParts{strings.ToLower(u.Scheme), u.Hostname(), u.Port(), u.EscapedPath()}
	if strings.Contains(p.Host, ":") {
		p.Host = "[" + p.Host + "]"
	}
	if p.Scheme != "http" {
		p.Scheme = "https"
	}
	if u.RawQuery != "" {
		p.Path += "?" + u.RawQuery
	}
	if u.Fragment != "" {
		p.Path += "#" + u.EscapedFragment()
	}
	return p
}

func (p URLParts) String() string {
	if p.Path != "" && !strings.ContainsAny(p.Path[:1], "/?#") {
		p.Path = "/" + p.Path
	}
	if p.Port != "" {
		p.Port = ":" + p.Port
	}
	return p.Scheme + "://" + p.Host + p.Port + p.Path
}

// WithoutPort removes the port of a URL.
func WithoutPort(raw string) string { p := SplitURL(raw); p.Port = ""; return p.String() }

// SplitPorts moves the ports of a domain list into a map from URL to port, which Coolify stores in
// domain_port_overrides. A domain without a port keeps the port it had, or takes the port of its www counterpart.
func SplitPorts(fqdn string, existing map[string]any) (string, map[string]any) {
	var order []string
	ports := map[string]any{}
	for _, d := range DomainList(fqdn) {
		p := SplitURL(d)
		if p.Host == "" || !strings.Contains(d, "://") {
			continue
		}
		bare := WithoutPort(d)
		if !slices.Contains(order, bare) {
			order = append(order, bare)
		}
		if n, ok := number(p.Port); ok {
			ports[bare] = int64(n)
		} else if old := existing[bare]; old != nil && old != "" {
			ports[bare] = old
		} else {
			delete(ports, bare)
		}
	}
	out := map[string]any{}
	for _, d := range order {
		port := ports[d]
		if port == nil {
			p := SplitURL(d)
			if rest, ok := strings.CutPrefix(strings.ToLower(p.Host), "www."); ok {
				p.Host = rest
			} else {
				p.Host = "www." + p.Host
			}
			port = ports[p.String()]
		}
		if port != nil {
			n, _ := number(port)
			out[d] = int64(n)
		}
	}
	if len(out) == 0 {
		out = nil
	}
	return strings.Join(order, ","), out
}

// NoindexDomains keeps the flagged domains that the resource still has.
func NoindexDomains(flagged []any, current []string) []any {
	have := map[string]bool{}
	for _, d := range current {
		have[WithoutPort(NormalizeDomains(d))] = true
	}
	out := []any{}
	for _, f := range flagged {
		s, _ := f.(string)
		if s = WithoutPort(NormalizeDomains(s)); have[s] && !slices.Contains(out, any(s)) {
			out = append(out, s)
		}
	}
	return out
}
