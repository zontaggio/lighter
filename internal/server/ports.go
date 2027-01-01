package server

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

var (
	errProxyPort = errors.New("Proxy ports must use Docker Compose port syntax with ports from 1 through 65535.")
	variablePort = regexp.MustCompile(`\$(?:\{[A-Za-z_][A-Za-z0-9_]*(?::?[-?+][^${}]*)?\}|[A-Za-z_][A-Za-z0-9_]*)`)
	defaultPort  = regexp.MustCompile(`\$\{[A-Za-z_][A-Za-z0-9_]*:?-([^${}]*)\}`)
	safePort     = regexp.MustCompile(`^[0-9A-Za-z.:\[\]/-]*$`)
)

// ProxyPorts returns each published port and its bind addresses. A nil list
// means all addresses. Ranges and unresolved variables cannot be checked.
func ProxyPorts(config string) (map[int][]string, error) {
	ports, _, err := proxyPorts(config)
	return ports, err
}

func proxyPorts(config string) (map[int][]string, bool, error) {
	m, err := doc.ParseMap(config)
	if err != nil {
		return nil, false, errors.New("The proxy configuration must contain valid YAML.")
	}
	ports := map[int][]string{}
	configured := false
	for _, name := range []string{"traefik", "caddy"} {
		svc := m.Map("services").Map(name)
		if svc.Get("ports") != nil && svc.List("ports") == nil {
			return nil, false, errProxyPort
		}
		for _, entry := range svc.List("ports") {
			configured = true
			n, host, ok := published(entry)
			if !ok {
				return nil, false, errProxyPort
			}
			if n == 0 {
				continue
			}
			old, set := ports[n]
			if host == "" {
				ports[n] = nil
			} else if !set || old != nil && !slices.Contains(old, host) {
				ports[n] = append(old, host)
			}
		}
	}
	return ports, configured, nil
}

func portRange(s string) (int, bool) {
	lo, hi, r := strings.Cut(s, "-")
	n, err := strconv.ParseUint(lo, 10, 16)
	if n == 0 || err != nil {
		return 0, false
	}
	if !r {
		return int(n), true
	}
	end, err := strconv.ParseUint(hi, 10, 16)
	return 0, err == nil && end >= n
}

func portValue(v any) (string, bool) {
	switch v.(type) {
	case int64, int, string:
		return doc.Text(v), true
	}
	return "", false
}

func portHost(s string) (string, bool) {
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Zone() != "" {
		return "", false
	}
	if ip.IsUnspecified() {
		return "", true
	}
	return ip.String(), true
}

func protocolOK(s string) bool {
	switch strings.ToLower(s) {
	case "tcp", "udp", "sctp":
		return true
	}
	return false
}

func published(entry any) (int, string, bool) {
	if m, ok := entry.(*doc.Map); ok {
		if !m.Has("target") {
			return 0, "", false
		}
		var port int
		var host string
		unchecked := false
		for _, key := range []string{"target", "published", "host_ip", "protocol"} {
			if !m.Has(key) || key == "protocol" && m.Get(key) == nil {
				continue
			}
			value, ok := portValue(m.Get(key))
			if !ok {
				return 0, "", false
			}
			variable := variablePort.MatchString(value)
			if variable {
				if !safePort.MatchString(variablePort.ReplaceAllString(value, "")) {
					return 0, "", false
				}
				value = defaultPort.ReplaceAllString(value, "$1")
			}
			switch key {
			case "target", "published":
				port, ok = portRange(value)
				if key == "target" && port == 0 {
					ok = false
				}
			case "host_ip":
				host, ok = portHost(value)
			case "protocol":
				ok = protocolOK(value)
			}
			if !ok && !variable {
				return 0, "", false
			}
			unchecked = unchecked || !ok
		}
		if unchecked {
			return 0, "", true
		}
		return port, host, true
	}
	value, ok := portValue(entry)
	if !ok {
		return 0, "", false
	}
	if variablePort.MatchString(value) {
		if !safePort.MatchString(variablePort.ReplaceAllString(value, "")) {
			return 0, "", false
		}
		n, ip, valid := shortPort(defaultPort.ReplaceAllString(value, "$1"))
		if !valid {
			return 0, "", true
		}
		return n, ip, true
	}
	return shortPort(value)
}

func shortPort(value string) (int, string, bool) {
	spec, protocol, has := strings.Cut(value, "/")
	if has && !protocolOK(protocol) {
		return 0, "", false
	}
	original := spec
	var host string
	if strings.HasPrefix(spec, "[") {
		h, tail, found := strings.Cut(spec[1:], "]:")
		if !found || strings.Count(tail, ":") != 1 {
			return 0, "", false
		}
		host, spec = h, tail
	} else if strings.Count(spec, ":") == 2 {
		host, spec, _ = strings.Cut(spec, ":")
	} else if strings.Count(spec, ":") > 2 || strings.HasPrefix(spec, ":") {
		return 0, "", false
	}
	if spec != original {
		ip, valid := portHost(host)
		if !valid {
			return 0, "", false
		}
		host = ip
	}
	left, right, pair := strings.Cut(spec, ":")
	if pair {
		if _, ok := portRange(right); !ok {
			return 0, "", false
		}
		if left == "" {
			return 0, host, true
		}
	}
	n, ok := portRange(left)
	return n, host, ok
}

func portScript(p int, hosts []string) string {
	hosts = slices.Clone(hosts)
	address := `[^[:space:]]+`
	if len(hosts) > 0 {
		for i, h := range hosts {
			hosts[i] = regexp.QuoteMeta(h)
		}
		address = `(0\.0\.0\.0|\*|\[::\]|::|\[?(` + strings.Join(hosts, "|") + `)\]?)(%[^:[:space:]]+)?`
	}
	listener := remote.Quote(fmt.Sprintf(`(^|[[:space:]])%s:%d([[:space:]]|$)`, address, p))
	return fmt.Sprintf(`if docker inspect coolify-proxy --format '{{json .NetworkSettings.Ports}}' 2>/dev/null | grep -Eq '"[0-9]+/tcp":\[[^]]*"HostPort":"%d"'; then exit 0; fi
if command -v ss >/dev/null; then ss -Htln 2>/dev/null | grep -E %s
elif command -v netstat >/dev/null; then netstat -tln | grep LISTEN | grep -E %s
elif command -v lsof >/dev/null; then lsof -nP -iTCP -sTCP:LISTEN | grep -E %s
else cat /proc/net/tcp /proc/net/tcp6 | grep -E '^ *[0-9]+: [0-9A-F]+:%04X [0-9A-F]+:[0-9A-F]+ 0A '; fi && echo 'port_conflict|'`, p, listener, listener, listener, p)
}

// Keep the SSH session count bounded even when a proxy publishes many ports.
// A timed out batch gets a serial retry with the same per-command deadline.
func portConflict(ctx context.Context, runner remote.Runner, s *store.Row, ports map[int][]string) int {
	type result struct{ busy, timeout bool }
	check := func(p int) (r result) {
		defer app.Recover("port check") // in a goroutine of its own
		check, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		out, err := remote.Run(check, runner, s, "sh -c "+remote.Quote(portScript(p, ports[p])))
		return result{strings.Contains(out, "port_conflict|"), errors.Is(err, context.DeadlineExceeded) || check.Err() == context.DeadlineExceeded}
	}
	conflict := 0
	for batch := range slices.Chunk(slices.Sorted(maps.Keys(ports)), 10) {
		if ctx.Err() != nil {
			break
		}
		results := make([]result, len(batch))
		var wg sync.WaitGroup
		for i, p := range batch {
			wg.Go(func() { results[i] = check(p) })
		}
		wg.Wait()
		for i, r := range results {
			if r.timeout && ctx.Err() == nil {
				r = check(batch[i])
			}
			if r.busy && conflict == 0 {
				conflict = batch[i]
			}
		}
	}
	return conflict
}
