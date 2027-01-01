package compose

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/zontaggio/lighter/internal/doc"
)

var (
	traefikPort  = regexp.MustCompile(`^traefik\.http\.services\.[^.]+\.loadbalancer\.server\.port$`)
	caddyProxy   = regexp.MustCompile(`^caddy(?:_\d+)?\..*reverse_proxy$`)
	upstreamPort = regexp.MustCompile(`^\{\{upstreams ([0-9]+)\}\}$`)
)

// LegacyPort recovers an unambiguous port written by an older one-click
// installation whose service_type is no longer available.
func LegacyPort(raw, saved *doc.Map) string {
	if raw.Str("image") == "" || saved.Str("image") != raw.Str("image") || RequiredPort(raw) != "" {
		return ""
	}
	http := false
	for _, k := range assignments(doc.New("environment", raw.Get("environment"))).Keys() {
		if domainKey.MatchString(k) {
			http = true
			break
		}
	}
	if !http {
		return ""
	}
	labels := saved.List("labels")
	for _, key := range saved.Map("labels").Keys() {
		labels = append(labels, key+"="+saved.Map("labels").Str(key))
	}
	found := 0
	for _, v := range labels {
		text, ok := v.(string)
		if !ok {
			return ""
		}
		key, value, _ := strings.Cut(text, "=")
		switch {
		case traefikPort.MatchString(key):
		case caddyProxy.MatchString(key):
			m := upstreamPort.FindStringSubmatch(value)
			if m == nil {
				return ""
			}
			value = m[1]
		default:
			continue
		}
		n, err := strconv.Atoi(value)
		if err != nil || n < 1 || n > 65535 || found != 0 && found != n {
			return ""
		}
		found = n
	}
	if found == 0 {
		return ""
	}
	return strconv.Itoa(found)
}
