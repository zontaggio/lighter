package compose

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/zontaggio/jangada/internal/doc"
	"github.com/zontaggio/jangada/internal/store"
)

var (
	networkRef     = regexp.MustCompile(`\$\{([A-Za-z_]\w*)(?::?([-?+])([^}]*))?\}|\$[A-Za-z_]\w*`)
	networkValue   = regexp.MustCompile(`^[A-Za-z0-9_.-]*$`)
	networkMessage = regexp.MustCompile(`^[A-Za-z0-9 _.,:!-]*$`)
	volumeName     = regexp.MustCompile(`^(?:[A-Za-z0-9._-]|\$[A-Za-z_]\w*|\$\{[A-Za-z_]\w*(?::?-[A-Za-z0-9._-]*)?\})+$`)
)

func validNetwork(name string) bool {
	if m := networkRef.FindStringSubmatch(name); m != nil && m[0] == name && m[2] == "-" {
		return safeName.MatchString(m[3])
	}
	normalized := networkRef.ReplaceAllStringFunc(name, func(v string) string {
		m := networkRef.FindStringSubmatch(v)
		if m[2] == "?" && networkMessage.MatchString(m[3]) || m[2] != "?" && networkValue.MatchString(m[3]) {
			return "x"
		}
		return "!"
	})
	return safeName.MatchString(normalized)
}

func (p *parser) validateNames() error {
	for _, k := range p.volumes.Keys() {
		v := p.volumes.Map(k)
		if !store.ToBool(v.Get("external")) && v.Map("external") == nil {
			continue
		}
		if !safeName.MatchString(k) {
			return fmt.Errorf("Invalid external Docker Compose volume. Volume names must start with an alphanumeric character and contain only alphanumeric characters, dots, hyphens, and underscores.")
		}
		for _, m := range []*doc.Map{v, v.Map("external")} {
			if m.Has("name") {
				n, ok := m.Get("name").(string)
				if !ok || !safeName.MatchString(n) && !(strings.Contains(n, "$") && volumeName.MatchString(n)) {
					return fmt.Errorf("Invalid external Docker Compose volume %s. The name must be a Docker volume name (alphanumeric characters, dots, hyphens, and underscores) and can contain variables such as ${NAME} or ${NAME:-default}.", k)
				}
			}
		}
	}
	for _, k := range p.networks.Keys() {
		if !safeName.MatchString(k) {
			return networkError("network name", k, "", false)
		}
		n := p.networks.Map(k)
		if !n.Has("name") {
			continue
		}
		name := n.Str("name")
		if !validNetwork(name) {
			return networkError("network name field", name, "", true)
		}
		if m := networkRef.FindStringSubmatch(name); m != nil && m[0] == name && m[1] != "" && p.pr == 0 && p.db != nil {
			value := ""
			if m[2] == "-" {
				value = m[3]
			}
			p.save(m[1], value, false, false)
		}
	}
	for _, name := range p.services.Keys() {
		s := p.services.Map(name)
		for _, k := range s.Map("networks").Keys() {
			if !safeName.MatchString(k) {
				return networkError("network name", k, name, false)
			}
		}
		for _, v := range s.List("networks") {
			if !validNetwork(doc.Text(v)) {
				return networkError("network name", doc.Text(v), name, true)
			}
		}
	}
	return nil
}

func networkError(context, name, service string, variables bool) error {
	location, extra := "", ""
	if service != "" {
		location = " in service " + service
	}
	if variables {
		extra = ", and can use variables such as ${NETWORK:-default}"
	}
	return fmt.Errorf("Invalid Docker Compose %s %q%s. Network names must start with an alphanumeric character and contain only alphanumeric characters, dots, hyphens, and underscores%s.", context, name, location, extra)
}

// Validate checks a newly submitted document before it replaces the saved
// version. The parser also validates paths after substituting stored variables.
func Validate(m *doc.Map) error {
	p := parser{services: m.Map("services"), networks: m.Map("networks"), volumes: m.Map("volumes")}
	if p.services == nil {
		return fmt.Errorf("Docker Compose file must contain a \"services\" section")
	}
	for _, name := range p.services.Keys() {
		if !safeName.MatchString(name) {
			return unsafe("service name", name)
		}
		s := p.services.Map(name)
		if s == nil && p.services.Get(name) != nil {
			return fmt.Errorf("Invalid Docker Compose service: %s", name)
		}
		for _, v := range s.List("volumes") {
			var source, target string
			if long, ok := v.(*doc.Map); ok {
				source, target = long.Str("source"), long.Str("target")
				if err := validateArraySource(source); err != nil {
					return fmt.Errorf("Service %s: %w", name, err)
				}
				if source == "" && long.Str("type") == "bind" && long.Has("content") {
					return fmt.Errorf("Service %s: Invalid Docker volume definition (array syntax): A bind volume with content needs a source path.", name)
				}
			} else {
				source, target, _ = splitVolume(doc.Text(v))
			}
			if err := validateMount(source, target); err != nil {
				return fmt.Errorf("Service %s: %w", name, err)
			}
		}
	}
	return p.validateNames()
}
