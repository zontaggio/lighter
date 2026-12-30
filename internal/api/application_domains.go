package api

import (
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"slices"
	"strings"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

func applicationDomainKey(raw string) string {
	u := valid.SplitURL(raw)
	return u.Host + strings.TrimSuffix(u.Path, "/")
}

// Check every resource in this team, including resources the caller cannot
// view. Only disclose a conflicting resource's identity after authorizing it.
func checkApplicationDomains(c *Ctx, d *store.DB, r *store.Row) {
	if c.Bool("force_domain_override", false) || !c.Has("domains") && !c.Has("docker_compose_domains") {
		return
	}
	domains := app.Domains(r)
	seen := map[string]bool{}
	for _, raw := range domains {
		key := applicationDomainKey(raw)
		if seen[key] {
			field := "domains"
			if c.Has("docker_compose_domains") {
				field = "docker_compose_domains"
			}
			if r.Stored {
				panic(app.Invalid(field, "The same domain cannot be configured more than once."))
			}
			panic(app.Invalid(field, "The current request contains conflicting URLs: "+raw+" Use force_domain_override=true to proceed."))
		}
		seen[key] = true
	}
	CheckResourceDomains(c, d, r.UUID(), domains)
}

func CheckResourceDomains(c *Ctx, d *store.DB, uuid string, domains []string) {
	wanted := map[string]bool{}
	for _, domain := range domains {
		wanted[applicationDomainKey(domain)] = true
	}
	if len(wanted) == 0 {
		return
	}
	var conflicts []map[string]any
	check := func(owner, resource *store.Row, kind, domains, service string) {
		for _, domain := range valid.DomainList(domains) {
			if !wanted[applicationDomainKey(domain)] {
				continue
			}
			domain = strings.TrimSuffix(domain, "/")
			conflict := map[string]any{"domain": domain, "resource_type": kind, "resource_uuid": resource.UUID(), "resource_name": owner.Str("name")}
			message := fmt.Sprintf("Domain %s is already in use by %s '%s'", domain, kind, owner.Str("name"))
			if !c.Actor.Allow("view", owner) {
				conflict["resource_uuid"], conflict["resource_name"], conflict["resource_link"] = nil, "another resource", nil
				message = "Domain " + domain + " is already in use by another resource in this team"
			} else if service != "" {
				conflict["service_name"] = service
				message += " (service: " + service + ")"
			}
			conflict["message"] = message
			conflicts = append(conflicts, conflict)
		}
	}
	const scope = "environment_id IN (SELECT e.id FROM environments e JOIN projects p ON p.id=e.project_id WHERE p.team_id=?)"
	for _, other := range d.All("applications", scope+" AND uuid!=?", c.Team, uuid) {
		check(other, other, "application", other.Str("fqdn"), "")
		if other.Str("build_pack") == "dockercompose" {
			var entries map[string]any
			json.Unmarshal([]byte(other.Str("docker_compose_domains")), &entries)
			for _, name := range slices.Sorted(maps.Keys(entries)) {
				check(other, other, "application", app.ComposeDomain(entries[name]), name)
			}
		}
	}
	for _, part := range d.All("service_applications", "fqdn IS NOT NULL AND service_id IN (SELECT id FROM services WHERE "+scope+")", c.Team) {
		if owner := d.Find("services", part.Int("service_id")); owner != nil && part.UUID() != uuid {
			check(owner, part, "service", part.Str("fqdn"), "")
		}
	}
	if len(conflicts) > 0 {
		p := app.Fail(409, "Domain conflicts detected. Use force_domain_override=true to proceed.")
		p.Body["warning"] = "Using the same domain for multiple resources can cause routing conflicts and unpredictable behavior."
		p.Body["conflicts"] = conflicts
		panic(p)
	}
}

// The browser redirect selector pairs each public hostname with its www
// counterpart. Keep the original path and port on the generated address.
func redirectPair(raw string) string {
	list := valid.DomainList(raw)
	seen := map[string]bool{}
	for _, d := range list {
		seen[valid.WithoutPort(d)] = true
	}
	for _, d := range list {
		u := valid.SplitURL(d)
		if u.Host == "" || strings.HasPrefix(u.Host, "[") || net.ParseIP(u.Host) != nil {
			continue
		}
		if host, ok := strings.CutPrefix(u.Host, "www."); ok {
			u.Host = host
		} else {
			u.Host = "www." + u.Host
		}
		if key := valid.WithoutPort(u.String()); !seen[key] {
			seen[key] = true
			list = append(list, u.String())
		}
	}
	return strings.Join(list, ",")
}
