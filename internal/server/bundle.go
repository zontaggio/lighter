package server

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/dns"
	"github.com/zontaggio/lighter/internal/schedule"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

var transferID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
var transferPorts = regexp.MustCompile(`^(?:(?:[0-9.]+|\[[a-fA-F0-9:]+\]):)?(?:(?:[0-9]+(?:-[0-9]+)?)?:)?[0-9]+(?:-[0-9]+)?(?:/(?:udp|tcp|sctp))?$`)
var certificateName = regexp.MustCompile(`^(?:\*\.)?[A-Za-z0-9_][A-Za-z0-9_.-]*$`)
var savedSettings = regexp.MustCompile(`^[0-9a-f]{32}$`)
var controlLetter = regexp.MustCompile(`[\x00-\x1F\x7F]`)
var fileOwner = regexp.MustCompile(`^(?:[A-Za-z_][A-Za-z0-9_.-]*|[0-9]+)(?::(?:[A-Za-z_][A-Za-z0-9_.-]*|[0-9]+))?$`)
var fileMode = regexp.MustCompile(`^[0-7]{3,4}$`)

// maxItems limits the lists of a bundle, counted over the whole bundle.
var maxItems = map[string]int{
	"projects": 1000, "environments": 5000, "applications": 5000, "databases": 5000, "services": 2000, "previews": 10000,
	"environment_variables": 50000, "environment_variables_preview": 50000, "shared_environment_variables": 20000,
	"persistent_storages": 20000, "file_storages": 20000, "scheduled_tasks": 10000, "scheduled_backups": 10000, "volume_backups": 10000,
	"tags": 20000, "resource_links": 10000, "destinations": 1000, "private_keys": 1000, "github_apps": 1000, "gitlab_apps": 1000, "gitea_apps": 1000,
	"s3_storages": 1000, "cloud_provider_tokens": 1000, "integration_tokens": 1000, "dns_zones": 1000, "managed_dns_records": 10000,
	"ssl_certificates": 10000, "image_scan_policies": 10000, "image_scan_ignores": 20000, "warnings": 1000, "post_transfer_checklist": 1000,
}

// BundleErrors tells why a bundle cannot be imported. A bundle comes from another instance, so nothing in it is trusted.
func BundleErrors(b map[string]any) []string {
	var errs []string
	if b["schema_version"] == nil {
		errs = append(errs, "Missing schema_version.")
	} else if store.ToInt(b["schema_version"]) != 1 {
		errs = append(errs, "Unsupported schema_version "+store.String(b["schema_version"])+". Expected 1.")
	}
	v, _ := b["coolify_version"].(string)
	if v == "" {
		errs = append(errs, "Missing coolify_version. Export the server again with Coolify "+app.Version+" or newer.")
	}
	if newerVersion(v, app.Version) {
		errs = append(errs, fmt.Sprintf("This bundle was exported from Coolify %s. Upgrade this instance (Lighter %s) to %s or newer before you import it.", v, app.Version, v))
	}
	if id, _ := b["export_id"].(string); id == "" {
		errs = append(errs, "Missing export_id.")
	}
	if h, ok := b["server"].(map[string]any); !ok {
		errs = append(errs, "Missing server payload.")
	} else {
		for _, k := range strings.Fields("uuid name ip port user") {
			if _, ok := h[k]; !ok {
				errs = append(errs, "Missing server."+k+".")
			}
		}
	}
	if key, ok := b["private_key"].(map[string]any); !ok {
		errs = append(errs, "Missing private_key payload.")
	} else if store.String(key["private_key"]) == "" {
		errs = append(errs, "Missing private_key.private_key material.")
	}
	for _, k := range []string{"destinations", "projects"} {
		if _, ok := b[k].([]any); !ok {
			errs = append(errs, "Missing "+k+" array.")
		}
	}
	return append(errs, contentErrors(b)...)
}

type bundleCheck struct {
	errs   []string
	counts map[string]int
}

func (c *bundleCheck) bad(at, why string) { c.errs = append(c.errs, "The "+at+" "+why) }

// walk checks every id and counts the items, before anything else reads the bundle.
func (c *bundleCheck) walk(at string, v any) {
	switch v := v.(type) {
	case []any:
		for i, item := range v {
			c.walk(fmt.Sprint(at, ".", i), item)
		}
	case payload:
		for key, item := range v {
			path := strings.TrimPrefix(at+"."+key, ".")
			switch {
			case key == "uuid" || strings.HasSuffix(key, "_uuid"):
				c.id(path, item)
			case strings.HasSuffix(key, "_uuids"):
				for i, id := range list(item) {
					c.id(fmt.Sprint(path, ".", i), id)
				}
				continue
			}
			if maxItems[key] > 0 {
				c.counts[key] += len(list(item))
				for _, group := range object(item) {
					c.counts[key] += len(list(group))
				}
			}
			c.walk(path, item)
		}
	}
}

func (c *bundleCheck) id(at string, v any) {
	if s, ok := v.(string); v != nil && v != "" && (!ok || !transferID.MatchString(s)) {
		c.errs = append(c.errs, at+" is not a valid id. An id may only contain letters, digits, hyphens, and underscores (at most 64 characters).")
	}
}

func (c *bundleCheck) cron(at string, v any) {
	if v == nil {
		return
	}
	s, ok := v.(string)
	if ok {
		_, err := schedule.Parse(s)
		ok = err == nil
	}
	if !ok {
		c.bad(at, "is not a valid cron expression or frequency.")
	}
}

func (c *bundleCheck) path(at string, v any) {
	if v == nil || v == "" {
		return
	}
	if s, ok := v.(string); !ok {
		c.bad(at, "must be a string.")
	} else if err := valid.ShellPath(s, at); err != nil {
		c.errs = append(c.errs, fmt.Sprint(err))
	}
}

func (c *bundleCheck) domains(at string, v any) {
	if v != nil {
		for _, why := range valid.DomainErrors(v) {
			c.bad(at, "is not valid: "+why)
		}
	}
}

func (c *bundleCheck) composeDomains(at string, v any) {
	services := object(v)
	if text, ok := v.(string); ok && text != "" && text != "[]" && json.Unmarshal([]byte(text), &services) != nil {
		c.bad(at, "is not valid JSON.")
	}
	for name, service := range services {
		c.domains(at+"."+name, object(service)["domain"])
	}
}

// each calls check for every object of a list.
func each(at string, v any, check func(at string, m payload)) {
	for i, item := range list(v) {
		if m := object(item); m != nil {
			check(fmt.Sprint(at, ".", i), m)
		}
	}
}

func (c *bundleCheck) resource(at string, m payload) {
	each(at+".persistent_storages", m["persistent_storages"], func(at string, m payload) {
		c.path(at+".mount_path", m["mount_path"])
		c.path(at+".host_path", m["host_path"])
	})
	each(at+".file_storages", m["file_storages"], func(at string, m payload) {
		c.path(at+".fs_path", m["fs_path"])
		c.path(at+".mount_path", m["mount_path"])
		for key, pattern := range map[string]*regexp.Regexp{"chown": fileOwner, "chmod": fileMode} {
			if v := m[key]; v != nil && v != "" && !pattern.MatchString(store.String(v)) {
				c.bad(at+"."+key, "is not valid.")
			}
		}
	})
	each(at+".scheduled_tasks", m["scheduled_tasks"], func(at string, m payload) {
		if store.String(m["command"]) == "" {
			c.bad(at+".command", "is required.")
		}
		if v := m["container"]; v != nil && v != "" && !valid.ContainerPattern.MatchString(store.String(v)) {
			c.bad(at+".container", "is not valid.")
		}
		if len(store.String(m["disabled_reason"])) > 1000 {
			c.bad(at+".disabled_reason", "is too long.")
		}
		c.cron(at+".frequency", store.String(m["frequency"]))
	})
	each(at+".scheduled_backups", m["scheduled_backups"], func(at string, m payload) {
		c.cron(at+".frequency", m["frequency"])
		c.path(at+".databases_to_backup", m["databases_to_backup"])
	})
}

func (c *bundleCheck) application(at string, m payload) {
	attrs := object(m["attributes"])
	c.domains(at+".fqdn", attrs["fqdn"])
	c.composeDomains(at+".docker_compose_domains", attrs["docker_compose_domains"])
	c.resource(at, m)
	c.rules(at, attrs, valid.Rules{
		"http_basic_auth_bcrypt_cost":          {"nullable", "integer", "between:4,14"},
		"http_basic_auth_argon2id_memory_cost": {"nullable", "integer", "between:8192,262144"},
		"http_basic_auth_argon2id_time_cost":   {"nullable", "integer", "between:1,12"},
	})
	each(at+".previews", m["previews"], func(at string, m payload) {
		c.domains(at+".fqdn", m["fqdn"])
		c.composeDomains(at+".docker_compose_domains", m["docker_compose_domains"])
		c.resource(at, m)
	})
}

func (c *bundleCheck) rules(at string, m payload, rules valid.Rules) {
	for field, why := range valid.Check(m, rules) {
		c.bad(at+"."+field, "is not valid: "+strings.Join(why, " "))
	}
}

func (c *bundleCheck) database(at string, m payload) {
	c.resource(at, m)
	attrs := object(m["attributes"])
	c.rules(at, attrs, valid.Rules{"public_port": {"nullable", "integer", "between:1,65535"}})
	raw := attrs["ports_mappings"]
	if raw == nil {
		return
	}
	text, ok := raw.(string)
	ok = ok && !strings.ContainsAny(text, "\r\n")
	for _, mapping := range strings.Split(text, ",") {
		port := strings.Trim(mapping, " \t")
		ok = ok && (port == "" || transferPorts.MatchString(port))
	}
	if !ok {
		c.bad(at+".ports_mappings", "must be a comma-separated list of port mappings (e.g. 5432:5432,127.0.0.1:8080:80/udp).")
	}
}

func (c *bundleCheck) certificate(at string, m payload) {
	for _, field := range []string{"ssl_certificate", "ssl_private_key"} {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(store.String(m[field]))), "file:") {
			c.bad(at+"."+field, "must be PEM content, not a file path.")
		}
	}
	c.path(at+".configuration_dir", m["configuration_dir"])
	c.path(at+".mount_path", m["mount_path"])
	if name := store.String(m["common_name"]); name != "" && !certificateName.MatchString(name) && !(m["is_ca_certificate"] == true && name == "Coolify CA Certificate") {
		c.bad(at+".common_name", "is not a valid certificate name.")
	}
	raw := m["subject_alternative_names"]
	names, ok := raw.([]any)
	if raw != nil && !ok {
		c.bad(at+".subject_alternative_names", "must be a list.")
	}
	for _, v := range names {
		kind, name, _ := strings.Cut(store.String(v), ":")
		_, err := netip.ParseAddr(name)
		if !(kind == "IP" && err == nil || kind == "DNS" && certificateName.MatchString(name)) {
			c.bad(at+".subject_alternative_names", "contains an invalid name.")
		}
	}
}

func (c *bundleCheck) storage(at string, m payload) {
	sftp := m["type"] == "sftp"
	if !sftp && !valid.Bucket(store.String(m["bucket"])) {
		c.bad(at+".bucket", "is not a valid bucket name.")
	}
	schemes := []string{"https", "http"}
	if sftp {
		schemes = []string{"sftp"}
	}
	u, err := url.Parse(store.String(m["endpoint"]))
	if err != nil || u.User != nil || u.Hostname() == "" || !slices.Contains(schemes, u.Scheme) {
		c.bad(at+".endpoint", "is not a valid URL.")
		return
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if ip, err := netip.ParseAddr(host); host == "localhost" || strings.HasSuffix(host, ".localhost") || err == nil && !dns.PublicAddress(ip) {
		c.bad(at+".endpoint", "must be a public address.")
	}
}

func contentErrors(b payload) []string {
	c := &bundleCheck{counts: map[string]int{}}
	c.walk("", b)
	for key, n := range c.counts {
		if n > maxItems[key] {
			c.errs = append(c.errs, fmt.Sprintf("The bundle has %d %s. A bundle can have at most %d %s.", n, key, maxItems[key], key))
		}
	}
	if len(c.errs) > 0 {
		return c.errs
	}
	host := object(b["server"])
	proxy, st := object(host["proxy"]), object(host["settings"])
	if v := proxy["last_saved_settings"]; v != nil && !savedSettings.MatchString(store.String(v)) {
		c.bad("server.proxy.last_saved_settings", "is not valid.")
	}
	// Line breaks would add blocks to the generated proxy configuration.
	if controlLetter.MatchString(store.String(proxy["redirect_url"])) {
		c.bad("server.proxy.redirect_url", "contains control characters.")
	}
	for _, field := range []string{"server_disk_usage_check_frequency", "docker_cleanup_frequency", "patch_check_frequency"} {
		c.cron("server.settings."+field, st[field])
	}
	if raw := st["auto_security_updates_time"]; raw != nil {
		if _, err := time.Parse("15:04", store.String(raw)); err != nil {
			c.bad("server.settings.auto_security_updates_time", "is not a time.")
		}
	}
	c.rules("server.settings", st, valid.Rules{"public_ipv4": {"nullable", "ipv4"}, "public_ipv6": {"nullable", "ipv6"}})
	each("destinations", b["destinations"], func(at string, m payload) {
		if network := m["network"]; network != nil && !valid.NetworkPattern.MatchString(store.String(network)) {
			c.bad(at+".network", "is not a valid network name.")
		}
		if m["type"] != nil && m["type"] != "swarm" && m["type"] != "standalone" {
			c.bad(at+".type", "is not valid.")
		}
	})
	for _, provider := range []string{"github_apps", "gitlab_apps", "gitea_apps"} {
		each(provider, b[provider], func(at string, m payload) {
			for _, key := range []string{"html_url", "api_url"} {
				if raw := store.String(m[key]); raw != "" {
					u, err := url.Parse(raw)
					if err != nil || u.Hostname() == "" || u.User != nil || u.Scheme != "https" && u.Scheme != "http" {
						c.bad(at+"."+key, "must use the http or https scheme.")
					}
				}
			}
		})
	}
	each("s3_storages", b["s3_storages"], c.storage)
	each("ssl_certificates", b["ssl_certificates"], c.certificate)
	each("volume_backups", b["volume_backups"], func(at string, m payload) { c.cron(at+".frequency", m["frequency"]) })
	each("projects", b["projects"], func(at string, m payload) {
		each(at+".environments", m["environments"], func(at string, m payload) {
			each(at+".applications", m["applications"], c.application)
			each(at+".databases", m["databases"], c.database)
			each(at+".services", m["services"], func(at string, m payload) {
				c.resource(at, m)
				for _, kind := range []string{"applications", "databases"} {
					each(at+"."+kind, m[kind], func(at string, m payload) {
						attrs := object(m["attributes"])
						for _, name := range []any{m["name"], attrs["name"]} {
							if name != nil && !valid.ContainerPattern.MatchString(store.String(name)) {
								c.bad(at+".name", "is not a valid container name.")
							}
						}
						c.domains(at+".fqdn", attrs["fqdn"])
						c.domains(at+".fqdn", m["fqdn"])
						c.resource(at, m)
					})
				}
			})
		})
	})
	return c.errs
}
