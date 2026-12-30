// Package compose turns a resource's source Compose document into the file used by Docker.
package compose

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/doc"
	"github.com/zontaggio/jangada/internal/env"
	"github.com/zontaggio/jangada/internal/store"
)

type parser struct {
	legacy, publicPreview                                          bool
	warn                                                           func(string)
	comments                                                       map[string]string
	saved                                                          *doc.Map
	rename                                                         bool
	db                                                             *store.DB
	r, server, settings, options                                   *store.Row
	env                                                            *env.Env
	services, domains, volumes, networks                           *doc.Map
	parts, vars                                                    map[string]*store.Row
	service                                                        bool
	pr                                                             int64
	network, suffix, project, environment, commit, stamp, wildcard string
}

func Parse(db *store.DB, r *store.Row, pr int64) (*doc.Map, error) {
	return ParseCommit(db, r, pr, "")
}

// ParseCommit also assigns a rollback tag to images built from source.
func ParseCommit(db *store.DB, r *store.Row, pr int64, commit string) (*doc.Map, error) {
	return ParseWithWarnings(db, r, pr, commit, nil)
}

// ParseWithWarnings reports retained legacy storage paths to the deployment log.
func ParseWithWarnings(db *store.DB, r *store.Row, pr int64, commit string, warn func(string)) (*doc.Map, error) {
	raw, err := doc.ParseMap(r.Str("docker_compose_raw"))
	if err != nil || raw.Map("services") == nil {
		return doc.New(), nil
	}
	p := &parser{legacy: r.Int("compose_parsing_version") < 3, r: r, service: r.T.Name == "services", pr: pr, commit: commit, network: r.UUID(), services: raw.Map("services"), parts: map[string]*store.Row{}, vars: map[string]*store.Row{}, domains: doc.New(), volumes: doc.New(), networks: doc.New(), stamp: store.Now().UTC().Format("20060102T150405")}
	var warnings []string
	if warn != nil {
		seen := map[string]bool{}
		p.warn = func(message string) {
			if !seen[message] {
				seen[message] = true
				warnings = append(warnings, message)
			}
		}
	}
	if p.service {
		p.comments = environmentComments(r.Str("docker_compose_raw"))
	}
	if pr != 0 {
		p.network += fmt.Sprint("-", pr)
		p.suffix = fmt.Sprint("-pr-", pr)
	}
	var result *doc.Map
	err = db.Tx(func(d *store.DB) error {
		p.db = d
		p.env = env.New(d, r)
		p.server = p.env.Server
		if p.server == nil {
			return fmt.Errorf("Server not found.")
		}
		p.settings = app.SettingsOf(d, p.server)
		e := d.Find("environments", r.Get("environment_id"))
		p.environment = e.Str("name")
		p.project = d.Find("projects", e.Get("project_id")).Str("name")
		p.options = r
		if !p.service {
			p.options = d.One("application_settings", "application_id = ?", r.ID())
			owner := r
			if pr != 0 {
				owner = d.One("application_previews", "application_id = ? AND pull_request_id = ?", r.ID(), pr)
				p.publicPreview = p.options.Bool("is_preview_deployments_enabled") && p.options.Bool("is_pr_deployments_public_enabled") && (owner == nil || !owner.Bool("is_same_repository") && !owner.Bool("keeps_production_values"))
			}
			if owner != nil {
				p.domains = Domains(owner)
				rekeyDomains(p.domains, p.services.Keys())
			}
		}
		for _, v := range d.All("environment_variables", "resourceable_type = ? AND resourceable_id = ? AND is_preview = ?", app.Class(r.T.Name), r.ID(), pr != 0) {
			p.vars[v.Str("key")] = v
		}
		for _, k := range raw.Map("volumes").Keys() {
			v := raw.Map("volumes").Get(k)
			if v == nil {
				if p.service {
					continue
				}
				v = doc.New()
			}
			p.volumes.Set(k, v)
		}
		if raw.Map("networks") != nil {
			p.networks = raw.Map("networks")
		}
		if err := p.validateNames(); err != nil {
			return err
		}
		if pr != 0 {
			p.rename = p.options.Bool("connect_to_docker_network") || r.Int("compose_parsing_version") < 3
			for _, k := range p.networks.Keys() {
				m := p.networks.Map(k)
				if m.Str("name") != "" || store.ToBool(m.Get("external")) {
					p.rename = true
				}
			}
		}
		existing := map[string]map[string]*store.Row{}
		if p.service {
			for _, table := range []string{"service_applications", "service_databases"} {
				existing[table] = map[string]*store.Row{}
				for _, row := range d.All(table, "service_id = ?", r.ID()) {
					existing[table][row.Str("name")] = row
				}
			}
		}
		for _, name := range p.services.Keys() {
			s := p.services.Map(name)
			if !safeName.MatchString(name) {
				return unsafe("service name", name)
			}
			// A second Compose file can supply the service definition.
			if !p.service && p.services.Get(name) == nil {
				s = doc.New()
				p.services.Set(name, s)
			}
			if s == nil {
				return fmt.Errorf("Invalid Docker Compose service: %s", name)
			}
			for _, field := range []string{"scale", "deploy.replicas"} {
				count := s.Get("scale")
				if field == "deploy.replicas" {
					count = s.Map("deploy").Get("replicas")
				}
				if store.ToInt(count) > 1 {
					return fmt.Errorf("Service %q sets %s to %v. Jangada sets a container_name for each service, and Docker Compose cannot run more than one container with the same container_name. Remove %s, or define each instance as a separate service.", name, field, count, field)
				}
			}
			if p.service {
				p.parts[name] = p.part(name, s, existing)
			}
		}
		if p.service && len(p.parts) > 0 {
			for _, rows := range existing {
				for _, row := range rows {
					part := p.parts[row.Str("name")]
					removed := part == nil || part.T != row.T || part.ID() != row.ID()
					if removed != row.Bool("is_removed_from_compose") {
						d.Update(row, map[string]any{"is_removed_from_compose": removed})
					}
				}
			}
		}
		defaults := map[string]string{}
		if p.service && !p.legacy {
			defaults = bareDefaults(r.Str("docker_compose_raw"))
			for key := range p.vars {
				delete(defaults, key)
			}
		}
		if p.rename && p.warn != nil {
			p.warnPreviewHosts()
		}
		var production []*store.Row
		if p.publicPreview {
			// Production variables are copied into the preview namespace on creation.
			// An unchanged copy is not available to code from another repository.
			production = d.All("environment_variables", "resourceable_type=? AND resourceable_id=? AND is_preview=0", app.Class("applications"), r.ID())
			for _, v := range production {
				key := v.Str("key")
				if other := p.vars[key]; app.IsMagic(key) && other != nil && other.Str("value") == v.Str("value") {
					var replacement any
					if g := generated.FindStringSubmatch(key); g != nil {
						replacement = generate(g[1], g[2])
					}
					d.Update(other, map[string]any{"value": replacement})
				}
			}
		}
		p.declarations()
		for _, v := range production {
			key := v.Str("key")
			if other := p.vars[key]; other != nil && p.env.SameValue(other, v) {
				delete(p.vars, key)
			}
		}
		var clean *doc.Map
		for _, name := range p.services.Keys() {
			for i, v := range p.services.Map(name).List("volumes") {
				if m, ok := v.(*doc.Map); ok {
					for _, k := range []string{"content", "is_directory", "isDirectory"} {
						if m.Has(k) {
							if clean == nil {
								clean = raw.Clone()
							}
							clean.Map("services").Map(name).List("volumes")[i].(*doc.Map).Delete(k)
						}
					}
				}
			}
		}
		for _, name := range p.services.Keys() {
			if err := p.render(name, p.services.Map(name)); err != nil {
				return err
			}
		}
		for key, value := range defaults {
			if v := p.vars[key]; v != nil && v.Null("value") {
				d.Update(v, map[string]any{"value": value})
			}
		}
		if p.rename {
			renamed := doc.New()
			for _, n := range p.services.Keys() {
				s := p.services.Map(n)
				deps := s.Map("depends_on")
				for _, k := range deps.Keys() {
					deps.Set(k+p.suffix, deps.Get(k))
					deps.Delete(k)
				}
				for i, v := range s.List("depends_on") {
					s.List("depends_on")[i] = doc.Text(v) + p.suffix
				}
				renamed.Set(n+p.suffix, s)
			}
			p.services = renamed
		}
		result = doc.New("services", p.services)
		for _, k := range []string{"volumes", "networks", "configs", "secrets"} {
			m := raw.Map(k)
			if k == "volumes" {
				m = p.volumes
			}
			if k == "networks" {
				m = p.networks
			}
			if m.Len() > 0 {
				result.Set(k, m)
			} else if p.legacy {
				result.Set(k, []any{})
			}
		}
		if pr == 0 || p.service && p.legacy {
			updates := map[string]any{"docker_compose": doc.Dump(result, 10, 2)}
			if clean != nil {
				updates["docker_compose_raw"] = cleanSource(r.Str("docker_compose_raw"), clean)
			}
			if !p.service && p.domains.Len() > 0 {
				b, _ := json.Marshal(p.domains)
				updates["docker_compose_domains"] = string(b)
			}
			d.Update(r, updates)
		}
		return nil
	})
	// The deployment log writes through the same database connection.
	for _, message := range warnings {
		warn(message)
	}
	return result, err
}

func Domains(r *store.Row) *doc.Map {
	if d, ok := mustJSON(r.Str("docker_compose_domains")).(*doc.Map); ok {
		return d
	}
	return doc.New()
}

// Older versions stored underscores for both dots and hyphens. Only
// translate a legacy key when it identifies exactly one service.
func rekeyDomains(domains *doc.Map, services []string) {
	normalized := strings.NewReplacer("-", "_", ".", "_")
	names := map[string]string{}
	for _, name := range services {
		key := normalized.Replace(name)
		if _, ok := names[key]; ok {
			names[key] = ""
		} else {
			names[key] = name
		}
	}
	for _, key := range domains.Keys() {
		name := names[normalized.Replace(key)]
		if name == "" || key == name {
			continue
		}
		if !domains.Has(name) || domains.Map(name).Str("domain") == "" {
			domains.Set(name, domains.Get(key))
		}
		domains.Delete(key)
	}
}

func mustJSON(s string) any { v, _ := doc.ParseJSON(s); return v }

var safeName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)

func unsafe(field, s string) error {
	reason := "invalid characters"
	if strings.Contains(s, ";") {
		reason = "contains forbidden character ';' (command separator). Shell metacharacters are not allowed for security reasons."
	}
	if strings.Contains(s, "\x60") {
		reason = "contains a backtick (command substitution)."
	}
	if field == "service name" {
		return fmt.Errorf("Invalid Docker Compose service name: Invalid service name: %s Service names must not contain shell metacharacters.", reason)
	}
	return fmt.Errorf("Invalid Docker volume definition: Invalid %s: %s Please use safe path names without shell metacharacters.", field, reason)
}

func IsDatabase(image string) bool {
	name, _, _ := strings.Cut(image, ":")
	switch path.Base(name) {
	case "mariadb", "mongodb", "redis", "mysql", "mysql-server", "postgis", "postgres", "postgresql", "mongo", "memcached", "couchdb", "neo4j", "influxdb", "clickhouse-server", "timescaledb", "timescaledb-ha", "pgvector":
		return true
	}
	return false
}

// DatabaseService distinguishes database images repurposed as HTTP applications.
func DatabaseService(s *doc.Map) bool {
	image := s.Str("image")
	if !IsDatabase(image) {
		return false
	}
	for _, appImage := range strings.Fields("registry.supertokens.io/supertokens supertokens/supertokens- metabase/metabase amancevice/superset nocodb/nocodb ghcr.io/umami-software/umami infisical/infisical postgrest/postgrest supabase/postgres-meta bluewaveuptime/uptime_redis") {
		if strings.Contains(image, appImage) {
			return false
		}
	}
	contains := func(value, patterns string) bool {
		for _, pattern := range strings.Fields(patterns) {
			if strings.Contains(value, pattern) {
				return true
			}
		}
		return false
	}
	health := s.Map("healthcheck")
	test := strings.ToUpper(health.Str("test"))
	if items := health.List("test"); items != nil {
		test = ""
		for _, item := range items {
			test += strings.ToUpper(doc.Text(item)) + " "
		}
	}
	if contains(test, "CURL WGET HTTP:// HTTPS:// /HEALTH /API/ /HELLO") {
		return false
	}
	if !contains(strings.Join(s.Map("depends_on").Keys(), " "), "mysql postgres mongo redis mariadb") {
		return true
	}
	var values []string
	for _, item := range s.List("environment") {
		values = append(values, doc.Text(item))
	}
	for _, key := range s.Map("environment").Keys() {
		values = append(values, s.Map("environment").Str(key))
	}
	joined := strings.ToUpper(strings.Join(values, " "))
	if contains(joined, "SERVICE_FQDN API_KEYS APP_ APPLICATION_") {
		return false
	}
	if contains(joined, "MYSQL_ROOT_PASSWORD POSTGRES_PASSWORD MONGO_INITDB_ROOT_PASSWORD REDIS_PASSWORD") {
		return true
	}
	if contains(test, "PG_ISREADY MONGO") || strings.Contains(test, "MYSQLADMIN PING") || strings.Contains(test, "REDIS-CLI PING") {
		for _, port := range s.List("ports") {
			if contains(doc.Text(port), "3306 5432 27017 6379 8086 9200 7687 8123") {
				return true
			}
		}
	}
	return false
}

func (p *parser) part(name string, s *doc.Map, existing map[string]map[string]*store.Row) *store.Row {
	tables := []string{"service_applications", "service_databases"}
	if DatabaseService(s) {
		tables[0], tables[1] = tables[1], tables[0]
	}
	var part *store.Row
	for _, table := range tables {
		v := existing[table][name]
		if v != nil && (part == nil || v.Bool("is_migrated")) {
			part = v
		}
	}
	if part == nil {
		fields := map[string]any{"service_id": p.r.ID(), "name": name}
		if tables[0] == "service_applications" && strings.HasSuffix(p.r.Str("name"), "-"+p.r.UUID()) {
			switch p.r.Str("service_type") + "/" + name {
			case "beszel/beszel":
				fields["is_gzip_enabled"] = false
			case "appwrite/appwrite", "appwrite/appwrite-console", "appwrite/appwrite-realtime", "rybbit/rybbit_backend":
				fields["is_stripprefix_enabled"] = false
			}
		}
		part = p.db.Create(tables[0], fields)
	}
	ports := []string{}
	for _, v := range s.List("ports") {
		port := doc.Text(v)
		if m, ok := v.(*doc.Map); ok {
			port = m.Str("published") + ":" + m.Str("target")
			if m.Has("protocol") {
				port += "/" + m.Str("protocol")
			}
		}
		ports = append(ports, port)
	}
	values := map[string]any{"image": s.Str("image"), "ports": strings.Join(ports, ",")}
	if s.Str("restart") == "no" || store.ToBool(s.Get("exclude_from_hc")) {
		values["exclude_from_status"] = true
	}
	if strings.Contains(s.Str("image"), "pocketbase") {
		values["is_gzip_enabled"] = false
	}
	p.db.Update(part, values)
	return part
}

func (p *parser) render(name string, s *doc.Map) error {
	cn := name + "-" + p.r.UUID() + p.suffix
	options := p.options
	domain := p.domains.Map(name).Str("domain")
	if p.service {
		options = p.parts[name]
		if options.Has("fqdn") {
			domain = options.Str("fqdn")
		}
	} else if p.pr == 0 {
		cn += "-" + p.stamp
	}
	if err := p.mounts(name, s); err != nil {
		return err
	}
	entries := p.environmentFor(name, s, cn, domain)
	if !p.legacy && p.service && options.Has("fqdn") {
		if special := p.specialDomains(options, domain); special != domain {
			domain = special
			entries.Delete("COOLIFY_URL")
			entries.Delete("COOLIFY_FQDN")
			setDomainEntries(entries, domain, true)
		}
	}
	s.Delete("exclude_from_hc")
	s.Set("container_name", cn)
	if !s.Has("restart") {
		s.Set("restart", "unless-stopped")
	}
	s.Set("labels", p.labels(name, s, cn, domain, options))
	if !p.legacy && p.service && !s.Has("stop_grace_period") && !s.Has("extends") {
		s.Set("stop_grace_period", "30s")
	}
	if s.Get("network_mode") == nil {
		nets := s.Map("networks")
		if nets == nil {
			nets = doc.New()
			for _, v := range s.List("networks") {
				nets.Set(doc.Text(v), nil)
			}
		}
		var alias any
		if p.pr != 0 {
			other := name + p.suffix
			if p.rename {
				other = name
			}
			alias = doc.New("aliases", []string{other})
		}
		nets.Set(p.network, alias)
		p.networks.Set(p.network, doc.New("name", p.network, "external", true))
		if !p.service && p.options.Bool("connect_to_docker_network") {
			if dest := app.Morph(p.db, p.r, "destination"); dest != nil {
				n := dest.Str("network")
				nets.Set(n, nil)
				p.networks.Set(n, doc.New("name", n, "external", true))
			}
		}
		s.Set("networks", nets)
	}
	for _, k := range []string{"ports", "volumes"} {
		if len(s.List(k)) == 0 {
			s.Delete(k)
		}
	}
	if !p.legacy || p.service {
		s.Set("environment", entries)
	} else if !s.Has("environment") {
		s.Set("environment", []any{})
	}
	if options.Bool("is_log_drain_enabled") && (p.settings.Bool("is_logdrain_custom_enabled") || p.settings.Bool("is_logdrain_axiom_enabled") || p.settings.Bool("is_logdrain_newrelic_enabled") || p.settings.Bool("is_logdrain_cloudwatch_enabled")) {
		s.Set("logging", doc.New("driver", "fluentd", "options", doc.New("fluentd-address", "tcp://127.0.0.1:24224", "fluentd-async", "true", "fluentd-sub-second-precision", "true", "env", "COOLIFY_APP_NAME,COOLIFY_PROJECT_NAME,COOLIFY_SERVER_IP,COOLIFY_ENVIRONMENT_NAME", "labels", "coolify.projectName,coolify.environmentName,coolify.resourceName,coolify.serviceName")))
	}
	if p.legacy {
		return nil
	}
	files := s.List("env_file")
	if s.Map("env_file") != nil || files == nil && s.Str("env_file") != "" {
		files = []any{s.Get("env_file")}
	}
	ordered := files[:0]
	for _, v := range files {
		f := doc.Text(v)
		if m, ok := v.(*doc.Map); ok {
			f = m.Str("path")
		}
		if f != ".env" && f != "./.env" {
			ordered = append(ordered, v)
		}
	}
	s.Set("env_file", append(ordered, ".env"))
	if !p.service && s.Has("build") && !s.Has("image") && p.commit != "" {
		tag := p.commit[:min(len(p.commit), 128)]
		if p.pr != 0 {
			tag = p.suffix[1:]
		}
		s.Set("image", p.r.UUID()+"_"+name+":"+tag)
	}
	if !p.service && s.Has("image") {
		s.Set("image", ImageOverride(p.r, name, s.Str("image")))
	}
	return nil
}

// ImageOverride returns the image that a security update chose for a service of the Compose file, as long as the file
// still names the image that it replaced.
func ImageOverride(r *store.Row, service, image string) string {
	o, _ := r.Map("docker_compose_image_overrides")[service].(map[string]any)
	if to := store.String(o["to"]); to != "" && strings.TrimSpace(store.String(o["from"])) == strings.TrimSpace(image) {
		return to
	}
	return image
}

// ImageOverrides returns the overrides that still apply.
func ImageOverrides(r *store.Row) map[string]any {
	out := map[string]any{}
	m, _ := doc.ParseMap(r.Str("docker_compose_raw"))
	services := m.Map("services")
	for name, v := range r.Map("docker_compose_image_overrides") {
		if image := services.Map(name).Str("image"); image != "" && ImageOverride(r, name, image) != image {
			out[name] = v
		}
	}
	return out
}

// A shared network can resolve the production alias. Never log the URL itself.
func (p *parser) warnPreviewHosts() {
	check := func(key, value string) {
		for _, token := range strings.FieldsFunc(value, func(r rune) bool { return strings.ContainsRune(":/@, \t\r\n", r) }) {
			if p.services.Has(token) {
				p.warn(fmt.Sprintf("%s uses the hostname %s on a shared preview network. Use ${SERVICE_NAME_%s} to reach the preview service.", key, token, keyName(token)))
			}
		}
	}
	for _, v := range p.db.All("environment_variables", "resourceable_type=? AND resourceable_id=? AND is_preview=1 ORDER BY id", app.Class(p.r.T.Name), p.r.ID()) {
		check(v.Str("key"), v.Str("value"))
	}
	for _, name := range p.services.Keys() {
		items := assignments(p.services.Map(name))
		for _, key := range items.Keys() {
			check(key, items.Str(key))
		}
	}
}
