package compose

import (
	"cmp"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/env"
	"github.com/zontaggio/lighter/internal/store"
)

var (
	reference = regexp.MustCompile(`\$\$|\$\{?([A-Za-z_][A-Za-z0-9_]*)(:?[?+\-])?`)
	plainRef  = regexp.MustCompile(`^\$([A-Za-z_]\w*)$`)
	domainKey = regexp.MustCompile(`^SERVICE_(URL|FQDN)_(.+?)(?:_(\d+))?$`)
	generated = regexp.MustCompile(`^SERVICE_(PASSWORDWITHSYMBOLS|PASSWORD|REALBASE64|BASE64|HEX|USER|LOWERCASEUSER)(?:_(\d+))?(?:_|$)`)
)

func init() { env.StoredInCompose = storedKeys }
func storedKeys(raw string) []string {
	m, _ := doc.ParseMap(raw)
	var keys []string
	for _, n := range m.Map("services").Keys() {
		entries := assignments(doc.New("environment", m.Map("services").Map(n).Get("environment")))
		for _, k := range entries.Keys() {
			v := entries.Str(k)
			if strings.HasPrefix(v, "${") {
				content, end := braced(v, 0)
				if end < 0 || content == k {
					continue
				}
				v = v[:end+1]
			} else if !plainRef.MatchString(v) || v == "$"+k {
				continue
			}
			refs := reference.FindAllStringSubmatch(v, -1)
			for _, r := range refs {
				if r[1] != "" && !strings.HasPrefix(r[1], "SERVICE_") && !slices.Contains(keys, r[1]) {
					keys = append(keys, r[1])
				}
			}
		}
	}
	return keys
}

func assignments(s *doc.Map) *doc.Map {
	out := doc.New()
	for source, v := range []any{s.Get("environment"), s.Map("build").Get("args")} {
		switch x := v.(type) {
		case *doc.Map:
			for _, k := range x.Keys() {
				out.Set(k, x.Get(k))
			}
		case []any:
			for _, item := range x {
				k, val, assigned := strings.Cut(doc.Text(item), "=")
				k = strings.TrimSpace(k)
				if assigned || source == 0 {
					out.Set(k, val)
				} else if !out.Has(k) {
					out.Set(k, nil)
				}
			}
		}
	}
	return out
}
func keyName(n string) string {
	return strings.ToUpper(strings.NewReplacer("-", "_", ".", "_").Replace(n))
}
func firstDomain(domains string) string {
	first, _, _ := strings.Cut(domains, ",")
	return strings.TrimSpace(first)
}

func withoutPort(value string) string {
	value = strings.TrimSpace(value)
	raw := value
	if !strings.Contains(raw, "://") && !strings.HasPrefix(raw, "//") {
		raw = "//" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return value
	}
	u.User = nil
	if u.Port() != "" {
		u.Host = strings.TrimSuffix(u.Host, ":"+u.Port())
	}
	return strings.TrimPrefix(u.String(), "//")
}
func (p *parser) address(n string) string { return p.addressFor(n, p.r.UUID()) }
func (p *parser) addressFor(n, id string) string {
	wildcard := strings.TrimSuffix(p.settings.Str("wildcard_domain"), "/")
	if wildcard == "" {
		if p.wildcard == "" {
			p.wildcard = app.SSLip(p.server.Str("ip"), p.db.Find("instance_settings", 0).Str("public_ipv4"))
		}
		wildcard = p.wildcard
	}
	scheme, host, ok := strings.Cut(wildcard, "://")
	if !ok {
		scheme = "http"
		host = wildcard
	}
	return scheme + "://" + strings.ToLower(n) + "-" + id + "." + strings.TrimPrefix(host, "*.")
}
func (p *parser) save(key string, value any, required, overwrite bool) {
	if key == "" || strings.HasPrefix(key, "COOLIFY_") || strings.HasPrefix(key, "SERVICE_NAME_") {
		return
	}
	v := p.vars[key]
	if v == nil {
		var comment any
		if c := p.comments[key]; c != "" {
			comment = c
		}
		p.vars[key] = p.db.Create("environment_variables", map[string]any{"comment": comment, "key": key, "value": value, "is_required": required, "is_preview": p.pr != 0, "resourceable_type": app.Class(p.r.T.Name), "resourceable_id": p.r.ID()})
	} else if overwrite && v.Get("value") != value || required && !v.Bool("is_required") {
		change := map[string]any{}
		if overwrite {
			change["value"] = value
		}
		if required {
			change["is_required"] = true
		}
		p.db.Update(v, change)
	}
}
func (p *parser) domainVars(key, domain, port string) {
	if domain == "" {
		return
	}
	host := strings.SplitN(domain, "://", 2)
	fqdn := host[len(host)-1]
	if !p.service {
		fqdn, _, _ = strings.Cut(fqdn, "/")
	}
	p.save("SERVICE_URL_"+key, domain, false, true)
	p.save("SERVICE_FQDN_"+key, fqdn, false, true)
	if port != "" {
		p.save("SERVICE_URL_"+key+"_"+port, domain+":"+port, false, true)
		p.save("SERVICE_FQDN_"+key+"_"+port, fqdn+":"+port, false, true)
	}
}
func (p *parser) declarations() {
	optional := map[string]bool{}
	seen := map[string]bool{}
	ports := map[string]bool{}
	owners := map[string]string{}
	if p.service && !p.legacy {
		for _, n := range p.services.Keys() {
			entries := assignments(p.services.Map(n))
			for _, k := range entries.Keys() {
				if m := domainKey.FindStringSubmatch(k); m != nil && keyName(n) == m[2] {
					owners[m[2]+":"+m[3]+":"+entries.Str(k)] = n
				}
			}
		}
	}
	for _, n := range p.services.Keys() {
		entries := assignments(p.services.Map(n))
		for _, k := range entries.Keys() {
			value := entries.Str(k)
			if m := domainKey.FindStringSubmatch(k); m != nil {
				if p.legacy {
					continue
				}
				key, port := m[2], m[3]
				ports[k] = true
				id := key + ":" + port + ":" + value
				if seen[id] || p.pr != 0 || owners[id] != "" && owners[id] != n {
					continue
				}
				seen[id] = true
				if p.service {
					suffix := strings.TrimSuffix(value, "/")
					if strings.HasPrefix(suffix, "$") {
						suffix = ""
					}
					domain := p.address(key) + suffix
					part := p.parts[n]
					if part.Has("fqdn") {
						if !part.Blank("fqdn") {
							domain = firstDomain(part.Str("fqdn"))
						} else if !part.Bool("is_domain_removed") {
							p.db.Update(part, map[string]any{"fqdn": domain})
						}
					}
					p.domainVars(key, domain, port)
					if port != "" && part.Has("domain_port_overrides") {
						overrides := part.Map("domain_port_overrides")
						for _, d := range strings.Split(part.Str("fqdn"), ",") {
							if d != domain && store.String(overrides[d]) == port {
								p.save("SERVICE_URL_"+key+"_"+port, d+":"+port, false, true)
								p.save("SERVICE_FQDN_"+key+"_"+port, strings.TrimPrefix(strings.TrimPrefix(d, "https://"), "http://")+":"+port, false, true)
								break
							}
						}
					}
				} else if !p.domains.Has(n) {
					domain := p.address(n)
					if m[1] == "URL" {
						domain += strings.TrimSuffix(value, "/")
					}
					if port != "" {
						domain += ":" + port
					}
					p.domains.Set(n, doc.New("domain", domain))
				}
				continue
			}
			if value == "" {
				if g := generated.FindStringSubmatch(k); g != nil && p.vars[k] == nil {
					p.save(k, generate(g[1], g[2]), false, false)
				} else {
					p.save(k, nil, false, false)
				}
			}
			for _, r := range reference.FindAllStringSubmatch(value, -1) {
				key := r[1]
				if key == "" {
					continue
				}
				if strings.HasSuffix(r[2], "?") {
					optional[key] = false
				} else if _, exists := optional[key]; !exists {
					optional[key] = true
				}
				if m := domainKey.FindStringSubmatch(key); m != nil {
					ports["SERVICE_URL_"+m[2]+"_"+m[3]] = true
					ports["SERVICE_FQDN_"+m[2]+"_"+m[3]] = true
					if p.service && p.vars[key] == nil {
						domain := p.address(m[2])
						if part := p.parts[n]; keyName(n) == m[2] && part.Has("fqdn") && part.Blank("fqdn") && !part.Bool("is_domain_removed") {
							p.db.Update(part, map[string]any{"fqdn": domain})
						}
						p.domainVars(m[2], domain, m[3])
					} else if !p.service && !p.legacy && p.pr == 0 {
						p.referDomain(m[2], m[3])
					}
				} else if p.vars[key] == nil || strings.HasSuffix(r[2], "?") {
					var val any
					required := strings.HasSuffix(r[2], "?")
					if required && p.service && strings.HasPrefix(value, r[0]) {
						_, _, val = variableParts(value)
					}
					if g := generated.FindStringSubmatch(key); g != nil {
						val = generate(g[1], g[2])
					}
					p.save(key, val, required, false)
				}
				if strings.HasPrefix(key, "SERVICE_") && (p.service && value == "${"+key+"}" || value == "$"+key) {
					p.save(k, value, false, false)
				}
			}
		}
	}
	for key, clear := range optional {
		if v := p.vars[key]; clear && v != nil && v.Bool("is_required") {
			p.db.Update(v, map[string]any{"is_required": false})
		}
	}
	if signing := p.vars["SERVICE_PASSWORD_JWT"]; signing != nil && !signing.Blank("value") {
		for key, v := range p.vars {
			role := ""
			if strings.HasPrefix(key, "SERVICE_SUPABASEANON_") {
				role = "anon"
			}
			if strings.HasPrefix(key, "SERVICE_SUPABASESERVICE_") {
				role = "service_role"
			}
			if role != "" && v.Blank("value") {
				p.save(key, supabaseToken(signing.Str("value"), role), false, true)
			}
		}
	}
	if !p.service && p.pr == 0 {
		for _, n := range p.domains.Keys() {
			p.syncDomain(keyName(n), p.domains.Map(n).Str("domain"), ports)
		}
	}
}

// syncDomain sets the stored variables of a service of an application from its domains. A variable with a port gets the
// domain of that port, or else the first one. Without a domain they are empty.
func (p *parser) syncDomain(key, domains string, ports map[string]bool) {
	domains = strings.Trim(domains, ", ")
	if domains != "" {
		p.domainVars(key, withoutPort(firstDomain(domains)), "")
		if u, err := url.Parse(firstDomain(domains)); err == nil && u.Port() != "" {
			for _, k := range []string{"SERVICE_URL_" + key + "_" + u.Port(), "SERVICE_FQDN_" + key + "_" + u.Port()} {
				if ports[k] {
					p.save(k, nil, false, false) // The loop sets it.
				}
			}
		}
	}
	for k, v := range p.vars {
		m := domainKey.FindStringSubmatch(k)
		if m == nil || m[2] != key {
			continue
		}
		if domains == "" {
			p.db.Update(v, map[string]any{"value": nil})
			continue
		}
		if m[3] == "" {
			continue
		}
		value := withoutPort(domainOfPort(domains, m[3], p.r.Map("domain_port_overrides")))
		if u, err := url.Parse(value); err == nil && m[1] == "FQDN" {
			value = u.Host
		}
		p.save(k, value+":"+m[3], false, true)
	}
}

// domainOfPort is the domain that leads to a port, by its own port or by the one saved for it, or else the first.
func domainOfPort(domains, port string, saved map[string]any) string {
	for _, d := range strings.Split(domains, ",") {
		d = strings.TrimSpace(d)
		if u, err := url.Parse(d); err == nil && cmp.Or(u.Port(), store.String(saved[d])) == port {
			return d
		}
	}
	return firstDomain(domains)
}

// referDomain gives a service of an application an address when a variable refers to it.
func (p *parser) referDomain(key, port string) {
	name := strings.ReplaceAll(key, "_", "-")
	address := p.address(name)
	for _, n := range p.services.Keys() {
		if keyName(n) == key && !p.domains.Has(n) {
			domain := address
			if port != "" {
				domain += ":" + port
			}
			p.domains.Set(n, doc.New("domain", domain))
		}
	}
	host := address[strings.Index(address, "://")+3:]
	p.save("SERVICE_URL_"+key, address, false, false)
	p.save("SERVICE_FQDN_"+key, host, false, false)
	if port != "" {
		p.save("SERVICE_URL_"+key+"_"+port, address+":"+port, false, false)
		p.save("SERVICE_FQDN_"+key+"_"+port, host+":"+port, false, false)
	}
}
func supabaseToken(secret, role string) string {
	now := store.Now().UTC().Truncate(time.Minute)
	encode := base64.RawURLEncoding.EncodeToString
	payload := fmt.Sprintf(`{"iss":"supabase","iat":%d,"exp":%d,"role":"%s"}`, now.Unix(), now.AddDate(100, 0, 0).Unix(), role)
	token := encode([]byte(`{"typ":"JWT","alg":"HS256"}`)) + "." + encode([]byte(payload))
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(token))
	return token + "." + encode(mac.Sum(nil))
}

func generate(kind, size string) string {
	n, _ := strconv.Atoi(size)
	if n <= 0 || n > 4096 {
		n = 32
	}
	switch kind {
	case "USER":
		return app.Secret(16)
	case "LOWERCASEUSER":
		return strings.ToLower(app.Secret(16))
	case "PASSWORDWITHSYMBOLS":
		return store.RandomString(n, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#%+-_")
	case "HEX", "REALBASE64":
		b := make([]byte, n)
		rand.Read(b)
		if kind == "HEX" {
			return hex.EncodeToString(b)[:n]
		}
		return base64.StdEncoding.EncodeToString(b)
	}
	return app.Secret(n)
}
func (p *parser) environmentFor(name string, s *doc.Map, cn, domain string) *doc.Map {
	entries := assignments(s)
	if p.legacy {
		for _, item := range s.List("environment") {
			if key, _, ok := strings.Cut(doc.Text(item), "="); !ok {
				entries.Set(key, nil)
			}
		}
		for _, k := range entries.Keys() {
			if v := p.vars[k]; v != nil && !strings.HasPrefix(entries.Str(k), "$") {
				entries.Set(k, v.Get("value"))
			}
		}
	} else {
		for _, k := range entries.Keys() {
			value := entries.Str(k)
			if strings.HasPrefix(k, "SERVICE_FQDN_") {
				entries.Delete(k)
				continue
			}
			if value == "" {
				if (entries.Get(k) == nil || p.pr != 0) && domainKey.MatchString(k) {
					continue
				}
				if v := p.vars[k]; v != nil && p.env.Remote(v) {
					entries.Set(k, "${"+k+"}") // the value comes from the secret manager into .env
				} else if v != nil && !v.Null("value") {
					x, _ := p.env.Local(v)
					entries.Set(k, p.env.Compose(v, x))
				} else if v != nil && v.Bool("preserve_compose_null") {
					entries.Set(k, "")
				}
			} else if r := plainRef.FindStringSubmatch(value); r != nil && !strings.HasPrefix(r[1], "SERVICE_") {
				if v := p.vars[r[1]]; v != nil && !entries.Has(r[1]) {
					if x, ok := p.env.Local(v); !ok {
						entries.Set(r[1], nil)
					} else if p.env.Remote(v) {
						entries.Set(r[1], "${"+r[1]+"}")
					} else {
						entries.Set(r[1], p.env.Compose(v, x))
					}
				}
			} else if !p.publicPreview && strings.Contains(value, "{{") {
				entries.Set(k, p.env.Resolve(value, nil))
			}
		}
	}
	if !p.service && p.vars["COOLIFY_BRANCH"] == nil {
		branch := p.r.Str("git_branch")
		if p.pr != 0 {
			branch = fmt.Sprintf("pull/%d/head", p.pr)
		}
		entries.Set("COOLIFY_BRANCH", strconv.Quote(branch))
	}
	if p.vars["COOLIFY_RESOURCE_UUID"] == nil {
		entries.Set("COOLIFY_RESOURCE_UUID", p.r.UUID())
	}
	if p.vars["COOLIFY_CONTAINER_NAME"] == nil {
		entries.Set("COOLIFY_CONTAINER_NAME", cn)
	}
	if !p.service {
		for _, n := range p.domains.Keys() {
			d := withoutPort(firstDomain(p.domains.Map(n).Str("domain")))
			if u, err := url.Parse(d); err == nil && u.Host != "" {
				entries.Set("SERVICE_URL_"+keyName(n), d).Set("SERVICE_FQDN_"+keyName(n), u.Host)
			}
		}
	}
	if !p.legacy {
		setDomainEntries(entries, domain, p.service)
	}
	if p.options.Bool("include_coolify_default_variables") {
		for _, pair := range [][2]string{{"COOLIFY_APP_NAME", p.r.Str("name")}, {"COOLIFY_PROJECT_NAME", p.project}, {"COOLIFY_ENVIRONMENT_NAME", p.environment}, {"COOLIFY_SERVER_IP", p.server.Str("ip")}} {
			if !entries.Has(pair[0]) {
				entries.Set(pair[0], strings.ReplaceAll(pair[1], "$", "$$"))
			}
		}
	}
	if p.legacy {
		return entries
	}
	for _, n := range p.services.Keys() {
		value := n
		if p.rename {
			value += p.suffix
		}
		entries.Set("SERVICE_NAME_"+keyName(n), value)
	}
	return entries
}

// PreviewDomains initializes the domain slots for non-database Compose services.
func PreviewDomains(db *store.DB, r, preview *store.Row) {
	domains := Domains(r)
	raw, _ := doc.ParseMap(r.Str("docker_compose_raw"))
	names := raw.Map("services").Keys()
	if len(names) == 0 {
		names = Domains(preview).Keys()
	}
	rekeyDomains(domains, names)
	for _, name := range raw.Map("services").Keys() {
		if !domains.Has(name) && !DatabaseService(raw.Map("services").Map(name)) {
			domains.Set(name, doc.New("domain", ""))
		}
	}
	var all []string
	ports := map[string]any{}
	for _, name := range domains.Keys() {
		var addresses []string
		for _, d := range strings.Split(domains.Map(name).Str("domain"), ",") {
			d = strings.TrimSpace(d)
			u, err := url.Parse(d)
			if err != nil || u.Host == "" {
				continue
			}
			host := strings.NewReplacer("{{pr_id}}", preview.Str("pull_request_id"), "{{domain}}", u.Hostname(), "{{random}}", store.NewID()).Replace(r.Str("preview_url_template"))
			if base, err := url.Parse(host); err == nil && base.Host != "" {
				u.Scheme, u.Host = base.Scheme, base.Host
			} else {
				u.Host = host
			}
			if port := r.Map("domain_port_overrides")[d]; port != nil {
				ports[u.String()] = port
			}
			addresses = append(addresses, u.String())
			all = append(all, u.String())
		}
		domains.Set(name, doc.New("domain", strings.Join(addresses, ",")))
	}
	data, _ := domains.MarshalJSON()
	var fqdn any
	if len(all) > 0 {
		fqdn = strings.Join(all, ",")
	}
	preview.Set("docker_compose_domains", string(data))
	preview.Set("fqdn", fqdn)
	if len(ports) > 0 {
		preview.Set("domain_port_overrides", ports)
	}
	db.Save(preview)
}

func (p *parser) specialDomains(part *store.Row, fallback string) string {
	image, _, _ := strings.Cut(part.Str("image"), ":")
	type endpoint struct{ key, prefix, port string }
	var endpoints []endpoint
	switch image {
	case "quay.io/minio/minio", "minio/minio", "ghcr.io/coollabsio/minio", "coollabsio/minio", "pgsty/silo", "docker.io/pgsty/silo":
		endpoints = []endpoint{{"MINIO_BROWSER_REDIRECT_URL", "console", "9001"}, {"MINIO_SERVER_URL", "minio", "9000"}}
	case "svhd/logto":
		endpoints = []endpoint{{"LOGTO_ENDPOINT", "logto", "3001"}, {"LOGTO_ADMIN_ENDPOINT", "logto-admin", "3002"}}
	case "dxflrs/garage":
		endpoints = []endpoint{{"GARAGE_S3_API_URL", "s3", "3900"}, {"GARAGE_WEB_URL", "web", "3902"}, {"GARAGE_ADMIN_URL", "admin", "3903"}}
	default:
		return fallback
	}
	for _, e := range endpoints {
		if p.vars[e.key] == nil {
			return ""
		}
	}
	var out []string
	for _, e := range endpoints {
		value := p.vars[e.key].Str("value")
		if value == "" {
			value = p.addressFor(e.prefix, part.UUID())
			if image != "svhd/logto" {
				value = strings.Replace(value, "http://", "https://", 1)
			}
			p.save(e.key, value, false, true)
		}
		out = append(out, value+":"+e.port)
	}
	return strings.Join(out, ",")
}

func setDomainEntries(entries *doc.Map, domain string, service bool) {
	if domain != "" {
		urls, hosts := []string{}, []string{}
		for _, d := range strings.Split(domain, ",") {
			d = withoutPort(d)
			urls = append(urls, d)
			h := strings.SplitN(d, "://", 2)
			hosts = append(hosts, h[len(h)-1])
		}
		if service {
			entries.Set("COOLIFY_FQDN", strings.Join(hosts, ","))
		}
		entries.Set("COOLIFY_URL", strings.Join(urls, ",")).Set("COOLIFY_FQDN", strings.Join(hosts, ","))
	}
}

// A bare reference in another container cannot see the default on a
// declaration. Export it only when the source supplies one unambiguous value.
func bareDefaults(raw string) map[string]string {
	bare := map[string]bool{}
	reject := map[string]bool{}
	values := map[string]string{}
	for _, match := range reference.FindAllStringSubmatchIndex(raw, -1) {
		if match[2] < 0 || match[0] > 0 && raw[match[0]-1] == '$' {
			continue
		}
		key := raw[match[2]:match[3]]
		if raw[match[0]+1] != '{' || strings.HasPrefix(raw[match[3]:], "}") {
			bare[key] = true
			continue
		}
		if match[4] < 0 {
			continue
		}
		switch raw[match[5]-1] {
		case '?':
			reject[key] = true
		case '-':
			content, end := braced(raw, match[0])
			value := strings.TrimPrefix(content, raw[match[0]+2:match[5]])
			if end < 0 {
				continue
			}
			if old, exists := values[key]; exists && old != value || strings.Contains(value, "$") || strings.TrimSpace(value) == "" {
				reject[key] = true
			}
			values[key] = value
		}
	}
	for k := range values {
		if !bare[k] || reject[k] {
			delete(values, k)
		}
	}
	return values
}

// braced returns the body and position of the matching closing brace.
// Nested defaults can contain several other variables and literal suffixes.
func braced(raw string, start int) (string, int) {
	if start < 0 || start >= len(raw) || !strings.HasPrefix(raw[start:], "${") {
		return "", -1
	}
	depth := 1
	for i := start + 2; i < len(raw); i++ {
		switch raw[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return raw[start+2 : i], i
			}
		}
	}
	return "", -1
}

func variableParts(raw string) (name, operator, value string) {
	raw = strings.TrimPrefix(raw, "$")
	if strings.HasPrefix(raw, "{") {
		if content, end := braced("$"+raw, 0); end != -1 {
			raw = content
		} else {
			raw, _, _ = strings.Cut(raw[1:], "}")
		}
	}
	if strings.HasPrefix(raw, ":-") || strings.HasPrefix(raw, ":?") {
		return "", raw[:2], raw[2:]
	}
	m := reference.FindStringSubmatch("$" + raw)
	if len(m) == 0 || m[2] == "" {
		return raw, "", ""
	}
	return m[1], m[2], raw[len(m[0])-1:]
}

// Assignment preserves the distinction between KEY and KEY= in a Compose list.
type Assignment struct {
	Service, Key, Value, Comment string
	Passthrough                  bool
}

type Input struct {
	Services          []string
	Operator, Default string
	Required          bool
}

func Environment(raw string) ([]Assignment, map[string]Input) {
	root, err := doc.ParseMap(raw)
	if err != nil {
		return nil, nil
	}
	comments := environmentComments(raw)
	inputs := map[string]Input{}
	var out []Assignment
	for _, service := range root.Map("services").Keys() {
		item := root.Map("services").Map(service)
		add := func(key, value string, pass bool) {
			key = strings.TrimSpace(key)
			out = append(out, Assignment{service, key, value, comments[key], pass})
			record := func(name, op, fallback string) {
				info := inputs[name]
				if !slices.Contains(info.Services, service) {
					info.Services = append(info.Services, service)
				}
				if strings.HasSuffix(op, "?") {
					info.Required = true
					info.Operator = op
					info.Default = ""
				} else if !info.Required && op != "" {
					info.Operator = op
					if strings.HasSuffix(op, "-") {
						info.Default = fallback
					}
				}
				inputs[name] = info
			}
			if pass {
				record(key, "", "")
			}
			for _, m := range reference.FindAllStringSubmatchIndex(value, -1) {
				if m[2] < 0 {
					continue
				}
				key := value[m[2]:m[3]]
				op, fallback := "", ""
				if strings.HasPrefix(value[m[0]:], "${") {
					_, op, fallback = variableParts(value[m[0]:])
				}
				record(key, op, fallback)
			}
		}
		m := item.Map("environment")
		for _, key := range m.Keys() {
			add(key, m.Str(key), m.Get(key) == nil)
		}
		for _, line := range item.List("environment") {
			key, value, ok := strings.Cut(doc.Text(line), "=")
			add(key, value, !ok)
		}
	}
	return out, inputs
}
