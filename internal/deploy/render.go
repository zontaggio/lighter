package deploy

import (
	"cmp"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/compose"
	"github.com/zontaggio/jangada/internal/doc"
	"github.com/zontaggio/jangada/internal/dockeropts"
	"github.com/zontaggio/jangada/internal/env"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

func (d *deployment) previewDomains() string {
	if d.preview != nil && !d.preview.Blank("fqdn") {
		return d.preview.Str("fqdn")
	}
	var out []string
	for _, domain := range valid.DomainList(d.domains) {
		p := valid.SplitURL(domain)
		p.Host = strings.NewReplacer("{{pr_id}}", strconv.FormatInt(d.pr, 10), "{{domain}}", p.Host, "{{random}}", store.NewID()).Replace(d.r.Str("preview_url_template"))
		out = append(out, p.String())
	}
	return strings.Join(out, ",")
}

func (d *deployment) forkVariables() []*store.Row {
	if !d.s.Bool("is_pr_deployments_public_enabled") || d.preview != nil && d.preview.Bool("keeps_production_values") {
		return d.vars
	}
	return slices.DeleteFunc(d.vars, func(v *store.Row) bool {
		p := d.a.DB.One("environment_variables", "resourceable_type = ? AND resourceable_id = ? AND is_preview = 0 AND key = ?", app.Class("applications"), d.r.ID(), v.Str("key"))
		return p != nil && d.values.SameValue(p, v)
	})
}

var hostRule = regexp.MustCompile("(?i)Host\\([`\"]([a-z0-9.-]+)[`\"]\\)")

func (d *deployment) coolify() *doc.Map {
	domains := valid.DomainList(d.domains)
	if d.pr == 0 && !d.s.Bool("is_container_label_readonly_enabled") && !d.r.Blank("custom_labels") {
		raw, _ := base64.StdEncoding.DecodeString(d.r.Str("custom_labels"))
		tags, routers := parseLabels(string(raw))
		var manual []string
		for _, name := range slices.Sorted(maps.Keys(routers)) {
			attrs := routers[name]
			scheme := "http://"
			if attrs["tls"] == "true" || attrs["tls.certresolver"] != "" {
				scheme = "https://"
			}
			for _, match := range hostRule.FindAllStringSubmatch(attrs["rule"], -1) {
				manual = append(manual, scheme+match[1])
			}
		}
		if len(manual) == 0 {
			for _, key := range slices.Sorted(maps.Keys(tags)) {
				if caddyKey.MatchString(key) {
					manual = append(manual, tags[key])
				}
			}
		}
		if len(manual) > 0 {
			domains = manual
		}
	}
	var urls, hosts []string
	for _, domain := range domains {
		p := valid.SplitURL(domain)
		if p.Host == "" {
			continue
		}
		p.Port = ""
		urls = append(urls, p.String())
		hosts = append(hosts, p.Host)
	}
	if d.r.Int("compose_parsing_version") < 3 && !d.r.Blank("compose_parsing_version") {
		urls, hosts = hosts, urls
	}
	m := doc.New()
	if len(urls) > 0 || d.domains == "" {
		m.Set("COOLIFY_URL", strings.Join(urls, ",")).Set("COOLIFY_FQDN", strings.Join(hosts, ","))
	}
	return m.Set("COOLIFY_BRANCH", d.branch).Set("COOLIFY_RESOURCE_UUID", d.uuid)
}

func (d *deployment) runtime() {
	m := doc.New("SOURCE_COMMIT", d.commit)
	for _, k := range d.builtins.Keys() {
		m.Set(k, d.builtins.Get(k))
	}
	m.Set("COOLIFY_CONTAINER_NAME", d.container)
	if d.s.Bool("include_coolify_default_variables") {
		m.Set("COOLIFY_APP_NAME", d.r.Str("name")).Set("COOLIFY_PROJECT_NAME", d.project.Str("name")).Set("COOLIFY_ENVIRONMENT_NAME", d.environment.Str("name")).Set("COOLIFY_SERVER_IP", d.server.Str("ip"))
	}
	if d.pack == "dockercompose" {
		m.Delete("COOLIFY_BRANCH")
		m.Delete("COOLIFY_CONTAINER_NAME")
	}
	lines := doc.New()
	for _, k := range m.Keys() {
		lines.Set(k, env.Dotenv(m.Str(k), false))
	}
	for _, v := range d.vars {
		k := v.Str("key")
		if !v.Bool("is_runtime") {
			continue
		}
		if k == "" || strings.ContainsAny(k, "=\n\r\x00") {
			d.invalidKey(k, "the deployment environment")
		}
		if strings.HasPrefix(k, "NIXPACKS_") || strings.HasPrefix(k, "RAILPACK_") {
			switch k {
			case "NIXPACKS_PHP_ROOT_DIR", "NIXPACKS_PHP_FALLBACK_PATH", "NIXPACKS_SPA_OUTPUT_DIR", "RAILPACK_SKIP_MIGRATIONS":
			default:
				continue
			}
		}
		value, ok, err := d.values.ForDotenv(v)
		if err != nil {
			fail(err.Error())
		}
		if ok {
			lines.Set(k, value)
		} else if d.pack == "dockercompose" && v.Bool("preserve_compose_null") {
			lines.Set(k, env.Dotenv("", false))
		}
	}
	for _, k := range d.serviceNames.Keys() {
		lines.Set(k, d.serviceNames.Str(k))
	}
	if d.pack != "dockercompose" && !lines.Has("PORT") {
		lines.Set("PORT", d.port)
	}
	if !lines.Has("HOST") {
		lines.Set("HOST", "0.0.0.0")
	}
	var out []string
	for _, k := range lines.Keys() {
		out = append(out, k+"="+lines.Str(k))
	}
	data := strings.Join(out, "\n")
	d.helper("rm -f " + d.work + "/.env && " + write(d.work+"/.env", data))
	d.host("rm -f " + d.dir + "/.env")
	d.host(write(d.dir+"/.env", data))
}

func (d *deployment) generate() string {
	r := d.r
	aliases := []string{d.container}
	if d.pr == 0 {
		aliases = append(aliases, app.NetworkAliases(r)...)
	}
	cpus, _ := strconv.ParseFloat(r.Str("limits_cpus"), 64)
	svc := doc.New("image", d.image, "container_name", d.container, "restart", "unless-stopped", "expose", strings.Split(cmp.Or(r.Str("ports_exposes"), d.port), ","), "networks", doc.New(d.network, doc.New("aliases", aliases)),
		"mem_limit", r.Str("limits_memory"), "memswap_limit", r.Str("limits_memory_swap"), "mem_swappiness", r.Int("limits_memory_swappiness"), "mem_reservation", r.Str("limits_memory_reservation"), "cpus", cpus, "cpu_shares", r.Int("limits_cpu_shares"), "env_file", []string{".env"})
	if r.Bool("health_check_enabled") {
		if cmd, description := healthCommand(r, d.port, d.s.Bool("is_static")); cmd != "" {
			if d.q != nil {
				if r.Str("health_check_type") == "cmd" && !r.Blank("health_check_command") && cmd != description {
					d.log("Invalid health check command. Falling back to HTTP healthcheck.", "stderr", "")
				}
				d.log("Health check: "+description, "stdout", "")
			}
			if d.drainHealth() {
				cmd = "if [ -d " + drainMarker + " ]; then exit 1; fi; " + cmd
			}
			svc.Set("healthcheck", doc.New("test", []string{"CMD-SHELL", cmd}, "interval", r.Str("health_check_interval")+"s", "timeout", r.Str("health_check_timeout")+"s", "retries", r.Int("health_check_retries"), "start_period", r.Str("health_check_start_period")+"s"))
		}
	}
	if !d.s.Null("stop_grace_period") {
		seconds := app.StopGracePeriod(d.s)
		svc.Set("stop_grace_period", fmt.Sprintf("%ds", seconds))
	}
	if cpuset := d.r.Str("limits_cpuset"); cpuset != "" {
		svc.Set("cpuset", cpuset)
	}
	svc.Set("labels", d.labels())
	if d.s.Bool("is_log_drain_enabled") {
		if logging := logDrain(app.SettingsOf(d.a.DB, d.server)); logging != nil {
			svc.Set("logging", logging)
		}
	}
	if d.pr == 0 && !r.Blank("ports_mappings") {
		svc.Set("ports", strings.Split(r.Str("ports_mappings"), ","))
	}
	var volumes []string
	named := doc.New()
	for _, v := range d.a.DB.All("local_persistent_volumes", "resource_type = ? AND resource_id = ?", app.Class("applications"), r.ID()) {
		src := v.Str("host_path")
		if src == "" {
			src = v.Str("name")
			if d.pr != 0 {
				src += fmt.Sprintf("-pr-%d", d.pr)
			}
			named.Set(src, doc.New("name", src))
		}
		volumes = append(volumes, src+":"+v.Str("mount_path"))
	}
	for _, v := range d.files() {
		volumes = append(volumes, d.filePath(v)+":"+v.Str("mount_path"))
	}
	if len(volumes) > 0 {
		svc.Set("volumes", volumes)
	}
	name := d.container
	if d.swarm {
		d.swarmService(svc)
	}
	if d.s.Bool("is_gpu_enabled") {
		reservation := dockeropts.GPU(d.s.Str("gpu_driver"), d.s.Str("gpu_count"), d.s.Str("gpu_device_ids"), d.s.Str("gpu_options"))
		if d.swarm {
			svc.Map("deploy").Map("resources").Map("reservations").Set("devices", reservation.Map("resources").Map("reservations").List("devices"))
		} else {
			svc.Set("deploy", reservation)
		}
	}
	if d.pr == 0 {
		consistent := d.s.Bool("is_consistent_container_name_enabled")
		if consistent {
			name = d.uuid
		}
		opts, unsupported := dockeropts.ParseWithWarnings(r.Str("custom_docker_run_options"))
		if len(unsupported) > 0 && d.q != nil {
			for i, flag := range unsupported {
				if !strings.HasPrefix(flag, "-") {
					unsupported[i] = "--" + flag
				}
			}
			d.log("Unsupported Docker options: "+strings.Join(unsupported, ", "), "stderr", "")
		}
		if !consistent && (opts.Has("ip") || opts.Has("ip6")) {
			network := svc.Map("networks").Map(d.network)
			if len(aliases) > 1 {
				network.Set("aliases", aliases[1:])
			} else {
				network.Delete("aliases")
			}
		}
		for _, key := range opts.Keys() {
			switch key {
			case "ip":
				svc.Map("networks").Map(d.network).Set("ipv4_address", opts.Str(key))
			case "ip6":
				svc.Map("networks").Map(d.network).Set("ipv6_address", opts.Str(key))
			default:
				if !svc.Has(key) {
					svc.Set(key, opts.Get(key))
				}
			}
		}
	}
	c := doc.New("services", doc.New(name, svc), "networks", doc.New(d.network, doc.New("external", true, "name", d.network, "attachable", true)))
	if named.Len() > 0 {
		c.Set("volumes", named)
	}
	return doc.Dump(c, 10, 4)
}

func (d *deployment) files() []*store.Row {
	return d.a.DB.All("local_file_volumes", "resource_type = ? AND resource_id = ? ORDER BY id", app.Class("applications"), d.r.ID())
}
func (d *deployment) filePath(v *store.Row) string {
	p := v.Str("fs_path")
	if d.pr != 0 && v.Bool("is_preview_suffix_enabled") {
		p += fmt.Sprintf("-pr-%d", d.pr)
	}
	return p
}

// ApplicationLabels generates proxy rules for the new UUID, domain and destination of a clone.
func ApplicationLabels(db *store.DB, r, dest *store.Row) string {
	d := deployment{r: r, s: db.One("application_settings", "application_id = ?", r.ID()), server: db.Find("servers", dest.Int("server_id")), network: dest.Str("network"), domains: r.Str("fqdn"), uuid: r.UUID(), name: r.UUID(), port: cmp.Or(strings.Split(r.Str("ports_exposes"), ",")[0], "80")}
	if d.s.Bool("is_static") {
		d.port = "80"
	}
	return base64.StdEncoding.EncodeToString([]byte(strings.Join(d.proxyLabels(db), "\n")))
}

func (d *deployment) proxyLabels(db *store.DB) []string {
	var t, c []string
	domains := valid.DomainList(d.domains)
	st := app.SettingsOf(db, d.server)
	exact := st.Bool("generate_exact_labels")
	version := compose.CaddyVersion(d.server.Map("proxy"))
	permanent := d.s.Bool("is_permanent_redirect_enabled")
	httpsRedirect := "redirect-to-https"
	caddyAuth := "basicauth"
	if version >= 209 {
		caddyAuth = "basic_auth"
	}
	proxy := store.String(d.server.Map("proxy")["type"])
	resolver := cmp.Or(d.s.Str("traefik_certificate_resolver"), st.Str("traefik_certificate_resolver"))
	auth := "http-basic-auth-" + d.name
	user := d.r.Str("http_basic_auth_username")
	hash, caddyHash := "", ""
	if len(domains) > 0 && d.r.Bool("is_http_basic_auth_enabled") && !d.r.Null("http_basic_auth_username") && !d.r.Null("http_basic_auth_password") {
		cost := int(d.r.Int("http_basic_auth_bcrypt_cost"))
		if cost < 4 || cost > 16 {
			fail("Invalid HTTP basic authentication cost.")
		}
		encoded, err := bcrypt.GenerateFromPassword([]byte(d.r.Str("http_basic_auth_password")), cost)
		if err != nil {
			fail("Could not configure HTTP basic authentication.")
		}
		hash = string(encoded)
		caddyHash = hash
		if version >= 211 && d.r.Str("http_basic_auth_hash_algorithm") == "argon2id" {
			caddyHash = argonPassword(d.r)
		}
		t = append(t, "traefik.http.middlewares."+auth+".basicauth.users="+user+":"+hash)
	}
	if len(domains) > 0 {
		t = append(t, "traefik.enable=true", "traefik.http.middlewares.redirect-to-https.redirectscheme.scheme=https")
		if d.s.Bool("is_gzip_enabled") {
			t = append(t, "traefik.http.middlewares.gzip-no-media.compress.excludedcontenttypes="+excluded)
		}
		if permanent {
			httpsRedirect += "-permanent"
			t = append(t, "traefik.http.middlewares.redirect-to-https-permanent.redirectscheme.scheme=https", "traefik.http.middlewares.redirect-to-https-permanent.redirectscheme.permanent=true")
		}
		c = append(c, "caddy_ingress_network="+d.network)
	}
	for i, domain := range domains {
		p := valid.SplitURL(domain)
		prefix := cmp.Or(p.Path, "/")
		port := cmp.Or(p.Port, store.String(d.r.Map("domain_port_overrides")[domain]), d.port)
		id := fmt.Sprintf("%d-%s", i, d.name)
		redirect := d.r.Str("redirect")
		noindex := d.pr != 0 || len(valid.NoindexDomains(d.r.List("noindex_domains"), []string{domain})) > 0
		if noindex {
			t = append(t, "traefik.http.middlewares."+id+"-noindex.headers.customresponseheaders.X-Robots-Tag=noindex, nofollow")
		}
		target := p.Host
		if redirect == "www" && !strings.HasPrefix(target, "www.") || redirect == "non-www" && strings.HasPrefix(target, "www.") {
			target = strings.TrimPrefix(target, "www.")
			www := ""
			if redirect == "www" {
				www = "www."
				target = www + target
			}
			m := "traefik.http.middlewares." + id + "-to-" + redirect + ".redirectregex."
			regex := `^(http|https)://(?:www\.)?(.+)`
			if redirect == "non-www" {
				regex = `^(http|https)://www\.(.+)`
			}
			t = append(t, m+"permanent="+strconv.FormatBool(permanent), m+"regex="+regex, m+"replacement=${1}://"+www+"${2}")
		}
		for _, scheme := range []string{"http", "https"} {
			if scheme == "https" && p.Scheme != "https" {
				continue
			}
			service := scheme + "-" + id
			router := "traefik.http.routers." + service + "."
			var mid []string
			if prefix != "/" && d.s.Bool("is_stripprefix_enabled") {
				mid = append(mid, service+"-stripprefix")
				t = append(t, "traefik.http.middlewares."+service+"-stripprefix.stripprefix.prefixes="+prefix)
			}
			force := scheme == "http" && p.Scheme == "https" && d.s.Bool("is_force_https_enabled")
			if !force && d.s.Bool("is_gzip_enabled") {
				mid = append(mid, "gzip-no-media")
			}
			if !force && target != p.Host {
				mid = append(mid, id+"-to-"+redirect)
			}
			if hash != "" && !force {
				mid = append(mid, auth)
			}
			if noindex {
				mid = append(mid, id+"-noindex")
			}
			if force {
				mid = append(mid, httpsRedirect)
			}
			if len(mid) > 0 {
				t = append(t, router+"middlewares="+strings.Join(mid, ","))
			}
			t = append(t, router+"entryPoints="+scheme, router+"rule=Host(\x60"+strings.Trim(p.Host, "[]")+"\x60) && PathPrefix(\x60"+prefix+"\x60)", router+"service="+service, "traefik.http.services."+service+".loadbalancer.server.port="+port)
			if scheme == "https" {
				if resolver != "" && resolver != "none" {
					t = append(t, router+"tls.certresolver="+resolver)
				}
				t = append(t, router+"tls=true")
			}
		}
		key := "caddy_" + strconv.Itoa(i)
		h := key + ".handle_path"
		if !d.s.Bool("is_stripprefix_enabled") {
			h = key + ".handle"
		}
		address := p.Scheme + "://" + p.Host
		if p.Scheme == "https" && !d.s.Bool("is_force_https_enabled") {
			address = "http://" + p.Host + ", " + address
		}
		reverse := h + "." + strconv.Itoa(i) + "_reverse_proxy"
		c = append(c, key+"="+address, h+"="+prefix+"*", reverse+"={{upstreams "+port+"}}", reverse+".stream_close_delay=24h", key+".try_files={path} /index.html /index.php")
		if hash != "" {
			if hash != caddyHash {
				c = append(c, key+"."+caddyAuth+"=argon2id")
			}
			c = append(c, key+"."+caddyAuth+"."+user+"=\""+caddyHash+"\"")
		}
		if st.Bool("is_traffic_analytics_enabled") {
			c = append(c, compose.CaddyTraffic(key, d.name, version)...)
		}
		if d.s.Bool("is_gzip_enabled") {
			c = append(c, key+".encode=zstd gzip")
		}
		if noindex {
			c = append(c, key+".header.0_-Server=", key+`.header.1_X-Robots-Tag="noindex, nofollow"`)
		} else {
			c = append(c, key+".header=-Server")
		}
		if target != p.Host {
			scheme, code := p.Scheme, ""
			if !d.s.Bool("is_force_https_enabled") {
				scheme = "{scheme}"
			}
			if permanent {
				code = " permanent"
			}
			c = append(c, key+".redir="+scheme+"://"+target+"{uri}"+code)
		}
	}
	slices.Sort(t)
	slices.Sort(c)
	if exact && proxy == "CADDY" {
		t = nil
	}
	if exact && proxy == "TRAEFIK" {
		c = nil
	}
	return append(t, c...)
}

// Saved labels may predate the IPv6 fix. Traefik matches the bare
// address, while Caddy needs brackets in URLs.
var bracketedHost = regexp.MustCompile("Host\\(`\\[[0-9A-Fa-f:.]+\\]`\\)")

func normalizeHostRules(labels string) string {
	return bracketedHost.ReplaceAllStringFunc(labels, func(host string) string {
		raw := host[len("Host(`[") : len(host)-len("]`)")]
		if ip, err := netip.ParseAddr(raw); err == nil && ip.Is6() {
			return "Host(`" + raw + "`)"
		}
		return host
	})
}

func (d *deployment) labels() []string {
	labels := d.proxyLabels(d.a.DB)
	if custom := d.r.Str("custom_labels"); custom != "" {
		if decoded, ok := app.DecodeLabels(custom); ok {
			custom = decoded
		}
		if d.pr != 0 {
			for line := range strings.SplitSeq(custom, "\n") {
				line = strings.TrimSpace(line)
				k, _, ok := strings.Cut(strings.ToLower(line), "=")
				if ok && !strings.HasPrefix(k, "traefik.") && !strings.HasPrefix(k, "caddy") && !strings.HasPrefix(k, "coolify.") {
					labels = append(labels, line)
				}
			}
		} else {
			labels = strings.Split(normalizeHostRules(strings.TrimSpace(custom)), "\n")
			if d.additional {
				primary := d.a.DB.Find("standalone_dockers", d.r.Get("destination_id"))
				for i, label := range labels {
					if primary != nil && label == "caddy_ingress_network="+primary.Str("network") {
						labels[i] = "caddy_ingress_network=" + d.network
					}
				}
			}
		}
	}
	if d.s.Bool("is_container_label_escape_enabled") {
		for i, label := range labels {
			labels[i] = strings.ReplaceAll(label, "$", "$$")
		}
	}
	slug := func(s string) string { return strings.ToLower(strings.Join(strings.Fields(s), "-")) }
	name := slug(d.r.Str("name"))
	return append(labels, "coolify.managed=true", "coolify.version="+app.Version, "coolify.applicationUuid="+d.uuid, "coolify.type=application", "coolify.name="+d.uuid, "coolify.resourceName="+name, "coolify.projectName="+slug(d.project.Str("name")), "coolify.serviceName="+name, "coolify.environmentName="+slug(d.environment.Str("name")), fmt.Sprintf("coolify.pullRequestId=%d", d.pr))
}

const excluded = "text/event-stream,video/mp4,video/webm,video/ogg,video/quicktime,video/x-matroska,video/x-msvideo,video/mpeg,video/mp2t,video/3gpp,video/x-m4v,video/x-flv,audio/mpeg,audio/mp4,audio/aac,audio/ogg,audio/opus,audio/webm,audio/wav,audio/x-wav,audio/flac,audio/x-m4a,image/jpeg,image/png,image/gif,image/webp,image/avif,application/pdf,application/octet-stream,application/zip,application/gzip,application/x-gzip,application/zstd,application/x-7z-compressed,application/x-rar-compressed,application/x-bzip2,application/x-xz,application/x-tar"

func (d *deployment) swarmService(svc *doc.Map) {
	r := d.r
	limits := doc.New("cpus", r.Str("limits_cpus"), "memory", r.Str("limits_memory"))
	cfg := doc.New("mode", "replicated", "replicas", r.Int("swarm_replicas"),
		"update_config", doc.New("order", "start-first"), "rollback_config", doc.New("order", "start-first"),
		"labels", svc.Get("labels"), "resources", doc.New("limits", limits, "reservations", limits.Clone()))
	for _, key := range strings.Fields("container_name expose restart mem_limit memswap_limit mem_swappiness mem_reservation cpus cpuset cpu_shares labels") {
		svc.Delete(key)
	}
	if encoded := r.Str("swarm_placement_constraints"); encoded != "" {
		b, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			fail("Invalid placement constraints.")
		}
		m, err := doc.ParseMap(string(b))
		if err != nil {
			fail("Invalid placement constraints.")
		}
		if placement := m.Map("placement"); placement != nil {
			cfg.Set("placement", placement)
		}
	}
	if d.s.Bool("is_swarm_only_worker_nodes") {
		p := cfg.Map("placement")
		if p == nil {
			p = doc.New()
			cfg.Set("placement", p)
		}
		p.Set("constraints", append(p.List("constraints"), "node.role == worker"))
	}
	if d.pr != 0 {
		cfg.Set("replicas", 1)
	}
	svc.Set("deploy", cfg)
}

func argonPassword(r *store.Row) string {
	memory, iterations := r.Int("http_basic_auth_argon2id_memory_cost"), r.Int("http_basic_auth_argon2id_time_cost")
	if memory < 8192 || memory > 262144 || iterations < 1 || iterations > 12 {
		fail("Invalid HTTP basic authentication cost.")
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	key := argon2.IDKey([]byte(r.Str("http_basic_auth_password")), salt, uint32(iterations), uint32(memory), 1, 32)
	encode := base64.RawStdEncoding.EncodeToString
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=1$%s$%s", memory, iterations, encode(salt), encode(key))
}

func logDrain(st *store.Row) *doc.Map {
	if st.Bool("is_logdrain_custom_enabled") || st.Bool("is_logdrain_newrelic_enabled") || st.Bool("is_logdrain_axiom_enabled") {
		return doc.New("driver", "fluentd", "options", doc.New("fluentd-address", "tcp://127.0.0.1:24224", "fluentd-async", "true", "fluentd-sub-second-precision", "true", "env", "COOLIFY_APP_NAME,COOLIFY_PROJECT_NAME,COOLIFY_SERVER_IP,COOLIFY_ENVIRONMENT_NAME", "labels", "coolify.projectName,coolify.environmentName,coolify.resourceName,coolify.serviceName"))
	}
	if !st.Bool("is_logdrain_cloudwatch_enabled") {
		return nil
	}
	opts := doc.New()
	for _, key := range []string{"region", "group"} {
		if v := st.Str("logdrain_cloudwatch_" + key); strings.TrimSpace(v) != "" {
			opts.Set("awslogs-"+key, v)
		}
	}
	opts.Set("awslogs-create-group", "true").Set("mode", "non-blocking").Set("tag", st.Str("logdrain_cloudwatch_stream_prefix")+"{{.Name}}")
	return doc.New("driver", "awslogs", "options", opts)
}
