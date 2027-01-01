package compose

import (
	"crypto/md5"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

const excluded = "text/event-stream,video/mp4,video/webm,video/ogg,video/quicktime,video/x-matroska,video/x-msvideo,video/mpeg,video/mp2t,video/3gpp,video/x-m4v,video/x-flv,audio/mpeg,audio/mp4,audio/aac,audio/ogg,audio/opus,audio/webm,audio/wav,audio/x-wav,audio/flac,audio/x-m4a,image/jpeg,image/png,image/gif,image/webp,image/avif,application/pdf,application/octet-stream,application/zip,application/gzip,application/x-gzip,application/zstd,application/x-7z-compressed,application/x-rar-compressed,application/x-bzip2,application/x-xz,application/x-tar"

var segment = regexp.MustCompile(`[^A-Za-z0-9]+`)

func slug(s string) string {
	return strings.ToLower(strings.Trim(segment.ReplaceAllString(strings.ReplaceAll(s, ".", ""), "-"), "-"))
}

// TemplatePort is set by the service catalog.
var TemplatePort func(string) string

func RequiredPort(s *doc.Map) string {
	return ServicePort(s, "")
}

func ServicePort(s *doc.Map, serviceType string) string {
	http := false
	for _, k := range assignments(doc.New("environment", s.Get("environment"))).Keys() {
		http = http || domainKey.MatchString(k)
		if m := domainKey.FindStringSubmatch(k); m != nil && m[3] != "" {
			return m[3]
		}
	}
	if ports := HTTPPorts(s); len(ports) > 0 {
		return ports[0]
	}
	if http && serviceType != "" && TemplatePort != nil {
		return TemplatePort(serviceType)
	}
	return ""
}

func HTTPPorts(s *doc.Map) []string {
	var result []string
	for _, list := range []string{"expose", "ports"} {
		for _, v := range s.List(list) {
			port, protocol, _ := strings.Cut(doc.Text(v), "/")
			port = port[strings.LastIndex(port, ":")+1:]
			if m, ok := v.(*doc.Map); ok {
				port, protocol = m.Str("target"), m.Str("protocol")
			}
			if protocol != "" && protocol != "tcp" {
				continue
			}
			if n, err := strconv.Atoi(port); err == nil && n >= 1 && n <= 65535 {
				if value := strconv.Itoa(n); !slices.Contains(result, value) {
					result = append(result, value)
				}
			}
		}
	}
	return result
}
func (p *parser) labels(name string, s *doc.Map, cn, domain string, opt *store.Row) []string {
	labels := []string{}
	for _, v := range s.List("labels") {
		labels = append(labels, doc.Text(v))
	}
	for _, k := range s.Map("labels").Keys() {
		labels = append(labels, k+"="+s.Map("labels").Str(k))
	}
	var custom []string
	network := false
	for i, l := range labels {
		if p.options.Bool("is_container_label_escape_enabled") {
			labels[i] = strings.ReplaceAll(l, "$", "$$")
		}
		if l == "traefik.docker.network" || strings.HasPrefix(l, "traefik.docker.network=") {
			network = true
		}
		if rest, ok := strings.CutPrefix(l, "traefik.http.middlewares."); ok {
			mid, _, _ := strings.Cut(rest, ".")
			if !slices.Contains(custom, mid) {
				custom = append(custom, mid)
			}
		}
	}
	typ, svc := "application", p.r.Str("name")
	if p.service {
		typ = "service"
		svc = name
	}
	labels = append(labels, "coolify.managed=true", "coolify.version="+app.Version, "coolify."+typ+"Uuid="+p.r.UUID(), "coolify.type="+typ, "coolify.name="+slug(cn), "coolify.resourceName="+slug(p.r.Str("name")), "coolify.projectName="+slug(p.project), "coolify.serviceName="+slug(svc), "coolify.environmentName="+slug(p.environment), fmt.Sprint("coolify.pullRequestId=", p.pr))
	if p.service {
		sub := "application"
		if opt.T.Name == "service_databases" {
			sub = "database"
		}
		labels = append(labels, "coolify.service.subUuid="+opt.UUID(), "coolify.service.subType="+sub, "coolify.service.subName="+slug(name))
	}
	if domain == "" {
		return labels
	}
	exact := p.settings.Bool("generate_exact_labels")
	proxy := p.server.Map("proxy")["type"]
	tr, ca := !exact || proxy == "TRAEFIK", !exact || proxy == "CADDY"
	if tr && !network && s.Get("network_mode") == nil {
		labels = append(labels, "traefik.docker.network="+p.network)
	}
	gzip, strip, force := opt.Bool("is_gzip_enabled"), opt.Bool("is_stripprefix_enabled"), opt.Bool("is_force_https_enabled")
	redirect := p.domains.Map(name).Str("redirect")
	if p.service {
		redirect = opt.Str("redirect")
	}
	var traefik, caddy []string
	if tr {
		traefik = append(traefik, "traefik.enable=true", "traefik.http.middlewares.redirect-to-https.redirectscheme.scheme=https")
		if gzip {
			traefik = append(traefik, "traefik.http.middlewares.gzip-no-media.compress.excludedcontenttypes="+excluded)
		}
	}
	owner := p.r
	if p.service {
		owner = opt
	} else if p.pr != 0 {
		owner = p.db.One("application_previews", "application_id = ? AND pull_request_id = ?", p.r.ID(), p.pr)
	}
	var overrides map[string]any
	if owner != nil && owner.Has("domain_port_overrides") {
		overrides = owner.Map("domain_port_overrides")
	}
	for i, d := range strings.Split(domain, ",") {
		u, err := url.Parse(strings.TrimSpace(d))
		if err != nil || u.Host == "" {
			continue
		}
		host, path, port := u.Hostname(), u.Path, u.Port()
		if path == "" {
			path = "/"
		}
		if port == "" {
			port = store.String(overrides[strings.TrimSpace(d)])
		}
		if port == "" && p.pr != 0 {
			if origin, _ := url.Parse(Domains(p.r).Map(name).Str("domain")); origin != nil {
				port = origin.Port()
			}
		}
		if port == "" {
			if p.service {
				port = ServicePort(s, p.r.Str("service_type"))
				if port == "" && p.r.Blank("service_type") && !p.r.Blank("docker_compose") {
					if p.saved == nil {
						p.saved, _ = doc.ParseMap(p.r.Str("docker_compose"))
					}
					port = LegacyPort(s, p.saved.Map("services").Map(name))
				}
			} else {
				port = RequiredPort(doc.New("ports", s.Get("ports"), "expose", s.Get("expose")))
			}
		}
		id := fmt.Sprintf("%d-%s", i, p.network)
		router := id + "-" + serviceKey(name)
		noindex := p.pr != 0 || opt.Has("noindex_domains") && len(valid.NoindexDomains(opt.List("noindex_domains"), []string{d})) > 0
		ghost := strings.Contains(s.Str("image"), "ghost")
		www := redirect == "www" && !strings.HasPrefix(host, "www.")
		nonwww := redirect == "non-www" && strings.HasPrefix(host, "www.")
		if tr {
			var mids []string
			if strip && path != "/" && !ghost {
				mid := u.Scheme + "-" + router + "-stripprefix"
				mids = append(mids, mid)
				traefik = append(traefik, "traefik.http.middlewares."+mid+".stripprefix.prefixes="+path)
			}
			if gzip {
				mids = append(mids, "gzip-no-media")
			}
			if ghost {
				mid := "redir-ghost-" + p.network
				prefix := "caddy_0.handle_path.0_" + mid
				labels = append(labels, prefix+".handler=rewrite", prefix+".rewrite.regexp=^"+path+"/(.*)", prefix+".rewrite.replacement=/$1")
				mids = append(mids, mid)
				traefik = append(traefik, "traefik.http.middlewares."+mid+".redirectregex.regex=^"+path+"/(.*)", "traefik.http.middlewares."+mid+".redirectregex.replacement=/$1")
			}
			if www || nonwww {
				mid := id + "-to-" + redirect
				prefix := "traefik.http.middlewares." + mid + ".redirectregex."
				pattern, repl := `^(http|https)://www\.(.+)`, "$${1}://$${2}"
				if www {
					pattern = `^(http|https)://(?:www\.)?(.+)`
					repl = "$${1}://www.$${2}"
				}
				mids = append(mids, mid)
				traefik = append(traefik, prefix+"permanent="+fmt.Sprint(opt.Bool("is_permanent_redirect_enabled")), prefix+"regex="+pattern, prefix+"replacement="+repl)
			}
			if noindex {
				mids = append(mids, id+"-noindex")
				traefik = append(traefik, "traefik.http.middlewares."+id+"-noindex.headers.customresponseheaders.X-Robots-Tag=noindex, nofollow")
			}
			mids = append(mids, custom...)
			for _, scheme := range []string{"http", "https"} {
				if scheme == "https" && u.Scheme != "https" {
					continue
				}
				key := scheme + "-" + router
				pre := "traefik.http.routers." + key + "."
				ms := mids
				if scheme == "http" && u.Scheme == "https" && force {
					ms = []string{"redirect-to-https"}
					if noindex {
						ms = []string{id + "-noindex", "redirect-to-https"}
					}
				}
				traefik = append(traefik, pre+"entryPoints="+scheme, pre+"rule=Host(\x60"+host+"\x60) && PathPrefix(\x60"+path+"\x60)")
				if len(ms) > 0 {
					traefik = append(traefik, pre+"middlewares="+strings.Join(ms, ","))
				}
				if port != "" {
					traefik = append(traefik, pre+"service="+key, "traefik.http.services."+key+".loadbalancer.server.port="+port)
				}
				if scheme == "https" {
					resolver := p.settings.Str("traefik_certificate_resolver")
					if opt.Has("traefik_certificate_resolver") && !opt.Blank("traefik_certificate_resolver") {
						resolver = opt.Str("traefik_certificate_resolver")
					}
					if resolver != "" && resolver != "none" {
						traefik = append(traefik, pre+"tls.certresolver="+resolver)
					}
					traefik = append(traefik, pre+"tls=true")
				}
			}
		}
		if ca {
			prefix := fmt.Sprintf("caddy_%d", i)
			handle := prefix + ".handle"
			if strip {
				handle += "_path"
			}
			if port != "" {
				port = " " + port
			}
			host = app.URLHost(host)
			site := u.Scheme + "://" + host
			if !force && u.Scheme == "https" {
				site = "http://" + host + ", " + site
			}
			caddy = append(caddy, prefix+"="+site, handle+"="+path+"*", handle+"."+strconv.Itoa(i)+"_reverse_proxy.stream_close_delay=24h", handle+"."+strconv.Itoa(i)+"_reverse_proxy={{upstreams"+port+"}}", prefix+".try_files={path} /index.html /index.php")
			if gzip {
				caddy = append(caddy, prefix+".encode=zstd gzip")
			}
			if noindex {
				caddy = append(caddy, prefix+".header.0_-Server=", prefix+`.header.1_X-Robots-Tag="noindex, nofollow"`)
			} else {
				caddy = append(caddy, prefix+".header=-Server")
			}
			scheme := "{scheme}"
			if force && u.Scheme == "https" {
				scheme = "https"
			}
			if www {
				caddy = append(caddy, prefix+".redir="+scheme+"://www."+host+"{uri}")
			} else if nonwww {
				caddy = append(caddy, prefix+".redir="+scheme+"://"+strings.TrimPrefix(host, "www.")+"{uri}")
			}
			if p.settings.Bool("is_traffic_analytics_enabled") {
				caddy = append(caddy, CaddyTraffic(prefix, p.network+"-"+serviceKey(name), CaddyVersion(p.server.Map("proxy")))...)
			}
		}
	}
	if ca {
		caddy = append(caddy, "caddy_ingress_network="+p.network)
	}
	slices.Sort(traefik)
	slices.Sort(caddy)
	return append(append(labels, traefik...), caddy...)
}

var caddyTag = regexp.MustCompile(`(?:^|/)caddy-docker-proxy:([0-9]+)\.([0-9]+)`)

// CaddyVersion returns zero until a compatible image is applied.
func CaddyVersion(proxy map[string]any) int {
	if proxy["type"] != "CADDY" {
		return 0
	}
	saved, applied := store.String(proxy["last_saved_settings"]), store.String(proxy["last_applied_settings"])
	if proxy["status"] == "running" && (store.ToBool(proxy["certificates_restart_required"]) || saved != "" && applied != "" && saved != applied) {
		return 0
	}
	config, err := doc.ParseMap(store.String(proxy["last_saved_proxy_configuration"]))
	if err != nil {
		return 0
	}
	tags := caddyTag.FindStringSubmatch(config.Map("services").Map("caddy").Str("image"))
	if tags == nil {
		return 0
	}
	return int(100*store.ToInt(tags[1]) + store.ToInt(tags[2]))
}

func serviceKey(name string) string {
	part := strings.Trim(segment.ReplaceAllString(name, "-"), "-")
	if part == "" {
		part = "service"
	}
	return fmt.Sprintf("%s-%.2x", part, md5.Sum([]byte(name)))
}

var unsafeTrafficKey = regexp.MustCompile(`[^A-Za-z0-9-]+`)

// CaddyTraffic keeps access log keys consistent with Traefik routers.
func CaddyTraffic(prefix, key string, version int) []string {
	labels := []string{prefix + ".log.output=file /traffic/access.log", prefix + ".log.output.roll_size=20MiB", prefix + ".log.output.roll_keep=5", prefix + ".log.output.roll_keep_for=168h", prefix + ".log.format=json"}
	if version >= 209 {
		labels = append(labels, prefix+".log_append=coolify_app_id "+unsafeTrafficKey.ReplaceAllString(key, "-"))
	}
	return labels
}
