package web

import (
	_ "embed"
	"fmt"
	"html"
	"strings"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/service"
	"github.com/zontaggio/jangada/internal/store"
)

// logos.txt lists the 40px tiles of logos.webp in row order.
//
//go:embed logos.txt
var logoNames string
var logos = func() map[string]int {
	m := map[string]int{}
	for i, k := range strings.Fields(logoNames) {
		m[k] = i
	}
	return m
}()

func tile(key, icon string) HTML {
	i, ok := logos[key]
	if !ok {
		return ""
	}
	var img string
	if strings.HasPrefix(icon, "https://") {
		img = `<img loading="lazy" referrerpolicy="no-referrer" alt="" src="` + html.EscapeString(icon) + `">`
	}
	return HTML(fmt.Sprintf(`<span class="resource-logo" aria-hidden="true" style="background-image:url(%s);background-position:-%dpx -%dpx">%s</span>`, asset("logos.webp"), i%20*24, i/20*24, img))
}

func resourceLogo(r *store.Row) HTML {
	var key, icon string
	switch r.T.Name {
	case "services":
		name := r.Str("service_type")
		if name == "" {
			if i := strings.LastIndexByte(r.Str("name"), '-'); i > 0 {
				name = r.Str("name")[:i]
			}
		}
		_, item, _ := service.Lookup(name)
		return tile(item.Logo, "")
	case "applications":
		key = map[string]string{"dockerimage": "docker-image", "dockercompose": "docker-compose", "dockerfile": "dockerfile"}[r.Str("build_pack")]
		if key == "" {
			switch r.Str("source_type") {
			case app.Class("github_apps"):
				key = "github-app"
			case app.Class("gitlab_apps"):
				key = "gitlab-app"
			default:
				key = "public-repo"
			}
		}
		if !r.Bool("is_http_basic_auth_enabled") {
			d, _, _ := strings.Cut(r.Str("fqdn"), ",")
			d = strings.TrimSpace(d)
			state, _ := r.Map("domain_dns_statuses")[d].(body)
			icon = favicon(d, state)
		}
	default:
		key = map[string]string{"standalone_postgresqls": "postgres", "standalone_mysqls": "mysql", "standalone_mariadbs": "mariadb", "standalone_mongodbs": "mongodb", "standalone_redis": "redis", "standalone_keydbs": "keydb", "standalone_dragonflies": "dragonfly", "standalone_clickhouses": "clickhouse", "standalone_sqlites": "sqlite"}[r.T.Name]
	}
	return tile("svgs/resources/"+key+".svg", icon)
}
