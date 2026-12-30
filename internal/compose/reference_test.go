package compose

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/doc"
	"github.com/zontaggio/jangada/internal/store"
)

func TestReference(t *testing.T) {
	old := store.Now
	store.Now = func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }
	defer func() { store.Now = old }()
	cases, _ := filepath.Glob("testdata/expected/*.yaml")
	if len(cases) != 12 {
		t.Fatal(len(cases))
	}
	for _, file := range cases {
		name := strings.TrimSuffix(filepath.Base(file), ".yaml")
		t.Run(name, func(t *testing.T) {
			db := apptest.New(t).DB
			proxy := "TRAEFIK"
			if strings.Contains(name, "caddy") {
				proxy = "CADDY"
			}
			server := db.Find("servers", 0)
			db.Update(server, map[string]any{"name": "reference-server", "ip": "10.0.0.1", "proxy": map[string]any{"type": proxy}})
			application := strings.HasPrefix(name, "application")
			settings := strings.HasSuffix(name, "settings")
			db.Update(app.SettingsOf(db, server), map[string]any{"generate_exact_labels": strings.Contains(name, "exact"), "is_logdrain_custom_enabled": settings, "is_traffic_analytics_enabled": !application && proxy == "CADDY"})
			dest := db.One("standalone_dockers", "server_id = 0")
			project := db.Create("projects", map[string]any{"name": "Reference Project", "team_id": 0})
			e := db.One("environments", "project_id = ?", project.ID())
			db.Create("shared_environment_variables", map[string]any{"type": "environment", "key": "SHARED_KEY", "value": "shared-value", "team_id": 0, "project_id": project.ID(), "environment_id": e.ID()})
			src := map[string]string{"unsafe-service-name": "service-unsafe-name", "unsafe-volume-path": "service-unsafe", "invalid-yaml": "service-invalid-yaml"}[name]
			if src == "" {
				src = "service-reference"
			}
			if application {
				src = "application-reference"
			}
			b, err := os.ReadFile("testdata/" + src + ".yaml")
			if err != nil {
				t.Fatal(err)
			}
			table := "services"
			data := map[string]any{"name": "reference", "environment_id": e.ID(), "destination_id": dest.ID(), "destination_type": app.Class("standalone_dockers"), "docker_compose_raw": string(b)}
			if application {
				table = "applications"
				data["git_branch"] = "main"
				data["git_repository"] = ""
				data["build_pack"] = "dockercompose"
				data["preview_url_template"] = "{{pr_id}}.{{domain}}"
				data["uuid"] = "referenceapplication0001"
			} else {
				data["server_id"] = 0
				data["uuid"] = "referenceservice00000001"
			}
			r := db.Create(table, data)
			if application {
				db.Create("environment_variables", map[string]any{"key": "MAP_EMPTY_FROM_DATABASE", "value": "production-value", "resourceable_id": r.ID(), "resourceable_type": app.Class(table)})
				db.Update(db.One("environment_variables", "is_preview = 1"), map[string]any{"value": "preview-value"})
				if settings {
					db.Update(db.One("application_settings", "application_id = ?", r.ID()), map[string]any{"is_gzip_enabled": false, "is_stripprefix_enabled": false, "is_container_label_escape_enabled": false, "is_log_drain_enabled": true, "connect_to_docker_network": true})
				}
			} else if strings.Contains(name, "migrated") {
				for table, n := range map[string]string{"service_applications": "db", "service_databases": "sidecar"} {
					db.Create(table, map[string]any{"name": n, "service_id": r.ID(), "is_migrated": true})
				}
			}
			snapshot := doc.New()
			steps := []string{"1_deploy", "2_custom_domains", "3_domain_on_applications_without_one"}
			if application {
				steps = append(steps[:2], "3_preview", "4_preview_without_generated_domains")
			}
			for i, step := range steps {
				var pr int64
				if !application && i == 0 {
					if _, err := Parse(db, r, 0); err != nil {
						snapshot.Set(step, doc.New("error", "Exception: "+err.Error()))
						break
					}
					if settings {
						web := db.One("service_applications", "name = 'web'")
						db.Update(web, map[string]any{"is_gzip_enabled": false, "is_force_https_enabled": false, "redirect": "www", "noindex_domains": []any{web.Str("fqdn")}, "is_log_drain_enabled": true})
						db.Update(db.One("service_applications", "name = 'api'"), map[string]any{"is_stripprefix_enabled": false})
						db.Update(db.One("service_applications", "name = 'www'"), map[string]any{"redirect": "non-www"})
						db.Update(db.One("service_databases", "name = 'db'"), map[string]any{"is_log_drain_enabled": true})
					}
				} else if !application {
					for _, a := range db.All("service_applications", "service_id = ? ORDER BY name", r.ID()) {
						if i == 1 && !a.Blank("fqdn") {
							db.Update(a, map[string]any{"fqdn": custom(a.Str("fqdn"))})
						} else if i == 2 && a.Blank("fqdn") {
							db.Update(a, map[string]any{"fqdn": "https://" + a.Str("name") + "-extra.example.com"})
						}
					}
				} else if i == 1 {
					domains := Domains(r)
					for _, k := range domains.Keys() {
						domains.Map(k).Set("domain", custom(domains.Map(k).Str("domain")))
					}
					domains.Set("api.v2", doc.New("domain", "https://api-v2.example.com")).Set("api", doc.New("domain", "https://www.api.example.com", "redirect", "non-www"))
					raw, _ := json.Marshal(domains)
					db.Update(r, map[string]any{"docker_compose_domains": string(raw)})
				} else if i >= 2 {
					pr = int64(5 + i)
					preview := db.Create("application_previews", map[string]any{"application_id": r.ID(), "pull_request_id": pr, "pull_request_html_url": fmt.Sprintf("https://github.com/example/repository/pull/%d", pr)})
					if i == 2 {
						PreviewDomains(db, r, preview)
					}
				}
				result, err := ParseCommit(db, r, pr, "abcdef0123456789abcdef0123456789abcdef01")
				if err != nil {
					t.Fatal(err)
				}
				snapshot.Set(step, snap(db, r, result))
			}
			got := normalize(db, r, snapshot)
			want, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {

				lines := strings.Split(got, "\n")
				for i, line := range strings.Split(string(want), "\n") {
					if i >= len(lines) {
						t.Fatal("missing lines")
					}
					if line != lines[i] {
						t.Fatalf("line %d: got %s, want %s", i+1, lines[i], line)
					}
				}
				t.Fatal("extra lines")
			}
		})
	}
}

func custom(d string) string {
	u, _ := url.Parse(d)
	n, _, _ := strings.Cut(u.Hostname(), "-reference")
	if u.Port() != "" {
		n += ".example.com:" + u.Port()
	} else {
		n += ".example.com"
	}
	return "https://" + n + u.Path
}
func storage(db *store.DB, r *store.Row, m *doc.Map) {
	var volumes, files []any
	for _, v := range db.All("local_persistent_volumes", "resource_type = ? AND resource_id = ? ORDER BY name", app.Class(r.T.Name), r.ID()) {
		volumes = append(volumes, v.Str("name")+":"+v.Str("mount_path"))
	}
	for _, v := range db.All("local_file_volumes", "resource_type = ? AND resource_id = ? ORDER BY mount_path", app.Class(r.T.Name), r.ID()) {
		file := doc.New("fs_path", v.Str("fs_path"), "mount_path", v.Str("mount_path"), "is_directory", v.Bool("is_directory"))
		if !v.Null("content") {
			file.Set("content", v.Str("content"))
		}
		files = append(files, file)
	}
	if len(volumes) > 0 || r.T.Name == "applications" {
		m.Set("volumes", volumes)
	}
	if len(files) > 0 || r.T.Name == "applications" {
		m.Set("files", files)
	}
}

func snap(db *store.DB, r *store.Row, result *doc.Map) *doc.Map {
	m := doc.New()
	raw, _ := doc.ParseMap(r.Str("docker_compose_raw"))
	if r.T.Name == "applications" {
		previews := doc.New()
		m.Set("docker_compose_domains", Domains(r)).Set("previews", previews)
		for _, v := range db.All("application_previews", "application_id = ? ORDER BY pull_request_id DESC", r.ID()) {
			x := doc.New()
			if !v.Blank("fqdn") {
				x.Set("fqdn", v.Str("fqdn"))
			}
			if d := Domains(v); d.Len() > 0 {
				x.Set("docker_compose_domains", d)
			}
			previews.Set(v.Str("pull_request_id"), x)
		}
		storage(db, r, m)
	} else {
		for _, k := range []string{"applications", "databases"} {
			parts := doc.New()
			m.Set(k, parts)
			for _, part := range db.All("service_"+k, "service_id = ? ORDER BY name", r.ID()) {
				x := doc.New()
				n := part.Str("name")
				parts.Set(n, x)
				if k == "applications" {
					if !part.Null("fqdn") {
						x.Set("fqdn", part.Str("fqdn"))
					}
					if port := RequiredPort(raw.Map("services").Map(n)); port != "" {
						x.Set("required_port", store.ToInt(port))
					}
				}
				x.Set("exclude_from_status", part.Bool("exclude_from_status"))
				if k == "applications" && !part.Null("ports") {
					x.Set("ports", part.Str("ports"))
				}
				storage(db, part, x)
			}
		}
	}
	vars := doc.New()
	for _, v := range db.All("environment_variables", "resourceable_type = ? AND resourceable_id = ? AND is_preview = 0 ORDER BY key", app.Class(r.T.Name), r.ID()) {
		val := v.Get("value")
		if v.Bool("is_required") {
			val = doc.New("value", val, "required", true)
		}
		vars.Set(v.Str("key"), val)
	}
	return m.Set("environment_variables", vars).Set("compose", result)
}

func normalize(db *store.DB, r *store.Row, m *doc.Map) string {
	pairs := []string{app.Version, "<coolify-version>"}
	for _, table := range []string{"service_applications", "service_databases"} {
		for _, part := range db.All(table, "service_id = ?", r.ID()) {
			pairs = append(pairs, part.UUID(), "<uuid:"+part.Str("name")+">")
		}
	}
	for _, v := range db.All("environment_variables", "resourceable_type = ? AND resourceable_id = ?", app.Class(r.T.Name), r.ID()) {
		if generated.MatchString(v.Str("key")) && !v.Blank("value") {
			pairs = append(pairs, v.Str("value"), fmt.Sprintf("<generated:%s:%d>", v.Str("key"), len(v.Str("value"))))
		}
	}
	replacer := strings.NewReplacer(pairs...)
	var replace func(any) any
	replace = func(value any) any {
		switch v := value.(type) {
		case *doc.Map:
			for _, k := range v.Keys() {
				v.Set(k, replace(v.Get(k)))
			}
		case []any:
			for i := range v {
				v[i] = replace(v[i])
			}
		case string:
			return replacer.Replace(v)
		}
		return value
	}
	text := doc.Dump(replace(m), 12, 2)
	// Symfony's DUMP_MULTI_LINE_LITERAL_BLOCK is used only for the snapshot.
	return regexp.MustCompile(`(?m)^ +content: ".*"$`).ReplaceAllStringFunc(text, func(s string) string {
		prefix, quoted, _ := strings.Cut(s, "content: ")
		value, _ := strconv.Unquote(quoted)
		pad := prefix + "  "
		return prefix + "content: |\n" + pad + strings.ReplaceAll(strings.TrimSuffix(value, "\n"), "\n", "\n"+pad)
	})
}

func TestStoredKeys(t *testing.T) {
	raw := `services:
  api:
    environment:
      - A=$OTHER
      - SELF=${SELF}
      - HOST=${OUTER:-${INNER}}
      - PASSWORD=${SERVICE_PASSWORD_USER}
      - ANOTHER=${INNER}
      - URL=https://$DOMAIN
      - DEFAULT=${DEFAULT:-${FALLBACK:-abc}}/${IGNORED}
      - MISSING=${UNBALANCED
      - ESCAPED=$$X
    build:
      args: [BUILD=$SKIP]
`
	if got := strings.Join(storedKeys(raw), ","); got != "OTHER,OUTER,INNER,DEFAULT,FALLBACK" {
		t.Fatal(got)
	}
}

func TestNetworks(t *testing.T) {
	for _, tc := range []struct {
		name  string
		valid bool
	}{
		{"coolify", true}, {"front-${NET:-main}", true}, {"${NETWORK:?set network!}", true}, {"${NETWORK:-}", false}, {"${NETWORK:-.name}", false}, {"bad name", false}, {"bad;cmd", false}, {"net-${X:+bad value}", false}, {"net-$VAR", true},
	} {
		if validNetwork(tc.name) != tc.valid {
			t.Errorf("network %q", tc.name)
		}
	}
	for _, raw := range []string{"networks: {bad/name: {}}", "volumes: {data: {external: true, name: bad/name}}", "volumes: {data: {external: {name: bad/name}}}", "services: {app: {networks: [bad/name]}}"} {
		m, err := doc.ParseMap(raw)
		if err != nil {
			t.Fatal(err)
		}
		p := parser{networks: m.Map("networks"), volumes: m.Map("volumes"), services: m.Map("services")}
		if p.validateNames() == nil {
			t.Error(raw)
		}
	}
}

func TestRequiredPort(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"environment: {SERVICE_URL_MULTI_3000: '', SERVICE_URL_MULTI_8080: ''}", "3000"},
		{"environment: {SERVICE_FQDN_WEB_8181: localhost}", "8181"},
		{"environment: {SERVICE_URL_DB: 'http://localhost', SERVICE_FQDN_DB: localhost}", ""},
		{"environment: [SERVICE_URL_WEB_8080]\nports: [3000]", "8080"},
		{"environment: [URL=$SERVICE_URL_OTHER_1234]\nports: ['127.0.0.1:8080:80']", "80"},
		{"ports: [3000]\nexpose: [53/udp, 8000/tcp]", "8000"},
		{"ports: [{target: 80, protocol: udp}, {target: 8080}]", "8080"},
		{"ports: [0, 65536, 30-40]", ""},
	} {
		m, err := doc.ParseMap(tc.raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := RequiredPort(m); got != tc.want {
			t.Errorf("%s: %q", tc.raw, got)
		}
	}
}

func TestDatabaseService(t *testing.T) {
	for _, tc := range []struct {
		image, raw string
		database   bool
	}{
		{"timescale/timescaledb", "environment: [POSTGRES_PASSWORD=$SERVICE_PASSWORD_POSTGRES]", true},
		{"timescale/timescaledb-ha:pg17", "{}", true},
		{"pgvector/pgvector:pg16", "{}", true},
		{"supabase/postgres:17", "{}", true},
		{"postgrest/postgrest", "ports: [5432]", false},
		{"postgrest/postgrest:v12", "{}", false}, {"registry.example.org/postgrest/postgrest:v12", "{}", false}, {"supabase/postgres-meta:latest", "{}", false},
		{"postgres:16", "{}", true}, {"registry.example.org/library/postgres:16", "{}", true}, {"mariadb", "{}", true}, {"mongo", "{}", true}, {"mysql", "{}", true}, {"redis", "{}", true},
		{"postgres-exporter", "{}", false},
		{"postgres:16", "healthcheck: {test: [CMD, curl, localhost/health]}", false},
		{"mysql", "depends_on: {redis: {}}\nenvironment: [APP_KEY=test]", false},
		{"mysql", "depends_on: {redis: {}}\nports: [3306]\nhealthcheck: {test: [CMD, mysqladmin, ping]}", true},
		{"mysql", "depends_on: {redis: {}}", false},
	} {
		s, err := doc.ParseMap(tc.raw)
		if err != nil {
			t.Fatal(err)
		}
		if DatabaseService(s.Set("image", tc.image)) != tc.database {
			t.Error(tc.image, tc.raw)
		}
	}
}

func TestLegacyPort(t *testing.T) {
	raw := doc.New("image", "nginx", "environment", []any{"SERVICE_URL_WEB"})
	const tr = "traefik.http.services.web.loadbalancer.server.port="
	for _, tc := range []struct {
		labels any
		want   string
	}{
		{[]any{tr + "3000", "caddy_0.handle.0_reverse_proxy={{upstreams 3000}}"}, "3000"},
		{doc.New("caddy.handle.reverse_proxy", "{{upstreams 8080}}"), "8080"},
		{[]any{tr + "80", tr + "443"}, ""},
		{[]any{tr + "99999"}, ""},
		{[]any{"caddy.handle.reverse_proxy={{upstreams}}"}, ""},
	} {
		saved := doc.New("image", "nginx", "labels", tc.labels)
		if got := LegacyPort(raw, saved); got != tc.want {
			t.Errorf("%v: %s", tc.labels, got)
		}
		if LegacyPort(raw, saved.Set("image", "other")) != "" {
			t.Fatal("reused a different image's port")
		}
	}
}

func TestComposeHTTPPorts(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"expose: [53/udp, 8080/tcp]", "8080"}, {"ports: ['53:53/udp','18080:8080/tcp']", "8080"},
		{"ports: [{target: 53, protocol: udp},{target: 8080, published: 18080, protocol: tcp}]", "8080"},
		{"expose: [80]\nports: [{target: 8080},'18081:8081']", "80,8080,8081"},
		{"expose: [53/udp]\nports: [{target: 67, protocol: udp}]", ""},
		{"ports: ['9000:9000/sctp', '8080']", "8080"},
		{"expose: [8080/udp,8080/tcp]\nports: ['18080:8080']", "8080"},
	} {
		m, err := doc.ParseMap(tc.raw)
		first, _, _ := strings.Cut(tc.want, ",")
		if err != nil || strings.Join(HTTPPorts(m), ",") != tc.want || RequiredPort(m) != first {
			t.Error(tc, err)
		}
	}
}

func TestComposeImageTags(t *testing.T) {
	db := apptest.New(t).DB
	project := db.Create("projects", map[string]any{"name": "test", "team_id": 0})
	e := db.One("environments", "project_id=?", project.ID())
	const raw = `services:
  web: {build: .}
  worker: {build: ./worker}
  api: {build: ., image: 'custom:tag'}
  redis: {image: 'redis:alpine'}
`
	r := db.Create("applications", map[string]any{"name": "test", "environment_id": e.ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": 0, "git_repository": "org/repo", "git_branch": "main", "build_pack": "dockercompose", "docker_compose_raw": raw})
	for _, tc := range []struct {
		commit, tag string
		pr          int64
	}{{"abc123", "abc123", 0}, {"", "", 0}, {"abc123", "pr-42", 42}, {strings.Repeat("x", 150), strings.Repeat("x", 128), 0}} {
		m, err := ParseCommit(db, r, tc.pr, tc.commit)
		if err != nil {
			t.Fatal(err)
		}
		services := m.Map("services")
		for name, want := range map[string]string{"web": "", "worker": "", "api": "custom:tag", "redis": "redis:alpine"} {
			if want == "" && tc.tag != "" {
				want = r.UUID() + "_" + name + ":" + tc.tag
			}
			if got := services.Map(name).Str("image"); got != want {
				t.Error(name, got, want)
			}
		}
	}
}

func TestServicePortSuffix(t *testing.T) {
	for _, kind := range []string{"URL", "FQDN"} {
		for _, service := range strings.Fields("MYAPP MY_API REDIS_CACHE_SERVER REDIS2_MASTER WEB3_APP APP_3.14 APP_1e5") {
			for _, port := range []string{"", "0", "80", "8080", "99999"} {
				key := "SERVICE_" + kind + "_" + service
				if port != "" {
					key += "_" + port
				}
				if m := domainKey.FindStringSubmatch(key); m == nil || m[2] != service || m[3] != port {
					t.Errorf("%s: %v", key, m)
				}
			}
		}
	}
}

func TestMinioDomains(t *testing.T) {
	db := apptest.New(t).DB
	p := parser{vars: map[string]*store.Row{}}
	for key, value := range map[string]string{"MINIO_BROWSER_REDIRECT_URL": "https://console.example.com", "MINIO_SERVER_URL": "https://s3.example.com"} {
		p.vars[key] = db.New("environment_variables", map[string]any{"key": key, "value": value})
	}
	for _, image := range []string{"pgsty/silo", "docker.io/pgsty/silo", "ghcr.io/coollabsio/minio"} {
		part := db.New("service_applications", map[string]any{"image": image + ":test"})
		if got := p.specialDomains(part, ""); got != "https://console.example.com:9001,https://s3.example.com:9000" {
			t.Error(image, got)
		}
	}
}
