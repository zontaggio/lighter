package compose

import (
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"strings"

	"testing"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/doc"
)

func TestComposeMounts(t *testing.T) {
	for _, table := range []string{"applications", "services"} {
		t.Run(table, func(t *testing.T) {
			d := apptest.New(t).DB
			project := d.Create("projects", map[string]any{"name": "p", "team_id": 0})
			e := d.One("environments", "project_id=?", project.ID())
			values := map[string]any{"name": "test", "environment_id": e.ID(), "destination_id": 0, "destination_type": app.Class("standalone_dockers")}
			if table == "services" {
				values["server_id"] = 0
				values["docker_compose_raw"] = "services: {}"
			} else {
				values["build_pack"] = "dockercompose"
				values["git_repository"] = "org/repo"
				values["git_branch"] = "main"
			}
			r := d.Create(table, values)
			parse := func(raw string, pr int64, ok bool) *doc.Map {
				t.Helper()
				r.Set("docker_compose_raw", raw)
				m, err := Parse(d, r, pr)
				if (err == nil) != ok {
					t.Fatalf("%s: %v", raw, err)
				}
				return m
			}
			for _, name := range []string{"-worker", ".test", "_app", "bad name"} {
				parse("services:\n  "+name+": {image: nginx}", 0, false)
			}
			for _, field := range []string{"scale: 2", "scale: '2'", "deploy: {replicas: 2}", "volumes: [{type: bind, target: /etc/test, content: abc}]", "volumes: [{type: bind, source: '/etc/x;echo', target: /etc/test, content: abc}]", "volumes: ['../../../../../../x:/invalid']", "volumes: ['C:\\host\\$(echo):/app']"} {
				parse("services:\n  web:\n    image: nginx\n    "+field, 0, false)
			}
			const raw = `services:
  web-1.test:
    image: nginx
    scale: 1
    env_file: [./.env, defaults, {path: local, required: false}]
    volumes:
      - shared:/shared
      - data:/data
      - ./dir/../files:/files
      - /srv/${STAGE:-dev}/logs:/logs
      - C:\Program Files\MyApp:/windows
      - mem:/memory
      - type: volume
        source: shared
        target: /extra
  worker:
    extends: {file: ./common.yaml, service: worker}
    deploy:
      replicas: ${REPLICAS:-1}
volumes:
  mem: {driver: local, driver_opts: {type: tmpfs, device: tmpfs}}
  inherited:
  data:
    driver: local
    driver_opts: {type: none, device: /srv/db}
    labels: {name: demo}
  shared: {external: true, name: live}
`
			m := parse(raw, 0, true)
			files := m.Map("services").Map("web-1.test").List("env_file")
			if len(files) != 3 || files[0] != "defaults" || files[1].(*doc.Map).Str("path") != "local" || files[2] != ".env" {
				t.Error(files)
			}
			mounts := m.Map("services").Map("web-1.test").List("volumes")
			data := r.UUID() + "_data"
			vol := m.Map("volumes").Map(data)
			if mounts[0] != "shared:/shared" || mounts[1] != data+":/data" || mounts[2] != "/data/coolify/"+table+"/"+r.UUID()+"/files:/files" || mounts[3] != "/srv/dev/logs:/logs" || mounts[4] != `C:\Program Files\MyApp:/windows` || mounts[6].(*doc.Map).Str("source") != "shared" || table == "applications" && !m.Map("volumes").Has("inherited") || vol.Str("driver") != "local" || vol.Map("driver_opts").Str("device") != "/srv/db" || vol.Map("labels").Str("name") != "demo" {
				t.Fatal(mounts, m.Map("volumes").Keys())
			}
			saved := d.One("local_persistent_volumes", "name=?", data)
			d.Update(saved, map[string]any{"ignores_compose_driver_options": true})
			if again := parse(raw, 0, true); again.Map("volumes").Map(data).Len() != 1 {
				t.Error("reconfigured existing volume")
			}
			if table == "applications" {
				d.Create("application_previews", map[string]any{"application_id": r.ID(), "pull_request_id": 7, "pull_request_html_url": "https://git.example/pull/7"})
				preview := parse(raw, 7, true)
				if preview.Map("volumes").Has("shared") || preview.Map("volumes").Map(data+"-pr-7").Has("driver_opts") || preview.Map("volumes").Map(data+"-pr-7").Str("driver") != "local" || preview.Map("volumes").Map(r.UUID()+"_mem-pr-7").Map("driver_opts").Str("type") != "tmpfs" {
					t.Error("preview points at production data")
				}
			}
			const bind = `services:
  probe:
    image: nginx
    volumes:
      - '${DATA}/wireguard:/fixture'
  sibling:
    image: alpine
    volumes:
      - './second.conf:/fixture'
`
			parse(strings.Replace(bind, "${DATA}/wireguard", "/srv/${UNSET}/wireguard", 1), 0, false)
			parse(bind, 0, true)
			owner := r
			if table == "services" {
				owner = d.One("service_applications", "service_id=? AND name='probe'", r.ID())
			}
			old := d.One("local_persistent_volumes", "resource_type=? AND resource_id=? AND mount_path='/fixture'", app.Class(owner.T.Name), owner.ID())
			if old == nil || !DeclaredVolume(d, r, owner, old) {
				t.Fatal("missing legacy volume")
			}
			dir := d.One("local_file_volumes", "mount_path='/fixture'")
			d.Update(dir, map[string]any{"content": "keep"})
			d.Create("local_file_volumes", map[string]any{"mount_path": "/fixture", "resource_type": app.Class(owner.T.Name), "resource_id": owner.ID(), "fs_path": "/media/data/wireguard", "is_directory": true})
			value := d.Create("environment_variables", map[string]any{"resourceable_type": app.Class(r.T.Name), "resourceable_id": r.ID(), "key": "DATA", "is_runtime": true, "value": "/media/data"})
			mount := func(raw string) any { return parse(raw, 0, true).Map("services").Map("probe").List("volumes")[0] }
			if got := mount(bind); got != old.Str("name")+":/fixture" || DeclaredVolume(d, r, owner, old) || d.Count("local_file_volumes", "mount_path='/fixture'") != 1 || d.Find("local_file_volumes", dir.ID()).Str("content") != "keep" {
				t.Fatal(got, old.Str("name"))
			}
			d.Delete(old)
			for source, want := range map[string]string{"${DATA}/wireguard": "/media/data/wireguard", "${DATA:-wireguard}": "/media/data", "${DATA:-/srv/data}": "/media/data", "/srv/${STAGE:-default}/data": "/srv/default/data"} {
				if got := mount(strings.Replace(bind, "${DATA}/wireguard", source, 1)); got != want+":/fixture" {
					t.Error(source, got)
				}
			}
			d.Update(value, map[string]any{"value": "other-volume"})
			if got := mount(strings.Replace(bind, "${DATA}/wireguard", "${DATA:-wireguard}", 1)); got != r.UUID()+"_wireguard:/fixture" {
				t.Fatal(got)
			}
			d.Update(value, map[string]any{"value": "/opt/unsafe;path"})
			parse(bind, 0, false)

			if table == "applications" {
				for _, declaration := range []string{"inherited:", "inherited: {}"} {
					m := parse(strings.Replace(raw, "inherited:", declaration, 1), 0, true)
					extends := m.Map("services").Map("worker").Map("extends")
					if extends.Str("file") != "./common.yaml" || extends.Str("service") != "worker" || !m.Map("volumes").Has("inherited") || m.Map("volumes").Map("inherited").Len() != 0 || m.Map("volumes").Map(data).Str("name") != data {
						t.Fatal("lost inherited volume or extends reference", declaration)
					}
				}
			}
		})
	}
}

func TestMagicValues(t *testing.T) {
	for _, size := range []string{"32", "64", "128"} {
		n, _ := strconv.Atoi(size)
		v := generate("HEX", size)
		if _, err := hex.DecodeString(v); len(v) != n || err != nil {
			t.Error(size)
		}
		for _, s := range []string{"", size} {
			b, err := base64.StdEncoding.DecodeString(generate("REALBASE64", s))
			if err != nil || s == "" && len(b) != 32 || s != "" && len(b) != n {
				t.Error(s)
			}
		}
	}
}

func TestComposePreviewDomains(t *testing.T) {
	for _, tc := range []struct {
		names         []string
		legacy, exact string
	}{
		{[]string{"another-service"}, "another_service", "another-service"},
		{[]string{"api.test"}, "api_test", "api.test"},
		{[]string{"api.test", "api-test"}, "api_test", "api_test"},
		{nil, "api_test", "api_test"},
	} {
		domains := doc.New(tc.legacy, doc.New("domain", "https://example.org"))
		rekeyDomains(domains, tc.names)
		if domains.Len() != 1 || domains.Map(tc.exact).Str("domain") != "https://example.org" || keyName(tc.exact) != strings.ToUpper(tc.legacy) {
			t.Error(tc, domains)
		}
	}
	d := apptest.New(t).DB
	project := d.Create("projects", map[string]any{"name": "p", "team_id": 0})
	e := d.One("environments", "project_id=?", project.ID())
	r := d.Create("applications", map[string]any{"name": "test", "environment_id": e.ID(), "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "git_branch": "main", "git_repository": "org/demo", "build_pack": "dockercompose", "preview_url_template": "{{pr_id}}.{{domain}}"})
	p := d.Create("application_previews", map[string]any{"application_id": r.ID(), "pull_request_id": 42, "pull_request_html_url": "https://git.example/pull/42"})
	for _, tc := range []struct {
		services, domains, want string
		n                       int
	}{
		{"web-api: {image: nginx}", `{"web_api":{"domain":"https://legacy.example.com"},"web-api":{"domain":""}}`, "https://42.legacy.example.com", 1},
		{"web-api: {image: nginx}", `{"web_api":{"domain":""},"web-api":{"domain":"https://web.example.com"}}`, "https://42.web.example.com", 1},
		{"web-api: {image: nginx}", `{"web_api":{"domain":"https://legacy.example.com"},"web-api":{"domain":"https://web.example.com"}}`, "https://42.web.example.com", 1},
		{"web-api: {image: nginx}", `{"web-api":{"domain":"https://web.example.com"},"web_api":{"domain":"https://legacy.example.com"}}`, "https://42.web.example.com", 1},
		{"api.test: {image: nginx}, api-test: {image: node}", `{"api.test":{"domain":"https://dot.example.com"},"api-test":{"domain":"https://dash.example.com"}}`, "https://42.dot.example.com,https://42.dash.example.com", 2},
		{"", "{}", "", 0},
	} {
		r.Set("docker_compose_raw", "services: {"+tc.services+"}")
		r.Set("docker_compose_domains", tc.domains)
		PreviewDomains(d, r, p)
		domains := Domains(p)
		if p.Str("fqdn") != tc.want || p.Null("fqdn") != (tc.want == "") || domains.Len() != tc.n || domains.Has("web_api") {
			t.Error(tc, p.Get("fqdn"), domains.Keys())
		}
	}
}

func TestComposeResourceUUID(t *testing.T) {
	for _, table := range []string{"applications", "services"} {
		d := apptest.New(t).DB
		project := d.Create("projects", map[string]any{"name": "p", "team_id": 0})
		e := d.One("environments", "project_id=?", project.ID())
		values := map[string]any{"name": "test", "environment_id": e.ID(), "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "docker_compose_raw": `services:
  web:
    image: nginx
    environment:
      - MY_UUID=${COOLIFY_RESOURCE_UUID}
      - MY_URL=${COOLIFY_URL:-http://localhost}
      - COOLIFY_CONTAINER_NAME
networks:
  mynet:
    name: ${COOLIFY_RESOURCE_UUID:-mynet}`}
		if table == "services" {
			values["server_id"] = 0
		} else {
			values["build_pack"] = "dockercompose"
			values["git_repository"] = "org/repo"
			values["git_branch"] = "main"
		}
		r := d.Create(table, values)
		m, err := Parse(d, r, 0)
		if err != nil {
			t.Fatal(err)
		}
		if raw := d.Find(table, r.ID()).Str("docker_compose_raw"); strings.Contains(raw, "coolify.managed") || !strings.Contains(raw, "COOLIFY_RESOURCE_UUID") {
			t.Errorf("generated labels leaked into %s source", table)
		}
		env := m.Map("services").Map("web").Map("environment")
		if env.Str("COOLIFY_RESOURCE_UUID") != r.UUID() || env.Str("MY_UUID") != "${COOLIFY_RESOURCE_UUID}" || env.Str("COOLIFY_CONTAINER_NAME") == "" || d.Count("environment_variables", "") != 0 || m.Map("networks").Map("mynet").Str("name") != "${COOLIFY_RESOURCE_UUID:-mynet}" {
			t.Error(table, env.Keys())
		}
		if table == "applications" {
			preview, err := Parse(d, r, 7)
			if err != nil || env.Str("COOLIFY_BRANCH") != `"main"` || preview.Map("services").Map("web-pr-7").Map("environment").Str("COOLIFY_BRANCH") != `"pull/7/head"` {
				t.Error("wrong application branch", err)
			}
			d.Update(d.One("application_settings", "application_id=?", r.ID()), map[string]any{"include_coolify_default_variables": false})
			result, err := Parse(d, r, 0)
			if err != nil || result.Map("services").Map("web").Map("environment").Has("COOLIFY_APP_NAME") {
				t.Error("application defaults not disabled", err)
			}
		}
		v := d.Create("environment_variables", map[string]any{"resourceable_type": app.Class(table), "resourceable_id": r.ID(), "key": "COOLIFY_RESOURCE_UUID", "value": "custom"})
		if _, err = Parse(d, r, 0); err != nil || d.Find("environment_variables", v.ID()).Str("value") != "custom" {
			t.Error(table, err)
		}
	}
}

func TestWithoutPort(t *testing.T) {
	for raw, want := range map[string]string{
		"http://git.example:80": "http://git.example", "https://git.example": "https://git.example", "https://git.example:443/v1/api": "https://git.example/v1/api", "http://user:fixture@git.example:80": "http://git.example", "http://[::1]:8080/test": "http://[::1]/test", "not-a-url": "not-a-url",
	} {
		if got := withoutPort(raw); got != want {
			t.Error(got, want)
		}
	}
}

func TestPreviewNetworksAndSecrets(t *testing.T) {
	for _, tc := range []struct {
		network         string
		connect, shared bool
	}{
		{"", false, false}, {"", true, true}, {"networks: {other: {name: fixed}}", false, true}, {"networks: {other: {}}", false, false},
	} {
		d := apptest.New(t).DB
		project := d.Create("projects", map[string]any{"team_id": 0, "name": "test"})
		raw := `services:
  search: {image: redis}
  web:
    image: nginx
    depends_on: [search]
    environment:
      SEARCH_HOST: http://search:7700
      MODE: searching
      TOKEN: ${SERVICE_PASSWORD_WEB}
  worker:
    image: nginx
    environment: [SEARCH_ADDRESS=search:7700]
` + tc.network
		r := d.Create("applications", map[string]any{"name": "web", "build_pack": "dockercompose", "docker_compose_raw": raw, "git_repository": "org/repo", "git_branch": "main", "destination_type": app.Class("standalone_dockers"), "destination_id": 0, "compose_parsing_version": 3, "environment_id": d.One("environments", "project_id=?", project.ID()).ID()})
		d.Exec("UPDATE application_settings SET connect_to_docker_network=?", tc.connect)
		d.Create("application_previews", map[string]any{"application_id": r.ID(), "pull_request_id": 7, "is_same_repository": true, "pull_request_html_url": "https://example.org/pull/7"})
		d.Create("environment_variables", map[string]any{"resourceable_type": app.Class("applications"), "resourceable_id": r.ID(), "key": "DATABASE_URL", "value": "postgres://user:example@search:5432/app", "is_preview": true})
		var secret string
		for _, pr := range []int64{7, 7, 0, 7} {
			var warnings []string
			m, err := ParseWithWarnings(d, r, pr, "", func(w string) { warnings = append(warnings, w) })
			if err != nil {
				t.Fatal(err)
			}
			suffix := ""
			if pr != 0 && tc.shared {
				suffix = "-pr-7"
				if len(warnings) != 3 || strings.Contains(strings.Join(warnings, " "), "example") {
					t.Error(tc, warnings)
				}
			} else if len(warnings) != 0 {
				t.Error(warnings)
			}
			web := m.Map("services").Map("web" + suffix)
			if web == nil || web.List("depends_on")[0] != "search"+suffix {
				t.Fatal(tc, m.Map("services").Keys())
			}
			v := d.One("environment_variables", "key='SERVICE_PASSWORD_WEB' AND is_preview=?", pr != 0)
			if v == nil || v.Blank("value") {
				t.Fatal("missing secret")
			}
			if secret == "" {
				secret = v.Str("value")
				if d.Exists("environment_variables", "key='SERVICE_PASSWORD_WEB' AND is_preview=0") {
					t.Error("preview changed production")
				}
			}
			if (v.Str("value") == secret) != (pr != 0) {
				t.Error("secret reuse across environments or rotation on parse")
			}
		}
		if !tc.shared {
			d.Update(r, map[string]any{"docker_compose_raw": "services:\n  api: {build: .}\n  postgres:\n"})
			m, err := Parse(d, r, 7)
			if err != nil {
				t.Fatal(err)
			}
			if got := m.Map("services").Map("postgres").Str("container_name"); got != "postgres-"+r.UUID()+"-pr-7" {
				t.Error(got)
			}
		}
	}
}

func TestServiceDefaultVariables(t *testing.T) {
	d := apptest.New(t).DB
	p := d.Create("projects", map[string]any{"team_id": 0, "name": "Shop $live"})
	r := d.Create("services", map[string]any{"name": "web", "environment_id": d.One("environments", "project_id=?", p.ID()).ID(), "server_id": 0, "docker_compose_raw": "services: {web: {image: nginx, environment: {COOLIFY_APP_NAME: custom}}}"})
	for _, enabled := range []bool{true, false} {
		d.Update(r, map[string]any{"include_coolify_default_variables": enabled})
		m, err := Parse(d, r, 0)
		if err != nil {
			t.Fatal(err)
		}
		v := m.Map("services").Map("web").Map("environment")
		if v.Str("COOLIFY_APP_NAME") != "custom" || v.Str("COOLIFY_RESOURCE_UUID") != r.UUID() || v.Has("COOLIFY_PROJECT_NAME") != enabled || enabled && v.Str("COOLIFY_PROJECT_NAME") != "Shop $$live" {
			t.Error(v)
		}
	}
}

func TestParentBindCompatibility(t *testing.T) {
	for _, table := range []string{"services", "applications"} {
		d := apptest.New(t).DB
		project := d.Create("projects", map[string]any{"team_id": 0, "name": "test"})
		values := map[string]any{"name": "web", "environment_id": d.One("environments", "project_id=?", project.ID()).ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": 0, "docker_compose_raw": "services: {web: {image: nginx, volumes: ['../outside:/data']}}"}
		if table == "services" {
			values["server_id"] = 0
		} else {
			values["build_pack"] = "dockercompose"
			values["git_repository"] = "org/repo"
			values["git_branch"] = "main"
		}
		r := d.Create(table, values)
		dir := "/data/coolify/" + table + "/"
		old := dir + r.UUID() + "./outside"
		for _, saved := range []string{"", old, old + "-pr-7", dir + "different", "legacy"} {
			if saved == "legacy" && table == "services" {
				continue
			}
			d.Exec("DELETE FROM local_file_volumes")
			want := dir + "outside"
			if saved == "legacy" {
				r.Set("compose_parsing_version", 2)
				want = old
			} else if saved != "" {
				owner := r
				if table == "services" {
					owner = d.One("service_applications", "service_id=?", r.ID())
				}
				d.Create("local_file_volumes", map[string]any{"resource_id": owner.ID(), "resource_type": app.Class(owner.T.Name), "mount_path": "/data", "fs_path": saved})
				if strings.HasPrefix(saved, old) {
					want = old
				}
			}
			m, err := Parse(d, r, 0)
			if err != nil {
				t.Fatal(err)
			}
			if got := m.Map("services").Map("web").List("volumes")[0]; got != want+":/data" {
				t.Error(table, saved, got)
			}
		}
	}
}

func TestPreviewSecretCopies(t *testing.T) {
	for _, tc := range []struct{ public, legacy, changed bool }{
		{}, {changed: true}, {public: true}, {public: true, changed: true}, {public: true, legacy: true},
	} {
		d := apptest.New(t).DB
		p := d.Create("projects", map[string]any{"team_id": 0, "name": "shop"})
		r := d.Create("applications", map[string]any{"name": "web", "environment_id": d.One("environments", "project_id=?", p.ID()).ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": 0, "git_repository": "org/repo", "git_branch": "main", "build_pack": "dockercompose", "docker_compose_raw": "services: {web: {image: nginx, environment: {TOKEN: '${SERVICE_PASSWORD_DB}'}}}"})
		d.Exec("UPDATE application_settings SET is_preview_deployments_enabled=1, is_pr_deployments_public_enabled=?", tc.public)
		d.Create("application_previews", map[string]any{"application_id": r.ID(), "pull_request_id": 7, "pull_request_html_url": "https://example.org/pull/7", "is_same_repository": !tc.public, "keeps_production_values": tc.legacy})
		const key = "SERVICE_PASSWORD_DB"
		if _, err := Parse(d, r, 0); err != nil {
			t.Fatal(err)
		}
		production := d.One("environment_variables", "key=? AND is_preview=0", key).Str("value")
		if production == "" || d.Exists("environment_variables", "key=? AND is_preview=1", key) {
			t.Fatal("generated secret copied")
		}
		value := production
		if tc.changed {
			value = "custom"
		}
		d.Create("environment_variables", map[string]any{"resourceable_type": app.Class("applications"), "resourceable_id": r.ID(), "is_preview": true, "key": key, "value": value})
		for range 2 {
			if _, err := Parse(d, r, 7); err != nil {
				t.Fatal(err)
			}
			got := d.One("environment_variables", "key=? AND is_preview=1", key).Str("value")
			if got == "" || d.Count("environment_variables", "key=? AND is_preview=1", key) != 1 || (got != value) != (tc.public && !tc.legacy && !tc.changed && value == production) {
				t.Fatal("unexpected preview secret", tc)
			}
			value = got
		}
	}
}

func TestPreviewVariableCopies(t *testing.T) {
	d := apptest.New(t).DB
	p := d.Create("projects", map[string]any{"team_id": 0, "name": "shop"})
	r := d.Create("applications", map[string]any{"name": "web", "environment_id": d.One("environments", "project_id=?", p.ID()).ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": 0, "git_repository": "org/repo", "git_branch": "main", "build_pack": "dockercompose"})
	for copied, keys := range map[bool]string{
		true:  "DATABASE_HOST SERVICE_URL_DB SERVICE_FQDN_DB SERVICE_PASSWORD_DB_MAIN",
		false: "SERVICE_PASSWORD_DB SERVICE_PASSWORD_64_DB SERVICE_PASSWORDWITHSYMBOLS_DB SERVICE_USER_DB SERVICE_LOWERCASEUSER_DB SERVICE_BASE64_DB SERVICE_BASE64_64_DB SERVICE_BASE64_128_DB SERVICE_REALBASE64_DB SERVICE_HEX_32_DB SERVICE_SUPABASEANON_DB SERVICE_SUPABASESERVICE_DB",
	} {
		for _, key := range strings.Fields(keys) {
			d.Create("environment_variables", map[string]any{"resourceable_type": app.Class("applications"), "resourceable_id": r.ID(), "key": key, "value": "example"})
			if v := d.One("environment_variables", "key=? AND is_preview=1", key); (v != nil) != copied || copied && v.Str("value") != "example" {
				t.Error(key)
			}
		}
	}
}
