package compose

import (
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"strings"

	"testing"

	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/doc"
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
		env := m.Map("services").Map("web").Map("environment")
		if env.Str("COOLIFY_RESOURCE_UUID") != r.UUID() || env.Str("MY_UUID") != "${COOLIFY_RESOURCE_UUID}" || env.Str("COOLIFY_CONTAINER_NAME") == "" || d.Count("environment_variables", "") != 0 || m.Map("networks").Map("mynet").Str("name") != "${COOLIFY_RESOURCE_UUID:-mynet}" {
			t.Error(table, env.Keys())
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
