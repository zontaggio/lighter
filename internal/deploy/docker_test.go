package deploy

import (
	"encoding/base64"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/compose"
	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/dockeropts"
)

func TestDockerOptions(t *testing.T) {
	opts := dockeropts.Parse(`--cap-add SYS_ADMIN --cap-add=NET_RAW --cap-add=NET_RAW --security-opt seccomp="path with space.json" --privileged=false --read-only --init --ulimit nofile=128:256 --ulimit core=-1 --pids-limit -1 --entrypoint "python -c \"print('hi')\" -it" --gpus '"device=0,1"' --ip 10.0.0.2`)
	if !slices.Equal(opts.List("cap_add"), []any{"SYS_ADMIN", "NET_RAW"}) || opts.List("security_opt")[0] != "seccomp=path with space.json" || opts.Get("privileged") != false || opts.Get("read_only") != true || opts.Get("init") != true || opts.Str("pids_limit") != "-1" || opts.Has("tty") || opts.Str("entrypoint") != `python -c "print('hi')" -it` || opts.Map("ulimits").Map("nofile").Str("soft") != "128" || opts.Map("ulimits").Str("core") != "-1" || opts.Str("ip") != "10.0.0.2" {
		t.Fatal(opts)
	}
	for _, flag := range []string{"-ti", "-it", "-dit", "--interactive --tty"} {
		v := dockeropts.Parse(flag)
		if !v.Has("stdin_open") || !v.Has("tty") {
			t.Fatal(flag)
		}
	}
}

func TestDockerfileSecrets(t *testing.T) {
	const raw = `FROM alpine AS \
 base
RUN <<EOT
RUN stays
FROM stays
EOT
RUN --mount=type=secret,id=custom echo ok
FROM base
run echo test`
	got := rewriteDockerfile(raw, []string{"ARG COOLIFY_BUILD_SECRETS_HASH"}, []string{"--mount=type=secret,id=TOKEN,env=TOKEN"})
	if strings.Count(got, "ARG COOLIFY_BUILD_SECRETS_HASH") != 2 || strings.Count(got, "id=TOKEN") != 2 || !strings.Contains(got, "RUN stays\nFROM stays") || !strings.HasPrefix(got, "# syntax=docker/dockerfile:1\n") {
		t.Fatal(got)
	}
}

func TestImageParser(t *testing.T) {
	hash := strings.Repeat("af", 32)
	for _, tc := range []struct {
		raw, registry, name, tag string
		digest                   bool
	}{
		{"nginx", "", "nginx", "latest", false},
		{"owner/repo:1.2", "", "owner/repo", "1.2", false},
		{"nginx:${TAG:-latest}", "", "nginx", "${TAG:-latest}", false},
		{"mirror:5000/team/app:${TAG:-latest}", "mirror:5000", "team/app", "${TAG:-latest}", false},
		{"ghcr.io/team/app@sha256:" + hash, "ghcr.io", "team/app", hash, true},
		{"nginx:" + hash, "", "nginx", hash, true},
		{"nginx:latest", "", "nginx", "latest", false},
		{"mirror:5000/team/app", "mirror:5000", "team/app", "latest", false},
		{"mirror:5000/team/app:" + hash, "mirror:5000", "team/app", hash, true},
		{"mirror:5000/team/app@sha256:" + hash, "mirror:5000", "team/app", hash, true},
		{"nginx:" + hash[:63], "", "nginx", hash[:63], false},
		{"nginx:" + strings.Repeat("g", 64), "", "nginx", strings.Repeat("g", 64), false},
	} {
		got := ParseImage(tc.raw)
		if got != (Image{tc.registry, tc.name, tc.tag, tc.digest}) {
			t.Fatal(tc, got)
		}
	}
}

func TestProxyAuthentication(t *testing.T) {
	a, r := setup(t)
	a.DB.Update(r, map[string]any{"is_http_basic_auth_enabled": true, "http_basic_auth_username": "reader", "http_basic_auth_password": "synthetic-preview-password", "http_basic_auth_bcrypt_cost": 4})
	s := a.DB.One("application_settings", "application_id=?", r.ID())
	a.DB.Update(s, map[string]any{"traefik_certificate_resolver": "custom"})
	e := a.DB.Find("environments", r.Get("environment_id"))
	d := deployment{a: a, r: r, s: s, server: a.DB.Find("servers", 0), environment: e, project: a.DB.Find("projects", e.Get("project_id")), uuid: r.UUID(), name: r.UUID(), network: "test", domains: "https://example.org", port: "80"}
	labels := strings.Join(d.labels(), "\n")
	for _, want := range []string{"basicauth.users=reader:$$2", "basicauth.reader=\"$$2", "tls.certresolver=custom", "http-basic-auth-" + r.UUID()} {
		if !strings.Contains(labels, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(labels, r.Str("http_basic_auth_password")) {
		t.Fatal("plaintext password in labels")
	}
	r.Set("custom_labels", base64.StdEncoding.EncodeToString([]byte("logging=promtail\ncom.example.team=web\ntraefik.http.routers.main.rule=Host(`old.example.org`)\ntraefik.http.routers.main.tls=true\ncaddy_0=https://old.example.org")))
	s.Set("is_container_label_readonly_enabled", false)
	if d.coolify().Str("COOLIFY_URL") != "https://old.example.org" {
		t.Fatal("manual labels ignored")
	}
	d.pr = 7
	d.name += "-pr-7"
	d.domains = "https://pr-7.example.org"
	labels = strings.Join(d.labels(), "\n")
	for _, want := range []string{"com.example.team=web", "logging=promtail", "http-basic-auth-" + d.name + ".basicauth.users=reader:", "Host(`pr-7.example.org`)"} {
		if strings.Contains(labels, "old.example.org") || !strings.Contains(labels, want) {
			t.Errorf("bad preview labels for %s", want)
		}
	}
}

func TestSwarmRollout(t *testing.T) {
	a, r := setup(t)
	dest := a.DB.Create("swarm_dockers", map[string]any{"name": "swarm", "server_id": 0, "network": "overlay"})
	a.DB.Update(r, map[string]any{"destination_type": app.Class("swarm_dockers"), "destination_id": dest.ID(), "swarm_replicas": 3, "build_pack": "dockerimage", "docker_registry_image_name": "nginx"})
	a.DB.Update(a.DB.One("application_settings", "application_id=?", r.ID()), map[string]any{"is_swarm_only_worker_nodes": true})
	fake := &apptest.Remote{}
	a.Remote = fake
	Queue(a, a.DB, r, Options{})
	if got := Run(a, a.DB.One(queues, "")); got != "" {
		t.Fatal(got)
	}
	calls := strings.Join(fake.Calls(), "\n")
	for _, want := range []string{"docker stack deploy --detach=true --with-registry-auth", "replicas: 3", "node.role == worker", "start-first"} {
		if !strings.Contains(calls, want) {
			t.Errorf("missing %s", want)
		}
	}
}

func TestCaddyVersionAndDrains(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	db.Update(r, map[string]any{"redirect": "non-www", "is_http_basic_auth_enabled": true, "http_basic_auth_username": "reader", "http_basic_auth_password": "example", "http_basic_auth_bcrypt_cost": 4, "http_basic_auth_hash_algorithm": "argon2id", "http_basic_auth_argon2id_memory_cost": 8192, "http_basic_auth_argon2id_time_cost": 1})
	st := db.One("application_settings", "application_id=?", r.ID())
	db.Update(st, map[string]any{"is_permanent_redirect_enabled": true, "is_force_https_enabled": false, "is_stripprefix_enabled": false})
	e := db.Find("environments", r.Get("environment_id"))
	d := deployment{a: a, r: r, s: st, server: db.Find("servers", 0), environment: e, project: db.Find("projects", e.Get("project_id")), uuid: r.UUID(), name: r.UUID(), network: "test", domains: "https://www.example.org:8020/docs", port: "80"}
	s := app.SettingsOf(db, d.server)
	db.Update(s, map[string]any{"is_traffic_analytics_enabled": true, "generate_exact_labels": true})
	for _, tc := range []struct {
		tag, directive string
		appendLog      bool
	}{{"2.8", "basicauth.reader=\"$$2", false}, {"2.9", "basic_auth.reader=\"$$2", true}, {"2.11", "basic_auth.reader=\"$$argon2id$$v=19$$m=8192,t=1,p=1", true}} {
		db.Update(d.server, map[string]any{"proxy": map[string]any{"type": "CADDY", "last_saved_proxy_configuration": "services:\n  caddy:\n    image: lucaslorentz/caddy-docker-proxy:" + tc.tag + "-alpine"}})
		labels := strings.Join(d.labels(), "\n")
		for _, v := range []string{tc.directive, "caddy_0=http://www.example.org, https://www.example.org", "caddy_0.handle=/docs*", "{{upstreams 8020}}", "redir={scheme}://example.org{uri} permanent", "roll_keep_for=168h"} {
			if !strings.Contains(labels, v) {
				t.Errorf("%s missing %s", tc.tag, v)
			}
		}
		if strings.Contains(labels, "log_append=coolify_app_id "+d.uuid) != tc.appendLog || strings.Contains(labels, "traefik.") {
			t.Error(tc.tag)
		}
	}
	for _, tc := range []struct {
		kind, config, applied string
		want                  int
	}{
		{"CADDY", "services: [", "old", 0},
		{"TRAEFIK", "services: {caddy: {image: 'caddy-docker-proxy:2.10'}}", "old", 0},
		{"CADDY", "services: {caddy: {image: 'caddy-docker-proxy:2.10'}}", "old", 210},
		{"CADDY", "services: {caddy: {image: 'caddy-docker-proxy:2.10'}}", "new", 0},
		{"CADDY", "services: {caddy: {image: 'caddy-docker-proxy:latest'}}", "old", 0},
		{"CADDY", "services: {caddy: {image: 'docker.io/lucaslorentz/caddy-docker-proxy:2.11.4-alpine'}}", "old", 211},
		{"CADDY", "services: {caddy: {image: 'caddy:2.11'}}", "old", 0},
	} {
		if got := compose.CaddyVersion(map[string]any{"type": tc.kind, "status": "running", "last_saved_proxy_configuration": tc.config, "last_saved_settings": "old", "last_applied_settings": tc.applied}); got != tc.want {
			t.Error(tc, got)
		}
	}
	if logDrain(s) != nil {
		t.Error("disabled drain")
	}
	db.Update(s, map[string]any{"is_logdrain_cloudwatch_enabled": true, "logdrain_cloudwatch_stream_prefix": "prefix/"})
	opts := logDrain(s).Map("options")
	if opts.Str("tag") != "prefix/{{.Name}}" || opts.Str("mode") != "non-blocking" || opts.Has("awslogs-region") {
		t.Fatal(opts)
	}
	db.Update(s, map[string]any{"logdrain_cloudwatch_region": "eu-west-1", "logdrain_cloudwatch_group": "/coolify/prod", "logdrain_cloudwatch_stream_prefix": ""})
	drain := logDrain(s)
	opts = drain.Map("options")
	if drain.Str("driver") != "awslogs" || opts.Has("awslogs-stream") || opts.Str("tag") != "{{.Name}}" || opts.Str("awslogs-create-group") != "true" || opts.Str("awslogs-region") != "eu-west-1" || opts.Str("awslogs-group") != "/coolify/prod" {
		t.Fatal(opts)
	}
	db.Update(s, map[string]any{"is_logdrain_custom_enabled": true})
	opts = logDrain(s).Map("options")
	if opts.Str("env") != "COOLIFY_APP_NAME,COOLIFY_PROJECT_NAME,COOLIFY_SERVER_IP,COOLIFY_ENVIRONMENT_NAME" || opts.Str("labels") != "coolify.projectName,coolify.environmentName,coolify.resourceName,coolify.serviceName" {
		t.Fatal(opts)
	}
	if logDrain(s).Str("driver") != "fluentd" {
		t.Fatal("fluentd precedence")
	}
}

func TestHelperQuoting(t *testing.T) {
	for _, cmd := range []string{"", "ls -la /app", "echo 'hello world'", "echo 'a' && echo 'b'", "cd /dir && docker compose build'; id; #", "npx prisma generate && npm run build", "echo $HOME; true", "say \"hello\"", "NIXPACKS_BUILD_CMD='npx prisma generate && npx prisma db push && npm run build'"} {
		actual := helperCommand("test-container", cmd)
		out, err := exec.Command("sh", "-c", `docker(){ [ "$1 $2 $3 $4" = "exec test-container bash -c" ] && [ "$#" = 5 ] && printf %s "$5"; }; `+actual).Output()
		if err != nil || string(out) != cmd {
			t.Error(cmd, err)
		}
	}
}

func TestDeploymentValues(t *testing.T) {
	a, r := setup(t)
	s := a.DB.One("application_settings", "application_id=?", r.ID())
	d := deployment{r: r, s: s, id: "deploy", uuid: "app", branch: "main"}
	for _, tc := range []struct{ domains, version, url, host string }{
		{"https://a.test:8080,https://b.test:9000", "3", "https://a.test,https://b.test", "a.test,b.test"},
		{"https://,http://x.test/admin", "3", "http://x.test/admin", "x.test"},
		{"http://x.test/admin", "2", "x.test", "http://x.test/admin"},
		{"https://", "3", "", ""},
	} {
		d.domains = tc.domains
		r.Set("compose_parsing_version", tc.version)
		v := d.coolify()
		if v.Str("COOLIFY_URL") != tc.url || v.Str("COOLIFY_FQDN") != tc.host || v.Str("COOLIFY_BRANCH") != "main" || tc.url == "" && v.Has("COOLIFY_URL") {
			t.Error(tc, v)
		}
	}
	for _, tc := range []struct {
		pr                     int64
		commit, registry, want string
	}{
		{0, "abc", "", "app:abc"}, {7, "abc", "", "app:pr-7-abc"}, {7, "def", "", "app:pr-7-def"}, {7, "HEAD", "", "app:pr-7-deploy"}, {7, "def", "repo/app", "repo/app:pr-7-def"}, {7, strings.Repeat("a/b ", 70), "", "app:pr-7-" + strings.Repeat("a-b-", 30) + "a-b"},
	} {
		d.pr, d.commit = tc.pr, tc.commit
		r.Set("docker_registry_image_name", tc.registry)
		if got := d.imageName(false, tc.commit); got != tc.want {
			t.Error(got, tc.want)
		}
	}
	for _, tc := range []struct {
		pr                       int64
		consistent, rolled, want bool
	}{
		{0, false, false, true}, {0, false, true, false}, {0, true, false, false}, {7, false, false, false},
	} {
		s.Set("is_consistent_container_name_enabled", tc.consistent)
		d.pr, d.rolledOut = tc.pr, tc.rolled
		file := a.DB.New("local_file_volumes", map[string]any{"fs_path": "/data/a.conf", "is_preview_suffix_enabled": true})
		if strings.HasSuffix(d.filePath(file), "-pr-7") != (tc.pr == 7) || file.Str("fs_path") != "/data/a.conf" {
			t.Error(tc, "preview file path")
		}
		file.Set("is_preview_suffix_enabled", false)
		if d.filePath(file) != "/data/a.conf" {
			t.Fatal("shared file")
		}
		for _, name := range []string{"", "custom"} {
			s.Set("custom_internal_name", name)
			if d.removeFailedContainer() != tc.want {
				t.Error(tc, name)
			}
		}
	}
}

func TestContainerNames(t *testing.T) {
	a, r := setup(t)
	s := a.DB.One("application_settings", "application_id=?", r.ID())
	d := deployment{s: s, uuid: "app"}
	for _, tc := range []struct {
		consistent     bool
		custom, prefix string
		pr             int64
		want           string
	}{
		{true, "api", "", 0, "api"}, {true, "api", "", 9, "api-pr-9"}, {true, "", "", 0, "app"}, {false, "api", "", 0, "app-stamp"}, {false, "api", "service", 0, "service-stamp"}, {false, "api", "service", 9, "app-pr-9"},
	} {
		s.Set("is_consistent_container_name_enabled", tc.consistent).Set("custom_internal_name", tc.custom).Set("custom_container_name_prefix", tc.prefix)
		d.pr = tc.pr
		if n := d.containerName("stamp"); n != tc.want {
			t.Error(tc, n)
		}
	}
}

func TestDockerOptionRendering(t *testing.T) {
	a, r := setup(t)
	e := a.DB.Find("environments", r.Get("environment_id"))
	d := deployment{a: a, r: r, s: a.DB.One("application_settings", "application_id=?", r.ID()), server: a.DB.Find("servers", 0), environment: e, project: a.DB.Find("projects", e.Get("project_id")), uuid: r.UUID(), network: "test", port: "80"}
	Queue(a, a.DB, r, Options{})
	d.q = a.DB.One(queues, "")
	r.Set("custom_network_aliases", "custom-alias").Set("custom_docker_run_options", `--ip 10.0.0.2 --entrypoint "/bin/echo hello world"`)
	for _, consistent := range []bool{false, true} {
		d.s.Set("is_consistent_container_name_enabled", consistent).Set("custom_internal_name", "web")
		d.container = d.containerName("stamp")
		m, err := doc.ParseMap(d.generate())
		if err != nil {
			t.Fatal(err)
		}
		services := m.Map("services")
		svc := services.Map(services.Keys()[0])
		network := svc.Map("networks").Map("test")
		if svc.Str("entrypoint") != "/bin/echo hello world" || network.Str("ipv4_address") != "10.0.0.2" || !slices.Contains(network.List("aliases"), any("custom-alias")) {
			t.Fatal("lost custom Docker settings", consistent)
		}
	}
	logs := func() string { return a.DB.Find(queues, d.q.ID()).Str("logs") }
	if strings.Contains(logs(), "Unsupported Docker options") {
		t.Fatal("supported options produced a warning")
	}
	r.Set("custom_docker_run_options", "--unsupported=value --other")
	d.generate()
	if !strings.Contains(logs(), "Unsupported Docker options: --unsupported, --other") {
		t.Error("missing deployment warning", logs())
	}
}

func TestDeviceReservation(t *testing.T) {
	for _, tc := range []struct{ driver, count, ids, options, want string }{
		{"nvidia", "", "", "", "\"driver\":\"nvidia\""}, {"nvidia", "2", "", "", "\"count\":2"}, {"nvidia", "all", "", "", "\"count\":\"all\""}, {"nvidia", "", "0, 2,", "", "\"device_ids\":[\"0\",\"2\"]"}, {"nvidia", "1", "0", "", "\"count\":1"}, {"", "", "", "", "{\"capabilities\":[\"gpu\"]}"},
		{"", "", "", "virtualization=false\nfoo = bar", "\"foo\":\"bar\""}, {"", "", "", "capabilities=compute,utility", "compute,utility"}, {"", "", "", "virtualization: false\nlevel: 2", "\"level\":\"2\""}, {"", "", "", "invalid", "{\"capabilities\":[\"gpu\"]}"},
	} {
		b, err := dockeropts.GPU(tc.driver, tc.count, tc.ids, tc.options).MarshalJSON()
		if err != nil || !strings.Contains(string(b), tc.want) || tc.count != "" && strings.Contains(string(b), "device_ids") {
			t.Error(tc, string(b), err)
		}
	}
	_, unknown := dockeropts.ParseWithWarnings("--entrypoint sh --ip 10.0.0.1 --unsupported=secret --unsupported x --other")
	if !slices.Equal(unknown, []string{"unsupported", "other"}) {
		t.Error(unknown)
	}
}

func TestStaticImage(t *testing.T) {
	_, r := setup(t)
	for _, image := range []string{"nginx:1.27-alpine", "nginx:alpine\nother", "nginx:alpine;other"} {
		r.Set("static_image", image)
		func() {
			defer func() {
				if reason, ok := recover().(abort); !ok || !strings.Contains(string(reason), "is not supported") {
					t.Fatal("invalid static image accepted")
				}
			}()
			(&deployment{r: r}).static("")
		}()
	}
}

func TestRegistryTags(t *testing.T) {
	a, r := setup(t)
	r.Set("docker_registry_image_name", "org/repo")
	Queue(a, a.DB, r, Options{})
	server := a.DB.Find("servers", 0)
	d := deployment{a: a, r: r, q: a.DB.One(queues, ""), ctx: t.Context(), builder: server, server: server, project: a.DB.One("projects", ""), id: "test", image: "org/repo:build"}
	for _, tc := range []struct {
		configured, selected, commit, want string
		preview, rollback, push            bool
	}{
		{"stable", "pr_42", "abc", "pr_42", true, false, false},
		{"stable", "", "abc", "abc", false, true, false},
		{"stable", "", "", "stable", false, true, false},
		{"", "", "", "latest", false, true, false},
		{"stable", "", "abc", "stable", false, false, true},
		{"", "", "abc", "latest", false, false, false},
	} {
		d.pr = 0
		if tc.preview {
			d.pr = 42
		}
		d.commit = tc.commit
		r.Set("docker_registry_image_tag", tc.configured)
		d.q.Set("rollback", tc.rollback)
		d.q.Set("docker_registry_image_tag", tc.selected)
		if got := d.imageTag(); got != tc.want {
			t.Error(tc, got)
		}
		if tc.rollback {
			continue
		}
		fake := &apptest.Remote{}
		a.Remote = fake
		d.push()
		if got := strings.Join(fake.Calls(), "\n"); strings.Contains(got, "org/repo:stable") != tc.push || strings.Contains(got, "docker tag") != tc.push {
			t.Error(tc, got)
		}
	}
}
func TestApplicationRouters(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	server := db.Find("servers", 0)
	settings := app.SettingsOf(db, server)
	s := db.One("application_settings", "application_id=?", r.ID())
	d := deployment{r: r, s: s, server: server, uuid: r.UUID(), name: r.UUID(), domains: "https://app.example.test,http://plain.example.test", port: "3000"}
	for _, tc := range []struct{ server, application, want string }{{settings.Str("traefik_certificate_resolver"), "", "letsencrypt"}, {"", "", ""}, {"custom", "", "custom"}, {"custom", "none", ""}, {"custom", "app", "app"}} {
		db.Update(settings, map[string]any{"traefik_certificate_resolver": tc.server})
		s.Set("traefik_certificate_resolver", tc.application)
		for _, force := range []bool{false, true} {
			s.Set("is_force_https_enabled", force)
			labels := d.proxyLabels(db)
			for _, key := range []string{"http-0-", "https-0-", "http-1-"} {
				name := key + r.UUID()
				if !slices.Contains(labels, "traefik.http.routers."+name+".service="+name) || !slices.Contains(labels, "traefik.http.services."+name+".loadbalancer.server.port=3000") {
					t.Fatal(name, labels)
				}
			}
			got := ""
			for _, line := range labels {
				if _, v, ok := strings.Cut(line, "tls.certresolver="); ok {
					got = v
				}
			}
			if got != tc.want {
				t.Error(tc, got)
			}
		}
	}
}

func TestSavedHostRules(t *testing.T) {
	for _, host := range []string{"[2a01:4f8::1]", "[::ffff:192.0.2.1]", "example.test", "192.0.2.1", "[not-an-ip]", "[12:34]"} {
		rule := "traefik.http.routers.web.rule=Host(\x60" + host + "\x60) && PathPrefix(\x60/\x60)"
		want := rule
		if strings.Contains(host, "::") {
			want = strings.ReplaceAll(rule, host, strings.Trim(host, "[]"))
		}
		input := rule + "\ncaddy_0=http://" + host
		if got := normalizeHostRules(input); got != want+"\ncaddy_0=http://"+host {
			t.Error(got)
		}
	}
}

func TestRouterLabels(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	settings := db.One("application_settings", "application_id=?", r.ID())
	r.Set("redirect", "www").Set("fqdn", "https://example.org,https://example.net,https://example.com:6789").Set("ports_exposes", "1234").Set("domain_port_overrides", map[string]any{"https://example.org": 4321})
	saved := ApplicationLabels(db, r, db.Find("standalone_dockers", r.Int("destination_id")))
	raw, err := base64.StdEncoding.DecodeString(saved)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"replacement=${1}://www.${2}", "server.port=4321", "server.port=1234", "server.port=6789"} {
		if !strings.Contains(string(raw), v) {
			t.Error(v, string(raw))
		}
	}
	e := db.Find("environments", r.Int("environment_id"))
	d := deployment{a: a, r: r, s: settings, server: db.Find("servers", 0), environment: e, project: db.Find("projects", e.Int("project_id")), name: r.UUID(), uuid: r.UUID(), domains: r.Str("fqdn")}
	for _, custom := range []string{"", saved} {
		r.Set("custom_labels", custom)
		for _, escape := range []bool{false, true} {
			settings.Set("is_container_label_escape_enabled", escape)
			prefix := "$"
			if escape {
				prefix = "$$"
			}
			if !strings.Contains(strings.Join(d.labels(), "\n"), "replacement="+prefix+"{1}://www."+prefix+"{2}") {
				t.Error(custom != "", escape)
			}
		}
	}
}

func TestDockerfileStages(t *testing.T) {
	for _, want := range []string{
		"WORKDIR /app\nRUN npm install",
		"# comment\nfrom node:22 as build\nARG X\nRUN npm ci\nFrOm nginx\nARG X",
		"FROM --platform=linux/amd64 \\\n  # base image\n  node:22\nARG X\nRUN echo \\\n FROM not-an-instruction\nFROM nginx\nARG X",
		"# escape=`\nFROM windows\nARG X\nRUN dir `\n  FROM c:\\\nFROM nginx\nARG X",
		"FROM python\nARG X\nRUN <<EOF\nfrom app import main\nEOF\nCOPY <<-'SQL' /init.sql\n\tFROM users;\n\tSQL\nRUN cat <<<\"from here-string\"\nFROM nginx\nARG X",
	} {
		if got := rewriteDockerfile(strings.ReplaceAll(want, "\nARG X", ""), []string{"ARG X"}, nil); got != want {
			t.Error(got)
		}
	}
}

func TestNoindexRouters(t *testing.T) {
	a, r := setup(t)
	s := a.DB.One("application_settings", "application_id=?", r.ID())
	d := deployment{r: r, s: s, server: a.DB.Find("servers", 0), name: "sample", domains: "https://App.example.test:3010/path,http://plain.example.test/path,https://other.example.test", port: "3000"}
	r.Set("redirect", "www")
	r.Set("domain_port_overrides", map[string]any{"http://plain.example.test/path": "3011"})
	before := strings.Join(d.proxyLabels(a.DB), "\n")
	r.Set("noindex_domains", []any{"https://unknown.test"})
	if strings.Contains(before, "noindex") || before != strings.Join(d.proxyLabels(a.DB), "\n") {
		t.Fatal("unexpected header")
	}
	r.Set("noindex_domains", []any{"https://app.example.test/path", "http://plain.example.test/path"})
	for _, force := range []bool{true, false} {
		s.Set("is_force_https_enabled", force)
		labels := strings.Join(d.proxyLabels(a.DB), "\n")
		for _, want := range []string{"caddy_0.header.1_X-Robots-Tag", "caddy_1.header.1_X-Robots-Tag", "caddy_2.header=-Server", "{{upstreams 3010}}", "{{upstreams 3011}}", "{{upstreams 3000}}"} {
			if !strings.Contains(labels, want) {
				t.Fatal(want, labels)
			}
		}
		for _, name := range []string{"http-0", "https-0", "http-1"} {
			_, tail, _ := strings.Cut(labels, "traefik.http.routers."+name+"-sample.middlewares=")
			chain, _, _ := strings.Cut(tail, "\n")
			if !strings.Contains(chain, "-noindex") || name == "http-0" && (force != strings.Contains(chain, "-noindex,redirect-to-https") || !force && !strings.Contains(chain, "-to-www")) {
				t.Fatal(name, chain)
			}
		}
		if strings.Contains(labels, "2-sample-noindex") || strings.Contains(labels, "caddy_0=http://") == force || strings.Contains(labels, "caddy_0.redir={scheme}") == force {
			t.Fatal(labels)
		}
	}
}
