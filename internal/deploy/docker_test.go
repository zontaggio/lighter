package deploy

import (
	"slices"
	"strings"
	"testing"

	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/dockeropts"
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
		{"mirror:5000/team/app:${TAG:-latest}", "mirror:5000", "team/app", "${TAG:-latest}", false},
		{"ghcr.io/team/app@sha256:" + hash, "ghcr.io", "team/app", hash, true},
		{"nginx:" + hash, "", "nginx", hash, true},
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
	if logDrain(s) != nil {
		t.Error("disabled drain")
	}
	db.Update(s, map[string]any{"is_logdrain_cloudwatch_enabled": true, "logdrain_cloudwatch_stream_prefix": "prefix/"})
	opts := logDrain(s).Map("options")
	if opts.Str("tag") != "prefix/{{.Name}}" || opts.Str("mode") != "non-blocking" || opts.Has("awslogs-region") {
		t.Fatal(opts)
	}
	db.Update(s, map[string]any{"is_logdrain_custom_enabled": true})
	if logDrain(s).Str("driver") != "fluentd" {
		t.Fatal("fluentd precedence")
	}
}
