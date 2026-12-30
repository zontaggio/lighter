package deploy

import (
	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/doc"
	"jangada/internal/remote"
	"strings"
	"testing"
)

func TestComposeSecrets(t *testing.T) {
	m, err := doc.ParseMap("services:\n  app:\n    build:\n      args: [A=b]\n      secrets: [TOKEN]\n  db:\n    image: db\n  other:\n    build: {}\nsecrets:\n  file:\n    file: ./key")
	if err != nil {
		t.Fatal(err)
	}
	composeSecrets(m, []string{"TOKEN", "KEY"}, "digest")
	services := m.Map("services")
	b := services.Map("app").Map("build")
	if len(b.List("secrets")) != 2 || len(b.List("args")) != 2 || services.Map("db").Has("build") || services.Map("other").Map("build").Map("args").Str("COOLIFY_BUILD_SECRETS_HASH") != "digest" || m.Map("secrets").Map("TOKEN").Str("environment") != "TOKEN" || !m.Map("secrets").Has("file") {
		t.Fatal(doc.Dump(m, 10, 2))
	}
}
func TestComposeCache(t *testing.T) {
	a, r := setup(t)
	Queue(a, a.DB, r, Options{})
	d := deployment{a: a, ctx: t.Context(), r: r, s: a.DB.One("application_settings", "application_id=?", r.ID()), q: a.DB.One(queues, ""), server: a.DB.Find("servers", 0), uuid: r.UUID(), commit: "abc"}
	d.builder = d.server
	services := doc.New()
	for _, name := range []string{"a", "b"} {
		services.Set(name, doc.New("image", d.uuid+"_"+name+":abc", "build", doc.New()))
	}
	for _, out := range []string{"ok\nok", "ok", "ok\nchanged", ""} {
		a.Remote = &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Stdout: out} }}
		if d.reuseCompose(services, "ok") != (out == "ok\nok") {
			t.Fatal(out)
		}
	}
	services.Map("a").Set("image", "custom")
	if d.reuseCompose(services, "ok") {
		t.Fatal("custom tag")
	}
}
func TestProxyDrainLabels(t *testing.T) {
	for _, tc := range []struct {
		next    string
		changed bool
	}{{`{"other":"ok","traefik.a":"x"}`, false}, {`{"traefik.a":"y"}`, true}, {`{"caddy_0":"new"}`, true}} {
		if proxyLabelsChanged(strings.Join([]string{`{"traefik.a":"x"}`, tc.next}, "\n")) != tc.changed {
			t.Fatal(tc)
		}
	}
}

func TestSwarmCompose(t *testing.T) {
	a, r := setup(t)
	dest := a.DB.Create("swarm_dockers", map[string]any{"name": "swarm", "server_id": 0, "network": "overlay"})
	a.DB.Update(r, map[string]any{"destination_type": app.Class("swarm_dockers"), "destination_id": dest.ID(), "build_pack": "dockercompose", "docker_compose_location": "/compose.yaml", "git_repository": "org/repo"})
	fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "__COOLIFY_COMPOSE_SYMLINK__") {
			return remote.Result{Stdout: "services:\n  web:\n    image: nginx:alpine"}
		}
		return remote.Result{}
	}}
	a.Remote = fake
	Queue(a, a.DB, r, Options{Commit: strings.Repeat("a", 40)})
	q := a.DB.One(queues, "")
	if err := Run(a, q); err != "" {
		t.Fatal(err, a.DB.Find(queues, q.ID()).Str("logs"))
	}
	calls := strings.Join(fake.Calls(), "\n")
	if strings.Contains(calls, "docker network create --attachable") || !strings.Contains(calls, " up -d") || !strings.Contains(a.DB.Find(queues, q.ID()).Str("logs"), "New container started.") {
		t.Fatal("swarm Compose start")
	}
}

func TestCustomComposeCommands(t *testing.T) {
	d := deployment{work: "/work"}
	for _, option := range []string{"-f file.yml", "--file=name", "--file name", "-f=compose.yml", "-f./compose.yml", "-f/dir/f", "-f~/file", "--env-file=value", "--env-file value", "-foo", "--from", "-feature", "-fast", "--project-directory /other", ""} {
		cmd := d.custom("docker compose "+option+" up && docker compose pull", "/compose", "/env")
		file := strings.HasPrefix(option, "-f ") || strings.HasPrefix(option, "--file") || strings.HasPrefix(option, "-f=") || strings.HasPrefix(option, "-f.") || strings.HasPrefix(option, "-f/") || strings.HasPrefix(option, "-f~")
		if strings.Contains(cmd, " -f /compose") == file || strings.Contains(cmd, " --env-file /env") == strings.HasPrefix(option, "--env-file") || strings.Count(cmd, "--project-directory") != 1 || !strings.HasSuffix(cmd, "&& docker compose pull") {
			t.Error(cmd)
		}
	}
	for _, base := range []string{"docker compose build", "docker buildx build", "docker builder build", "docker build"} {
		for _, suffix := range []string{"", " my_service", " my-service --no-cache", " --platform linux/amd64 ."} {
			if got := buildOptions(base+suffix, "--build-arg FOO=bar"); got != base+" --build-arg FOO=bar"+suffix {
				t.Error(got)
			}
		}
	}
	for _, word := range []string{"-f", "-fother", "-qf", "--file=other", "--env-file=other", "--project-directory=/tmp"} {
		if !forkFileFlag.MatchString("docker compose up " + word) {
			t.Error(word)
		}
	}
}

func TestBuilderCommands(t *testing.T) {
	a, r := setup(t)
	Queue(a, a.DB, r, Options{})
	runner := &importRunner{}
	a.Remote = runner
	d := deployment{ctx: t.Context(), a: a, r: r, builder: a.DB.Find("servers", 0), id: "deploy", uuid: r.UUID(), work: "/artifacts/deploy", q: a.DB.One(queues, ""), s: a.DB.One("application_settings", "application_id=?", r.ID()), builtins: doc.New("COOLIFY_URL", "", "COOLIFY_BRANCH", "pull/7/head")}
	const command = "npm 'build'; echo example"
	for _, key := range []string{"install_command", "build_command", "start_command"} {
		r.Set(key, command)
	}
	vars := doc.New("ZERO", "0", "EMPTY", "", "NIL", nil)
	if got := flags(vars); got != " --env 'ZERO=0'" {
		t.Fatal(got)
	}
	vars.Set("COOLIFY_BRANCH", "pull/7/head")
	control := doc.New("RAILPACK_DEPLOY_APT_PACKAGES", "git curl", "RAILPACK_NODE_VERSION", "20")
	d.railpack(vars, control)
	const key = "RAILPACK_DEPLOY_APT_PACKAGES"
	if control.Str(key) != "... git curl wget" || control.Str("RAILPACK_INSTALL_CMD") != command {
		t.Fatal(control)
	}
	d.plan(doc.New(), vars)
	calls := strings.Join(runner.calls, "\n")
	for _, flag := range []string{"--build-cmd ", "--start-cmd ", "--install-cmd "} {
		if !strings.Contains(calls, strings.Trim(remote.Quote(flag+remote.Quote(command)+" "), "'")) {
			t.Error(flag)
		}
	}
	for _, want := range []string{"RAILPACK_INSTALL_CMD=", "COOLIFY_BRANCH=pull/7/head", "--env ", "ZERO=0"} {
		if !strings.Contains(calls, want) {
			t.Error(want)
		}
	}
	if strings.Contains(calls, "--config-file") || strings.Contains(calls, "NIL=") || strings.Contains(calls, "EMPTY=") {
		t.Error("unexpected build argument")
	}
}

func TestComposePreview(t *testing.T) {
	a, r := setup(t)
	if ComposePreview(a.DB, r, true) != "" || ComposePreview(a.DB, r, false) != "" {
		t.Fatal("empty preview")
	}
	r.Set("docker_compose_custom_build_command", "docker compose build web")
	r.Set("docker_compose_custom_start_command", "docker compose up")
	r.Set("docker_compose_location", "/compose.yaml")
	a.DB.Update(a.DB.One("application_settings", "application_id=?", r.ID()), map[string]any{"use_build_secrets": false})
	a.DB.Create("environment_variables", map[string]any{"resourceable_type": app.Class("applications"), "resourceable_id": r.ID(), "key": "PORT", "value": "12345", "is_buildtime": true})
	for base, file := range map[string]string{"/": "./compose.yaml", "/backend/": "./backend/compose.yaml", "/apps/api/backend": "./apps/api/backend/compose.yaml"} {
		r.Set("base_directory", base)
		if got := ComposePreview(a.DB, r, true); got != "docker compose -f "+file+" --env-file /artifacts/build-time.env build --build-arg 'PORT' web" {
			t.Error(got)
		}
		if got := ComposePreview(a.DB, r, false); got != "docker compose -f "+file+" --env-file {workdir}/.env up" {
			t.Error(got)
		}
	}
}
