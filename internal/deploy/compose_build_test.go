package deploy

import (
	"context"
	"encoding/base64"
	"fmt"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/compose"
	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/env"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
	"os/exec"
	"strings"
	"testing"
	"time"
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
	d.values = env.New(a.DB, r)
	v := a.DB.New("environment_variables", map[string]any{"key": "TOKEN", "value": "{{vault.TOKEN}}"})
	d.vars = []*store.Row{v}
	a.Remote = &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Stdout: "ok\nok"} }}
	for _, build := range []bool{true, false} {
		v.Set("is_buildtime", build)
		if d.reuseCompose(services, "ok") == build {
			t.Fatal("secret reuse", build)
		}
	}
	fingerprint := func(value string) string { return d.fingerprint([]string{"BUILD=" + value}, "", "services: {}") }
	original := fingerprint("one")
	v.Set("value", "runtime only")
	if original != fingerprint("one") || original == fingerprint("two") {
		t.Error("runtime and build inputs")
	}
	d.r.Set("docker_compose_location", "/nested/compose.yaml")
	if original == fingerprint("one") {
		t.Error("compose location ignored")
	}
	host := &apptest.Remote{}
	a.Remote = host
	for _, skip := range []string{"force", "pr", "raw", "custom", "head", "builder"} {
		x := d
		switch skip {
		case "force":
			x.q = a.DB.Find(queues, d.q.ID()).Set("force_rebuild", true)
		case "pr":
			x.pr = 1
		case "raw":
			x.s = a.DB.Find("application_settings", d.s.ID()).Set("is_raw_compose_deployment_enabled", true)
		case "custom":
			x.r = a.DB.Find("applications", r.ID()).Set("docker_compose_custom_build_command", "docker compose build")
		case "head":
			x.commit = "HEAD"
		case "builder":
			x.builder = nil
		}
		if x.reuseCompose(services, "ok") || len(host.Calls()) != 0 {
			t.Fatal(skip)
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

func TestPreviewComposeCommand(t *testing.T) {
	for _, valid := range []string{"docker compose up -d", "docker compose up -d --remove-orphans --force-recreate", "docker compose --profile web build --pull"} {
		if !previewComposeCommand(valid) {
			t.Error(valid)
		}
	}
	for _, bad := range []string{"-f a -f b up", "--file=b up", "-fb up", "-pf app b up", "\"-f\" a up", "--env-file .env up", "--project-directory=other up", "pull && docker compose up", "up || docker compose up", "up --project-directory=other", "up --env-file=.env", "up -pf extra", "build -ffile"} {
		if previewComposeCommand("docker compose " + bad) {
			t.Error(bad)
		}
	}
	if previewComposeCommand("make up") || previewComposeCommand("COMPOSE_FILE=b docker compose up") {
		t.Error("unexpected command prefix")
	}
}

func TestCustomComposeCommands(t *testing.T) {
	d := deployment{work: "/work"}
	for _, cmd := range []string{"docker compose -f\tfile --env-file   vars up", "--file=name --env-file=vars docker compose build", "-f../stack.yml docker compose --env-file\tvars up"} {
		if got := composeFlags(cmd, "/compose", "/env", ""); got != cmd {
			t.Error(got)
		}
	}
	for _, suffix := range []string{` && echo "docker compose finished"`, " # docker compose build", " && docker compose pull"} {
		if got := composeFlags("docker compose build"+suffix, "/compose", "/env", ""); got != "docker compose -f /compose --env-file /env build"+suffix {
			t.Error(got)
		}
	}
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
	d.pr = 7
	d.image = "image:pr-7"
	d.hosts = "--add-host db:10.0.0.1 "
	r.Set("static_image", "nginx:alpine")
	build := d.static("")
	if !strings.Contains(build, "--add-host db:10.0.0.1 --network host -f /artifacts/deploy/Dockerfile") || !strings.Contains(build, "-t image:pr-7") || !strings.Contains(strings.Join(runner.calls, " "), "nginx.conf") {
		t.Error(build)
	}
	d.pr = 0
	runner.calls = nil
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

func TestBuildNetwork(t *testing.T) {
	a, r := setup(t)
	Queue(a, a.DB, r, Options{DeploymentUUID: "helper"})
	const db = `"db":{"Name":"redis-db","IPv4Address":"10.0.0.3/24"}`
	for _, name := range strings.Fields("helper coolify-proxy coolify-sentinel coolify-proxy-error-pages backup-of-db s3-restore-id app-pr-5 app-20260908T141530 app-123456789012") {
		raw := "{" + db + `,"other":{"Name":"` + name + `","IPv4Address":"10.0.0.2/24"}}`
		if got := networkHosts(a.DB, raw); got != "--add-host redis-db:10.0.0.3 " {
			t.Error(name, got)
		}
	}
	if networkHosts(a.DB, `{"x":{"Name":"bad name","IPv4Address":"10.0.0.1/24"}}`) != "" {
		t.Fatal("unsafe host")
	}
}

func TestComposeNetworkEnvironment(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	const raw = `services: {app: {image: nginx, networks: [shared]}}
networks:
  shared: {external: true, name: "${SHARED_NETWORK:-traefik_public}"}
  other: {name: "${OTHER_NETWORK}"}
  required: {name: "${NEEDED:?please set}"}
  plain: {name: fixed}`
	db.Update(r, map[string]any{"build_pack": "dockercompose", "docker_compose_raw": raw})
	if _, err := compose.Parse(db, r, 0); err != nil {
		t.Fatal(err)
	}
	v := db.One("environment_variables", "key='SHARED_NETWORK' AND is_preview=0")
	if v == nil || v.Str("value") != "traefik_public" || !v.Bool("is_buildtime") || !v.Bool("is_runtime") {
		t.Fatal("default")
	}
	db.Update(v, map[string]any{"value": "custom"})
	if _, err := compose.Parse(db, r, 0); err != nil {
		t.Fatal(err)
	}
	for _, pr := range []bool{false, true} {
		rows := db.All("environment_variables", "resourceable_type=? AND resourceable_id=? AND is_preview=?", app.Class("applications"), r.ID(), pr)
		if len(rows) != 3 {
			t.Fatal("network variables", len(rows))
		}
		values := env.New(db, r)
		for _, v := range rows {
			val, ok, err := values.ForDotenv(v)
			if err != nil {
				t.Fatal(err)
			}
			if v.Str("key") == "SHARED_NETWORK" {
				if !ok || !strings.Contains(val, map[bool]string{false: "custom", true: "traefik_public"}[pr]) {
					t.Error(pr, val)
				}
			} else if v.Str("value") != "" {
				t.Error(v.Str("key"))
			}
		}
	}
	r.Set("docker_compose_raw", strings.Replace(raw, "traefik_public", "invalid default", 1))
	if _, err := compose.Parse(db, r, 0); err == nil {
		t.Error("unsafe network name")
	}
}

func TestComposeRead(t *testing.T) {
	a, r := setup(t)
	a.DB.Update(r, map[string]any{"git_repository": "https://example.org/org/app", "build_pack": "dockercompose", "docker_compose_location": "/compose.yaml"})
	for _, include := range []bool{true, false} {
		fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
			switch {
			case strings.Contains(cmd, "version --short"):
				return remote.Result{Stdout: "2.25.1"}
			case strings.Contains(cmd, "--no-interpolate"):
				return remote.Result{Stdout: "services: {web: {image: web}, db: {image: db}}"}
			case strings.Contains(cmd, "git show") && strings.Contains(cmd, "extra.yaml"):
				return remote.Result{Stdout: "services: {db: {image: db}}"}
			case strings.Contains(cmd, "cat-file blob") || strings.Contains(cmd, "git show"):
				raw := "services: {web: {image: web}}"
				if include {
					raw += "\ninclude: [extra.yaml]"
				}
				return remote.Result{Stdout: raw}
			}
			return remote.Result{}
		}}
		a.Remote = fake
		raw, err := LoadCompose(t.Context(), a, r)
		calls := strings.Join(fake.Calls(), "\n")
		if err != nil || !strings.Contains(calls, "--filter=blob:none") || strings.Contains(calls, "fetch --refetch --no-filter") != include || strings.Contains(raw, "db") != include {
			t.Error(include, err, raw)
		}
	}
}

func TestComposeAnchors(t *testing.T) {
	for _, n := range []int{0, 140} {
		a, r := setup(t)
		a.DB.Update(r, map[string]any{"build_pack": "dockercompose", "docker_compose_location": "/compose.yaml", "git_repository": "org/repo"})
		var raw strings.Builder
		raw.WriteString("x-common: &common {restart: always}\nservices:\n")
		for i := range n {
			fmt.Fprintf(&raw, "  web%d: {<<: *common, image: nginx}\n", i)
		}
		fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
			if strings.Contains(cmd, "__COOLIFY_COMPOSE_SYMLINK__") {
				return remote.Result{Stdout: raw.String()}
			}
			return remote.Result{}
		}}
		a.Remote = fake
		Queue(a, a.DB, r, Options{Commit: strings.Repeat("a", 40)})
		err := Run(a, a.DB.One(queues, ""))
		if (err == "") != (n > 0) || strings.Contains(strings.Join(fake.Calls(), "\n"), " up -d") != (n > 0) {
			t.Error(n, err)
		}
	}
}

func TestInlineRestart(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	db.Update(r, map[string]any{"dockerfile": "FROM nginx"})
	settings := db.One("application_settings", "application_id=?", r.ID())
	db.Update(settings, map[string]any{"disable_build_cache": true})
	Queue(a, db, r, Options{})
	db.Update(db.One(queues, ""), map[string]any{"status": "finished", "configuration_snapshot": Snapshot(a, db, r)})
	Queue(a, db, r, Options{RestartOnly: true})
	q := db.One(queues, "status='in_progress'")
	d := deployment{a: a, r: r, s: settings, q: q, ctx: t.Context(), builder: db.Find("servers", 0), pack: "dockerfile", uuid: r.UUID(), id: "test", work: "/artifacts/test", builtins: doc.New()}
	a.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "docker images -q") {
			return remote.Result{Stdout: "existing"}
		}
		return remote.Result{}
	}}
	d.values = env.New(db, r)
	v := db.New("environment_variables", map[string]any{"key": "TOKEN", "value": "{{vault.TOKEN}}"})
	d.vars = []*store.Row{v}
	for _, pack := range []string{"railpack", "nixpacks", "static"} {
		d.pack = pack
		for _, build := range []bool{true, false} {
			v.Set("is_buildtime", build)
			if d.cached() == build || !strings.Contains(db.Find(queues, q.ID()).Str("logs"), "Remote build-time secrets are configured.") {
				t.Error(pack, build)
			}
		}
	}
	d.pack = "dockerfile"
	for _, tc := range []struct{ restart, changed, cached bool }{{false, false, false}, {true, false, true}, {true, true, false}} {
		q.Set("restart_only", tc.restart)
		if tc.changed {
			r.Set("dockerfile", "FROM nginx:alpine")
		}
		if d.cached() != tc.cached {
			t.Error(tc)
		}
	}
	if !strings.Contains(d.dockerBuild("/Dockerfile", doc.New(), nil), "--no-cache") {
		t.Error("cache re-enabled on restart")
	}
}

func TestRailpackConfig(t *testing.T) {
	a, r := setup(t)
	Queue(a, a.DB, r, Options{})
	d := deployment{ctx: t.Context(), a: a, r: r, builder: a.DB.Find("servers", 0), id: "deploy", uuid: r.UUID(), work: "/artifacts/deploy", root: "/artifacts/deploy", q: a.DB.One(queues, ""), s: a.DB.One("application_settings", "application_id=?", r.ID()), values: env.New(a.DB, r), builtins: doc.New()}
	for _, key := range []string{"RAILPACK_NODE_VERSION", "NIXPACKS_NODE_VERSION", "PUBLIC_VALUE"} {
		d.vars = append(d.vars, a.DB.Create("environment_variables", map[string]any{"resourceable_type": app.Class("applications"), "resourceable_id": r.ID(), "is_buildtime": true, "key": key, "value": "20"}))
	}
	for _, pack := range []string{"nixpacks", "railpack"} {
		d.pack = pack
		vars, ctrl := d.buildEnv()
		if ctrl.Len() != 1 || !ctrl.Has(strings.ToUpper(pack)+"_NODE_VERSION") || !vars.Has("PUBLIC_VALUE") || vars.Has("RAILPACK_NODE_VERSION") || vars.Has("NIXPACKS_NODE_VERSION") {
			t.Fatal(pack, ctrl, vars)
		}
	}
	for _, tc := range []struct{ state, raw, want string }{
		{"missing", "", ""}, {"exists", `{"packages":{"node":"20"},"deploy":{"aptPackages":["git","curl"],"variables":{"APP_ENV":"prod"}}}`, ""},
		{"exists", "[1]", "Invalid railpack.json"}, {"outside", "", "outside repository"}, {"not-available", "", "requires Docker Buildx"},
	} {
		runner := &apptest.Remote{Reply: func(cmd string) remote.Result {
			switch {
			case strings.Contains(cmd, "buildx version") && tc.state == "not-available", strings.Contains(cmd, "realpath"):
				return remote.Result{Stdout: tc.state}
			case strings.Contains(cmd, "cat /artifacts/deploy/railpack.json"):
				return remote.Result{Stdout: tc.raw}
			}
			return remote.Result{}
		}}
		a.Remote = runner
		func() {
			defer func() {
				failure := recover()
				if tc.want == "" && failure != nil || tc.want != "" && !strings.Contains(fmt.Sprint(failure), tc.want) {
					t.Error(tc, failure)
				}
			}()
			d.railpack(doc.New(), doc.New())
			calls := strings.Join(runner.Calls(), "\n")
			if strings.Contains(calls, "--config-file") != (tc.state == "exists") {
				t.Error(tc, calls)
			}
		}()
	}
}

func TestTraefikDrain(t *testing.T) {
	a, r := setup(t)
	e := a.DB.Find("environments", r.Int("environment_id"))
	d := deployment{a: a, project: a.DB.Find("projects", e.Int("project_id")), environment: e, container: "web", network: "coolify", uuid: r.UUID(), port: "80", server: a.DB.Find("servers", 0), r: r, s: a.DB.One("application_settings", "application_id=?", r.ID())}
	d.server.Set("proxy", map[string]any{"type": "TRAEFIK", "status": "running"})
	d.s.Set("rolling_update_drain_seconds", 5)
	r.Set("health_check_enabled", true)
	if !strings.Contains(d.generate(), drainMarker) {
		t.Fatal("healthy old replica would still receive requests after stop")
	}
	// Docker inspect returns a JSON array for the health check and plain
	// text for the status. Verify the marker is requested before polling.
	for _, tc := range []struct{ test, want string }{
		{`["CMD-SHELL","if [ -d /dev/shm/.lighter-draining ]; then exit 1; fi; wget -qO- http://127.0.0.1/"]`, "mark mkdir /dev/shm/.lighter-draining || exit 1; sleep 420; rmdir /dev/shm/.lighter-draining\ninspect\n"},
		{`["CMD-SHELL","if [ -d /dev/shm/.jangada-draining ]; then exit 1; fi; wget -qO- http://127.0.0.1/"]`, "mark mkdir /dev/shm/.jangada-draining || exit 1; sleep 420; rmdir /dev/shm/.jangada-draining\ninspect\n"},
		{`["CMD-SHELL","wget -qO- http://127.0.0.1/"]`, ""},
	} {
		script := `docker() {
  case "$*" in
    *Config.Healthcheck.Test*) echo '` + tc.test + `' ;;
    exec*) for last; do :; done; echo "mark $last" ;;
    *State.Health.Status*) echo inspect >&2; echo unhealthy ;;
  esac
}
` + drainCommand("web")
		if out, err := exec.Command("sh", "-c", script).CombinedOutput(); err != nil || string(out) != tc.want {
			t.Fatal(string(out), err)
		}
	}
	r.Set("ports_mappings", "8080:80")
	if d.drainHealth() {
		t.Fatal("port mappings prevent a rolling update")
	}
}

type drainClock struct {
	*apptest.Remote
	elapsed time.Duration
}

func (f *drainClock) Sleep(d time.Duration) { f.elapsed += d }

func TestDrainTiming(t *testing.T) {
	a, r := setup(t)
	Queue(a, a.DB, r, Options{})
	d := deployment{a: a, r: r, ctx: t.Context(), s: a.DB.One("application_settings", "application_id=?", r.ID()), server: a.DB.Find("servers", 0), q: a.DB.One(queues, ""), container: "new"}
	a.DB.Update(d.q, map[string]any{"status": "in_progress"})
	for _, tc := range []struct {
		seconds int
		old     []string
		labels  string
		wait    int
	}{
		{17, []string{"old", "older"}, "{}\n{}\n{}", 17}, {0, []string{"old"}, "{}\n{}", 0}, {12, nil, "{}", 0}, {10, []string{"old"}, "{}\n{\"traefik.x\":\"old\"}", 0},
	} {
		f := &drainClock{Remote: &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Stdout: tc.labels} }}}
		a.Remote = f
		d.s.Set("rolling_update_drain_seconds", tc.seconds)
		d.drain(tc.old)
		if f.elapsed != time.Duration(tc.wait)*time.Second {
			t.Error(tc, f.elapsed)
		}
	}
}

func TestOversizedCompose(t *testing.T) {
	a, r := setup(t)
	a.DB.Update(r, map[string]any{"git_repository": "https://example.org/org/app", "build_pack": "dockercompose", "docker_compose_location": "/compose.yaml"})
	a.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "git cat-file blob") {
			if !strings.Contains(cmd, "git cat-file -s") || !strings.Contains(cmd, "5242880") {
				t.Error("unbounded blob")
			}
			return remote.Result{Stdout: "__COOLIFY_COMPOSE_TOO_LARGE__"}
		}
		return remote.Result{}
	}}
	if _, err := LoadCompose(t.Context(), a, r); err == nil || !strings.Contains(err.Error(), "5 MiB") {
		t.Fatal(err)
	}
}

func TestComposeMultilineArguments(t *testing.T) {
	for _, key := range []string{"BAD;id", "BAD$(id)", "BAD|id", "BAD KEY", "BAD\nKEY", "BAD=KEY", "--BAD", "BＡD", "", "1BAD"} {
		func() {
			defer func() {
				if _, ok := recover().(abort); !ok {
					t.Error("accepted invalid environment flag", key)
				}
			}()
			flags(doc.New(key, "value"))
		}()
	}
	value := "first\nsecond 'quoted' $literal"
	if got := flags(doc.New("CERT", value)); got != " --env "+remote.Quote("CERT="+value) {
		t.Fatal("invalid assignment")
	}
	got := buildOptions("docker compose build --pull", "--build-arg "+remote.Quote("CERT"))
	if got != "docker compose build --build-arg 'CERT' --pull" {
		t.Error(got)
	}
	if got := rewriteDockerfile("FROM alpine\nRUN echo ok", []string{"ARG CERT"}, nil); got != "FROM alpine\nARG CERT\nRUN echo ok" {
		t.Error(got)
	}
}

func TestComposeBuildInputs(t *testing.T) {
	a, r := setup(t)
	d := a.DB
	d.Update(r, map[string]any{"build_pack": "dockercompose", "docker_compose_location": "/compose.yaml", "git_repository": "org/repo"})
	d.Exec("UPDATE application_settings SET inject_build_args_to_dockerfile=1,use_build_secrets=0,include_source_commit_in_build=0")
	d.Create("environment_variables", map[string]any{"resourceable_type": app.Class("applications"), "resourceable_id": r.ID(), "key": "SERVICE_NAME_API", "value": "stale", "is_buildtime": true})
	d.Create("environment_variables", map[string]any{"resourceable_type": app.Class("applications"), "resourceable_id": r.ID(), "key": "APP_ENV", "value": "one\ntwo", "is_buildtime": true})
	fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
		switch {
		case strings.Contains(cmd, "__COOLIFY_COMPOSE_SYMLINK__"):
			return remote.Result{Stdout: "services:\n  api: {build: .}\n  ui: {build: {context: ./ui, labels: {existing: yes}}}\n  db: {image: postgres}"}
		case strings.Contains(cmd, "found=inside"):
			return remote.Result{Stdout: "inside"}
		case strings.Contains(cmd, "cat ") && strings.Contains(cmd, "Dockerfile"):
			return remote.Result{Stdout: "FROM alpine"}
		}
		return remote.Result{}
	}}
	previous := EnsureComposeFiles
	t.Cleanup(func() { EnsureComposeFiles = previous })
	EnsureComposeFiles = func(ctx context.Context, a *app.App, server *store.Row, files []*store.Row, log func(string, string)) int {
		remote.Try(ctx, a.Remote, server, "check configuration files")
		return 0
	}
	a.Remote = fake
	Queue(a, d, r, Options{Commit: strings.Repeat("a", 40)})
	if err := Run(a, d.One(queues, "")); err != "" {
		t.Fatal(err)
	}
	calls := fake.Calls()
	commands := strings.Join(calls, "\n")
	if check, up := strings.Index(commands, "check configuration files"), strings.Index(commands, " up -d"); check < 0 || up < check {
		t.Fatal("configuration files must precede compose up")
	}
	prefix := base64.StdEncoding.EncodeToString([]byte("FROM alpine\nARG APP_ENV"))
	for _, cmd := range calls {
		if strings.Contains(cmd, "--build-arg") && strings.Contains(cmd, "SERVICE_NAME_API") {
			t.Error("generated service name passed as a build argument")
		}
	}
	if !strings.Contains(commands, "--build-arg") || strings.Count(commands, prefix) != 2 {
		t.Error("both Dockerfiles need key-only ARG declarations")
	}
	for _, cmd := range calls {
		if !strings.Contains(cmd, "<<< services:") {
			continue
		}
		if strings.Count(cmd, "coolify.build-fingerprint") != 2 || !strings.Contains(cmd, "existing:") {
			t.Error("missing or misplaced fingerprints")
		}
		return
	}
	t.Fatal("no fingerprinted compose file")
}

func TestComposePullOrder(t *testing.T) {
	a, r := setup(t)
	Queue(a, a.DB, r, Options{})
	host := a.DB.Find("servers", 0)
	d := deployment{ctx: t.Context(), a: a, r: r, q: a.DB.One(queues, ""), server: host, id: "deployment", name: "app-pr-42", pr: 42, dir: "/runtime/app"}
	services := doc.New("worker", doc.New("image", "built"), "app", doc.New("build", ".", "image", "built"))
	for _, tc := range []struct{ remote, custom, external, fail bool }{
		{}, {false, false, true, false}, {false, true, true, false}, {true, false, true, false}, {true, true, true, false}, {false, false, true, true},
	} {
		d.builder = host
		if tc.remote {
			d.builder = a.DB.New("servers", map[string]any{"id": 1})
		}
		r.Set("docker_compose_custom_build_command", "")
		if tc.custom {
			r.Set("docker_compose_custom_build_command", "docker buildx bake")
		}
		if tc.external {
			services.Set("db", doc.New("image", "db")).Set("cache", doc.New("image", "cache"))
		}
		fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
			if tc.fail {
				return remote.Result{Code: 1}
			}
			return remote.Result{}
		}}
		a.Remote = fake
		func() {
			defer func() {
				if _, failed := recover().(abort); failed != tc.fail {
					t.Error(tc)
				}
			}()
			d.pullCompose(services, []string{"built"}, "docker compose --project-name app-pr-42 --project-directory /build")
		}()
		calls := fake.Calls()
		if !tc.external || tc.custom && !tc.remote {
			if len(calls) != 0 {
				t.Error(tc, calls)
			}
			continue
		}
		if len(calls) == 0 {
			t.Fatal("no pull")
		}
		cmd := calls[len(calls)-1]
		if !strings.Contains(cmd, "--project-name app-pr-42 --project-directory") || !strings.Contains(cmd, "pull --ignore-buildable") || strings.Contains(cmd, "worker") || !strings.Contains(cmd, "db") || !strings.Contains(cmd, "cache") || strings.Contains(cmd, "--env-file /runtime/app/.env") != tc.remote || strings.Contains(cmd, "docker exec") == tc.remote {
			t.Error(tc, cmd)
		}
	}
}

func TestComposeFileSync(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	a.Jobs.Register("server_files_from_server", app.Kind{})
	db.Update(r, map[string]any{"build_pack": "dockercompose", "docker_compose_raw": "services:\n  web: {image: nginx, volumes: ['./one:/one','./two:/two']}\n  db: {image: postgres}\n"})
	db.Create("application_previews", map[string]any{"application_id": r.ID(), "pull_request_id": 7, "pull_request_html_url": "https://example.org/7"})
	count := func() int64 {
		return store.ToInt(db.Value("SELECT COUNT(*) FROM jobs WHERE kind='server_files_from_server'"))
	}
	if _, err := compose.Parse(db, r, 0); err != nil || count() != 0 {
		t.Fatal("parse", err)
	}
	dep := deployment{a: a, r: r, pr: 7}
	dep.parseCompose(r)
	if count() != 0 {
		t.Fatal("preview queued sync")
	}
	dep.pr = 0
	dep.parseCompose(r)
	if count() != 1 || store.ToInt(db.Value("SELECT json_extract(args,'$.id') FROM jobs WHERE kind='server_files_from_server'")) != r.ID() {
		t.Fatal("wrong sync owner")
	}
}

func TestRailpackEnvironment(t *testing.T) {
	a, r := setup(t)
	Queue(a, a.DB, r, Options{})
	runner := &importRunner{}
	a.Remote = runner
	d := deployment{ctx: t.Context(), a: a, r: r, builder: a.DB.Find("servers", 0), id: "deploy", uuid: r.UUID(), work: "/artifacts/deploy", q: a.DB.One(queues, ""), s: a.DB.One("application_settings", "application_id=?", r.ID()), values: env.New(a.DB, r), pack: "railpack", commit: "abc123", branch: "main", domains: "https://app.example.com"}
	r.Set("install_command", "npm ci && npm run postinstall")
	d.s.Set("include_source_commit_in_build", true)
	d.builtins = d.coolify()
	for key, val := range map[string]any{"RAILPACK_NODE_VERSION": "22", "RAILPACK_CUSTOM_FLAG": "hello world's", "RAILPACK_JSON": `{"token":"abc"}`, "RAILPACK_NULL": nil, "RAILPACK_DEPLOY_APT_PACKAGES": "ffmpeg curl", "RAILPACK_PREVIEW_ONLY": "preview-value", "USER_VAR": "hello", "RUNTIME_ONLY": "hidden"} {
		a.DB.Create("environment_variables", map[string]any{"resourceable_type": app.Class("applications"), "resourceable_id": r.ID(), "is_buildtime": key == "USER_VAR", "is_literal": key == "RAILPACK_CUSTOM_FLAG", "is_preview": key == "RAILPACK_PREVIEW_ONLY", "key": key, "value": val})
	}
	for _, preview := range []bool{false, true} {
		d.vars = env.Ordered(a.DB, r, preview)
		if preview {
			d.s.Set("is_pr_deployments_public_enabled", true)
			d.vars = d.forkVariables()
		}
		vars, ctrl := d.buildEnv()
		runner.calls = nil
		d.railpack(vars, ctrl)
		calls := strings.Join(runner.calls, "\n")
		want := []string{"COOLIFY_URL=https://app.example.com", "COOLIFY_FQDN=app.example.com", "COOLIFY_RESOURCE_UUID=" + d.uuid, "COOLIFY_BRANCH=main", "SOURCE_COMMIT=abc123", "RAILPACK_INSTALL_CMD=npm ci && npm run postinstall"}
		if preview {
			want = append(want, "RAILPACK_PREVIEW_ONLY=preview-value", "RAILPACK_DEPLOY_APT_PACKAGES=... curl wget")
		} else {
			want = append(want, "RAILPACK_NODE_VERSION=22", "RAILPACK_CUSTOM_FLAG=hello world's", `RAILPACK_JSON={"token":"abc"}`, "RAILPACK_DEPLOY_APT_PACKAGES=... ffmpeg curl wget", "USER_VAR=hello")
		}
		for _, arg := range want {
			if !strings.Contains(calls, strings.Trim(remote.Quote(" --env "+remote.Quote(arg)), "'")) {
				t.Error(preview, arg)
			}
		}
		if strings.Contains(calls, "RAILPACK_NULL=") || strings.Contains(calls, "RUNTIME_ONLY=") || strings.Contains(calls, "RAILPACK_PREVIEW_ONLY=") != preview || strings.Contains(calls, "RAILPACK_NODE_VERSION=") == preview {
			t.Error("wrong environment", preview)
		}
	}
}

func TestForkVariableValues(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	db.Create("shared_environment_variables", map[string]any{"type": "team", "team_id": 0, "key": "KEY", "value": "production"})
	for _, key := range []string{"SAME", "CHANGED"} {
		db.Create("environment_variables", map[string]any{"resourceable_type": app.Class("applications"), "resourceable_id": r.ID(), "key": key, "value": "{{ team.KEY }}"})
		db.Update(db.One("environment_variables", "key=? AND is_preview=1", key), map[string]any{"value": map[string]string{"SAME": "{{team.KEY}}", "CHANGED": "preview"}[key]})
	}
	d := deployment{a: a, r: r, s: db.One("application_settings", "application_id=?", r.ID()), values: env.New(db, r), vars: env.Ordered(db, r, true)}
	d.s.Set("is_pr_deployments_public_enabled", true)
	got := d.forkVariables()
	if len(got) != 1 || got[0].Str("key") != "CHANGED" {
		t.Fatal("unexpected public preview variables", len(got))
	}
}

func TestExternalVolumeLog(t *testing.T) {
	a, r := setup(t)
	Queue(a, a.DB, r, Options{})
	dep := deployment{a: a, r: r, q: a.DB.One(queues, "")}
	const raw = "services:\n  web: {image: nginx, volumes: [shared:/data]}\nvolumes:\n  shared: {external: true}"
	a.DB.Update(r, map[string]any{"build_pack": "dockercompose", "docker_compose_raw": raw})
	for _, tc := range []struct {
		version int
		pr      int64
		warning string
	}{{5, 0, ""}, {1, 0, ""}, {2, 42, ""}, {2, 0, "old Compose parser"}, {5, 0, "delete the storage entry"}} {
		if tc.warning == "delete the storage entry" {
			a.DB.Create("local_persistent_volumes", map[string]any{"resource_type": app.Class("applications"), "resource_id": r.ID(), "mount_path": "/data", "name": r.UUID() + "_shared"})
		}
		a.DB.Update(r, map[string]any{"compose_parsing_version": tc.version})
		a.DB.Update(dep.q, map[string]any{"logs": "[]"})
		dep.pr = tc.pr
		dep.parseCompose(r)
		logs := a.DB.Find(queues, dep.q.ID()).Str("logs")
		if strings.Contains(logs, "Warning:") != (tc.warning != "") || !strings.Contains(logs, tc.warning) {
			t.Fatal(tc, logs)
		}
	}
}
