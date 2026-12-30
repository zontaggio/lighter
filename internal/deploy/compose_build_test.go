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
