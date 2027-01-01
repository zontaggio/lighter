package api

import (
	"encoding/json"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/imagescan"
	"github.com/zontaggio/lighter/internal/remote"
	"strings"
	"testing"
)

func TestRegistryRows(t *testing.T) {
	raw := `{"auths":{"https://index.docker.io/v1/":{"auth":"dXNlcjpwYXNz"}},"credHelpers":{"GHCR.IO":"osxkeychain"}}`
	rows := RegistryRows(raw)
	b, _ := json.Marshal(rows)
	if len(rows) != 2 || strings.Contains(string(b), "pass") || !strings.Contains(string(b), `"username":"user"`) || !strings.Contains(string(b), "docker.io") || !strings.Contains(string(b), "ghcr.io") {
		t.Fatal(string(b))
	}
}
func TestRegistryUsage(t *testing.T) {
	a := apptest.New(t)
	h := a.DB.Find("servers", 0)
	p := a.DB.Create("projects", map[string]any{"name": "p", "team_id": 0})
	env := a.DB.One("environments", "project_id=?", p.ID())
	a.DB.Create("applications", map[string]any{"name": "web", "environment_id": env.ID(), "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "build_pack": "dockerimage", "docker_registry_image_name": "ghcr.io/example/app", "git_repository": "a/b", "git_branch": "main", "ports_exposes": "3000"})
	rows := registryUsage(&Ctx{App: a, DB: a.DB}, h, RegistryRows(`{"auths":{"docker.io":{"username":"demo"}},"credHelpers":{"docker.io":"test"}}`))
	if len(rows) != 2 || rows[0].(map[string]any)["username"] != "demo" || rows[1].(map[string]any)["logged_in"] != false || len(rows[1].(map[string]any)["used_by"].([]any)) != 1 {
		t.Error(rows)
	}
}

func TestRegistryHosts(t *testing.T) {
	for _, raw := range []string{"", "null", "invalid"} {
		if len(RegistryRows(raw)) != 0 {
			t.Error(raw)
		}
	}
	for _, host := range strings.Fields("ghcr.io localhost registry.example.com:5000 192.0.2.10:5000 [2a01:4f8::1] [2a01:4f8::1]:5000 [::ffff:192.0.2.1]:5000") {
		rows := RegistryRows(`{"auths":{"` + host + `":[]}}`)
		if len(rows) != 1 || rows[0].(card)["registry"] != host || imagescan.RegistryFromImage(host+"/team/app:1") != host {
			t.Error(host)
		}
	}
	for _, host := range []string{"ghcr.io;id", "[2a01:4f8::1$(id)]:5000", "[2a01:4f8::1 ]", "[2a01:4f8::zz]", "[2a01:4f8::1", "2a01:4f8::1]", "[]"} {
		if registryHost.MatchString(host) {
			t.Error(host)
		}
	}
	for entry, want := range map[string]any{`{"auth":"%%%"}`: nil, `{"auth":"dXNlcjpwYTpzcw=="}`: "user", `{"auth":"dXNlcjpwYTpzcw==","username":"robot$ci"}`: "robot$ci"} {
		rows := RegistryRows(`{"auths":{"ghcr.io":` + entry + `},"credHelpers":{"ghcr.io":"gh"}}`)
		if len(rows) != 1 || rows[0].(card)["username"] != want || rows[0].(card)["source"] != "auths" {
			t.Error(entry)
		}
	}
}

func TestRegistryCommands(t *testing.T) {
	f := commonFixture(t, "applications")
	d := f.DB
	h := d.Find("servers", 0)
	d.Update(h, card{"user": "deploy"})
	st := app.SettingsOf(d, h)
	f.path = "/api/v1/servers/" + h.UUID() + "/registries"
	const login = `{"registry":"ghcr.io","username":"user","password":"SECRET_TOKEN"}`
	fake := &apptest.Remote{}
	f.Remote = fake
	d.Update(st, card{"is_reachable": false})
	f.call("POST", "", login, 400)
	f.call("POST", "/ghcr.io/check", "", 400)
	f.call("DELETE", "/ghcr.io", "", 400)
	if f.call("GET", "", "", 200).(card)["error"] == nil || len(fake.Calls()) != 0 {
		t.Error("unreachable registry")
	}
	d.Update(st, card{"is_reachable": true, "is_usable": true})
	f.call("GET", "", "", 200)
	f.call("POST", "", login, 200)
	f.call("POST", "/ghcr.io/check", "", 200)
	f.call("DELETE", "/ghcr.io", "", 200)
	commands := strings.Join(fake.Calls(), "\n")
	if !strings.Contains(commands, "sudo cat") || strings.Count(commands, "sudo docker") != 3 || !strings.Contains(commands, "--password-stdin 'ghcr.io'\n<<< SECRET_TOKEN") || strings.Count(commands, "SECRET_TOKEN") != 1 {
		t.Error("registry commands")
	}
	fake.Reply = func(cmd string) remote.Result {
		return remote.Result{Code: 1, Stderr: "WARNING! CLI\nError response from daemon: unauthorized: bad token SECRET_TOKEN"}
	}
	if got := f.call("POST", "", login, 400).(card)["message"]; got != "Login failed: Error response from daemon: unauthorized: bad token ***" {
		t.Error(got)
	}
	if d.Count("audit_events", "event LIKE 'api.server.registry_%'") != 3 || !d.Exists("audit_events", "event='api.server.registry_login' AND metadata LIKE '%failed%'") || d.Exists("audit_events", "metadata LIKE '%SECRET_TOKEN%'") {
		t.Error("registry audit")
	}
}
