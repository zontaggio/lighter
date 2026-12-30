package api

import (
	"encoding/json"
	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/imagescan"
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
