package api

import (
	"encoding/json"
	"jangada/internal/app"
	"jangada/internal/apptest"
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
