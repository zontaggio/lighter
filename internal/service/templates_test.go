package service

import (
	"testing"

	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/compose"
)

func TestTemplates(t *testing.T) {
	if len(catalog()) != 407 || len(Templates()) != 376 {
		t.Fatal(len(catalog()), len(Templates()))
	}
	if name, _, ok := Lookup("denoKV"); !ok || name != "deno-kv" {
		t.Fatal(name)
	}
	db := apptest.New(t).DB
	p := db.Create("projects", map[string]any{"name": "test", "team_id": 0})
	e := db.One("environments", "project_id = ?", p.ID())
	dest := db.One("standalone_dockers", "server_id = 0")
	for name, template := range catalog() {
		t.Run(name, func(t *testing.T) {
			r := db.Create("services", map[string]any{"name": name, "service_type": name, "docker_compose_raw": template.Compose, "server_id": 0, "environment_id": e.ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": dest.ID()})
			parsed, err := compose.Parse(db, r, 0)
			if err != nil || parsed.Map("services").Len() == 0 {
				t.Fatalf("%s: %v", name, err)
			}
		})
	}
}
