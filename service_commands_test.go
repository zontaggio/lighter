package main

import (
	"io"
	"strings"
	"testing"

	"jangada/internal/api"
	"jangada/internal/apptest"
)

func TestDeleteServices(t *testing.T) {
	a := apptest.New(t)
	api.New(a)
	db := a.DB
	p := db.Create("projects", map[string]any{"name": "cli", "team_id": 0})
	e := db.One("environments", "project_id=?", p.ID())
	db.Create("services", map[string]any{"name": "demo", "server_id": 0, "environment_id": e.ID(), "docker_compose_raw": "services: {}"})
	for _, answer := range []string{"no", "yes"} {
		if err := selectDeletion(a, strings.NewReader("Service\n1\n"+answer+"\n"), io.Discard); err != nil {
			t.Fatal(err)
		}
		if queued := db.Value("SELECT 1 FROM jobs WHERE kind='delete_resource'") != nil; queued != (answer == "yes") {
			t.Fatal(answer, queued)
		}
	}
}
