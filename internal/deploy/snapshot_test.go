package deploy

import (
	"encoding/json"
	"strings"
	"testing"

	"jangada/internal/app"
)

func TestSnapshotChanges(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	first := snapshot(a, db, r)
	db.Update(r, map[string]any{"ports_exposes": "8080"})
	ports := snapshot(a, db, r)
	if snapshotHash(ports) == snapshotHash(first) || ports["image"] != first["image"] || diff(first, ports)["requires_build"] != false {
		t.Fatal("ports should only trigger redeployment")
	}
	v := db.Create("environment_variables", map[string]any{"resourceable_type": app.Class("applications"), "resourceable_id": r.ID(), "key": "BUILD_TOKEN", "value": "synthetic-never-display", "is_shown_once": true, "is_buildtime": true})
	locked := snapshot(a, db, r)
	raw, _ := json.Marshal(locked)
	if strings.Contains(string(raw), "synthetic-never-display") || diff(ports, locked)["requires_build"] != true {
		t.Fatal("locked build variable")
	}
	db.Update(v, map[string]any{"is_buildtime": false, "is_shown_once": false, "value": "public"})
	runtime := snapshot(a, db, r)
	changes := diff(locked, runtime)
	raw, _ = json.Marshal(changes)
	if strings.Contains(string(raw), "public") || changes["requires_build"] != true {
		t.Fatal("old flag or sensitivity lost", changes)
	}
	db.Delete(v)
	removed := diff(runtime, snapshot(a, db, r))
	raw, _ = json.Marshal(removed)
	if strings.Contains(string(raw), "public") || removed["requires_build"] != false {
		t.Fatal("removed value leaked", removed)
	}
}

func TestSnapshotRoundTrip(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	Queue(a, db, r, Options{})
	q := db.One(queues, "")
	current := snapshot(a, db, r)
	saveConfiguration(db, r, q, current)
	saved := db.Find(queues, q.ID())
	if saved.Str("configuration_hash") != snapshotHash(saved.Map("configuration_snapshot")) || diff(saved.Map("configuration_snapshot"), current)["changed"] != false {
		t.Fatal("round trip")
	}
	db.Update(q, map[string]any{"status": "finished"})
	db.Update(r, map[string]any{"build_command": "make"})
	Queue(a, db, r, Options{})
	next := db.One(queues, "id!=?", q.ID())
	saveConfiguration(db, r, next, snapshot(a, db, r))
	if db.Find(queues, next.ID()).Map("configuration_diff")["requires_build"] != true {
		t.Fatal("build change missing")
	}
}

func TestGenerateConfig(t *testing.T) {
	a, r := setup(t)
	config := GenerateConfig(a.DB, r)
	if config.Map("build").Str("type") != "dockerfile" || config.Map("settings").Has("application_id") || config.Map("coolify_details").Str("environment_uuid") == "" {
		t.Fatal("invalid export")
	}
}
