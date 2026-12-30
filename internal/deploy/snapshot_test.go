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
	first := Snapshot(a, db, r)
	db.Update(r, map[string]any{"ports_exposes": "8080"})
	ports := Snapshot(a, db, r)
	if snapshotHash(ports) == snapshotHash(first) || Diff(first, ports)["requires_build"] != false {
		t.Fatal("ports should only trigger redeployment")
	}
	v := db.Create("environment_variables", map[string]any{"resourceable_type": app.Class("applications"), "resourceable_id": r.ID(), "key": "BUILD_TOKEN", "value": "synthetic-never-display", "is_shown_once": true, "is_buildtime": true})
	locked := Snapshot(a, db, r)
	raw, _ := json.Marshal(locked)
	if strings.Contains(string(raw), "synthetic-never-display") || Diff(ports, locked)["requires_build"] != true {
		t.Fatal("locked build variable")
	}
	db.Update(v, map[string]any{"is_buildtime": false, "is_shown_once": false, "value": "public"})
	runtime := Snapshot(a, db, r)
	changes := Diff(locked, runtime)
	raw, _ = json.Marshal(changes)
	if strings.Contains(string(raw), "public") || changes["requires_build"] != true {
		t.Fatal("old flag or sensitivity lost", changes)
	}
	db.Delete(v)
	removed := Diff(runtime, Snapshot(a, db, r))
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
	current := Snapshot(a, db, r)
	saveConfiguration(db, r, q, current)
	saved := db.Find(queues, q.ID())
	if saved.Str("configuration_hash") != snapshotHash(saved.Map("configuration_snapshot")) || Diff(saved.Map("configuration_snapshot"), current)["changed"] != false {
		t.Fatal("round trip")
	}
	db.Update(q, map[string]any{"status": "finished"})
	db.Update(r, map[string]any{"build_command": "make"})
	Queue(a, db, r, Options{})
	next := db.One(queues, "id!=?", q.ID())
	saveConfiguration(db, r, next, Snapshot(a, db, r))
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

func TestComparableSnapshotPHP(t *testing.T) {
	var m map[string]any
	json.Unmarshal([]byte(`{"schema_version":1,"sections":{"source":{"items":[{"key":"repo","compare_value":"a/bé","impact":"build"}]},"storage":{"items":[]}}}`), &m)
	if got := snapshotHash(m); got != "757cf9e3670467d89da15b23b511f52e1d99c96e3a63bba3515284194736c8a0" {
		t.Fatal(got)
	}
	for _, tc := range []struct{ a, b, want string }{{"  foo \r\nbar", "foo\nbar", "  foo"}, {"one\ntwo", "two\none", "-"}, {"abc\nabc", "def", "abc\nabc"}} {
		if got := changedLines(tc.a, tc.b); got != tc.want {
			t.Fatal(got)
		}
	}
}

// Generated with ApplicationConfigurationSnapshot::hash against the same
// freshly persisted application and settings, with a fixed test key.
func TestApplicationSnapshotPHP(t *testing.T) {
	a, r := setup(t)
	a.AppKey = "unit-test"
	first := Snapshot(a, a.DB, r)
	if got := snapshotHash(first); got != "0b7bb3e452b7218072a2d00618873bca33467723c3a8345df89669ac5631a643" {
		t.Fatal(got)
	}
	if items(first)["domains.http_basic_auth_password"]["display_value"] != "-" {
		t.Fatal("unset password")
	}
	for _, name := range []string{r.UUID() + "-cache-pr-12", r.UUID() + "_data-pr-35"} {
		a.DB.Create("local_persistent_volumes", map[string]any{"name": name, "mount_path": "/" + name, "resource_type": app.Class("applications"), "resource_id": r.ID()})
	}
	if Diff(first, Snapshot(a, a.DB, r))["changed"] != false {
		t.Fatal("preview changed production")
	}
	for _, key := range []string{"NIXPACKS_PHP_ROOT_DIR", "NIXPACKS_PHP_FALLBACK_PATH"} {
		a.DB.Create("environment_variables", map[string]any{"resourceable_type": app.Class("applications"), "resourceable_id": r.ID(), "key": key, "value": "/", "is_preview": true})
	}
	if first["preview_build_hash"] != Snapshot(a, a.DB, r)["preview_build_hash"] {
		t.Fatal("generated preview variables")
	}
}

func TestSharedBuildChange(t *testing.T) {
	a, r := setup(t)
	db := a.DB
	shared := db.Create("shared_environment_variables", map[string]any{"team_id": 0, "type": "team", "key": "VERSION", "value": "first"})
	db.Create("environment_variables", map[string]any{"resourceable_type": app.Class("applications"), "resourceable_id": r.ID(), "key": "VER", "value": "{{team.VERSION}}", "is_buildtime": true})
	before := Snapshot(a, db, r)
	if reachesBuilder(before, Snapshot(a, db, r)) {
		t.Fatal("unchanged")
	}
	db.Update(shared, map[string]any{"value": "second"})
	after := Snapshot(a, db, r)
	if !reachesBuilder(before, after) {
		t.Fatal("missed changed variable")
	}
	before = Snapshot(a, db, r)
	delete(before["sections"].(map[string]any), "shared_variables")
	if reachesBuilder(before, after) {
		t.Fatal("legacy snapshot")
	}
}
