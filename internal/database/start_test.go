package database

import (
	"encoding/base64"
	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/remote"
	"jangada/internal/store"
	"strings"
	"testing"
)

func fixture(t *testing.T, table string, fields map[string]any) (*app.App, *store.Row, *apptest.Remote) {
	t.Helper()
	a := apptest.New(t)
	Register(a)
	server := a.DB.Find("servers", 0)
	a.DB.Update(app.SettingsOf(a.DB, server), map[string]any{"is_reachable": true, "is_usable": true})
	p := a.DB.Create("projects", map[string]any{"name": "Example", "team_id": 0})
	fields["environment_id"] = a.DB.One("environments", "project_id = ?", p.ID()).ID()
	fields["name"] = "test"
	fields["destination_type"] = app.Class("standalone_dockers")
	fields["destination_id"] = 0
	fields["status"] = "exited"
	r := a.DB.Create(table, fields)
	fake := &apptest.Remote{}
	a.Remote = fake
	return a, r, fake
}
func TestSQLite(t *testing.T) {
	a, r, f := fixture(t, "standalone_sqlites", map[string]any{"image": "test/sqlite", "sqlite_databases": "one.sqlite,two.sqlite"})
	if err := Start(t.Context(), a, r); err != nil {
		t.Fatal(err)
	}
	_, raw, _ := strings.Cut(f.Calls()[0], "echo 'Starting database.'")
	_, raw, _ = strings.Cut(raw, "echo '")
	raw, _, _ = strings.Cut(raw, "'")
	data, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || !strings.Contains(string(data), "SQLITE_DATABASES=one.sqlite,two.sqlite") || !strings.Contains(string(data), "sqlite-data-"+r.UUID()+":/var/lib/sqlite") {
		t.Fatal(err, string(data))
	}
}
func TestStopFailure(t *testing.T) {
	a, r, f := fixture(t, "standalone_redis", map[string]any{})
	a.DB.Update(r, map[string]any{"status": "running"})
	f.Reply = func(string) remote.Result { return remote.Result{Code: 1, Stderr: "denied"} }
	if Stop(t.Context(), a, r) == nil || r.Str("status") != "running" {
		t.Fatal("marked stopped after failure")
	}
	if Flush(t.Context(), a, r) == nil {
		t.Fatal("flush ignored error")
	}
	f.Reply = func(string) remote.Result { return remote.Result{Stdout: "OK"} }
	if err := Flush(t.Context(), a, r); err != nil {
		t.Fatal(err)
	}
	if err := Stop(t.Context(), a, r); err != nil || r.Str("status") != "exited" {
		t.Fatal(err)
	}
}
