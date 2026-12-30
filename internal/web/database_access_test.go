package web

import (
	"net/http/httptest"
	"strings"
	"testing"

	"jangada/internal/access"
	"jangada/internal/api"
	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/database"
	"jangada/internal/remote"
)

func TestDatabaseSecretScopes(t *testing.T) {
	x := start(t)
	pages := x.resources()
	owner := x.root()
	d := x.app.DB
	user := x.user("reader@example.com")
	p := d.One("projects", "name='sea'")
	e := d.One("environments", "project_id=?", p.ID())

	d.Exec(`INSERT INTO team_user (team_id,user_id,role,access) VALUES(0,?,'member','[{"scope":"team","levels":["read"]}]')`, user.ID())
	member := x.login(user.Str("email"), rootPassword)
	member.must("POST", "/ui/team/switch", body{"team": 0})
	hidden := func(path string, values ...string) {
		t.Helper()
		status, page := member.open(path)
		if status != 200 {
			t.Fatal(status, path)
		}
		for _, v := range values {
			if strings.Contains(page, v) {
				t.Fatal("sensitive field visible", path, v)
			}
		}
	}
	a := d.One("applications", "name='web'")
	owner.must("POST", "/applications/"+a.UUID()+"/storages", body{"type": "file", "content": "mount-secret", "mount_path": "/app/example"})
	filePage := pages["application"] + "/persistent-storage?file=" + d.One("local_file_volumes", "mount_path='/app/example'").UUID()
	owner.sees(filePage, "mount-secret")
	hidden(filePage, "mount-secret", "View file content")
	hidden(pages["application"]+"/persistent-storage", "mount-secret")
	for _, table := range access.DatabaseTables {
		kind := strings.TrimPrefix(app.Snake(table), "standalone_")
		id := owner.must("POST", "/v1/databases/"+kind, body{"project_uuid": p.UUID(), "environment_uuid": e.UUID(), "server_uuid": d.Find("servers", 0).UUID()})["uuid"].(string)
		r := d.ByUUID(table, id)
		page := environmentURL(p, e) + "/database/" + id
		path := "/ui/databases/" + id + "/settings"
		config := body{"custom_docker_run_options": "--env EXAMPLE=private-option"}
		for _, field := range strings.Fields(api.DatabaseFields[kind]) {
			if strings.HasSuffix(field, "_conf") {
				config[field] = "private-config"
			}
		}
		owner.must("PATCH", path, config)
		owner.sees(page, "private-option")
		member.refused(403, "", "PATCH", path, config)
		hidden(page, "private-config", "private-option", "Internal URL", "External URL")
		for _, field := range strings.Fields(api.DatabaseFields[kind]) {
			if strings.HasSuffix(field, "password") && r.Has(field) {
				owner.sees(page, r.Str(field))
				hidden(page, r.Str(field))
			}
		}
		member.must("POST", "/ui/team/switch", body{"team": d.Ints("SELECT team_id FROM team_user WHERE user_id=? AND team_id<>0", user.ID())[0]})
		hidden(page, "private-config", "private-option", "Internal URL", "External URL")
		if d.Find("users", user.ID()).Int("current_team_id") != 0 {
			t.Fatal("resource link did not restore team")
		}
		if kind != "redis" && kind != "keydb" && kind != "dragonfly" {
			continue
		}
		flush := "/ui/databases/" + id + "/operation/flush"
		fake := &apptest.Remote{}
		x.app.Remote = fake
		member.refused(403, "", "POST", flush, body{})
		if kind == "redis" {
			owner.refused(422, "incorrect", "POST", "/ui/confirm-password", body{"password": "wrong"})
			owner.refused(423, "", "POST", flush, body{})
			owner.must("POST", "/ui/confirm-password", body{"password": rootPassword})
		}
		if len(fake.Calls()) > 0 {
			t.Fatal("unauthorized flush")
		}
		cli := "redis-cli"
		if kind == "keydb" {
			cli = "keydb-cli"
		}
		if kind == "dragonfly" {
			d.Update(r, body{"enable_ssl": true})
			cli += " --tls --cacert /etc/dragonfly/certs/coolify-ca.crt --cert /etc/dragonfly/certs/server.crt --key /etc/dragonfly/certs/server.key"
		}
		fake.Reply = func(string) remote.Result { return remote.Result{Stdout: "NOAUTH Authentication required."} }
		owner.refused(422, "NOAUTH", "POST", flush, body{})
		if d.Exists("audit_events", "event='ui.database.flushed' AND resource_uuid=?", id) {
			t.Fatal("audited failed flush")
		}
		fake.Reply = func(string) remote.Result { return remote.Result{Stdout: "OK"} }
		owner.must("POST", flush, body{})
		if !d.Exists("audit_events", "event='ui.database.flushed' AND resource_uuid=?", id) || !strings.Contains(strings.Join(fake.Calls(), " "), cli+" FLUSHALL ASYNC") {
			t.Fatal(kind, "flush")
		}
		shared := d.Create("shared_environment_variables", body{"type": "team", "key": "CACHE_SECRET", "team_id": 0, "value": "team-cache-secret"})
		varRow := d.One("environment_variables", "resourceable_type=? AND resourceable_id=? AND key='REDIS_PASSWORD'", app.Class(table), r.ID())
		if varRow == nil {
			varRow = d.New("environment_variables", body{"resourceable_type": app.Class(table), "resourceable_id": r.ID(), "key": "REDIS_PASSWORD"})
		}
		d.Update(varRow, body{"value": "{{team.CACHE_SECRET}}"})
		owner.sees(page, "team-cache-secret")
		d.Exec(`UPDATE team_user SET access=? WHERE user_id=? AND team_id=0`, `[{"scope":"resource","uuid":"`+id+`","levels":["read","write"]}]`, user.ID())
		hidden(page, "team-cache-secret", "Internal URL")
		check := func(uid int64, scopes body, want bool) {
			t.Helper()
			token, _ := api.CreateToken(d, uid, 0, "access", []string{"read", "read:sensitive"}, scopes)
			req := httptest.NewRequest("GET", "/api/v1/databases/"+id, nil)
			req.Header.Set("Authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			x.web.api.ServeHTTP(w, req)
			if w.Code != 200 || strings.Contains(w.Body.String(), "team-cache-secret") != want {
				t.Fatal(kind, "incorrect URL visibility", w.Code)
			}
		}
		x.app.UpdateSettings(body{"is_api_enabled": true})
		check(0, nil, true)
		d.Exec(`UPDATE team_user SET access=? WHERE user_id=? AND team_id=0`, `[{"scope":"resource","uuid":"`+id+`","levels":["read","read:sensitive"]}]`, user.ID())
		check(user.ID(), body{"scopes": []any{body{"scope": "resource", "uuid": id}}}, false)
		d.Exec(`UPDATE team_user SET access='[{"scope":"team","levels":["read"]}]' WHERE user_id=? AND team_id=0`, user.ID())
		d.Update(shared, body{"is_shown_once": true})
		check(0, nil, false)
		d.Delete(shared)
		d.Update(varRow, body{"value": "team-cache-secret"})
		d.Update(varRow, body{"is_shown_once": true})
		if in, _ := database.URLs(d, r, app.ServerOf(d, r), nil); in != nil {
			t.Fatal("locked URL")
		}
		check(0, nil, false)
	}
}
