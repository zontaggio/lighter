package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"jangada/internal/app"
)

func TestEnvironmentAccess(t *testing.T) {
	f := commonFixture(t, "standalone_postgresqls")
	d := f.DB
	type data = map[string]any
	e := d.Find("environments", f.row.Get("environment_id"))
	p := d.Find("projects", e.Get("project_id"))
	other := d.Create("teams", data{"name": "other"})
	d.Create("team_user", data{"user_id": 0, "team_id": other.ID(), "role": "owner"})
	user := d.Create("users", data{"name": "reader", "email": "reader@example.test", "password": "x"})
	d.Create("team_user", data{"user_id": user.ID(), "team_id": 0, "role": "member"})
	root := f.token
	outside, _ := CreateToken(d, 0, other.ID(), "other", []string{"root"}, nil)
	read, _ := CreateToken(d, 0, 0, "read", []string{"read"}, nil)
	member, _ := CreateToken(d, user.ID(), 0, "member", []string{"write"}, nil)
	db := f.path
	f.path = "/api/v1/projects/" + p.UUID() + "/environments/"
	for token, status := range map[string]int{read: 403, member: 403, outside: 404} {
		f.token = token
		f.call("PATCH", e.UUID(), `{"name":"rename"}`, status)
	}
	f.token = root
	d.Create("environments", data{"project_id": p.ID(), "name": "existing"})
	f.call("PATCH", e.UUID(), `{"name":"existing"}`, 409)
	f.call("PATCH", "missing", `{"name":"next"}`, 404)
	f.call("PATCH", e.UUID(), `{"unexpected":"value"}`, 422)
	for _, id := range []string{e.Str("name"), e.UUID()} {
		got := f.call("PATCH", id, `{"name":"new","description":"test"}`, 200).(data)
		if got["uuid"] != e.UUID() || got["description"] != "test" || got["name"] != "new" {
			t.Fatal(got)
		}
	}
	f.path = db
	if len(f.call("GET", "/envs", "", 200).([]any)) != 0 {
		t.Fatal("nonempty database")
	}
	id := f.call("POST", "/envs", `{"key":"SECRET","value":"original","comment":"example"}`, 201).(data)["uuid"].(string)
	f.token = outside
	for _, op := range []struct{ method, path, body string }{{"GET", "/envs", ""}, {"POST", "/envs", `{"key":"OTHER"}`}, {"PATCH", "/envs", `{"key":"SECRET","value":"edited"}`}, {"PATCH", "/envs/bulk", `{"data":[{"key":"SECRET","value":"edited"}]}`}, {"DELETE", "/envs/" + id, ""}} {
		if msg := f.call(op.method, op.path, op.body, 404).(data)["message"]; msg != "Database not found." {
			t.Error(msg)
		}
	}
	if d.Count("environment_variables", "1") != 1 || d.ByUUID("environment_variables", id).Str("value") != "original" {
		t.Fatal("cross-team change")
	}
}

func TestVariablePatches(t *testing.T) {
	for _, table := range []string{"applications", "services", "standalone_postgresqls"} {
		f := commonFixture(t, table)
		d := f.DB
		base := f.path
		f.path = strings.TrimSuffix(base, f.row.UUID()) + "missing"
		f.call("GET", "/envs", "", 404)
		f.call("PATCH", "/envs", `{"key":"X"}`, 404)
		f.path = base
		f.call("POST", "/envs", `{"value":"missing key"}`, 422)
		f.call("PATCH", "/envs", `{"value":"missing key"}`, 422)
		f.call("PATCH", "/envs", `{"key":"MISSING"}`, 404)
		f.call("DELETE", "/envs/missing", "", 404)
		f.call("PATCH", "/envs/bulk", `{}`, 400)
		for _, key := range []string{"A=B", "A B", "A-B", "1KEY", "A;B"} {
			item := `{"key":"` + key + `","value":"example"}`
			f.call("POST", "/envs", item, 422)
			f.call("PATCH", "/envs", item, 422)
			f.call("PATCH", "/envs/bulk", `{"data":[`+item+`]}`, 422)
		}
		f.call("POST", "/envs", `{"key":"V","value":"key\nbody\n","is_multiline":true,"is_literal":true,"comment":"note"}`, 201)
		if table == "applications" {
			f.call("PATCH", "/envs", `{"key":"V","unknown":1}`, 422)
		}
		for _, row := range d.All("environment_variables", "key='V'") {
			if row.Str("value") != "key\nbody\n" || row.Str("comment") != "note" {
				t.Fatal(table, "multiline creation")
			}
			flags := ""
			flag := "is_literal"
			if table == "applications" {
				flag = "is_buildtime"
				if row.Bool("is_preview") {
					flags = `,"is_preview":true`
				}
			} else if table == "services" {
				flags = `,"uuid":"ignored"`
			}
			for _, bulk := range []bool{false, true} {
				patch := func(fields string) {
					item := `{"key":"V",` + fields + flags + `}`
					if bulk {
						f.call("PATCH", "/envs/bulk", `{"data":[`+item+`]}`, 201)
					} else if got := f.call("PATCH", "/envs", item, 201).(map[string]any); got["uuid"] != row.UUID() {
						t.Fatal(got)
					}
					row = d.Find(row.T.Name, row.ID())
				}
				old := row.Str("value")
				patch(`"` + flag + `":false`)
				if row.Str("value") != old || row.Bool(flag) || !row.Bool("is_multiline") {
					t.Fatal(table, "partial update")
				}
				patch(`"value":"new\nbody\n"`)
				if row.Str("value") != "new\nbody\n" || row.Bool(flag) || !row.Bool("is_multiline") {
					t.Fatal(table, "value update")
				}
				patch(`"is_shown_once":true`)
				patch(`"is_shown_once":false,"value":"updated"`)
				if !row.Bool("is_shown_once") || row.Str("value") != "updated" {
					t.Fatal("lock removed")
				}
			}
		}
		if table != "applications" {
			f.call("PATCH", "/envs/bulk", `{"data":[{"key":"V","resourceable_id":9999,"resourceable_type":"other"}]}`, 201)
			row := d.One("environment_variables", "key='V'")
			if row.Int("resourceable_id") != f.row.ID() || row.Str("resourceable_type") != app.Class(table) {
				t.Fatal("moved by bulk update")
			}
		}
	}
}

func TestConcurrentVariableWrites(t *testing.T) {
	for _, table := range []string{"applications", "services", "standalone_postgresqls"} {
		f := commonFixture(t, table)
		for _, bulk := range []bool{false, true} {
			if bulk && table != "applications" {
				continue
			}
			results := make(chan int, 2)
			for _, value := range []string{"first", "last"} {
				go func() {
					method, path, raw := "POST", "/envs", `{"key":"RACE","value":"`+value+`"}`
					if bulk {
						method, path, raw = "PATCH", "/envs/bulk", `{"data":[`+strings.Replace(raw, "RACE", "BULK", 1)+`]}`
					}
					req := httptest.NewRequest(method, f.path+path, strings.NewReader(raw))
					req.Header.Set("Content-Type", "application/json")
					req.Header.Set("Authorization", "Bearer "+f.token)
					w := httptest.NewRecorder()
					f.ServeHTTP(w, req)
					results <- w.Code
				}()
			}
			x, y := <-results, <-results
			key := "RACE"
			if bulk {
				key = "BULK"
			}
			if x > y {
				x, y = y, x
			}
			if x != 201 || bulk && y != 201 || !bulk && y != 409 || f.DB.Count("environment_variables", "key=? AND is_preview=0", key) != 1 {
				t.Error(table, x, y)
			}
		}
	}
}

func TestBackupNames(t *testing.T) {
	f := commonFixture(t, "standalone_postgresqls")
	for _, name := range []string{"postgres", "my_database", "test123", "db-prod", "db:col1,col2", "db1:col1,col2|db2:col3", "all", "db:$(id)", "db:\x60id\x60", "db:col;test", "db:col&test", "db:col>test", "$(id):collection", "db\nname", "db;test", "db&test", "db<test"} {
		raw, _ := json.Marshal(map[string]any{"frequency": "daily", "databases_to_backup": name})
		status := 201
		if strings.ContainsAny(name, "$\x60;&<>\n") {
			status = 422
		}
		f.call("POST", "/backups", string(raw), status)
	}
}

func TestLegacyVariableAPI(t *testing.T) {
	for _, table := range []string{"applications", "services", "standalone_postgresqls"} {
		f := commonFixture(t, table)
		f.call("POST", "/envs", `{"key":"QUOTE","value":"a'b"}`, 201)
		f.DB.Exec("UPDATE environment_variables SET uses_legacy_escaping=1 WHERE key='QUOTE' AND is_preview=0")
		for _, value := range []string{"a'b", "c'd"} {
			input := `{"key":"QUOTE","value":"` + value + `"}`
			f.call("PATCH", "/envs", input, 201)
			f.call("PATCH", "/envs/bulk", `{"data":[`+input+`]}`, 201)
			row := f.call("GET", "/envs", "", 200).([]any)[0].(map[string]any)
			if _, leaked := row["uses_legacy_escaping"]; leaked || row["value"] != value || row["real_value"] != strings.ReplaceAll(value, "'", `\'`) {
				t.Error(table, "legacy response", row)
			}
		}
	}
}

func TestTeamVariableRace(t *testing.T) {
	f := commonFixture(t, "applications")
	results := make(chan int, 2)
	for range 2 {
		go func() {
			req := httptest.NewRequest("POST", "/api/v1/team/envs", strings.NewReader(`{"key":"TEAM_RACE","value":"one"}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+f.token)
			w := httptest.NewRecorder()
			f.ServeHTTP(w, req)
			results <- w.Code
		}()
	}
	x, y := <-results, <-results
	if min(x, y) != 201 || max(x, y) != 409 {
		t.Fatal(x, y)
	}
	f.DB.Exec("INSERT OR IGNORE INTO shared_environment_variables(team_id,type,key,value) SELECT team_id,type,key,value FROM shared_environment_variables WHERE key='TEAM_RACE'")
	if f.DB.Count("shared_environment_variables", "key='TEAM_RACE'") != 1 {
		t.Fatal("duplicate team key")
	}
}
