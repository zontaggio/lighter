package api

import (
	"encoding/json"
	"maps"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/store"
)

func mcpClient(t *testing.T) (*Server, func(string, card, int) string) {
	a := apptest.New(t)
	s := New(a)
	t.Cleanup(s.FlushUsage)
	a.UpdateSettings(card{"is_api_enabled": true, "is_mcp_server_enabled": true})
	token, _ := CreateToken(a.DB, 0, 0, "mcp", []string{"root"}, nil)
	invoke := func(name string, args card, want int) string {
		t.Helper()
		raw := store.AppendJSON(nil, card{"jsonrpc": "2.0", "id": "req", "method": "tools/call", "params": card{"name": name, "arguments": args}})
		req := httptest.NewRequest("POST", "/mcp", strings.NewReader(string(raw)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		if want != 200 {
			return w.Body.String()
		}
		var response struct {
			Result struct{ Content []struct{ Text string } }
		}
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || len(response.Result.Content) != 1 {
			t.Fatal(w.Body)
		}
		return response.Result.Content[0].Text
	}
	return s, invoke
}

func TestMCPBridge(t *testing.T) {
	a, invoke := mcpClient(t)
	a.App.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "/summary") {
			return remote.Result{Stdout: `{"cpu":{"percent":12.5}}` + strings.Repeat("\x1e[]", 5)}
		}
		return remote.Result{Stdout: "[]"}
	}}
	a.DB.Update(a.DB.One("server_settings", "server_id=0"), card{"is_metrics_enabled": true})
	metrics := invoke("get_server_metrics", card{"server_uuid": a.DB.Find("servers", 0).UUID(), "minutes": 2000}, 200)
	if !strings.Contains(metrics, "12.5") || !strings.Contains(metrics, "1800") {
		t.Fatal(metrics)
	}
	created := invoke("manage_project", card{"action": "create", "data": card{"name": "MCP test"}}, 200)
	var payload struct{ Data struct{ UUID string } }
	if json.Unmarshal([]byte(created), &payload) != nil || payload.Data.UUID == "" {
		t.Fatal(created)
	}
	uuid := payload.Data.UUID
	if text := invoke("get_project", card{"uuid": uuid}, 200); !strings.Contains(text, "MCP test") {
		t.Fatal(text)
	}
	if text := invoke("manage_project", card{"action": "delete", "uuid": uuid, "confirm": 2}, 200); !strings.Contains(text, "confirm=true") {
		t.Fatal(text)
	}
	if text := invoke("manage_project", card{"action": "delete", "uuid": uuid, "confirm": true}, 200); a.DB.ByUUID("projects", uuid) != nil {
		t.Fatal(text)
	}
	if !a.DB.Exists("audit_events", "event = 'mcp.tool.called'") {
		t.Fatal("missing audit")
	}
	a.DB.Update(a.DB.Find("teams", 0), card{"is_mcp_server_enabled": false})
	invoke("list_projects", nil, 403)
}

func TestMCPRedaction(t *testing.T) {
	for _, sensitive := range []bool{true, false} {
		row := card{"id": 1, "value": "visible", "nested": []any{card{"webhook_url": "hidden", "database_password": "hidden", "api_token": "hidden", "is_shown_once": true, "value": "hidden", "real_value": "hidden"}}}
		for _, key := range strings.Fields("internal_db_url external_db_url password postgres_password dragonfly_password keydb_password redis_password mongo_initdb_root_password mariadb_password mariadb_root_password mysql_password mysql_root_password clickhouse_admin_password") {
			row["nested"] = append(row["nested"].([]any), card{key: "hidden"}, card{key: []any{"hidden"}})
		}
		mcpScrub(row, true, sensitive)
		raw := string(store.AppendJSON(nil, row))
		if strings.Contains(raw, "hidden") || strings.Contains(raw, "visible") != sensitive || row["id"] == nil {
			t.Fatal(raw)
		}
		mcpScrub(row, false, true)
		if row["value"] != nil || row["id"] != nil {
			t.Fatal(row)
		}
	}
}

func TestMCPLogs(t *testing.T) {
	s, call := mcpClient(t)
	d := s.DB
	p := d.Create("projects", card{"name": "test", "team_id": 0})
	e := d.One("environments", "project_id=?", p.ID())
	r := d.Create("applications", card{"environment_id": e.ID(), "name": "web", "build_pack": "dockercompose", "git_repository": "demo", "git_branch": "main", "destination_type": app.Class("standalone_dockers"), "destination_id": 0})
	d.Create("environment_variables", card{"resourceable_id": r.ID(), "resourceable_type": app.Class("applications"), "key": "EXAMPLE", "value": "hidden-value", "is_shown_once": true})
	settings := d.One("server_settings", "server_id=0")
	rows, inspect, logs := "", "", ""
	var command string
	broken := false
	s.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		switch {
		case strings.Contains(cmd, "docker ps"):
			return remote.Result{Stdout: rows}
		case strings.Contains(cmd, "docker inspect"):
			return remote.Result{Stdout: inspect}
		case strings.Contains(cmd, "docker logs"):
			command = cmd
			if broken {
				return remote.Result{Code: 1, Stderr: "failure hidden-value"}
			}
			return remote.Result{Stdout: logs}
		}
		t.Fatalf("unexpected command: %s", cmd)
		return remote.Result{}
	}}
	check := func(kind string, row *store.Row, args card, wants ...string) {
		t.Helper()
		command = ""
		args["resource"], args["uuid"] = kind, row.UUID()
		got := call("get_logs", args, 200)
		if strings.Contains(got, "hidden-value") {
			t.Fatal("secret in output")
		}
		for _, want := range wants {
			if !strings.Contains(got, want) {
				t.Fatalf("want %q in %s", want, got)
			}
		}
	}
	d.Update(settings, card{"is_reachable": false})
	check("application", r, card{}, "server_unreachable", "next_tools", "get_application")
	d.Update(settings, card{"is_reachable": true})
	check("application", r, card{}, "no_container")
	rows = `{"ID":"old","State":"restarting","Labels":"com.docker.compose.service=web"}`
	logs = "2026-12-17T21:00:00Z first\n2026-12-17T21:00:01Z password=hidden-value\n"
	check("application", r, card{"since": "2h", "lines": 5, "show_timestamps": true}, `"truncated":false`, `"returned_lines":2`, "2026-12-17T21:00:00Z first")
	if !strings.Contains(command, "docker logs -n 6 --timestamps --since '2h' 'old'") {
		t.Fatal(command)
	}
	for n, want := range map[int]string{-1: "101", 0: "101", 501: "501"} {
		check("application", r, card{"lines": n}, `"returned_lines":2`)
		if !strings.Contains(command, "timeout -k 5s 30s docker logs -n "+want+" ") {
			t.Fatal(n, command)
		}
	}
	rows += "\n" + `{"ID":"new","State":"running","Labels":"com.docker.compose.service=web"}`
	check("application", r, card{"lines": 1, "until": "2026-12-17T22:00:00Z"}, `"truncated":true`, `"first_timestamp":"2026-12-17T21:00:01Z"`, "password=")
	if !strings.Contains(command, "--until '2026-12-17T22:00:00Z' 'new' 2>&1 | tail -n 2") {
		t.Fatal(command)
	}
	for _, k := range []string{"since", "until"} {
		check("application", r, card{k: "bad time"}, k+" must be")
		if command != "" {
			t.Fatal(command)
		}
	}
	rows += "\n" + `{"ID":"backend","State":"running","Labels":"com.docker.compose.service=api"}`
	check("application", r, card{}, "multiple_containers", `"service_name":"api"`, `"service_name":"web"`)
	check("application", r, card{"service_name": "other"}, "service_not_found", "choices")
	check("application", r, card{"service_name": "api"}, "password=")
	if !strings.Contains(command, "'backend'") {
		t.Fatal(command)
	}
	broken = true
	check("application", r, card{"service_name": "api"}, "log_fetch_failed", "failure")
	broken = false
	db := d.Create("standalone_postgresqls", card{"name": "postgres", "environment_id": e.ID(), "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "postgres_password": "hidden-value"})
	check("database", db, card{}, "no_container")
	inspect = `{"Status":"exited"}`
	logs = "plain hidden-value"
	check("database", db, card{}, "plain")
	broken = true
	check("database", db, card{}, "log_fetch_failed")
	broken = false
	svc := d.Create("services", card{"docker_compose_raw": "services: {}", "name": "svc", "environment_id": e.ID(), "server_id": 0})
	part := d.Create("service_applications", card{"name": "web", "service_id": svc.ID()})
	inspect = `{"Status":"restarting"}`
	logs = "restarting"
	check("service", svc, card{}, "restarting")
	check("service_application", part, card{}, "restarting")
	d.Create("service_databases", card{"name": "data", "service_id": svc.ID()})
	check("service", svc, card{}, "multiple_containers", part.UUID(), "service_database")
}

// Exercise every fixed method/path combination through the MCP transport,
// replacing the last handler so the test cannot deploy or remove anything.
func TestMCPLogsViaREST(t *testing.T) {
	a := apptest.New(t)
	s := New(a)
	a.UpdateSettings(card{"is_api_enabled": true, "is_mcp_server_enabled": true})
	token, _ := CreateToken(a.DB, 0, 0, "logs", []string{"root"}, nil)
	p := a.DB.Create("projects", card{"name": "test", "team_id": 0})
	e := a.DB.One("environments", "project_id = ?", p.ID())
	r := a.DB.Create("applications", card{"name": "web", "build_pack": "static", "git_repository": "demo", "git_branch": "main", "ports_exposes": "80", "environment_id": e.ID()})
	a.DB.Update(r, card{"destination_type": app.Class("standalone_dockers"), "destination_id": 0})
	a.DB.Exec("UPDATE server_settings SET is_reachable=1 WHERE server_id=0")
	// Isolate the test from an installed application route and any real remote.
	s.routes = router{}
	s.on("GET /applications/{uuid}/logs", "read:sensitive", func(c *Ctx) (int, any) {
		if c.Str("lines") != "2" || c.Param("uuid") != r.UUID() {
			t.Fatal(c.In)
		}
		return 200, card{"logs": "old\n2026-01-01T02:00:00Z password=hidden-value\n", "private_key": "hidden-key"}
	})
	raw := store.AppendJSON(nil, card{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": card{"name": "get_logs", "arguments": card{"resource": "application", "uuid": r.UUID(), "lines": 1}}})
	req := httptest.NewRequest("POST", "/mcp", strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	body := w.Body.String()
	if w.Code != 200 || strings.Contains(body, "hidden-") || !strings.Contains(body, "password=") || !strings.Contains(body, "truncated") {
		t.Fatal(body)
	}
}

// Exercise every fixed method/path combination through the MCP transport,
// replacing the last handler so the test cannot deploy or remove anything.
func TestMCPRoutes(t *testing.T) {
	a := apptest.New(t)
	s := New(a)
	a.UpdateSettings(card{"is_api_enabled": true, "is_mcp_server_enabled": true})
	token, _ := CreateToken(a.DB, 0, 0, "bridge", []string{"root"}, nil)
	read, _ := CreateToken(a.DB, 0, 0, "read", []string{"read"}, nil)
	deploy, _ := CreateToken(a.DB, 0, 0, "deploy", []string{"deploy"}, nil)
	for _, tool := range mcp.Tools {
		if len(tool.Actions) == 0 {
			continue
		}
		t.Run(tool.Name, func(t *testing.T) {
			for _, action := range tool.Actions {
				paths := action.Paths
				if paths == nil {
					paths = map[string]string{"": action.Path}
				}
				for resource, pattern := range paths {
					args := card{"action": action.Name, "confirm": true, "data": card{"probe": "expected"}}
					if resource != "" {
						args["resource"] = resource
					}
					path := placeholder.ReplaceAllStringFunc(pattern, func(k string) string { args[k[1:len(k)-1]] = "example"; return "example" })
					route, _, _ := s.routes.find(action.Method, "/"+path)
					if route == nil || route.ui || route.noAuth {
						t.Errorf("route unavailable: %s %s", action.Method, pattern)
						continue
					}
					handler := route.run
					route.run = func(c *Ctx) (int, any) { return 200, card{"probe": c.Str("probe"), "secret": "never-print-this"} }
					call := func(token string) *httptest.ResponseRecorder {
						raw := store.AppendJSON(nil, card{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": card{"name": tool.Name, "arguments": args}})
						req := httptest.NewRequest("POST", "/mcp", strings.NewReader(string(raw)))
						req.Header.Set("Content-Type", "application/json")
						req.Header.Set("Authorization", "Bearer "+token)
						w := httptest.NewRecorder()
						s.ServeHTTP(w, req)
						return w
					}
					denied := read
					if action.Ability == "read" {
						denied = deploy
					}
					if w := call(denied); strings.Contains(w.Body.String(), "expected") {
						t.Errorf("%s %s accepted missing ability", action.Method, pattern)
					}
					if action.Confirm {
						args["confirm"] = false
						if w := call(token); !strings.Contains(w.Body.String(), "requires confirm=true") {
							t.Errorf("%s %s accepted without confirmation", action.Method, pattern)
						}
						args["confirm"] = true
					}
					w := call(token)
					route.run = handler
					if w.Code != 200 || !strings.Contains(w.Body.String(), "expected") || strings.Contains(w.Body.String(), "never-print-this") {
						t.Errorf("%s %s: %s", action.Method, pattern, w.Body)
					}
				}
			}
		})
	}
}

func TestCommonTools(t *testing.T) {
	s, invoke := mcpClient(t)
	d := s.DB
	p := d.Create("projects", card{"name": "Coast", "team_id": 0})
	e := d.One("environments", "project_id = ?", p.ID())
	r := d.Create("applications", card{"name": "Ocean", "status": "exited", "environment_id": e.ID(), "build_pack": "dockerimage", "git_repository": "", "git_branch": "", "destination_type": "App\\Models\\StandaloneDocker", "destination_id": 0})
	call := func(tool string, args card, want string) {
		t.Helper()
		text := invoke(tool, args, 200)
		if !strings.Contains(text, want) || strings.Contains(text, "hidden-value") {
			t.Errorf("%s returned %.240s", tool, text)
		}
	}
	read := card{"resource": "application", "uuid": r.UUID()}
	create := func(tool string, data card) {
		t.Helper()
		call(tool, card{"resource": "application", "uuid": r.UUID(), "action": "create", "data": data}, "data")
	}
	call("list_projects", card{}, "Coast")
	call("get_environment", card{"project_uuid": p.UUID(), "environment_name_or_uuid": e.UUID()}, "Ocean")
	call("list_resources", card{}, "Ocean")
	call("search_resources", card{"query": "Oce"}, "Ocean")
	call("list_unhealthy_resources", card{}, "Ocean")
	for _, key := range []string{`"sample_only":true`, `"sample_per_type":3`, "samples", "summary", "applications", "servers", "services", "databases", "Ocean"} {
		call("list_unhealthy_resources", card{"sample_only": true, "sample_per_type": 3}, key)
	}
	create("manage_env", card{"key": "EXAMPLE", "value": "hidden-value", "is_shown_once": true})
	call("list_env_keys", read, "EXAMPLE")
	call("get_env_values", card{"resource": "application", "uuid": r.UUID(), "action": "list"}, "EXAMPLE")
	call("manage_shared_env", card{"resource": "project", "uuid": p.UUID(), "action": "create", "data": card{"key": "SHARED", "value": "hidden-value"}}, "data")
	call("list_shared_env_keys", card{"scope": "project", "uuid": p.UUID()}, "SHARED")
	call("manage_tags", card{"resource": "application", "uuid": r.UUID(), "action": "attach", "data": card{"tag_name": "blue"}}, "data")
	call("list_tags", card{}, "blue")
	call("list_resource_tags", read, "blue")
	create("manage_storage", card{"type": "persistent", "name": "state", "mount_path": "/state"})
	call("list_storages", read, "/state")
	create("manage_scheduled_task", card{"name": "Nightly", "frequency": "daily", "command": "true", "enabled": false})
	call("list_scheduled_tasks", read, "Nightly")
	if task := d.One("scheduled_tasks", "name='Nightly'"); task != nil {
		d.Create("scheduled_task_executions", card{"scheduled_task_id": task.ID(), "status": "success"})
		call("list_scheduled_task_executions", card{"resource": "application", "uuid": r.UUID(), "task_uuid": task.UUID()}, "success")
	} else {
		t.Error("missing task")
	}
	call("manage_dns", card{"resource": "application", "uuid": r.UUID(), "action": "status"}, "hostnames")
	call("manage_secret_manager", card{"resource": "application", "uuid": r.UUID(), "action": "get"}, "linked")
}

func TestDatabaseMCP(t *testing.T) {
	a, invoke := mcpClient(t)
	p := a.DB.Create("projects", card{"team_id": 0, "name": "harbor"})
	check := func(name string, args card, want string) {
		t.Helper()
		result := invoke(name, args, 200)
		if !strings.Contains(result, want) || strings.Contains(result, "private-password") {
			t.Fatalf("%s: %.300s", name, result)
		}
	}
	check("create_database", card{"action": "postgresql", "data": card{"name": "inventory", "project_uuid": p.UUID(), "server_uuid": a.DB.Find("servers", 0).UUID(), "environment_name": "production", "postgres_password": "private-password"}}, "uuid")
	r := a.DB.One("standalone_postgresqls", "name='inventory'")
	check("get_database", card{"uuid": r.UUID()}, "inventory")
	check("list_databases", card{}, "inventory")
	check("manage_database", card{"action": "update", "uuid": r.UUID(), "data": card{"description": "updated"}}, "updated")
	check("manage_backup", card{"action": "create", "uuid": r.UUID(), "data": card{"frequency": "daily"}}, "uuid")
	b := a.DB.One("scheduled_database_backups", "database_id=?", r.ID())
	check("list_database_backups", card{"uuid": r.UUID()}, "daily")
	check("list_backup_executions", card{"database_uuid": r.UUID(), "scheduled_backup_uuid": b.UUID()}, "executions")
	check("manage_s3_storage", card{"action": "create", "data": card{"name": "remote", "secret": "private-password", "key": "test", "endpoint": "https://s3.amazonaws.com", "region": "us-east-1", "bucket": "example"}}, "uuid")
	check("manage_s3_storage", card{"action": "list"}, "remote")
	x := a.DB.Create("activity_log", card{"description": "Database import", "subject_type": app.Class(r.T.Name), "subject_id": r.ID(), "properties": card{"operation": "database_import", "type_uuid": r.UUID(), "team_id": 0, "status": "finished"}})
	check("get_database_import", card{"action": "get", "resource": "database", "uuid": r.UUID(), "activity_id": x.ID()}, "finished")
	check("list_storages", card{"resource": "database", "uuid": r.UUID()}, "postgres")
	vol := a.DB.One("local_persistent_volumes", "resource_type=? AND resource_id=?", app.Class(r.T.Name), r.ID())
	check("manage_storage", card{"action": "set_backup", "resource": "database", "uuid": r.UUID(), "storage_uuid": vol.UUID(), "data": card{"frequency": "daily"}}, "created")
	stack := a.DB.Create("services", card{"name": "stack", "environment_id": r.Get("environment_id"), "server_id": 0, "docker_compose_raw": "services: {db: {image: postgres}}"})
	db := a.DB.Create("service_databases", card{"name": "store", "service_id": stack.ID(), "image": "postgres:16"})
	check("list_service_databases", card{"uuid": stack.UUID()}, "store")
	check("get_service_database", card{"service_uuid": stack.UUID(), "uuid": db.UUID()}, "store")
	check("control", card{"resource": "database", "action": "start", "uuid": r.UUID()}, "queued")
	check("control", card{"resource": "database", "action": "restart", "uuid": r.UUID()}, "already in progress")
}

func TestMCPServices(t *testing.T) {
	a, call := mcpClient(t)
	a.UpdateSettings(card{"public_ipv4": "8.8.8.8"})
	a.Remote = &apptest.Remote{}
	db := a.DB
	p := db.Create("projects", card{"name": "mcp", "team_id": 0})
	host := db.Find("servers", 0)
	templates := call("list_service_templates", card{"search": " UmAMI "}, 200)
	if !strings.Contains(templates, `"type":"umami"`) || strings.Contains(templates, "compose:") {
		t.Fatal(templates)
	}
	create := call("create_service", card{"action": "template", "data": card{"project_uuid": p.UUID(), "server_uuid": host.UUID(), "environment_name": "production", "type": "umami", "name": "stack"}}, 200)
	r := db.One("services", "name=?", "stack")
	if r == nil || !strings.Contains(create, r.UUID()) {
		t.Fatal(create)
	}
	if got := call("list_services", card{"project_uuid": p.UUID(), "name": "STACK"}, 200); !strings.Contains(got, r.UUID()) || !strings.Contains(got, "status") {
		t.Fatal(got)
	}
	if got := call("get_service", card{"uuid": r.UUID()}, 200); !strings.Contains(got, r.UUID()) {
		t.Fatal(got)
	}
	for _, kind := range []string{"application", "database"} {
		part := db.One("service_"+kind+"s", "service_id=?", r.ID())
		if got := call("list_service_"+kind+"s", card{"uuid": r.UUID()}, 200); !strings.Contains(got, part.UUID()) {
			t.Fatal(got)
		}
		if got := call("get_service_"+kind, card{"service_uuid": r.UUID(), "uuid": part.UUID()}, 200); !strings.Contains(got, part.UUID()) {
			t.Fatal(got)
		}
	}
	token := db.Create("integration_tokens", card{"team_id": 0, "name": "test", "token": "dummy", "capabilities": []string{"dns"}, "provider": "cloudflare"})
	db.Create("dns_provider_zones", card{"integration_token_id": token.ID(), "provider_zone_id": "zone", "name": "example.test"})
	part := db.One("service_applications", "service_id=?", r.ID())
	if got := call("manage_service", card{"action": "update_application", "uuid": r.UUID(), "app_uuid": part.UUID(), "data": card{"url": "https://web.example.test"}}, 200); db.Value("SELECT 1 FROM jobs WHERE kind='configure_dns_record' AND args LIKE '%web.example.test%'") == nil {
		t.Fatal(got)
	}
	if got := call("manage_service", card{"action": "update", "uuid": r.UUID(), "data": card{"name": "renamed"}}, 200); db.Find("services", r.ID()).Str("name") != "renamed" {
		t.Fatal(got)
	}
	if got := call("manage_service", card{"action": "delete", "uuid": r.UUID()}, 200); !strings.Contains(got, "confirm=true") {
		t.Fatal(got)
	}
}

func TestMCPAccess(t *testing.T) {
	s, invoke := mcpClient(t)
	d := s.DB
	member := d.Create("users", card{"name": "member", "email": "member@example.org", "password": "x"})
	d.Create("team_user", card{"team_id": 0, "user_id": member.ID(), "role": "member"})
	other := d.Create("teams", card{"name": "other"})
	d.Create("team_user", card{"team_id": other.ID(), "user_id": 0, "role": "owner"})
	project := d.Create("projects", card{"name": "private", "team_id": other.ID()})
	root, _ := CreateToken(d, 0, 0, "test", []string{"root"}, nil)
	read, _ := CreateToken(d, 0, 0, "test", []string{"read"}, nil)
	outside, _ := CreateToken(d, 0, other.ID(), "test", []string{"root"}, nil)
	limited, _ := CreateToken(d, member.ID(), 0, "test", []string{"write", "read"}, nil)
	send := func(path, token, method string, params card, want int) string {
		t.Helper()
		body := store.AppendJSON(nil, card{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
		req := httptest.NewRequest("POST", path, strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s %d want %d: %.190s", path, w.Code, want, w.Body)
		}
		return w.Body.String()
	}
	s.UpdateSettings(card{"is_api_enabled": false, "is_mcp_server_enabled": false})
	invoke("list_projects", nil, 404)
	for _, action := range []string{"enable", "disable", "enable"} {
		path := "/api/v1/mcp/" + action
		for token, status := range map[string]int{"": 401, read: 403, outside: 403} {
			send(path, token, "", nil, status)
		}
		s.UpdateSettings(card{"allowed_ips": "203.0.113.1"})
		send(path, root, "", nil, 403)
		s.UpdateSettings(card{"allowed_ips": "192.0.2.1"})
		send(path, root, "", nil, 200)
		if s.Settings().Bool("is_mcp_server_enabled") != (action == "enable") {
			t.Fatal(action)
		}
	}
	send("/mcp", "", "ping", nil, 401)
	send("/mcp", root, "ping", nil, 200)
	s.UpdateSettings(card{"allowed_ips": "203.0.113.1"})
	send("/mcp", root, "ping", nil, 403)
	s.UpdateSettings(card{"allowed_ips": ""})
	tools := send("/mcp", read, "tools/list", nil, 200)
	if !strings.Contains(tools, `"name":"coolify_help"`) || strings.Contains(tools, `"name":"control"`) {
		t.Fatal("read tool visibility")
	}
	for _, name := range []string{"control", "manage_project"} {
		if text := send("/mcp", read, "tools/call", card{"name": name}, 400); !strings.Contains(text, "not found") {
			t.Fatal(text)
		}
	}
	text := send("/mcp", limited, "tools/call", card{"name": "manage_project", "arguments": card{"action": "create", "data": card{"name": "forbidden"}}}, 403)
	if d.Exists("projects", "name='forbidden'") {
		t.Fatal(text)
	}
	for _, tc := range []struct{ action, id, want string }{
		{"create", "", "name"}, {"update", project.UUID(), "not found"}, {"delete", project.UUID(), "not found"}, {"delete", "../teams", "invalid characters"}, {"unknown", "", "action must be one of"},
	} {
		name := "updated"
		if tc.action == "create" {
			name = ""
		}
		text := invoke("manage_project", card{"action": tc.action, "uuid": tc.id, "confirm": true, "data": card{"name": name}}, 200)
		if !strings.Contains(text, tc.want) {
			t.Error(tc.action, text)
		}
	}
	if !strings.Contains(invoke("manage_project", card{"action": "create", "data": card{"name": "api off"}}, 200), "uuid") || !d.Exists("projects", "name='api off' AND team_id=0") {
		t.Fatal("MCP requires REST switch")
	}
	if !strings.Contains(invoke("coolify_help", nil, 200), "search_resources") {
		t.Fatal("missing help")
	}
	if !strings.Contains(invoke("control", card{"resource": "application", "action": "stop", "uuid": "test"}, 200), "confirm=true") {
		t.Fatal("stop without confirm")
	}
	// The token selects the team even when its owner belongs to both.
	for _, tc := range []struct {
		token string
		want  bool
	}{{outside, true}, {root, false}, {read, false}} {
		text := send("/mcp", tc.token, "tools/call", card{"name": "list_projects", "arguments": card{}}, 200)
		if strings.Contains(text, project.UUID()) != tc.want {
			t.Error("wrong project scope", text)
		}
	}
	for _, tool := range mcp.Tools {
		for _, action := range tool.Actions {
			params := card{"name": tool.Name, "arguments": card{"action": action.Name, "confirm": false}}
			if action.Confirm {
				if got := send("/mcp", root, "tools/call", params, 200); !strings.Contains(got, "confirm=true") {
					t.Error(tool.Name, action.Name, got)
				}
			}
			if action.Ability == "read" {
				continue
			}
			visible := slices.ContainsFunc(tool.Actions, func(a mcpAction) bool { return a.Ability == "read" })
			status, want := 400, "not found"
			if visible {
				status, want = 200, "Missing required permissions"
			}
			if got := send("/mcp", read, "tools/call", params, status); !strings.Contains(got, want) {
				t.Error(tool.Name, action.Name, got)
			}
		}
	}
	d.Exec("DELETE FROM team_user WHERE team_id=? AND user_id=0", other.ID())
	send("/mcp", outside, "tools/list", nil, 401)
	s.FailedLimit = 2
	for _, want := range []int{401, 401, 429} {
		send("/mcp", "invalid", "ping", nil, want)
	}
}

func TestMCPLimits(t *testing.T) {
	s, invoke := mcpClient(t)
	s.RateLimit = 2
	for _, want := range []int{200, 200, 429} {
		invoke("manage_project", card{"action": "create", "data": card{"name": store.NewID()}}, want)
	}
	if s.DB.Count("projects", "team_id=0") != 2 {
		t.Error("expected two writes")
	}
}

func TestMCPOverview(t *testing.T) {
	s, call := mcpClient(t)
	d := s.DB
	p := d.Create("projects", card{"team_id": 0, "name": "example"})
	e := d.One("environments", "project_id=?", p.ID())
	r := d.Create("applications", card{"name": "demo", "environment_id": e.ID(), "build_pack": "dockerimage", "git_repository": "", "git_branch": "", "destination_id": 0, "destination_type": app.Class("standalone_dockers")})
	d.Create("application_deployment_queues", card{"application_id": r.ID(), "deployment_uuid": "queued"})
	result := call("get_infrastructure_overview", card{}, 200)
	for _, v := range []string{`"open_deployments":1`, `"applications":1`, `"tool":"list_unhealthy_resources"`} {
		if !strings.Contains(result, v) {
			t.Error(result)
			break
		}
	}
	if result := call("list_team_members", card{}, 200); !strings.Contains(result, `"role":"owner"`) {
		t.Error(result)
	}
	if result := call("control", card{"resource": "application", "action": "stop", "uuid": r.UUID()}, 200); !strings.Contains(result, "confirm=true") {
		t.Error(result)
	}
	if result := call("get_server_metrics", card{"server_uuid": d.Find("servers", 0).UUID()}, 200); !strings.Contains(result, "not enabled") {
		t.Error(result)
	}
}

func TestMCPContainerLogs(t *testing.T) {
	s, call := mcpClient(t)
	d := s.DB
	p := d.Create("projects", card{"team_id": 0, "name": "demo"})
	e := d.One("environments", "project_id=?", p.ID())
	r := d.Create("applications", card{"environment_id": e.ID(), "build_pack": "dockercompose", "name": "demo", "git_branch": "main", "git_repository": "demo", "destination_type": app.Class("standalone_dockers"), "destination_id": 0})
	args := card{"resource": "application", "uuid": r.UUID(), "lines": 1}
	check := func(want ...string) {
		t.Helper()
		out := call("get_logs", args, 200)
		for _, v := range want {
			if !strings.Contains(out, v) {
				t.Fatal(v, out)
			}
		}
		if strings.Contains(out, "hidden-value") {
			t.Fatal("leaked value")
		}
	}
	d.Exec("UPDATE server_settings SET is_reachable=0 WHERE server_id=0")
	check("server_unreachable", "next_tools", "list_deployments", "control")
	d.Exec("UPDATE server_settings SET is_reachable=1 WHERE server_id=0")
	containers := ""
	cmd := ""
	s.Remote = &apptest.Remote{Reply: func(q string) remote.Result {
		if strings.Contains(q, "docker ps") {
			return remote.Result{Stdout: containers}
		}
		cmd = q
		return remote.Result{Stdout: "old\n2026-01-01T01:00:00Z password=hidden-value\n"}
	}}
	check("no_container")
	containers = `{"ID":"a","State":"restarting","Labels":"com.docker.compose.service=web"}
{"ID":"b","State":"running","Labels":"com.docker.compose.service=api"}`
	check("multiple_containers", "choices", "api", "web")
	args["service_name"] = "missing"
	check("service_not_found", "choices")
	args["service_name"] = "web"
	args["until"] = "2h"
	check("password=", "2026-01-01T01:00:00Z", "truncated")
	if !strings.Contains(cmd, "--until '2h'") || !strings.Contains(cmd, "'a'") || !strings.Contains(cmd, "tail -n 2") {
		t.Fatal(cmd)
	}
	delete(args, "until")
	delete(args, "service_name")
	d.Update(r, card{"build_pack": "static"})
	check("password=")
	if !strings.Contains(cmd, "'b'") || !strings.Contains(cmd, "logs -n 2") {
		t.Fatal(cmd)
	}
}

func TestPublicHealth(t *testing.T) {
	s := New(apptest.New(t))
	for _, path := range []string{"/api/health", "/api/v1/health"} {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 || w.Body.String() != "OK" || w.Header().Get("X-Coolify-Version") != "" || w.Header().Get("X-Version") != "" {
			t.Fatal(w)
		}
	}
}

func TestMCPAccessLimits(t *testing.T) {
	s, call := mcpClient(t)
	s.UpdateSettings(card{"is_api_enabled": false})
	s.RateLimit = 1
	if result := call("deploy", card{"uuid": "test", "pull_request_id": 2147483648}, 200); !strings.Contains(result, "2147483647") {
		t.Fatal(result)
	}
	call("list_projects", card{}, 429)
	s.FailedLimit = 1
	for _, want := range []int{401, 429} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/mcp", strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer invalid")
		s.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatal(w.Code, w.Body)
		}
	}
}

func TestMCPResourceActions(t *testing.T) {
	for _, kind := range []string{"application", "service", "database"} {
		for _, status := range []string{"running:healthy", "running:unhealthy", "exited:unhealthy"} {
			actions := resourceActions(kind, "demo", status)
			if kind == "application" {
				actions = applicationActions("demo", status)
			}
			raw, _ := json.Marshal(actions)
			running := strings.HasPrefix(status, "running:")
			for key, want := range map[string]bool{"get_logs": running, "restart": running, "start": !running, "stop": kind == "application" && running, "deploy": kind == "application" && !running} {
				if strings.Contains(string(raw), `"`+key+`"`) != want {
					t.Error(kind, status, key, string(raw))
				}
			}
		}
	}
}

func TestMCPProjections(t *testing.T) {
	s, call := mcpClient(t)
	d := s.DB
	p := d.Create("projects", card{"team_id": 0, "name": "Test"})
	e := d.One("environments", "project_id=?", p.ID())
	svc := d.Create("services", card{"name": "Stack", "server_id": 0, "environment_id": e.ID(), "docker_compose_raw": "services: {}"})
	appPart := d.Create("service_applications", card{"service_id": svc.ID(), "name": "api", "image": "api:1"})
	dbPart := d.Create("service_databases", card{"service_id": svc.ID(), "name": "data", "image": "postgres:16"})
	d.Create("local_persistent_volumes", card{"resource_id": dbPart.ID(), "resource_type": app.Class("service_databases"), "name": "data", "mount_path": "/db"})
	r := d.Create("standalone_postgresqls", card{"name": "db", "postgres_password": "hidden-fixture", "environment_id": e.ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": 0})
	b := d.Create("scheduled_database_backups", card{"database_type": app.Class(r.T.Name), "database_id": r.ID(), "team_id": 0, "frequency": "daily"})
	for range 2 {
		d.Create("scheduled_database_backup_executions", card{"scheduled_database_backup_id": b.ID(), "status": "success", "message": "password=hidden-fixture"})
	}
	request := func(name string, args card) card {
		t.Helper()
		text := call(name, args, 200)
		var out card
		if strings.Contains(text, "hidden-fixture") || json.Unmarshal([]byte(text), &out) != nil || object(out["data"]) == nil {
			t.Fatalf("%s %.160s", name, text)
		}
		return out
	}
	fields := func(row card, keys string) {
		t.Helper()
		if len(row) != len(strings.Fields(keys)) {
			t.Errorf("expected %s, got %v", keys, slices.Sorted(maps.Keys(row)))
		}
		for _, key := range strings.Fields(keys) {
			if _, ok := row[key]; !ok {
				t.Error("missing", key)
			}
		}
	}
	first := func(row card, key string) card {
		t.Helper()
		items, _ := row[key].([]any)
		if len(items) == 0 {
			t.Fatal("empty", key)
		}
		return object(items[0])
	}
	for _, tc := range []struct{ kind, id, summary, extra string }{
		{"application", appPart.UUID(), "fqdn image", "required_fqdn is_log_drain_enabled is_include_timestamps is_gzip_enabled is_stripprefix_enabled"},
		{"database", dbPart.UUID(), "image", "public_port is_public is_log_drain_enabled is_include_timestamps is_gzip_enabled is_stripprefix_enabled custom_type"},
	} {
		list := object(request("list_service_"+tc.kind+"s", card{"uuid": svc.UUID()})["data"])
		fields(list, "service_uuid "+tc.kind+"s")
		fields(first(list, tc.kind+"s"), "uuid name human_name status "+tc.summary)
		detail := request("get_service_"+tc.kind, card{"service_uuid": svc.UUID(), "uuid": tc.id})
		fields(object(detail["data"]), "uuid service_uuid name human_name description status fqdn ports exposes image exclude_from_status "+tc.extra+" last_online_at created_at updated_at")
		if first(detail, "_actions")["tool"] != "get_logs" {
			t.Error(tc.kind)
		}
	}
	for kind, id := range map[string]string{"service": svc.UUID(), "database": r.UUID()} {
		out := request("get_"+kind, card{"uuid": id})
		if first(out, "_actions")["tool"] != "get_"+kind {
			t.Error(kind)
		}
		for _, key := range strings.Fields("server destination applications databases environment_variables internal_db_url postgres_password") {
			if _, ok := object(out["data"])[key]; ok {
				t.Error(kind, key)
			}
		}
	}
	mounts := object(request("list_storages", card{"resource": "service", "uuid": svc.UUID()})["data"])
	volume := first(mounts, "persistent_storages")
	fields(volume, "uuid name mount_path host_path owner")
	if volume["owner"] != "service_database:"+dbPart.UUID() {
		t.Error(volume)
	}
	backups := object(request("list_database_backups", card{"uuid": r.UUID()})["data"])
	fields(first(backups, "backups"), "uuid enabled frequency database_backup_retention_amount_locally save_s3 s3_storage_uuid s3_storage_uuids created_at updated_at")
	runs := request("list_backup_executions", card{"database_uuid": r.UUID(), "scheduled_backup_uuid": b.UUID(), "per_page": 1})
	fields(first(object(runs["data"]), "executions"), "uuid status message_included size filename created_at updated_at message")
	next := object(object(object(runs["_pagination"])["next"])["args"])
	if next["scheduled_backup_uuid"] != b.UUID() || next["page"] != float64(2) {
		t.Error(next)
	}
}

func TestRestoreServerIP(t *testing.T) {
	s, invoke := mcpClient(t)
	d := s.DB
	other := d.Create("teams", card{"name": "Other"})
	for _, team := range []int64{0, other.ID()} {
		h := d.Create("servers", card{"name": "machine", "team_id": team, "ip": "1.2.3.4", "private_key_id": 0})
		d.Update(h, card{"ip_previous": "192.0.2.15"})
		call := func() string {
			return invoke("manage_server", card{"action": "restore_previous_ip", "uuid": h.UUID()}, 200)
		}
		if team == 0 {
			taken := d.Create("servers", card{"team_id": other.ID(), "name": "taken", "ip": h.Str("ip_previous"), "private_key_id": 0})
			if result := call(); !strings.Contains(result, "cannot be restored") || d.Find("servers", h.ID()).Str("ip") != "1.2.3.4" {
				t.Fatal(result)
			}
			d.Update(taken, card{"ip": "192.0.2.16"})
		}
		result := call()
		if team != 0 {
			if d.Find("servers", h.ID()).Str("ip") != "1.2.3.4" || !strings.Contains(strings.ToLower(result), "not found") {
				t.Fatal(result)
			}
			continue
		}
		if d.Find("servers", h.ID()).Str("ip") != "192.0.2.15" || !strings.Contains(result, "Validation started") || d.Value("SELECT count(*) FROM jobs WHERE kind='validate_server'") != int64(1) {
			t.Fatal(result)
		}
		if result = call(); !strings.Contains(result, "cannot be restored") {
			t.Fatal(result)
		}
	}
}

func TestMCPEndpoint(t *testing.T) {
	s, call := mcpClient(t)
	d := s.DB
	token, _ := CreateToken(d, 0, 0, "mcp", []string{"root"}, nil)
	request := func(method string, params card, want int) card {
		t.Helper()
		raw := store.AppendJSON(nil, card{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
		req := httptest.NewRequest("POST", "/mcp", strings.NewReader(string(raw)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("MCP-Protocol-Version", "2026-07-28")
		req.Header.Set("Mcp-Method", method)
		if name, ok := params["name"].(string); ok {
			req.Header.Set("Mcp-Name", name)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		var reply card
		if w.Code != want || json.Unmarshal(w.Body.Bytes(), &reply) != nil {
			t.Fatalf("%s %d %.150s", method, w.Code, w.Body.String())
		}
		return object(reply["result"])
	}
	team := d.Find("teams", 0)
	d.Update(team, card{"is_mcp_server_enabled": false})
	request("ping", nil, 403)
	d.Update(team, card{"is_mcp_server_enabled": true})
	for in, want := range map[string]string{"2025-06-18": "2025-06-18", "2026-07-28": "2025-11-25"} {
		if got := request("initialize", card{"protocolVersion": in}, 200)["protocolVersion"]; got != want {
			t.Fatal(in, got)
		}
	}
	tools := request("tools/list", nil, 200)["tools"].([]any)
	for _, tool := range tools {
		v := object(tool)
		name := v["name"].(string)
		write := slices.ContainsFunc(strings.Fields("manage_ create_ rollback_ docker_cleanup cloud_provider control deploy cancel_deployment"), func(prefix string) bool { return strings.HasPrefix(name, prefix) })
		annotations := object(v["annotations"])
		if annotations["readOnlyHint"] != !write || write && annotations["destructiveHint"] != true {
			t.Error(name, annotations)
		}
	}
	for _, name := range []string{"Oak", "Ash", "Elm"} {
		d.Create("projects", card{"team_id": 0, "name": name})
	}
	for _, size := range []int{2, 500} {
		var result card
		if err := json.Unmarshal([]byte(call("list_projects", card{"per_page": size}, 200)), &result); err != nil {
			t.Fatal(err)
		}
		page := object(result["_pagination"])
		if page["total"] != float64(3) || page["per_page"] != float64(min(100, size)) || len(result["data"].([]any)) != min(3, size) || size == 2 && object(object(page["next"])["args"])["page"] != float64(2) {
			t.Fatal(page)
		}
	}
	call("get_server", card{"uuid": "missing-server"}, 200)
	call("get_server", card{"uuid": "https://admin:private-value" + strings.Repeat("x", 400) + "@example.test/"}, 200)
	token, _ = CreateToken(d, 0, 0, "no-read", []string{"deploy"}, nil)
	if result := request("tools/call", card{"name": "list_projects", "arguments": card{}}, 200); result["isError"] != true {
		t.Fatal(result)
	}
	for _, pair := range []struct{ tool, outcome string }{{"list_projects", "success"}, {"list_projects", "denied"}, {"get_server", "error"}} {
		if !d.Exists("audit_events", "event='mcp.tool.called' AND team_id=0 AND json_extract(metadata,'$.tool')=? AND json_extract(metadata,'$.outcome')=?", pair.tool, pair.outcome) {
			t.Error(pair)
		}
	}
	if !d.Exists("audit_events", "event='mcp.tool.called' AND resource_uuid='missing-server'") || d.Exists("audit_events", "length(resource_uuid)>255 OR metadata LIKE '%private-value%' OR resource_uuid LIKE '%private-value%'") {
		t.Error("unsafe or missing audited resource")
	}
}

func TestMCPApplicationActions(t *testing.T) {
	s, call := mcpClient(t)
	s.Remote = &apptest.Remote{}
	d := s.DB
	p := d.Create("projects", card{"name": "Apps", "team_id": 0})
	e := d.One("environments", "project_id=?", p.ID())
	create := card{"project_uuid": p.UUID(), "environment_uuid": e.UUID(), "server_uuid": d.Find("servers", 0).UUID(), "docker_registry_image_name": "nginx", "docker_registry_image_tag": "latest", "ports_exposes": "80", "autogenerate_domain": false, "name": "mcp-created"}
	got := call("create_application", card{"action": "docker_image", "data": create}, 200)
	r := d.One("applications", "name='mcp-created'")
	if r == nil || !strings.Contains(got, r.UUID()) || r.Int("environment_id") != e.ID() {
		t.Fatal(got)
	}
	for _, unused := range []any{"unused", 123, 1.5, false, nil, []any{"bad"}, card{"uuid": "bad"}} {
		d.Update(d.Find("applications", r.ID()), card{"name": "before"})
		out := call("manage_application", card{"action": "update", "uuid": r.UUID(), "destination_uuid": unused, "data": card{"name": "changed"}}, 200)
		_, array := unused.([]any)
		_, obj := unused.(card)
		if (d.Find("applications", r.ID()).Str("name") == "changed") == (array || obj) || strings.Contains(out, "destination_uuid must be a string") != (array || obj) {
			t.Fatal(unused, out)
		}
	}
	got = call("manage_application", card{"action": "clone", "uuid": r.UUID(), "data": card{"destination_uuid": d.Find("standalone_dockers", 0).UUID(), "name": "cloned"}}, 200)
	clone := d.One("applications", "name='cloned'")
	if clone == nil {
		t.Fatal(got)
	}
	target := d.Create("environments", card{"name": "staging", "project_id": p.ID()})
	got = call("manage_application", card{"action": "move", "uuid": clone.UUID(), "confirm": true, "data": card{"environment_uuid": target.UUID()}}, 200)
	if d.Find("applications", clone.ID()).Int("environment_id") != target.ID() {
		t.Fatal(got)
	}
	got = call("manage_application", card{"action": "delete", "uuid": clone.UUID(), "confirm": true}, 200)
	if d.Find("applications", clone.ID()) != nil {
		t.Fatal(got)
	}
	preview := card{"action": "create", "uuid": r.UUID(), "data": card{"pull_request_id": 7, "docker_tag": "pr-7", "instant_deploy": false}}
	got = call("manage_preview", preview, 200)
	pr := d.One("application_previews", "application_id=? AND pull_request_id=7", r.ID())
	if pr == nil {
		t.Fatal(got)
	}
	args := card{"action": "update", "uuid": r.UUID(), "pull_request_id": "7", "data": card{"domains": "https://pr7.example.com"}}
	got = call("manage_preview", args, 200)
	if !strings.Contains(call("get_application_preview", card{"action": "get", "uuid": r.UUID(), "pull_request_id": "7"}, 200), "pr7.example.com") {
		t.Fatal(got)
	}
	del := card{"action": "delete", "uuid": r.UUID(), "pull_request_id": "7"}
	if !strings.Contains(call("manage_preview", del, 200), "confirm=true") || d.Find("application_previews", pr.ID()) == nil {
		t.Fatal("unconfirmed deletion")
	}
	del["confirm"] = true
	if got = call("manage_preview", del, 200); d.Find("application_previews", pr.ID()) != nil {
		t.Fatal(got)
	}
	d.Create("application_deployment_queues", card{"application_id": r.ID(), "deployment_uuid": "mcp-rollback-source", "status": "finished", "commit": "abc1234"})
	rollback := card{"action": "rollback", "uuid": r.UUID(), "confirm": true, "data": card{"commit": "abc1234"}}
	if got = call("rollback_application", rollback, 200); !d.Exists("application_deployment_queues", `application_id=? AND rollback=1 AND "commit"='abc1234'`, r.ID()) {
		t.Fatal(got)
	}
	public := card{"project_uuid": p.UUID(), "environment_uuid": e.UUID(), "server_uuid": d.Find("servers", 0).UUID(), "git_repository": "https://gitlab.com/org/demo", "git_branch": "main", "build_pack": "static", "ports_exposes": "80", "autogenerate_domain": false, "name": "public-site"}
	got = call("create_application", card{"action": "public", "data": public}, 200)
	site := d.One("applications", "name='public-site'")
	if site == nil || site.Int("environment_id") != e.ID() || site.Int("destination_id") != 0 {
		t.Fatal(got)
	}
	host := d.Create("servers", card{"team_id": 0, "private_key_id": 0, "name": "extra", "ip": "192.0.2.1", "user": "root"})
	dest := d.One("standalone_dockers", "server_id=?", host.ID())
	add := card{"action": "add_server", "uuid": site.UUID(), "data": card{"destination_uuid": dest.UUID()}}
	got = call("manage_application", add, 200)
	if !d.Exists("additional_destinations", "application_id=? AND server_id=?", site.ID(), host.ID()) {
		t.Fatal(got)
	}
	got = call("manage_application", card{"action": "remove_server", "uuid": site.UUID(), "destination_uuid": dest.UUID(), "confirm": true}, 200)
	if d.Exists("additional_destinations", "application_id=?", site.ID()) {
		t.Fatal(got)
	}
	other := d.Create("teams", card{"name": "away"})
	d.Update(host, card{"team_id": other.ID()})
	got = call("manage_application", add, 200)
	if d.Exists("additional_destinations", "application_id=?", site.ID()) {
		t.Fatal(got)
	}
	d.Update(p, card{"team_id": other.ID()})
	for name, params := range map[string]card{
		"manage_preview":       preview,
		"rollback_application": rollback,
		"manage_application":   {"action": "update", "uuid": r.UUID(), "data": card{"name": "foreign"}},
		"create_application":   {"action": "docker_image", "data": create},
		"list_rollback_images": {"action": "list", "uuid": r.UUID()},
	} {
		if got := call(name, params, 200); !strings.Contains(strings.ToLower(got), "not found") {
			t.Error(name, got)
		}
	}
}
