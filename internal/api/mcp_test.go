package api

import (
	"encoding/json"
	"jangada/internal/apptest"
	"jangada/internal/store"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMCPBridge(t *testing.T) {
	a := apptest.New(t)
	s := New(a)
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
	a := apptest.New(t)
	s := New(a)
	a.UpdateSettings(card{"is_api_enabled": true, "is_mcp_server_enabled": true})
	token, _ := CreateToken(a.DB, 0, 0, "logs", []string{"root"}, nil)
	p := a.DB.Create("projects", card{"name": "test", "team_id": 0})
	e := a.DB.One("environments", "project_id = ?", p.ID())
	r := a.DB.Create("applications", card{"name": "web", "build_pack": "static", "git_repository": "demo", "git_branch": "main", "ports_exposes": "80", "environment_id": e.ID()})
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
