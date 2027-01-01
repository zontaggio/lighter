package api

import (
	"github.com/zontaggio/lighter/internal/store"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDeploymentMCP(t *testing.T) {
	f := commonFixture(t, "applications")
	f.UpdateSettings(card{"is_mcp_server_enabled": true})
	invoke := func(name string, args card, want string) {
		t.Helper()
		raw := store.AppendJSON(nil, card{"jsonrpc": "2.0", "id": "1", "method": "tools/call", "params": card{"name": name, "arguments": args}})
		req := httptest.NewRequest("POST", "/mcp", strings.NewReader(string(raw)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+f.token)
		w := httptest.NewRecorder()
		f.ServeHTTP(w, req)
		if w.Code != 200 || !strings.Contains(w.Body.String(), want) || strings.Contains(w.Body.String(), `"isError":true`) != strings.HasPrefix(want, "pull_request_id") {
			t.Fatalf("%s: %s", name, w.Body)
		}
	}
	uuid := f.row.UUID()
	for _, pr := range []int64{-1, 3000000000} {
		invoke("deploy", card{"uuid": uuid, "pull_request_id": pr}, "pull_request_id must be between 0 and 2147483647")
	}
	if f.DB.Exists("application_deployment_queues", "application_id=?", f.row.ID()) {
		t.Fatal("invalid PR queued")
	}
	invoke("deploy", card{"uuid": uuid}, "deployment_uuid")
	q := f.DB.One("application_deployment_queues", "application_id=?", f.row.ID())
	if q == nil || !q.Bool("is_mcp") || q.Bool("is_api") {
		t.Fatal("MCP origin")
	}
	id := q.Str("deployment_uuid")
	invoke("deploy", card{"uuid": uuid}, "Deployment already queued for this commit.")
	if f.DB.Count("application_deployment_queues", "application_id=?", f.row.ID()) != 1 {
		t.Error("duplicate deployment")
	}
	for i, name := range []string{"deploy", "control"} {
		f.DB.Update(f.row, card{"git_commit_sha": []string{"aaaaaaa", "bbbbbbb"}[i]})
		invoke(name, card{"uuid": uuid, "resource": "application", "action": "start"}, "deployment_uuid")
		if f.DB.Count("application_deployment_queues", "application_id=? AND status='queued'", f.row.ID()) != int64(i+1) {
			t.Error("not queued", name)
		}
	}
	invoke("list_deployments", card{"application_uuid": uuid}, id)
	invoke("get_deployment", card{"uuid": id}, "in_progress")
	h := cancellationHost(f, id)
	invoke("cancel_deployment", card{"uuid": id}, "cancel")
	if !h.removed || h.wrong {
		t.Fatal("wrong MCP helper cleanup")
	}
	invoke("get_deployment", card{"uuid": id}, "cancelled-by-user")
	p := f.DB.Create("application_previews", card{"application_id": f.row.ID(), "pull_request_id": 12, "pull_request_html_url": "https://example.org/12", "fqdn": "https://test.example.org"})
	invoke("list_application_previews", card{"uuid": uuid}, p.UUID())
	invoke("get_application_preview", card{"uuid": uuid, "action": "get", "pull_request_id": 12}, p.UUID())
	invoke("manage_preview", card{"uuid": uuid, "action": "delete", "pull_request_id": 12, "confirm": true}, "deletion request queued")
}
