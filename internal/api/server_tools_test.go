package api

import (
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/remote"
)

func TestServerTools(t *testing.T) {
	s, invoke := mcpClient(t)
	s.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "config.json") {
			return remote.Result{Stdout: `{"auths":{"docker.io":{"username":"example"}}}`}
		}
		return remote.Result{}
	}}
	h := s.DB.Find("servers", 0)
	d := s.DB.One("standalone_dockers", "server_id=0")
	s.DB.Exec("UPDATE server_settings SET is_usable=1,is_reachable=1")
	s.DB.Exec("UPDATE servers SET ip='192.0.2.13'")
	for _, tc := range []struct {
		tool string
		args card
		want string
	}{
		{"list_servers", card{}, h.UUID()},
		{"get_server", card{"uuid": h.UUID()}, h.UUID()},
		{"get_server_domains", card{"uuid": h.UUID()}, "[]"},
		{"get_server_resources", card{"uuid": h.UUID()}, "[]"},
		{"list_destinations", card{"server_uuid": h.UUID()}, d.UUID()},
		{"get_destination", card{"uuid": d.UUID()}, d.UUID()},
		{"manage_server", card{"action": "update", "uuid": h.UUID(), "data": card{"description": "MCP server"}}, h.UUID()},
		{"manage_proxy", card{"action": "get", "uuid": h.UUID()}, "proxy_type"},
		{"manage_cloudflare_tunnel", card{"action": "get", "uuid": h.UUID()}, "is_cloudflare_tunnel"},
		{"docker_cleanup", card{"action": "get", "uuid": h.UUID()}, "docker_cleanup_threshold"},
		{"manage_private_key", card{"action": "list"}, h.Str("name")},
		{"manage_registry", card{"action": "list", "uuid": h.UUID()}, "docker.io"},
		{"manage_destination", card{"action": "create", "server_uuid": h.UUID(), "data": card{"network": "example-net"}}, "example-net"},
		{"cloud_provider", card{"action": "list_tokens"}, "[]"},
	} {
		raw := invoke(tc.tool, tc.args, 200)
		if !strings.Contains(raw, tc.want) {
			t.Errorf("%s: expected %q, got %.150s", tc.tool, tc.want, raw)
		}
	}
}

func TestScannerSettings(t *testing.T) {
	s, invoke := mcpClient(t)
	h := s.DB.Find("servers", 0)
	s.DB.Exec("UPDATE server_settings SET is_usable=1,is_reachable=1")
	s.DB.Update(h, card{"server_metadata": card{"memory_bytes": int64(3) << 30, "cpus": 2}})
	path := card{"action": "update_server", "uuid": h.UUID()}
	send := func(data card) string {
		path["data"] = data
		return invoke("manage_image_scanning", path, 200)
	}
	for _, tc := range []struct {
		data card
		want string
	}{
		{card{"image_scan_memory_mb": 4096}, "This server allows: 1024, 2048. A higher limit is more than the memory of the server."},
		{card{"image_scan_cpus": 4}, "This server allows: 0.5, 1, 2. A higher limit is more than the CPU count of the server."},
		{card{"image_scan_syft_timeout": 100}, "image_scan_syft_timeout"},
		{card{"image_scan_memory_mb": 2048, "image_scan_cpus": 0.5}, `"image_scan_memory_mb":2048`},
		{card{"is_image_scan_enabled": true}, `"scanner_state":"pulling"`},
		{card{"is_image_scan_enabled": false}, `"scanner_state":null`},
	} {
		if raw := send(tc.data); !strings.Contains(strings.ReplaceAll(strings.ReplaceAll(raw, `\"`, `"`), `": `, `":`), tc.want) {
			t.Errorf("%v: %.300s", tc.data, raw)
		}
	}
	// The limits of one server do not reach the next.
	s.DB.Update(h, card{"server_metadata": nil})
	if raw := send(card{"image_scan_memory_mb": 8192}); !strings.Contains(raw, "8192") || strings.Contains(raw, "This server allows") {
		t.Error(raw)
	}
	s.DB.Update(h, card{"server_metadata": card{"transfer": card{"status": "transferred"}}})
	for enabled, refused := range map[bool]bool{true: true, false: false} {
		if raw := send(card{"is_image_scan_enabled": enabled}); strings.Contains(raw, "managed by another") != refused {
			t.Error(enabled, raw)
		}
	}
}
