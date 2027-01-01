package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/server"
)

func TestServerVisibility(t *testing.T) {
	a := apptest.New(t)
	db := a.DB
	s := New(a)
	a.UpdateSettings(map[string]any{"is_api_enabled": true})
	h := db.Find("servers", 0)
	server.SetProxy(db, h, map[string]any{"last_saved_proxy_configuration": "test-private-config"})
	db.Update(h, map[string]any{"server_metadata": map[string]any{"migration": map[string]any{"status": "failed", "error": "test-private-transfer", "log": []string{"test-private-log"}}}})
	db.Update(app.SettingsOf(db, h), map[string]any{"patch_check_error": "test-private-patch", "patch_check_result": map[string]any{"updates": []string{"test-private-package"}}})
	for _, privileged := range []bool{false, true} {
		ability := "read"
		if privileged {
			ability = "root"
		}
		token, _ := CreateToken(db, 0, 0, ability, []string{ability}, nil)
		req := httptest.NewRequest("GET", "/api/v1/servers/"+h.UUID(), nil)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "failed") {
			t.Fatal(w.Code)
		}
		for _, value := range []string{"config", "transfer", "log", "patch", "package"} {
			if strings.Contains(w.Body.String(), "test-private-"+value) != privileged {
				t.Error(ability, value)
			}
		}
		ctx := Ctx{App: a, DB: db, ServerSensitive: privileged, Sensitive: privileged}
		raw, err := json.Marshal(ctx.nestedServer(db.Find("servers", 0), true).ToMap())
		if err != nil || strings.Contains(string(raw), "test-private-config") != privileged {
			t.Error("nested proxy", ability, err)
		}
	}
}

func TestDrainAPI(t *testing.T) {
	a := apptest.New(t)
	s := New(a)
	d := a.DB
	a.UpdateSettings(map[string]any{"is_api_enabled": true})
	h := d.Find("servers", 0)
	d.Update(app.SettingsOf(d, h), map[string]any{"is_reachable": true, "is_usable": true})
	writer, _ := CreateToken(d, 0, 0, "writer", []string{"write"}, nil)
	deploy, _ := CreateToken(d, 0, 0, "deployer", []string{"write", "deploy"}, nil)
	for _, tc := range []struct {
		token, body string
		code        int
	}{
		{writer, `{"is_logdrain_cloudwatch_enabled":true}`, 403},
		{deploy, `{"is_logdrain_cloudwatch_enabled":true}`, 422},
		{deploy, `{"logdrain_cloudwatch_stream_prefix":"bad:prefix"}`, 422},
		{deploy, `{"logdrain_custom_config_parser":"[INPUT]\nName forward"}`, 422},
		{deploy, `{"is_logdrain_cloudwatch_enabled":true,"logdrain_cloudwatch_group":"/test","logdrain_cloudwatch_region":"us-east-1"}`, 200},
		{deploy, `{"is_logdrain_custom_enabled":true,"logdrain_custom_config":"[INPUT]\nName forward"}`, 422},
		{deploy, `{"is_logdrain_cloudwatch_enabled":false,"is_logdrain_custom_enabled":true,"logdrain_custom_config":"[INPUT]\nName forward","logdrain_custom_config_parser":"[PARSER]\nName test\nFormat json"}`, 200},
	} {
		req := httptest.NewRequest("PATCH", "/api/v1/servers/"+h.UUID()+"/log-drains", strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer "+tc.token)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		if w.Code != tc.code {
			t.Fatal(tc.body, w.Code, w.Body.String())
		}
	}
	st := app.SettingsOf(d, h)
	if st.Bool("is_logdrain_cloudwatch_enabled") || !st.Bool("is_logdrain_custom_enabled") || !strings.Contains(st.Str("logdrain_custom_config_parser"), "Format json") || d.Value("SELECT count(*) FROM jobs WHERE kind='start_log_drain'") != int64(2) {
		t.Fatal("unexpected applied settings or jobs")
	}
}

func TestServerDeployPermissions(t *testing.T) {
	a := apptest.New(t)
	s := New(a)
	a.UpdateSettings(card{"is_api_enabled": true})
	d := a.DB
	h := d.Find("servers", 0)
	d.Update(app.SettingsOf(d, h), card{"traefik_certificate_resolver": "letsencrypt", "delete_unused_volumes": false})
	writer, _ := CreateToken(d, 0, 0, "writer", []string{"write", "delete"}, nil)
	deploy, _ := CreateToken(d, 0, 0, "deploy", []string{"write", "deploy"}, nil)
	for _, tc := range []struct {
		token, method, path, body string
		code                      int
	}{
		{writer, "PATCH", "/docker-cleanup", `{"delete_unused_volumes":true}`, 403},
		{writer, "PATCH", "/docker-cleanup", `{"delete_unused_networks":true}`, 200},
		{deploy, "PATCH", "/docker-cleanup", `{"delete_unused_volumes":true}`, 200},
		{writer, "PATCH", "/docker-cleanup", `{"delete_unused_volumes":true}`, 200},
		{writer, "PATCH", "/docker-cleanup", `{"delete_unused_volumes":false}`, 200},
		{writer, "PATCH", "/proxy", `{"generate_exact_labels":true,"traefik_certificate_resolver":"letsencrypt"}`, 200},
		{writer, "PATCH", "/proxy", `{"traefik_certificate_resolver":"custom"}`, 403},
		{writer, "PATCH", "/proxy", `{"redirect_enabled":false}`, 403},
		{writer, "PATCH", "/proxy", `{"proxy_type":"CADDY"}`, 403},
		{writer, "PUT", "/proxy/configuration", `{"configuration":"example"}`, 403},
		{writer, "POST", "/validate", `{"install":true}`, 403},
		{writer, "POST", "/validate", `{"install":"invalid"}`, 422},
		{writer, "POST", "/validate", `{}`, 201},
		{deploy, "POST", "/validate", `{"install":true}`, 201},
		{writer, "POST", "/host-key/reset", `{"ssh_host_key":[]}`, 422},
	} {
		req := httptest.NewRequest(tc.method, "/api/v1/servers/"+h.UUID()+tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer "+tc.token)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		if w.Code != tc.code || tc.code == 403 && !strings.Contains(w.Body.String(), "Missing required permissions: deploy") {
			t.Errorf("%s %s: %d %s", tc.path, tc.body, w.Code, w.Body.String())
		}
		st := app.SettingsOf(d, h)
		if tc.path == "/docker-cleanup" && st.Bool("delete_unused_volumes") != (tc.code == 200 && strings.Contains(tc.body, "volumes\":true")) {
			t.Error("volume deletion", tc.body)
		}
	}
	if st := app.SettingsOf(d, h); st.Str("traefik_certificate_resolver") != "letsencrypt" || !st.Bool("generate_exact_labels") {
		t.Error("proxy settings")
	}
	for _, kind := range []string{"validate_server", "validate_and_install_server"} {
		if d.Value("SELECT count(*) FROM jobs WHERE kind=?", kind) != int64(1) {
			t.Error(kind)
		}
	}
}
