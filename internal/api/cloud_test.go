package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/apptest"
)

func TestCloudProviders(t *testing.T) {
	a := apptest.New(t)
	s := New(a)
	a.UpdateSettings(map[string]any{"is_api_enabled": true})
	root, _ := CreateToken(a.DB, 0, 0, "owner", []string{"root"}, nil)
	write, _ := CreateToken(a.DB, 0, 0, "writer", []string{"write"}, nil)
	deploy, _ := CreateToken(a.DB, 0, 0, "deployer", []string{"write", "deploy"}, nil)
	read, _ := CreateToken(a.DB, 0, 0, "reader", []string{"read"}, nil)
	call := func(method, path, token string, v any, status int) map[string]any {
		t.Helper()
		data, _ := json.Marshal(v)
		req := httptest.NewRequest(method, "/api/v1/"+path, bytes.NewReader(data))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("%s %d %s", path, w.Code, w.Body.String())
		}
		var m map[string]any
		json.Unmarshal(w.Body.Bytes(), &m)
		return m
	}
	for i, test := range []struct{ provider, path, listing, body, response string }{
		{"hetzner", "locations", `{"locations":[{"name":"test"}]}`, `"location":"test","image":1,"server_type":"test"`, `{"server":{"id":1,"public_net":{"ipv4":{"ip":"192.0.2.1"}}}}`},
		{"digitalocean", "regions", `{"regions":[{"available":true}]}`, `"region":"test","image":"test","size":"test"`, `{"droplet":{"id":2,"networks":{"v4":[{"type":"public","ip_address":"192.0.2.2"}]}}}`},
		{"vultr", "regions", `{"regions":[{}]}`, `"region":"test","plan":"test","os_id":5`, `{"instance":{"id":"test","main_ip":"192.0.2.3"}}`},
		{"hostinger", "templates", `[{"id":1}]`, `"item_id":"test","template_id":1,"data_center_id":1`, `{"virtual_machine":{"id":4,"ipv4":[{"address":"192.0.2.4"}]}}`},
	} {
		secret := "fake-" + test.provider
		var script any
		a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
			if r.Header.Get("Authorization") != "Bearer "+secret {
				t.Error("authorization")
			}
			if r.Method == "GET" {
				if strings.HasSuffix(r.URL.Path, "/"+test.path) {
					return 200, test.listing
				}
				return 200, "{}"
			}
			if strings.HasSuffix(r.URL.Path, "keys") {
				return 201, `{"ssh_key":{"id":22}}`
			}
			var payload map[string]any
			json.NewDecoder(r.Body).Decode(&payload)
			if payload["ssh_keys"] == nil && payload["sshkey_id"] == nil && payload["setup"] == nil {
				t.Error("missing key")
			}
			if payload["user_data"] != script {
				t.Errorf("unexpected cloud-init payload %v", payload["user_data"])
			}
			if script != nil {
				return 201, `{"server":{"id":46,"status":"initializing"}}`
			}
			return 201, test.response
		})
		key := call("POST", "cloud-tokens", root, map[string]any{"name": "Test", "token": secret, "provider": test.provider}, 201)["uuid"].(string)
		path := "cloud-tokens/" + key
		if call("GET", path, read, nil, 200)["token"] != nil || call("GET", path, root, nil, 200)["token"] != secret {
			t.Error("secret visibility")
		}
		call("PATCH", path, root, map[string]any{"name": "Renamed"}, 200)
		if call("POST", path+"/validate", root, nil, 200)["valid"] != true {
			t.Fatal("valid token rejected")
		}
		event := a.DB.One("audit_events", "event='api.cloud_token.validated' AND metadata LIKE ?", "%"+key+"%")
		if event == nil || event.Map("metadata")["provider"] != test.provider || event.Map("metadata")["valid"] != true || strings.Contains(event.Str("metadata"), secret) {
			t.Fatal("missing or unsafe token validation audit", test.provider)
		}
		for _, resource := range strings.Fields(map[string]string{
			"hetzner":      "locations server-types images ssh-keys firewalls networks",
			"hostinger":    "templates catalog data-centers ssh-keys post-install-scripts",
			"vultr":        "regions os plans ssh-keys",
			"digitalocean": "regions sizes images ssh-keys",
		}[test.provider]) {
			call("GET", test.provider+"/"+resource+"?cloud_provider_token_uuid="+key, root, nil, 200)
		}
		var body map[string]any
		json.Unmarshal([]byte("{"+test.body+"}"), &body)
		body["private_key_uuid"] = a.DB.Find("private_keys", 0).UUID()
		body["cloud_provider_token_uuid"] = key
		body["instant_validate"] = false
		if test.provider == "vultr" {
			body["enable_ipv6"] = false
			body["disable_public_ipv4"] = true
			call("POST", "servers/vultr", root, body, 422)
			delete(body, "enable_ipv6")
			delete(body, "disable_public_ipv4")
		}
		if test.provider == "hetzner" {
			body["hetzner_ssh_key_ids"] = []int{41}
			call("POST", "servers/hetzner", write, body, 403)
			delete(body, "hetzner_ssh_key_ids")
			script = "#!/bin/sh\necho first\necho second"
			body["cloud_init_script"] = script
			call("POST", "servers/hetzner", write, body, 403)
			pending := call("POST", "servers/hetzner", deploy, body, 201)
			h := a.DB.ByUUID("servers", pending["uuid"])
			if h.Str("ip") != "1.2.3.4" {
				t.Fatal("missing placeholder", pending)
			}
			a.DB.Purge(h)
			script = nil
			body["cloud_init_script"] = ""
		}
		if test.provider == "hostinger" {
			for field, value := range map[string]any{"post_install_script_id": 1, "public_key_ids": []int{2}} {
				body[field] = value
				call("POST", "servers/hostinger", write, body, 403)
				delete(body, field)
			}
		}
		resp := call("POST", "servers/"+test.provider, write, body, 201)
		if resp["ip"] != fmt.Sprint("192.0.2.", i+1) {
			t.Error(resp)
		}
		if test.provider == "hetzner" {
			for _, tc := range []struct {
				status     int
				code, want string
			}{
				{401, "unauthorized", "invalid or expired"}, {403, "forbidden", "read and write access"}, {422, "invalid_input", "Invalid fields: server_type."}, {503, "unavailable", "Try again later."},
			} {
				calls := 0
				a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
					if calls == 0 && strings.HasSuffix(r.URL.Path, "/ssh_keys") {
						return 200, `{"ssh_keys":[],"ssh_key":{"id":22}}`
					}
					calls++
					return tc.status, `{"error":{"message":"private detail","code":"` + tc.code + `","details":{"fields":[{"name":"server_type"},{"name":"<script>"}]}}}`
				})
				out := call("POST", "servers/hetzner", root, body, 502)
				if calls != 1 || out["provider_status"] != float64(tc.status) || out["provider_error_code"] != tc.code || !strings.Contains(fmt.Sprint(out), tc.want) || strings.Contains(fmt.Sprint(out), "private detail") {
					t.Fatal(calls, out)
				}
				if tc.status == 401 {
					for _, name := range strings.Fields("locations server-types images ssh-keys firewalls networks") {

						out = call("GET", "hetzner/"+name+"?cloud_provider_token_uuid="+key, root, nil, 502)
						if out["provider_error_code"] != tc.code || strings.Contains(fmt.Sprint(out), "private detail") {
							t.Fatal(out)
						}
					}
				}
			}
		}
		if test.provider == "hostinger" {
			for _, code := range []int{401, 403, 429, 202} {
				a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
					if strings.HasSuffix(r.URL.Path, "/virtual-machines") && r.Method == "GET" {
						return 200, "[]"
					}
					if code == 202 {
						return code, `{"id":42,"status":"payment_initiated"}`
					}
					return code, `{"message":"Permission denied"}`
				})
				switch code {
				case 202:
					if got := call("POST", "servers/hostinger", write, body, 202)["message"]; got != "Hostinger order 42 is waiting for payment. Finish the VPS setup in hPanel." {
						t.Fatal(got)
					}
				case 429:
					call("GET", "hostinger/templates?cloud_provider_token_uuid="+key, root, nil, 429)
					call("POST", "servers/hostinger", write, body, 429)
				default:
					if got := call("GET", "hostinger/post-install-scripts?cloud_provider_token_uuid="+key, root, nil, 403)["message"]; got != "Hostinger denied access to post-install scripts: Permission denied" {
						t.Fatal(got)
					}
				}
			}
		}
		call("DELETE", path, root, nil, 400)
		a.DB.Purge(a.DB.ByUUID("servers", resp["uuid"]))
		call("DELETE", path, root, nil, 200)
	}
}

func TestCloudInitValidation(t *testing.T) {
	for _, input := range []any{nil, "", "#!/bin/bash\necho [", "#cloud-config\npackages: [git]\nruncmd:\n - echo hi", "users:\n  - name: dev"} {
		if errors := validCloudInit(input); len(errors) > 0 {
			t.Error(input, errors)
		}
	}
	for _, prefix := range []string{"", "#cloud-config\n"} {
		if len(validCloudInit(prefix+"users: [broken")) == 0 {
			t.Error(prefix)
		}
	}
}
