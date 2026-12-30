package integration

import (
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"

	"net/http"
	"strings"
	"testing"
)

func TestProviders(t *testing.T) {
	a := apptest.New(t)

	d := a.DB
	p := d.Create("projects", object{"name": "test", "team_id": 0})
	r := d.Create("services", object{"name": "test", "docker_compose_raw": "services: {}", "environment_id": d.One("environments", "project_id = ?", p.ID()).ID()})
	token := d.Create("integration_tokens", object{"name": "token", "team_id": 0, "token": "sample", "provider": "vault", "capabilities": []string{"secrets"}, "metadata": object{"base_url": "https://example.com", "namespace": "test", "client_id": "id"}})
	link := d.Create("secret_manager_links", object{"integration_token_id": token.ID(), "resourceable_type": app.Class("services"), "resourceable_id": r.ID(), "settings": object{"path": "qa/test", "project_id": "qa", "environment": "dev"}})
	a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
		switch req.URL.Path {
		case "/v1/secret/data/qa/test":
			if req.Header.Get("X-Vault-Token") != "sample" || req.Header.Get("X-Vault-Namespace") != "test" {
				t.Error("Vault headers")
			}
			return 200, `{"data":{"data":{"A":[1,2],"B":"plain"}}}`
		case "/v3/configs/config/secrets/download":
			if req.URL.Query().Get("format") != "json" || req.Header.Get("Authorization") != "Bearer sample" {
				t.Error("Doppler request")
			}
			return 200, `{"A":[1,2],"B":"plain"}`
		case "/api/v1/auth/universal-auth/login":
			return 200, `{"accessToken":"login"}`
		case "/api/v4/secrets":
			return 404, ""
		case "/api/v3/secrets/raw":
			if req.URL.Query().Get("workspaceId") != "qa" || req.Header.Get("Authorization") != "Bearer login" {
				t.Error("Infisical request")
			}
			return 200, `{"imports":[{"secrets":[{"secretKey":"A","secretValue":"[1,2]"},{"secretKey":"B","secretValue":"old"}]}],"secrets":[{"secretKey":"B","secretValue":"plain"}]}`
		}
		t.Fatal(req.URL.Path)
		return 500, ""
	})
	for _, provider := range []string{"vault", "doppler", "infisical"} {
		d.Update(token, object{"provider": provider})
		values, err := FetchSecrets(d, link)
		if err != nil || values["A"] != "[1,2]" || values["B"] != "plain" {
			t.Error(provider, values, err)
		}
	}
	d.Update(token, object{"provider": "infisical"})
	a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
		switch req.URL.Path {
		case "/api/v1/auth/universal-auth/login":
			return 200, `{"accessToken":"login"}`
		case "/api/v4/secrets":
			if req.URL.Query().Get("includeImports") != "true" || req.URL.Query().Get("projectId") != "qa" {
				t.Error(req.URL)
			}
			return 200, `{"imports":[{"secrets":[{"secretKey":"A","secretValue":"old"}]},{"secrets":[{"secretKey":"A","secretValue":"new"},{"secretKey":"B","secretValue":"old"}]}],"secrets":[{"secretKey":"B","secretValue":"own"}]}`
		}
		t.Fatal(req.URL.Path)
		return 500, ""
	})
	if values, err := FetchSecrets(d, link); err != nil || values["A"] != "new" || values["B"] != "own" {
		t.Fatal(values, err)
	}
	a.HTTP = apptest.HTTP(func(*http.Request) (int, string) { return 401, `{"message":"invalid sample"}` })
	if _, err := FetchSecrets(d, link); err == nil || strings.Contains(err.Error(), "sample") {
		t.Fatal("provider secret exposed")
	}
	d.Update(token, object{"team_id": d.Create("teams", object{"name": "other"}).ID()})
	if _, err := FetchSecrets(d, link); err == nil || !strings.Contains(err.Error(), "team") {
		t.Fatal(err)
	}
}
