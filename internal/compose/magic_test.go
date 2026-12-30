package compose

import (
	"fmt"
	"testing"

	"github.com/zontaggio/jangada/internal/apptest"
)

// The variables of a service with a port follow its domains: a new one, one for each port, and none.
func TestDomainVariablesOfApplication(t *testing.T) {
	db := apptest.New(t).DB
	project := db.Create("projects", map[string]any{"name": "p", "team_id": 0})
	e := db.One("environments", "project_id=?", project.ID())
	r := db.Create("applications", map[string]any{
		"name": "app", "git_repository": "a/b", "git_branch": "main", "ports_exposes": "80", "environment_id": e.ID(), "destination_id": 0, "destination_type": "App\\Models\\StandaloneDocker", "build_pack": "dockercompose", "compose_parsing_version": 3,
		"docker_compose_raw": `services:
  api:
    image: nginx
    environment: ["PUBLIC_API_URL=${SERVICE_URL_API_8000}"]
  api2:
    image: nginx
    environment: ["PUBLIC_API2_URL=${SERVICE_URL_API2_9000}"]
  storage:
    image: nginx
    expose: ["3900", "3902"]
    environment: {SERVICE_URL_STORAGE_3900: /, SERVICE_URL_STORAGE_3902: /}
  consumer:
    image: nginx
    environment: {S3_URL: '${SERVICE_URL_STORAGE_3900}', BOOKS_URL: '${SERVICE_URL_STORAGE_3902}'}
`})
	for _, tc := range []struct {
		name               string
		api, api2, storage string
		overrides          map[string]any
		want               map[string]string
	}{
		{"new", "", "", "", nil, nil},
		{"changed", "https://frontend.example.com:8000", "https://api2.example.com:9000", "https://s3.example.com,https://books.example.com",
			map[string]any{"https://s3.example.com": 3900, "https://books.example.com": 3902},
			map[string]string{
				"SERVICE_URL_API": "https://frontend.example.com", "SERVICE_FQDN_API": "frontend.example.com",
				"SERVICE_URL_API_8000": "https://frontend.example.com:8000", "SERVICE_FQDN_API_8000": "frontend.example.com:8000",
				"SERVICE_URL_API2": "https://api2.example.com", "SERVICE_FQDN_API2_9000": "api2.example.com:9000",
				"SERVICE_URL_STORAGE": "https://s3.example.com", "SERVICE_URL_STORAGE_3900": "https://s3.example.com:3900",
				"SERVICE_FQDN_STORAGE_3902": "books.example.com:3902",
			}},
		{"removed", "", "https://api2.example.com:9000", "https://s3.example.com:3900,https://books.example.com:3902", nil,
			map[string]string{
				"SERVICE_URL_API": "", "SERVICE_FQDN_API": "", "SERVICE_URL_API_8000": "", "SERVICE_FQDN_API_8000": "",
				"SERVICE_URL_API2": "https://api2.example.com", "SERVICE_URL_API2_9000": "https://api2.example.com:9000",
				"SERVICE_FQDN_STORAGE_3900": "s3.example.com:3900", "SERVICE_URL_STORAGE_3902": "https://books.example.com:3902",
			}},
	} {
		if tc.want != nil {
			db.Update(r, map[string]any{"domain_port_overrides": tc.overrides, "docker_compose_domains": fmt.Sprintf(`{"api":{"domain":%q},"api2":{"domain":%q},"storage":{"domain":%q}}`, tc.api, tc.api2, tc.storage)})
		}
		if _, err := Parse(db, r, 0); err != nil {
			t.Fatal(tc.name, err)
		}
		r = db.Find("applications", r.ID())
		for key, want := range tc.want {
			v := db.One("environment_variables", "key=? AND is_preview=0 AND resourceable_id=?", key, r.ID())
			if v == nil {
				t.Error(tc.name, key, "is missing")
			} else if got := v.Str("value"); got != want {
				t.Error(tc.name, key, got, want)
			}
		}
	}
}
