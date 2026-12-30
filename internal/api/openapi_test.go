package api

import (
	"os"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/zontaggio/jangada/internal/apptest"
)

// docs/openapi.yaml is for people who write clients. It is the document of Coolify, because the API is the same: the
// contract tests compare the answers, and this one the list of operations.
func TestOpenAPI(t *testing.T) {
	raw, err := os.ReadFile("../../docs/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	type schema struct {
		Ref        string `yaml:"$ref"`
		Type       any
		Items      *schema
		Required   []string
		Properties map[string]*schema

		Default     any
		Minimum     any
		Description string
	}
	type content struct {
		Required bool
		Content  map[string]struct{ Schema schema }
	}
	var api struct {
		Paths map[string]map[string]struct {
			ID         string `yaml:"operationId"`
			Security   []map[string][]string
			Parameters []struct {
				Name, In string
				Required bool
			}
			RequestBody content `yaml:"requestBody"`
			Responses   map[string]content
		}
		Components struct{ Schemas map[string]schema }
	}
	if err := yaml.Unmarshal(raw, &api); err != nil {
		t.Fatal(err)
	}
	s := New(apptest.New(t))
	count, creates := 0, 0
	for path, operations := range api.Paths {
		for method, o := range operations {
			count++
			if path == "/health" {
				continue // answered before the routes
			}
			if rt, _, _ := s.routes.find(strings.ToUpper(method), strings.Replace(path, "{resource_type}", "applications", 1)); rt == nil || rt.ui {
				t.Error("no route", method, path)
			}
			body := o.RequestBody.Content["application/json"].Schema
			if method == "post" && body.Properties["environment_name"] != nil {
				creates++
			}
			if body.Properties["environment_name"] != nil && (slices.Contains(body.Required, "environment_name") || slices.Contains(body.Required, "environment_uuid")) {
				t.Error("needs both the name and the UUID of an environment", path)
			}
		}
	}
	if creates == 0 {
		t.Fatal("missing environment creation schemas")
	}
	install := api.Paths["/servers/{uuid}/validate"]["post"].RequestBody.Content["application/json"].Schema.Properties["install"]
	if install == nil || install.Type != "boolean" || install.Default != false || !strings.Contains(install.Description, "restart the Docker daemon") {
		t.Error("validation installation option", install)
	}
	if count != 335 {
		t.Error("operations", count)
	}
	answer := func(path string) schema {
		return api.Paths[path]["get"].Responses["200"].Content["application/json"].Schema
	}
	const database = "#/components/schemas/Database"
	if a := answer("/databases"); a.Type != "array" || a.Items.Ref != database || answer("/databases/{uuid}").Ref != database || answer("/resources").Type != "array" {
		t.Error("untyped answers")
	}

	const service = "/services/{uuid}"
	const application = service + "/applications/{app_uuid}"
	const databases = service + "/databases"
	const databasePath = databases + "/{database_uuid}"
	for _, path := range []string{databases, databasePath, databasePath + "/logs"} {
		if _, ok := api.Paths[path]["get"]; !ok {
			t.Error("missing GET", path)
		}
	}
	if _, ok := api.Paths[databasePath]["patch"]; !ok {
		t.Error("missing database patch")
	}
	for _, action := range []string{"/start", "/restart", "/stop"} {
		if _, ok := api.Paths[databasePath+action]["post"]; !ok {
			t.Error("missing database action", action)
		}
		ops := api.Paths[application+action]
		if _, ok := ops["get"]; ok {
			t.Error("unsafe GET", action)
		}
		responses := ops["post"].Responses
		for _, code := range []string{"200", "400", "401", "404", "501"} {
			if _, ok := responses[code]; !ok {
				t.Error(action, code)
			}
		}
		if responses["200"].Content["application/json"].Schema.Properties["message"] == nil {
			t.Error("missing message", action)
		}
	}
	limit := api.Paths[application]["patch"].RequestBody.Content["application/json"].Schema.Properties["max_restart_count"]
	if limit == nil || limit.Minimum != 0 || limit.Description != "Maximum Docker restart count before Jangada stops the container. Set to 0 to disable the limit." {
		t.Error(limit)
	}
	fields := func(s schema, keys string) {
		t.Helper()
		want := strings.Fields(keys)
		if len(s.Properties) != len(want) {
			t.Error(s.Properties)
		}
		for _, key := range want {
			if s.Properties[key] == nil {
				t.Error("missing", key)
			}
		}
	}
	fields(api.Paths[service]["patch"].RequestBody.Content["application/json"].Schema, "name description instant_deploy connect_to_docker_network docker_compose_raw urls force_domain_override is_container_label_escape_enabled redact_all_env_values_in_logs include_coolify_default_variables")
	for method, op := range map[string]string{"post": "Create", "patch": "Update"} {
		name := "SharedEnvironmentVariable" + op + "Request"
		s := api.Components.Schemas[name]
		fields(s, "key value is_literal is_multiline is_shown_once comment")
		var required []string
		if method == "post" {
			required = []string{"key"}
		}
		if !slices.Equal(s.Required, required) {
			t.Error(name, s.Required)
		}
		for _, scope := range []string{"/team", "/projects/{uuid}", "/projects/{uuid}/environments/{environment_name_or_uuid}", "/servers/{uuid}"} {
			path := scope + "/envs"
			if method == "patch" {
				path += "/{env_id}"
			}
			body := api.Paths[path][method].RequestBody
			if !body.Required || body.Content["application/json"].Schema.Ref != "#/components/schemas/"+name {
				t.Error(method, path)
			}
		}
	}

	properties := api.Components.Schemas["Application"].Properties
	if properties["settings"] == nil || properties[""] != nil {
		t.Error("application settings")
	}
	deployments := answer("/deployments/applications/{uuid}")
	countField, list := deployments.Properties["count"], deployments.Properties["deployments"]
	if deployments.Type != "object" || countField == nil || countField.Type != "integer" || list == nil || list.Type != "array" || list.Items == nil || list.Items.Ref != "#/components/schemas/ApplicationDeploymentQueue" {
		t.Error("deployment envelope")
	}
	audit := api.Paths["/audit-events"]["get"]
	var filters []string
	for _, p := range audit.Parameters {
		filters = append(filters, p.Name)
	}
	if audit.ID != "list-audit-events" || len(audit.Security) != 1 || len(audit.Security[0]) != 1 || audit.Security[0]["bearerAuth"] == nil || len(audit.Security[0]["bearerAuth"]) != 0 || strings.Join(filters, ",") != "per_page,page,search,action,source" {
		t.Error("audit operation")
	}
	for _, status := range []string{"200", "401", "403", "422"} {
		if _, ok := audit.Responses[status]; !ok {
			t.Error("audit response", status)
		}
	}
	patch := api.Paths["/security/keys/{uuid}"]["patch"]
	if _, ok := api.Paths["/security/keys"]["patch"]; ok || patch.ID != "update-private-key" || len(patch.Parameters) == 0 || patch.Parameters[0].Name != "uuid" || patch.Parameters[0].In != "path" || !patch.Parameters[0].Required {
		t.Error("private key update path")
	}
}
