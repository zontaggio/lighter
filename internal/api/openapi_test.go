package api

import (
	"os"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"jangada/internal/apptest"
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
		Properties map[string]any
	}
	type content struct {
		Content map[string]struct{ Schema schema }
	}
	var api struct {
		Paths map[string]map[string]struct {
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
}
