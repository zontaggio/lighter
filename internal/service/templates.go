// Package service manages Compose stacks and their containers.
package service

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"slices"
	"sync"

	"jangada/internal/compose"
)

//go:generate python3 templates.py
//go:embed templates.json.gz
var compressed []byte

type Template struct {
	Compose, Envs, Port, Documentation, Slogan, Logo, Category, MinVersion string
	Tags                                                                   []string
	AMDOnly                                                                bool `json:"amd_only"`
	ARMOnly                                                                bool `json:"arm_only"`
	Outdated, Ignore                                                       bool
	LastUpdated                                                            string `json:"template_last_updated_at"`
}

var catalog = sync.OnceValue(func() map[string]Template {
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		panic(err)
	}
	defer reader.Close()
	var templates map[string]Template
	if err := json.NewDecoder(reader).Decode(&templates); err != nil {
		panic(err)
	}
	return templates
})

func Templates() []string {
	var names []string
	for k, t := range catalog() {
		if !t.Ignore {
			names = append(names, k)
		}
	}
	slices.Sort(names)
	return names
}
func Lookup(name string) (string, Template, bool) {
	if name == "denoKV" {
		name = "deno-kv"
	}
	t, ok := catalog()[name]
	return name, t, ok && !t.Ignore
}

func init() {
	compose.TemplatePort = func(name string) string {
		_, t, ok := Lookup(name)
		if !ok {
			return ""
		}
		return t.Port
	}
}
