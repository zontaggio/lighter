// Package service manages Compose stacks and their containers.
package service

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/compose"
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

var embeddedCatalog = sync.OnceValue(func() map[string]Template {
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
	if _, exists := catalog()[name]; !exists && name == "denoKV" {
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

var downloaded atomic.Pointer[map[string]Template]

func catalog() map[string]Template {
	if m := downloaded.Load(); m != nil {
		return *m
	}
	return embeddedCatalog()
}

func decodeBundle(raw []byte) (map[string]Template, error) {
	var m map[string]Template
	if json.Unmarshal(raw, &m) != nil || len(m) == 0 {
		return nil, errors.New("invalid service template bundle")
	}
	for name, v := range m {
		if name == "" || strings.ContainsAny(name, "/\\") || (v.Compose == "" && v.Slogan == "") {
			return nil, errors.New("invalid service template")
		}
		for _, field := range []*string{&v.Compose, &v.Envs} {
			b, err := base64.StdEncoding.DecodeString(*field)
			if err != nil {
				return nil, err
			}
			*field = string(b)
		}
		m[name] = v
	}
	return m, nil
}

// Without TEMPLATES_URL, the services are those in the binary.
func registerTemplates(a *app.App) {
	if a.TemplatesURL == "" {
		return
	}
	path := filepath.Join(a.DataDir, "service-templates.json")
	if raw, err := os.ReadFile(path); err == nil {
		if m, err := decodeBundle(raw); err == nil {
			downloaded.Store(&m)
		}
	}
	a.Jobs.Register("pull_templates_from_cdn", app.Kind{Run: func(j app.Job) error {
		req, err := http.NewRequestWithContext(j.Context, "GET", a.TemplatesURL, nil)
		if err != nil {
			return err
		}
		res, err := app.Do(a.HTTP, req)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			slog.Warn("Service template download failed", "status", res.StatusCode)
			return nil
		}
		raw, err := io.ReadAll(http.MaxBytesReader(nil, res.Body, 32<<20))
		if err != nil {
			return err
		}
		m, err := decodeBundle(raw)
		if err != nil {
			slog.Warn("Ignoring invalid service templates", "error", err)
			return nil
		}
		f, err := os.CreateTemp(a.DataDir, ".templates-")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		_, err = f.Write(raw)
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		if err = os.Rename(f.Name(), path); err != nil {
			return err
		}
		downloaded.Store(&m)
		return nil
	}})
}
