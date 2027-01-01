package deploy

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/doc"
)

func TestComposePaths(t *testing.T) {
	for _, file := range []string{"/root", "~/.env", "../../compose.yaml", "https://example.org", "git@host:repo", "$VAR", "foo\\bar", "a\nb", ""} {
		if _, err := repositoryPath("subdir", file); err == nil {
			t.Errorf("accepted %q", file)
		}
	}
	m, err := doc.ParseMap(`include:
 - path: [../common/a.yml, ../common/b.yml]
   project_directory: ../infra
   env_file: [.env, ../env]
 - sub/compose.yml
services:
  web:
    extends:
      file: ../web.yml
      service: web`)
	if err != nil {
		t.Fatal(err)
	}
	files, env, err := composeReferences(m, "src")
	expected := []composeFile{{"common/a.yml", "infra"}, {"common/b.yml", "infra"}, {"src/sub/compose.yml", "src/sub"}, {"web.yml", "."}}
	if err != nil || !slices.Equal(files, expected) || !slices.Equal(env, []string{"src/.env", "env"}) {
		t.Fatal(files, env, err)
	}
}

func TestComposeFlatten(t *testing.T) {
	for _, tc := range []struct {
		version string
		n       int
		ok      bool
	}{{"2.24.9", 1, false}, {"v2.25.0", 20, true}, {"5.1.0", 21, false}} {
		n := 0
		raw, err := flatten("/repo", "/flat", composeFile{"0.yml", "."}, func(cmd string) (string, error) {
			switch {
			case strings.Contains(cmd, "version --short"):
				return tc.version, nil
			case strings.Contains(cmd, "git show"):
				n++
				if n < tc.n {
					return fmt.Sprintf("include: [%d.yml]", n), nil
				}
				return "services: {}", nil
			case strings.Contains(cmd, "--no-interpolate"):
				return "services:\n  web:\n    volumes: [{type: bind, source: data, target: /data}]\n", nil
			default:
				t.Fatal(cmd)
				return "", nil
			}
		})
		if (err == nil) != tc.ok || tc.ok && !strings.Contains(raw, "./data") {
			t.Fatal(tc, raw, err)
		}
	}
}

func TestComposeIncludeSyntax(t *testing.T) {
	var copied []string
	_, err := flatten("/repo", "/flat", composeFile{"compose.yml", "."}, func(cmd string) (string, error) {
		if strings.Contains(cmd, "version --short") {
			return "2.25.0", nil
		}
		if strings.Contains(cmd, "git show") {
			_, rest, _ := strings.Cut(cmd, "file='")
			file, _, _ := strings.Cut(rest, "'")
			copied = append(copied, file)
			switch file {
			case "compose.yml":
				return "include: [{path: [a/base.yml, shared.yml]}, {path: [b/base.yml, shared.yml]}]", nil
			case "shared.yml":
				return "include: [extra.yml]", nil
			}
		}
		return "services: {}", nil
	})
	if err != nil || strings.Join(copied, ",") != "compose.yml,a/base.yml,shared.yml,b/base.yml,a/extra.yml,b/extra.yml" {
		t.Fatal(copied, err)
	}

	for _, tc := range []struct{ source, file string }{
		{"? include\n: [a.yml]", "a.yml"},
		{"\ufeffinclude: [a.yml]", "a.yml"},
		{"include: [{path: a.yml, env_file: /root/.env}]", ""},
		{"include: [{path: a.yml, project_directory: ../outside}]", ""},
		{"include: [{project_directory: sub}]", ""},
		{"include: a.yml", ""},
		{"include: !override [a.yml]\nservices: {web: {ports: !reset []}}", "a.yml"},
		{"services: {web: {? extends : {file: b.yml}}}", "b.yml"},
		{"services: !override {web: !override {extends: {file: !override ../unsafe.yml}}}", ""},
		{"include: [{path: !override ../unsafe.yml}]", ""},
	} {
		m, err := doc.ParseMap(tc.source)
		if err != nil {
			t.Fatal(err)
		}
		files, _, err := composeReferences(m, ".")
		if tc.file == "" && err == nil || tc.file != "" && (err != nil || len(files) != 1 || files[0].file != tc.file) {
			t.Error(tc, files, err)
		}
	}
}

func TestComposeExpandedSize(t *testing.T) {
	_, err := flatten("/repo", "/flat", composeFile{"main.yml", "."}, func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "version --short"):
			return "2.25.0", nil
		case strings.Contains(cmd, "git show"):
			return "services: {}", nil
		case strings.Contains(cmd, "--no-interpolate"):
			return "services: {}\n#" + strings.Repeat("x", maxComposeSize), nil
		}
		t.Fatal(cmd)
		return "", nil
	})
	if err == nil || !strings.Contains(err.Error(), "expanded compose file exceeds 5 MiB") {
		t.Fatal(err)
	}
}
