package imagescan

import (
	"slices"
	"strings"
	"testing"
)

var sha = "sha256:" + strings.Repeat("ab", 32)

func TestRef(t *testing.T) {
	hash := strings.TrimPrefix(sha, "sha256:")
	for _, pair := range [][2]string{{"app@sha256", hash}, {"app", "sha256-" + hash}, {"app@sha256", "sha256-" + hash}} {
		if got := DockerImage(pair[0], pair[1]); got != "app@"+sha {
			t.Error(got)
		}
	}
	for raw, want := range map[string]Ref{
		"nginx": {"docker.io", "library/nginx", "", ""},
		"index.docker.io/library/postgres:15.0-alpine": {"docker.io", "library/postgres", "15.0-alpine", ""},
		"grafana/grafana:10.4":                         {"docker.io", "grafana/grafana", "10.4", ""},
		"localhost:5000/team/app:1.2":                  {"localhost:5000", "team/app", "1.2", ""},
		"localhost/app":                                {"localhost", "app", "", ""},
		"ghcr.io/a/b@" + sha:                           {"ghcr.io", "a/b", "", sha},
		"localhost:5000/team/app:1.2@" + sha:           {"localhost:5000", "team/app", "", sha},
	} {
		if got, err := ParseRef(raw); err != nil || got != want {
			t.Error(raw, got, err)
		}
	}
	for raw, want := range map[string]string{"docker.io/library/postgres:15": "postgres:15", "docker.io/a/b": "a/b", "redis:7@" + sha: "redis@" + sha, "quay.io/library/nginx": "quay.io/library/nginx"} {
		if got, _ := ParseRef(raw); got.String() != want || got.Official() != (len(want) > 5 && !strings.Contains(want, "/")) {
			t.Error(raw, got)
		}
	}
	for _, raw := range []string{"", "nginx;rm -rf /", "nginx:$(id)", "nginx latest", "nginx\nid", "nginx'", "nginx:", "nginx@sha256", "nginx@" + strings.ToUpper(sha), "nginx:$(id)@" + sha, "nginx:@" + sha, "nginx:" + strings.Repeat("a", 129), "nginx:-x", "a:sha256:" + sha[7:]} {
		if got, err := ParseRef(raw); err == nil {
			t.Error(raw, got)
		}
	}
	for raw, want := range map[string]string{
		"gitlab.example.com/group/dependency_proxy/containers/redis:7.4":               "redis:7.4",
		"gitlab.example.com:443/a/b/dependency_proxy/containers/temporalio/server:1.3": "temporalio/server:1.3",
		"gitlab.example.com/group/dependency_proxy/other/redis":                        "",
		"ghcr.io/acme/api:1.0": "", "redis:7.4": "",
	} {
		ref, _ := ParseRef(raw)
		if hub, ok := ref.hub(); ok != (want != "") || ok && hub.String() != want {
			t.Error(raw, hub)
		}
	}
	for _, tag := range []string{"_x", strings.Repeat("v", 128)} {
		if _, err := ParseRef("nginx:" + tag); err != nil {
			t.Error(tag, err)
		}
	}
	for _, tag := range []string{"-x", ".hidden", "1\n", strings.Repeat("v", 129)} {
		if _, err := ParseRef("nginx:" + tag); err == nil {
			t.Error(tag)
		}
	}
	pinned, _ := ParseRef("postgres@" + sha)
	if pinned.WithTag("15").String() != "postgres:15" || imageName("Reg.local:5000/App:1@x") != "reg.local:5000/app" {
		t.Error("tag or name")
	}
}

func TestNewerTags(t *testing.T) {
	for _, tc := range []struct {
		current, tags string
		want          newer
	}{
		{"15.0-alpine", "15.11-alpine 15.15-alpine 16.4-alpine 15.16-rc1-alpine 15-alpine", newer{line: "15.15-alpine", major: "16.4-alpine"}},
		{"15-alpine", "15.11-alpine 15.15-alpine 16.4-alpine 15-alpine 16-alpine", newer{line: "15-alpine", major: "16-alpine", floating: true}},
		{"1.27", "1.27 1.27.3 1.28 1.28.0 1.29 1.29.1 2.0", newer{line: "1.29", major: "2.0", floating: true}},
		{"15.0", "15.11-alpine 15.12-bookworm 15.10", newer{line: "15.10"}},
		{"v1.2.3", "v1.2.4 v1.10.0 1.11.0 v2.0.0 v1.9.9-beta.1", newer{line: "v1.10.0", patch: "v1.2.4", major: "v2.0.0"}},
		{"15.15-alpine", "15.11-alpine 15.15-alpine", newer{}},
		{"2.1.0", "2.2.0-rc1 2.2.0-beta 2.2.0-alpha.2 2.2.0-dev 2.2.0-nightly 2.2.0-edge 2.2.0-preview 2.2.0-canary 3.0.0-RC2", newer{}},
		{"sha-3f2a1c", "sha-3f2a1c sha-4a5b6c 1.0.0", newer{}},
		{"main", "main develop 1.0.0", newer{}},
		{"latest", "latest 1.0.0 2.0.0", newer{}},
		{"2024.10.1", "2024.10.1 2024.10.4 sha256-abc.sig sha256-0123456789abcdef.att 2024.11.0.sbom 2025.1.0", newer{line: "2024.10.4", major: "2025.1.0"}},
		{"1.0", "1.1 -1.3 1.4$(id) ..1.5", newer{line: "1.1"}},
		{"1", "2.1 3.0", newer{major: "3.0"}},
		{"8.0.40", "8.0.40 8.0.41 8.0.45 8.4.13 9.7.4", newer{line: "8.4.13", patch: "8.0.45", major: "9.7.4"}},
		{"v1.2.3-alpine", "v1.2.9-alpine v1.2.10 v1.5.0-alpine", newer{line: "v1.5.0-alpine", patch: "v1.2.9-alpine"}},
		{"1.27.1", "1.27.1 1.27.4", newer{line: "1.27.4"}},
		{"8.0.45", "8.0.45 8.4.13", newer{line: "8.4.13"}},
		{"15.4", "15.4 15.13", newer{line: "15.13"}},
		{"1.27", "1.27 1.27.3 1.28 1.28.0", newer{line: "1.28", floating: true}},
	} {
		if got := newerTags(tc.current, strings.Fields(tc.tags)); got != tc.want {
			t.Error(tc.current, got)
		}
	}
	many := append(strings.Fields(strings.Repeat("1.1 ", maxTags)), "1.9")
	if got := newerTags("1.0", many); got.line != "1.1" {
		t.Error("read more tags than the limit", got)
	}
}

func TestBaseImage(t *testing.T) {
	for _, tc := range []struct{ file, target, want string }{
		{"FROM node:20.11-alpine\nCMD x\n", "", "node:20.11-alpine"},
		{"FROM node:20 AS build\nFROM nginx:1.27-alpine\nCOPY --from=build / /", "", "nginx:1.27-alpine"},
		{"FROM node:20 AS Base\nFROM base AS build\nRUN npm ci\nFROM build\n", "", "node:20"},
		{"FROM --platform=$BUILDPLATFORM golang:1.23 AS b\r\nFROM b\r\n", "", "golang:1.23"},
		{"ARG BASE=node:20\nFROM $BASE AS build\nFROM build\n", "", ""},
		{"# syntax=docker/dockerfile:1\n# FROM ubuntu\nfrom node:20 \\\n  as build\nRUN echo \\\n  FROM debian\n  # FROM fedora\nfrom \\\n  build\n", "", "node:20"},
		{"# escape=`\nFROM alpine:3.20 `\n AS x\n", "x", "alpine:3.20"},
		{"FROM alpine:3.20\nRUN <<EOF\nFROM debian:12\nEOF\n", "", "alpine:3.20"},
		{"FROM scratch AS base\nFROM base\n", "", ""},
		{"FROM Node:20!\n", "", ""},
		{"FROM node@" + sha, "", "node@" + sha},
		{"RUN echo hi\n", "", ""}, {"", "", ""},
		{"FROM node:20 AS build\nFROM build AS dev\nFROM nginx:1.27 AS prod\n", "DEV", "node:20"},
		{"FROM node:20 AS build\n", "missing", ""},
	} {
		if got := BaseImage(tc.file, tc.target); got != tc.want {
			t.Errorf("%q: %q", tc.file, got)
		}
	}
}

func TestComposeVariable(t *testing.T) {
	for _, tc := range []struct{ image, value, key, want, next string }{
		{"${IMAGE}", "docker.io/library/nginx:1", "IMAGE", "docker.io/library/nginx:1", "docker.io/library/nginx:2"},
		{"${IMAGE:-n8nio/n8n:1.0}", "", "IMAGE", "n8nio/n8n:1.0", "n8nio/n8n:2"},
		{"$IMAGE", "reg.local:5000/app", "IMAGE", "reg.local:5000/app", "reg.local:5000/app:2"},
		{"reg.local:5000/team/app:${TAG-2.0}", "", "TAG", "reg.local:5000/team/app:2.0", "2"},
		{"nginx:${TAG}", "", "TAG", "", "2"},
	} {
		v, ok := variableOf(tc.image)
		if !ok || v.key != tc.key || v.image(tc.value) != tc.want || v.valueFor(v.image(tc.value), "2") != tc.next {
			t.Error(tc, v)
		}
	}
	for _, image := range []string{"${REPO}:${TAG}", "ghcr.io/${ORG}/app:1.0", "nginx:${V}-alpine", "nginx:1.27", "nginx:${TAG:+1.27}"} {
		if v, ok := variableOf(image); ok {
			t.Error(image, v)
		}
	}
	for _, tc := range []struct{ image, value, want string }{
		{"${REPO:-ghcr.io/z/z}:${V:-7.2}", "", "ghcr.io/z/z:7.2"}, {"${REPO:-ghcr.io/z/z}:${V:-7.2}", "8", "ghcr.io/z/z:8"},
		{"nginx:${V:-1.27}-alpine", "", "nginx:1.27-alpine"}, {"$V:1.0", "nginx", "nginx:1.0"},
		{"nginx:1.27${V:+-alpine}", "1", "nginx:1.27-alpine"}, {"nginx:1.27${V:+-alpine}", "", "nginx:1.27"},
		{"nginx:1.27", "", "nginx:1.27"}, {"${X}/app:${V:-1}", "", ""}, {"nginx:${V:?set it}", "", ""},
	} {
		if got := interpolate(tc.image, map[string]string{"V": tc.value}); got != tc.want {
			t.Error(tc, got)
		}
	}
	if !slices.Equal(variableKeys("${A:-x}:${B}$A$$C"), []string{"A", "B"}) {
		t.Error("keys")
	}
}

func TestComposeServiceNames(t *testing.T) {
	k := newKit(t)
	r := k.application("dockercompose", nil)
	for _, tc := range []struct {
		file string
		want map[string]string
	}{
		{"services: {web: {image: 'nginx:1.27'}, db: {image: 'postgres:16'}}", map[string]string{"nginx": "web", "postgres": "db"}},
		{"services: {web: {image: 'caddy:2'}, cache: {image: '${CACHE_IMAGE:-redis:7}'}}", map[string]string{"caddy": "web", "redis": "cache"}},
		{"services:\n web: [", map[string]string{}},
	} {
		r.Set("docker_compose", tc.file)
		for range 2 {
			got := map[string]string{}
			for service, ref := range composeImages(k.DB, r, composeServices(r), false) {
				got[imageName(ref)] = service
			}
			k.same("service names after edits", got, tc.want)
		}
	}
}
