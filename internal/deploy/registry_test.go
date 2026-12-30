package deploy

import (
	"encoding/base64"
	"testing"
)

func TestRegistrySelection(t *testing.T) {
	for image, want := range map[string]string{"alpine:3": "docker.io", "org/demo": "docker.io", "localhost/repo": "localhost", "REGISTRY-1.DOCKER.IO/demo": "docker.io", "host:888/a": "host:888"} {
		if RegistryFromImage(image) != want {
			t.Fatal(image)
		}
	}
	for _, tc := range []struct{ raw, status string }{
		{`{"auths":{"docker.io":{"auth":"YTpi"},"private":{"auth":"Yzpk"}}}`, "ok"},
		{`{"auths":{"index.docker.io":{"username":"a","password":"b"}}}`, "ok"},
		{`{"auths":{"docker.io":{"auth":"YTpi"}},"credsStore":"helper"}`, "helper"},
		{`{"auths":{"docker.io":{"auth":"YTpi"}},"credHelpers":{"registry-1.docker.io":"helper"}}`, "helper"},
		{`{"auths":{"docker.io":{"auth":"YWJj"}}}`, "none"},
		{`{"auths":{"private":{"auth":"Yzpk"}}}`, "none"},
	} {
		status, c := SingleRegistryConfig(tc.raw, "https://index.docker.io/v1/")
		b, _ := base64.StdEncoding.DecodeString(c)
		if status != tc.status || status != "ok" && c != "" || status == "ok" && string(b) != `{"auths":{"https://index.docker.io/v1/":{"auth":"YTpi"}}}` {
			t.Fatal(tc.status)
		}
	}
}

func TestSharedRegistry(t *testing.T) {
	a, r := setup(t)
	a.DB.Update(r, map[string]any{"docker_registry_image_name": "index.docker.io/library/web"})
	next := a.DB.New("applications", map[string]any{"build_pack": "dockerfile", "docker_registry_image_name": "web"})
	for _, tc := range []struct {
		pack, name string
		team       int64
		conflict   bool
	}{
		{"dockerfile", "web", 0, true}, {"nixpacks", "docker.io/web", 0, true}, {"railpack", "registry-1.docker.io/library/WEB", 0, true}, {"dockerimage", "web", 0, false}, {"dockercompose", "web", 0, false}, {"dockerfile", "", 0, false}, {"dockerfile", "localhost/web", 0, false}, {"dockerfile", "web", 1, false},
	} {
		next.Set("build_pack", tc.pack)
		next.Set("docker_registry_image_name", tc.name)
		if (ImageBuilder(a.DB, next, tc.team) != nil) != tc.conflict {
			t.Error(tc)
		}
	}
}
