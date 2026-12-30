package imagescan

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
