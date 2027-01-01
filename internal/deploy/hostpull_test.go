package deploy

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/remote"
)

func TestHostPullConfig(t *testing.T) {
	a, _ := setup(t)
	server := a.DB.Find("servers", 0)
	dir := t.TempDir()
	if err := os.Mkdir(dir+"/.docker", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/docker", []byte(`#!/bin/sh
echo "${DOCKER_CONFIG:-$HOME/.docker} ${DOCKER_CONTEXT:-current}"
`), 0700); err != nil {
		t.Fatal(err)
	}
	for _, v := range []struct {
		user, want string
		config     bool
	}{
		{"root", dir + "/.docker current", false}, {"deploy", "/root/.docker default", false}, {"deploy", dir + "/.docker default", true},
	} {
		server.Set("user", v.user)
		if v.config {
			if err := os.WriteFile(dir+"/.docker/config.json", []byte(`{"currentContext":"rootless"}`), 0600); err != nil {
				t.Fatal(err)
			}
		}
		for _, action := range []string{"docker pull 'image:tag'", "docker compose up --pull always --build -d", "docker compose pull --ignore-buildable web"} {
			script := sudo(server, remote.DockerConfig(server)+action)
			if v.user == "root" && script != action {
				t.Fatal(script)
			}
			cmd := exec.Command("sh", "-c", `sudo(){ env -i HOME=/root PATH="$PATH" "$@"; }
`+script)
			cmd.Env = []string{"PATH=" + dir + ":" + os.Getenv("PATH"), "HOME=" + dir}
			out, err := cmd.CombinedOutput()
			if err != nil || strings.TrimSpace(string(out)) != v.want {
				t.Error(v, script, string(out), err)
			}
		}
	}
}
