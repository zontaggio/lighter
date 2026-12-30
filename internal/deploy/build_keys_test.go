package deploy

import (
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/store"
)

var written = regexp.MustCompile(`echo '?\\?'?'?([A-Za-z0-9+/=]*)'?\\?'?'? \| base64 -d \| tee (\S+)`)

// deployed runs a deployment with fake servers and returns the files that it wrote in the helper, its commands, and its log.
func deployed(t *testing.T, a *app.App, r *store.Row, plan string) (map[string]string, string, string) {
	t.Helper()
	files := map[string]string{}
	var commands []string
	a.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		commands = append(commands, cmd)
		for _, m := range written.FindAllStringSubmatch(cmd, -1) {
			b, err := base64.StdEncoding.DecodeString(m[1])
			if err != nil {
				t.Fatal(cmd, err)
			}
			files[m[2]] = string(b)
		}
		switch {
		case strings.Contains(cmd, "nixpacks plan"):
			return remote.Result{Stdout: plan}
		case strings.Contains(cmd, "git ls-remote"):
			return remote.Result{Stdout: strings.Repeat("a", 40) + "\trefs/heads/main"}
		case strings.Contains(cmd, "cat /artifacts/") && strings.Contains(cmd, "Dockerfile"):
			return remote.Result{Stdout: "FROM example"}
		case strings.Contains(cmd, "realpath"):
			return remote.Result{Stdout: "missing"}
		}
		return remote.Result{}
	}}
	a.DB.Exec("DELETE FROM application_deployment_queues")
	Queue(a, a.DB, r, Options{ForceRebuild: true})
	q := a.DB.One(queues, "")
	Run(a, q)
	return files, strings.Join(commands, "\n"), a.DB.Find(queues, q.ID()).Str("logs")
}

func TestBuildVariableNames(t *testing.T) {
	a, r := setup(t)
	a.DB.Update(r, map[string]any{"git_repository": "https://example.test/team/app.git", "ports_exposes": "80"})
	set := func(key, value string, literal bool) *store.Row {
		return a.DB.Create("environment_variables", map[string]any{"resourceable_type": app.Class("applications"), "resourceable_id": r.ID(), "is_buildtime": true, "is_runtime": true, "is_literal": literal, "key": key, "value": value})
	}
	set("BASE_VALUE", "expanded", false)

	files, _, _ := deployed(t, a, r, "")
	if _, ok := files[buildLauncher]; ok || !strings.Contains(files["/artifacts/build.sh"], "set -a && source /artifacts/build-time.env && set +a") {
		t.Error("a build with plain names uses the launcher", files)
	}

	marker := filepath.Join(t.TempDir(), "marker")
	set("X.VALUE", "$BASE_VALUE", false)
	set("DOTTED.VALUE", "$(touch "+marker+") it's", true)
	legacy := set("my_var", "old", false)
	a.DB.Exec("UPDATE environment_variables SET key='my-var' WHERE id=?", legacy.ID())

	// The launcher runs here with a docker command that shows its environment.
	// It needs bash: dash drops names with dots, which the real docker, not a script, receives.
	files, _, logs := deployed(t, a, r, "")
	dir := t.TempDir()
	local := strings.NewReplacer("/artifacts/", dir+"/")
	for name, body := range files {
		if strings.HasPrefix(name, "/artifacts/build") || name == buildLauncher {
			if err := os.WriteFile(filepath.Join(dir, filepath.Base(name)), []byte(local.Replace(body)), 0o700); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte("#!/bin/bash\necho \"args $*\"\nexec env\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	script := regexp.MustCompile(`^cd \S+ && `).ReplaceAllString(local.Replace(files["/artifacts/build.sh"]), "")
	cmd := exec.Command("/bin/bash", "-c", script)
	cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatal(string(out), err)
	}
	for _, want := range []string{"BASE_VALUE=expanded\n", "X.VALUE=expanded\n", "DOTTED.VALUE=$(touch " + marker + ") it's\n", "--build-arg X.VALUE", "DOCKER_CONFIG=/root/.docker", "DOCKER_BUILDKIT=1"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	if _, err := os.Stat(marker); err == nil || strings.Contains(string(out), "my-var") {
		t.Error("the build ran a value or got a legacy name")
	}
	if strings.Contains(files["/artifacts/build-time.env"], "X.VALUE") {
		t.Error("the shell file has a name that a shell cannot assign")
	}
	for _, want := range []string{"Build-time variable my-var uses a name that new variables cannot use. It is skipped during the build, but is still passed to the container.", "Suggested name: my_var"} {
		if !strings.Contains(logs, want) {
			t.Error("no log", want)
		}
	}

	a.DB.Exec("UPDATE application_settings SET use_build_secrets=1 WHERE application_id=?", r.ID())
	files, _, _ = deployed(t, a, r, "")
	if !strings.Contains(files["/artifacts/build.sh"], "id=DOTTED.VALUE,env=DOTTED.VALUE") {
		t.Error("no build secret for a dotted name")
	}
	a.DB.Exec("UPDATE application_settings SET use_build_secrets=0 WHERE application_id=?", r.ID())

	a.DB.Exec("UPDATE environment_variables SET key=?,is_buildtime=0 WHERE id=?", "A=1\nB", legacy.ID())
	if files, _, logs := deployed(t, a, r, ""); !strings.Contains(logs, "Invalid environment variable name from the deployment environment: A=1") || strings.Contains(files["/artifacts/"+r.UUID()+"/.env"], "A=1") {
		t.Error("a name that breaks the runtime file is accepted")
	}
	a.DB.Exec("DELETE FROM environment_variables WHERE id=?", legacy.ID())

	for pack, builder := range map[string]string{"nixpacks": "Nixpacks", "railpack": "Railpack"} {
		a.DB.Update(r, map[string]any{"build_pack": pack})
		files, commands, logs := deployed(t, a, r, `{"variables":{"NODE_ENV":"production","from.toml":"plan-value"},"phases":{"setup":{}}}`)
		if strings.Contains(files["/artifacts/thegameplan.json"]+files["/artifacts/build.sh"]+files["/artifacts/build-time.env"], "X.VALUE") || strings.Contains(commands, "--env 'X.VALUE") {
			t.Error(pack, "gets a dotted name")
		}
		want := []string{"Build-time variable X.VALUE has a dot in its name, which " + builder + " cannot pass to the build. It is skipped during the build, but is still passed to the container.", "Suggested name: X_VALUE", "Available at Buildtime"}
		if pack == "nixpacks" {
			want = append(want, "Build-time variable from.toml has a dot in its name", "Suggested name: from_toml")
			if plan := files["/artifacts/thegameplan.json"]; !strings.Contains(plan, `"NODE_ENV": "production"`) || !strings.Contains(plan, `"BASE_VALUE": "expanded"`) || strings.Contains(plan, "from.toml") {
				t.Error(plan)
			}
		}
		for _, text := range want {
			if !strings.Contains(strings.ReplaceAll(logs, `\"`, `"`), text) {
				t.Error(pack, "no log", text)
			}
		}
		if strings.Contains(logs, "plan-value") || strings.Contains(logs, "marker") {
			t.Error(pack, "the log shows a value")
		}
	}

	a.DB.Update(r, map[string]any{"build_pack": "nixpacks"})
	for key, shown := range map[string]string{"XPACK;SECURITY;ENABLED": "XPACK;SECURITY;ENABLED", "A\\nB": `A\\nB`, "": "(empty)", strings.Repeat("a", 500) + " b": strings.Repeat("a", 80) + "..."} {
		files, _, logs := deployed(t, a, r, `{"variables":{"`+key+`":"plan-value"}}`)
		if files["/artifacts/build.sh"] != "" {
			t.Error("built with the name", key)
		}
		for _, text := range []string{"Invalid environment variable name from the Nixpacks plan: " + shown, "must start with a letter or underscore", "How to fix", "nixpacks.toml", "https://nixpacks.com/docs/configuration/file"} {
			if !strings.Contains(strings.ReplaceAll(logs, `\/`, "/"), text) {
				t.Errorf("no %q in the log for %q", text, key)
			}
		}
		if strings.Contains(logs, "plan-value") {
			t.Error("the log shows a value")
		}
	}
}
