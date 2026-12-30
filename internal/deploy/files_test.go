package deploy

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/env"
	"github.com/zontaggio/jangada/internal/remote"
)

type localFiles struct{ apptest.Remote }

func (l *localFiles) Do(ctx context.Context, c remote.Call) (remote.Result, error) {
	script := c.Script
	if c.Command != "" {
		script = c.Command
	}
	cmd := exec.CommandContext(ctx, "sh", "-c", `docker(){ [ "$1 $2" = "exec helper" ] || exit 1; shift 2; "$@"; }; `+script)
	cmd.Stdin = strings.NewReader(c.Input)
	out, err := cmd.CombinedOutput()
	return remote.Result{Stdout: string(out)}, err
}

func TestDeploymentFiles(t *testing.T) {
	a, r := setup(t)
	a.Remote = &localFiles{}
	Queue(a, a.DB, r, Options{})
	server := a.DB.Find("servers", 0)
	dir := t.TempDir()
	work := t.TempDir()
	d := deployment{a: a, r: r, q: a.DB.One(queues, ""), ctx: t.Context(), server: server, builder: server, project: a.DB.One("projects", ""), environment: a.DB.One("environments", ""), id: "helper", dir: dir, work: work, container: "file-check"}
	d.compose = "services:\n  web:\n    image: nginx\n#" + strings.Repeat("x", 256<<10)
	target := filepath.Join(dir, "docs.md")
	if err := os.WriteFile(target, []byte("untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	for file, to := range map[string]string{dir + "/.env": "missing", dir + "/README.md": "docs.md", dir + "/docker-compose.yaml": target, work + "/.env": target} {
		if err := os.Symlink(to, file); err != nil {
			t.Fatal(err)
		}
	}
	db := a.DB
	d.s = db.One("application_settings", "application_id=?", r.ID())
	d.values = env.New(db, r)
	for i, key := range []string{"ZZ_URI", "AA_USER"} {
		db.Create("environment_variables", map[string]any{"key": key, "resourceable_type": app.Class("applications"), "resourceable_id": r.ID(), "order": 2 - i, "value": "test", "is_runtime": true, "is_buildtime": true})
	}
	for _, alphabetical := range []bool{false, true} {
		if alphabetical {
			db.Exec(`UPDATE environment_variables SET "order"=3 WHERE key='AA_USER'`)
			db.Update(d.s, map[string]any{"is_env_sorting_enabled": true})
		}
		d.vars = env.Ordered(db, r, false)
		d.runtime()
		raw, err := os.ReadFile(work + "/.env")
		vars, _ := d.buildEnv()
		if err != nil || !strings.Contains(string(raw), "AA_USER=") || strings.Index(string(raw), "ZZ_URI=") < strings.Index(string(raw), "AA_USER=") || !strings.HasPrefix(strings.Join(vars.Keys(), ","), "AA_USER,ZZ_URI") {
			t.Error("unexpected variable order", alphabetical)
		}
	}
	if err := d.save(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir + "/missing"); !os.IsNotExist(err) {
		t.Fatal("followed dangling link")
	}
	for file, want := range map[string]string{dir + "/.env": "file-check", work + "/.env": "file-check", dir + "/README.md": "Resource name:", dir + "/docker-compose.yaml": d.compose, target: "untouched"} {
		raw, err := os.ReadFile(file)
		if err != nil || !strings.Contains(string(raw), want) || file == target && string(raw) != want {
			t.Error(file, err)
		}
	}

	d.pack = "dockercompose"
	for _, pr := range []int64{0, 42} {
		d.pr = pr
		d.s.Set("include_coolify_default_variables", pr == 0)
		d.project.Set("name", "Shop $live")
		d.server.Set("ip", "203.0.113.7")
		d.uuid = r.UUID()
		d.builtins = d.coolify()
		if d.builtins.Has("COOLIFY_APP_NAME") || d.builtins.Str("COOLIFY_RESOURCE_UUID") != r.UUID() {
			t.Fatal("unexpected build variables")
		}
		d.vars = nil
		for _, key := range strings.Fields("LEGACY UNSET NIXPACKS_PHP_ROOT_DIR NIXPACKS_PHP_FALLBACK_PATH NIXPACKS_SPA_OUTPUT_DIR RAILPACK_SKIP_MIGRATIONS NIXPACKS_NODE_VERSION RAILPACK_NODE_VERSION") {
			v := db.New("environment_variables", map[string]any{"key": key, "is_runtime": true, "is_preview": pr != 0, "preserve_compose_null": key == "LEGACY"})
			if key != "LEGACY" && key != "UNSET" {
				v.Set("value", "test")
			}
			d.vars = append(d.vars, v)
		}
		d.runtime()
		data, err := os.ReadFile(work + "/.env")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), `COOLIFY_RESOURCE_UUID="`+r.UUID()+`"`) || strings.Contains(string(data), `COOLIFY_PROJECT_NAME="Shop \$live"`) != (pr == 0) || strings.Contains(string(data), `COOLIFY_SERVER_IP="203.0.113.7"`) != (pr == 0) {
			t.Error("unexpected runtime defaults", pr)
		}
		for _, key := range strings.Fields(`LEGACY="" NIXPACKS_PHP_ROOT_DIR= NIXPACKS_PHP_FALLBACK_PATH= NIXPACKS_SPA_OUTPUT_DIR= RAILPACK_SKIP_MIGRATIONS=`) {
			if !strings.Contains(string(data), key) {
				t.Error(pr, "missing", key)
			}
		}
		if strings.Contains(string(data), "NODE_VERSION=") || strings.Contains(string(data), "UNSET=") {
			t.Error(pr, "build-only or unset value in runtime file")
		}
	}
}
