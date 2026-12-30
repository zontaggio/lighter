package deploy

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/env"
	"jangada/internal/remote"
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
		if err != nil || strings.Index(string(raw), "AA_USER=") < 0 || strings.Index(string(raw), "ZZ_URI=") < strings.Index(string(raw), "AA_USER=") || !strings.HasPrefix(strings.Join(vars.Keys(), ","), "AA_USER,ZZ_URI") {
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
}
