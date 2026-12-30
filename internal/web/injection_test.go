package web

import (
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/store"
)

// Values that a user can choose end up in commands on servers. Here each of them in turn tries to run something, and
// a shell in which no program exists runs the commands of every route that reaches a server, and of its jobs.
func TestInjection(t *testing.T) {
	// Not free text: keys and states, and what a user writes to be run, but in a container.
	skip := strings.Fields(`user uuid status build_pack fqdn frequency destination_type database_type resource_type resourceable_type backupable_type
		docker_compose_raw docker_compose dockerfile config_hash last_restart_type created_at updated_at deleted_at container_id fs_path_hash`)
	x := start(t)
	db := x.app.DB
	ids := x.estate(0, 0)
	b := x.root()
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	db.Exec("UPDATE environment_variables SET is_runtime=1, is_buildtime=1")
	db.Exec("UPDATE applications SET docker_registry_image_name='registry.example.test/web'") // or it cannot use more servers
	fake := &apptest.Remote{Reply: func(text string) remote.Result {
		switch {
		case strings.Contains(text, "ls-remote"):
			return remote.Result{Stdout: strings.Repeat("a", 40) + "\trefs/heads/main"}
		case strings.Contains(text, "stat -c"), strings.Contains(text, "du -"):
			return remote.Result{Stdout: "1024"}
		case strings.Contains(text, "nixpacks plan"):
			return remote.Result{Stdout: "{}"}
		case strings.Contains(text, "nixpacks detect"):
			return remote.Result{Stdout: "node"}
		case strings.HasPrefix(text, "echo $HOME"):
			return remote.Result{Stdout: "/root"}
		case strings.Contains(text, "command -v"), strings.Contains(text, "&& echo"):
			return remote.Result{Stdout: "available"}
		case strings.Contains(text, "{{.State"), strings.Contains(text, ".State.Health"):
			return remote.Result{Stdout: "healthy"}
		}
		return remote.Result{}
	}}
	x.app.Remote = fake
	send := func(method, url string) []string {
		db.Exec("UPDATE server_settings SET is_reachable=1, is_usable=1")
		r, _ := http.NewRequest(method, x.url+url, strings.NewReader(`{"name":"some"}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Requested-With", "Jangada")
		if res, err := b.http.Do(r); err == nil {
			io.Copy(io.Discard, res.Body)
			res.Body.Close()
		}
		x.app.Jobs.Drain()
		return fake.Calls()
	}
	var routes [][2]string
	x.web.api.Actions(func(method, path string) bool {
		if method == "DELETE" || strings.Contains(path, "terminal/{id}") {
			return true
		}
		if url, _ := fill(t, path, ids, ids); !regexp.MustCompile("/logout|/notifications|/team|password|/events|restart$").MatchString(path) && len(send(method, url)) > 0 {
			routes = append(routes, [2]string{method, url})
		}
		return true
	})
	if len(routes) < 24 {
		t.Fatal("only these routes reach a server:", routes)
	}

	bin, traps := t.TempDir(), t.TempDir()
	for _, name := range []string{"sh", "bash"} {
		os.Symlink("/bin/"+name, filepath.Join(bin, name))
	}
	inner := "#!/bin/bash\nwhile [ $# -gt 0 ]; do case $1 in sh|bash|*/sh|*/bash) if [ \"$2\" = -c ]; then /bin/bash -c \"$3\"; fi;; esac; shift; done\n"
	for _, name := range []string{"docker", "sudo", "timeout", "nohup", "exec"} {
		os.WriteFile(filepath.Join(bin, name), []byte(inner), 0o755)
	}
	reached, ran := map[string]bool{}, map[string]bool{}
	try := func(name string) {
		for _, route := range routes {
			for _, text := range send(route[0], route[1]) {
				if !strings.Contains(text, traps) || strings.HasPrefix(text, "upload ") {
					continue
				}
				reached[name] = true
				text, _, _ = strings.Cut(text, "\n<<< ")
				if ran[text] {
					continue
				}
				ran[text] = true
				cmd := exec.Command("/bin/bash", "-c", text)
				cmd.Env, cmd.Dir = []string{"PATH=" + bin}, t.TempDir()
				cmd.Run()
				if os.Remove(filepath.Join(traps, "sprung")) == nil {
					i := strings.Index(text, traps)
					t.Errorf("%s runs in ...%s...", name, text[max(0, i-200):min(len(text), i+60)])
					return
				}
			}
		}
	}
	for _, table := range strings.Fields(`applications application_settings standalone_postgresqls services service_applications service_databases standalone_dockers
		local_persistent_volumes local_file_volumes s3_storages scheduled_database_backups scheduled_volume_backups scheduled_tasks environment_variables projects environments servers server_settings`) {
		for _, c := range db.New(table).T.Cols {
			if c.Kind != store.Text && c.Kind != store.Encrypted || slices.Contains(skip, c.Name) || strings.HasSuffix(c.Name, "command") {
				continue
			}
			before := db.Rows("SELECT id, " + c.Name + " FROM " + table)
			for _, r := range db.All(table, "1") {
				r.Set(c.Name, fmt.Sprintf("a$(>%[1]s/sprung)b'$(>%[1]s/sprung)'c", traps))
				save(db, r)
			}
			try(table + "." + c.Name)
			for _, r := range before {
				db.Exec("UPDATE "+table+" SET "+c.Name+"=? WHERE id=?", r[1], r[0])
			}
		}
	}
	if len(reached) < 20 {
		t.Fatal("only these values reach a server:", slices.Sorted(maps.Keys(reached)))
	}
}

func save(db *store.DB, r *store.Row) {
	defer func() { recover() }()
	db.Save(r)
}
