package service_test

import (
	"context"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/database"
	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/server"
	"github.com/zontaggio/lighter/internal/service"
	"github.com/zontaggio/lighter/internal/store"
)

// The baseline host has its own Docker daemon. Never run these commands on the outer host.
type baselineHost struct {
	remote.Runner
	name string
}

func (h baselineHost) Do(ctx context.Context, c remote.Call) (remote.Result, error) {
	args := []string{"exec", "-i", h.name, "bash", "-se"}
	input := c.Script
	if c.Command != "" {
		args = append(args[:4], "-ec", c.Command)
		input = c.Input
	}
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.Output()
	if e, ok := err.(*exec.ExitError); ok {
		return remote.Result{Code: e.ExitCode(), Stderr: string(e.Stderr), Stdout: string(out)}, nil
	}
	return remote.Result{Stdout: string(out)}, err
}

func TestLiveService(t *testing.T) {
	slot := os.Getenv("LIGHTER_BASELINE_SLOT")
	if len(slot) != 1 || slot[0] < '1' || slot[0] > '9' {
		t.Skip("requires a disposable baseline slot")
	}
	for _, name := range []string{"mailpit", "it-tools", "filebrowser", "minio", "umami"} {
		t.Run(name, func(t *testing.T) {
			a := apptest.New(t)
			a.UpdateSettings(map[string]any{"is_api_enabled": true})
			handler := api.New(a)
			defer handler.FlushUsage()
			token, _ := api.CreateToken(a.DB, 0, 0, "live", []string{"root"}, nil)
			a.Remote = baselineHost{a.Remote, "coolify-baseline" + slot + "-host-1"}
			ctx := t.Context()
			db := a.DB
			host := db.Find("servers", 0)
			run := func(cmd string) string {
				t.Helper()
				out, err := remote.Run(ctx, a.Remote, host, cmd)
				if err != nil {
					t.Fatal(err)
				}
				return out
			}
			p := db.Create("projects", map[string]any{"team_id": 0, "name": "live"})
			e := db.One("environments", "project_id=?", p.ID())
			_, template, ok := service.Lookup(name)
			if !ok && !(name == "minio" && template.Ignore) {
				t.Fatal(name)
			}
			raw := template.Compose
			var net string
			if name == "it-tools" {
				net = "test-" + store.NewID()
				run("docker network create " + net)
				defer remote.Try(context.Background(), a.Remote, host, "docker network rm "+net)
				m, _ := doc.ParseMap(raw)
				m.Map("services").Map(name).Set("networks", []any{net})
				m.Set("networks", doc.New(net, doc.New("external", true)))
				raw = doc.Dump(m, 10, 2)
			}
			r := db.Create("services", map[string]any{"service_type": name, "name": name, "server_id": 0, "environment_id": e.ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": 0, "docker_compose_raw": raw})
			call := func(method, path string) string {
				t.Helper()
				req := httptest.NewRequest(method, "/api/v1/services/"+r.UUID()+path, nil)
				req.Header.Set("Authorization", "Bearer "+token)
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, req)
				if w.Code != 200 {
					t.Fatalf("%s %s returned %d", method, path, w.Code)
				}
				return w.Body.String()
			}
			defer func() {
				if !t.Failed() {
					return
				}
				service.CleanupRemote(context.Background(), a, r, nil, true, true, true)
			}()
			ids := map[string]string{}
			for _, job := range []string{"start_service", "restart_service"} {
				call("POST", "/"+strings.TrimSuffix(job, "_service")+"?latest=true")
				a.Jobs.Drain()
				if name == "umami" {
					if db.Value("SELECT value FROM environment_variables WHERE key='POSTGRES_DB' AND resourceable_id=?", r.ID()) == nil {
						t.Fatal("database name not exported")
					}
					run(`for i in {1..45}; do if [ "$(docker inspect -f "{{.State.Health.Status}}" umami-` + r.UUID() + `)" = healthy ]; then exit 0; fi; sleep 1; done; exit 1`)
				}
				if err := server.GetContainersStatus(ctx, a, host); err != nil {
					t.Fatal(err)
				}
				parts := service.Parts(db, r)
				if got := service.Status(parts); !strings.HasPrefix(got, "running") {
					t.Fatalf("%s: %s", job, got)
				}
				for _, part := range parts {
					cn := remote.Quote(part.Str("name") + "-" + r.UUID())
					id := run("docker inspect -f '{{.Id}}' " + cn)
					if ids[cn] == id {
						t.Fatal("container was not recreated")
					}
					ids[cn] = id
					if net != "" {
						run("docker network inspect --format '{{range .Containers}}{{println .Name}}{{end}}' " + net + " | grep -Fx " + cn)
					}
					if !strings.Contains(call("GET", "/logs?lines=5&sub_service_name="+part.Str("name")), `"logs"`) {
						t.Fatal("missing log response")
					}
					if name == "minio" {
						run("docker exec " + cn + " sh -c 'test -n \"$MINIO_ROOT_PASSWORD\" && test -n \"$MINIO_SERVER_URL\" && test -n \"$MINIO_BROWSER_REDIRECT_URL\"'")
					}
					if name == "mailpit" {
						run("test -f " + service.Workdir(a, r) + "/htpasswd")
					}
					if name == "umami" && part.T.Name == "service_databases" && job == "restart_service" {
						file := service.Workdir(a, r) + "/restore.sql"
						if err := remote.Write(ctx, a.Remote, host, file, "CREATE TABLE lighter_marker AS SELECT 42 AS value;\n"); err != nil {
							t.Fatal(err)
						}
						if _, err := database.Restore(ctx, a, part, file, app.Job{}); err != nil {
							t.Fatal(err)
						}
						if run("docker exec "+cn+" sh -ec "+remote.Quote(`psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc 'select value from lighter_marker'`)) != "42" {
							t.Fatal("missing restored marker")
						}
					}
				}
			}
			call("POST", "/stop?docker_cleanup=false")
			a.Jobs.Drain()
			if run("docker ps -aq --filter label=coolify.serviceUuid="+r.UUID()) != "" {
				t.Fatal("container remains")
			}
			remove := name != "it-tools"
			call("DELETE", "?docker_cleanup=false&delete_volumes="+strconv.FormatBool(remove))
			a.Jobs.Drain()
			if db.Value("SELECT 1 FROM services WHERE id=?", r.ID()) != nil {
				t.Fatal("service was not purged")
			}
			vols := run("docker volume ls -q --filter name=^" + r.UUID() + "_")
			if remove && vols != "" || !remove && vols == "" {
				t.Fatal("incorrect volume cleanup")
			}
			for _, v := range strings.Fields(vols) {
				run("docker volume rm " + remote.Quote(v))
			}
		})
	}
}
