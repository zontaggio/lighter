package database

import (
	"encoding/base64"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/doc"
	"github.com/zontaggio/jangada/internal/store"
)

func generatedService(t *testing.T, a *app.App, r *store.Row, f *apptest.Remote) (*doc.Map, string) {
	t.Helper()
	if err := Start(t.Context(), a, r); err != nil {
		t.Fatal(err)
	}
	script := strings.Join(f.Calls(), "\n")
	for _, line := range strings.Split(script, "\n") {
		if !strings.Contains(line, "docker-compose.yml > /dev/null") {
			continue
		}
		_, raw, _ := strings.Cut(line, "echo '")
		raw, _, _ = strings.Cut(raw, "'")
		data, err := base64.StdEncoding.DecodeString(raw)
		if err != nil {
			t.Fatal(err)
		}
		compose, err := doc.ParseMap(string(data))
		if err != nil {
			t.Fatal(err)
		}
		return compose.Map("services").Map(r.UUID()), script
	}
	t.Fatal("missing generated compose")
	return nil, ""
}

func TestStartSettings(t *testing.T) {
	const input = "data; echo 'example'"
	type values = map[string]any
	for _, tc := range []struct {
		table, key string
		fields     values
		check      []any
	}{
		{"standalone_postgresqls", "POSTGRES_PASSWORD", values{"postgres_password": "model-secret", "postgres_user": input, "postgres_db": input + "db", "postgres_initdb_args": "--data-checksums --locale=C", "postgres_host_auth_method": "md5"}, []any{"CMD", "psql", "-U", input, "-d", input + "db", "-c", "SELECT 1"}},
		{"standalone_mysqls", "MYSQL_ROOT_PASSWORD", values{"mysql_password": "example", "mysql_root_password": input}, []any{"CMD", "mysqladmin", "ping", "-h", "localhost", "-u", "root", "-p" + input}},
		{"standalone_mariadbs", "MARIADB_ROOT_PASSWORD", values{"mariadb_password": "example", "mariadb_root_password": "model-secret"}, []any{"CMD", "healthcheck.sh", "--connect", "--innodb_initialized"}},
		{"standalone_mongodbs", "MONGO_INITDB_ROOT_PASSWORD", values{"mongo_initdb_root_password": "model-secret"}, nil},
		{"standalone_clickhouses", "CLICKHOUSE_PASSWORD", values{"clickhouse_admin_password": input + "pw", "clickhouse_admin_user": input}, []any{"CMD", "clickhouse-client", "--user", input, "--password", input + "pw", "--query", "SELECT 1"}},
	} {
		a, r, f := fixture(t, tc.table, tc.fields)
		variable := func(key, value string) {
			a.DB.Create("environment_variables", values{"resourceable_id": r.ID(), "resourceable_type": app.Class(tc.table), "key": key, "value": value})
		}
		variable(tc.key+"_FILE", "/run/secrets/x")
		variable("NOTE", "uses POSTGRES_DB and POSTGRES_USER")
		a.DB.Update(r, values{"health_check_interval": 30, "health_check_timeout": 7, "health_check_retries": 4, "health_check_start_period": 12})
		service, _ := generatedService(t, a, r, f)
		health := service.Map("healthcheck")
		if health.Str("interval") != "30s" || health.Str("timeout") != "7s" || health.Str("retries") != "4" || health.Str("start_period") != "12s" {
			t.Error("invalid health timings", health)
		}
		if tc.check != nil && !slices.Equal(service.Map("healthcheck").List("test"), tc.check) {
			t.Error(tc.table, service.Map("healthcheck").List("test"))
		}
		check := func(keys ...string) {
			t.Helper()
			for _, key := range keys {
				entries := service.List("environment")
				if !slices.Contains(entries, any(key)) {
					t.Error(tc.table, key, entries)
				}
			}
		}
		field := strings.ToLower(tc.key)
		if field == "clickhouse_password" {
			field = "clickhouse_admin_password"
		}
		check(tc.key+"_FILE=/run/secrets/x", tc.key+"="+r.Str(field))
		if tc.key == "POSTGRES_PASSWORD" || tc.key == "MARIADB_ROOT_PASSWORD" {
			for _, v := range []struct {
				key     string
				value   any
				literal bool
				want    string
			}{
				{"SECRET", "p4$$w\"ord$X `id` C:\\path", true, "p4$$$$w\"ord$$X `id` C:\\path"}, {"PLAIN_CSP", "array:'self',blob:,https://*", false, "array:'self',blob:,https://*"}, {"CSP", "array:'self' $HOME", true, "array:'self' $$HOME"}, {"QUOTED", `say "hi" C:\path`, false, `say "hi" C:\path`}, {"URL", "postgres://$USER@db", false, "postgres://$USER@db"}, {"CERT", "line 'one'\nline $two", false, "line 'one'\nline $$two"}, {"CONFIG", `{"price":"$5"}`, false, `{"price":"$$5"}`}, {"EMPTY", nil, false, ""},
			} {
				a.DB.Create("environment_variables", values{"resourceable_id": r.ID(), "resourceable_type": app.Class(tc.table), "key": v.key, "value": v.value, "is_multiline": v.key == "CERT", "is_literal": v.literal})
				service, _ = generatedService(t, a, r, f)
				check(v.key + "=" + v.want)
			}
		}
		if key := map[string]string{"POSTGRES_PASSWORD": "POSTGRES_USER", "CLICKHOUSE_PASSWORD": "CLICKHOUSE_PASSWORD", "MYSQL_ROOT_PASSWORD": "MYSQL_ROOT_PASSWORD"}[tc.key]; key != "" {
			row := a.DB.Create("environment_variables", values{"resourceable_id": r.ID(), "resourceable_type": app.Class(tc.table), "key": key, "value": "us$er"})
			for _, mode := range []struct {
				literal, legacy bool
				want            string
			}{{false, false, "us$er"}, {true, false, "us$$er"}, {true, true, "us$er"}} {
				a.DB.Update(row, values{"is_literal": mode.literal, "uses_legacy_escaping": mode.legacy})
				svc, _ := generatedService(t, a, r, f)
				expected := mode.want
				if key == "MYSQL_ROOT_PASSWORD" {
					expected = "-p" + expected
				}
				if !slices.Contains(svc.Map("healthcheck").List("test"), any(expected)) {
					t.Error(key, mode, svc.Map("healthcheck").List("test"))
				}
			}
			a.DB.Delete(row)
		}
		if tc.key != "POSTGRES_PASSWORD" {
			continue
		}
		check("POSTGRES_DB="+input+"db", "POSTGRES_USER="+input, "PGPASSWORD=model-secret", "POSTGRES_INITDB_ARGS=--data-checksums --locale=C", "POSTGRES_HOST_AUTH_METHOD=md5")
		variable("POSTGRES_DB", "custom")
		variable("POSTGRES_PASSWORD", "override")
		variable("POSTGRES_HOST_AUTH_METHOD", "password")
		a.DB.Update(r, values{"postgres_initdb_args": "", "health_check_enabled": false})
		service, _ = generatedService(t, a, r, f)
		check("POSTGRES_DB=custom", "PGPASSWORD=override", "POSTGRES_HOST_AUTH_METHOD=password")
		if service.Has("healthcheck") {
			t.Error("disabled healthcheck")
		}
		for _, item := range service.List("environment") {
			if strings.HasPrefix(item.(string), "POSTGRES_INITDB_ARGS=") || item == "POSTGRES_DB="+input+"db" || item == "POSTGRES_HOST_AUTH_METHOD=md5" {
				t.Error(item)
			}
		}
		variable("PGPASSWORD", "explicit")
		service, _ = generatedService(t, a, r, f)
		check("PGPASSWORD=explicit")
	}
}

func TestRestartOrder(t *testing.T) {
	a, r, f := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "example"})
	dir := t.TempDir()
	a.BasePath = dir
	for _, user := range []string{"root", "deploy"} {
		a.DB.Update(a.DB.Find("servers", 0), map[string]any{"user": user})
		if err := Start(t.Context(), a, r); err != nil {
			t.Fatal(err)
		}
		script := f.Calls()[0]
		for _, failure := range []string{"1", "0"} {
			cmd := exec.Command("bash", "-se")
			cmd.Env = []string{"HOME=" + dir, "PATH=/usr/bin:/bin", "FAIL=" + failure, "LOG=" + dir + "/log"}
			cmd.Stdin = strings.NewReader(`docker() { echo "$*" >> "$LOG"; case "$*" in *" pull") return "$FAIL";; esac; }
sudo() { while [[ $1 == *=* ]]; do shift; done; "$@"; }
: > "$LOG"
` + script)
			out, err := cmd.CombinedOutput()
			data, readErr := os.ReadFile(dir + "/log")
			lines := strings.Split(strings.TrimSpace(string(data)), "\n")
			if readErr != nil || (err != nil) != (failure == "1") || !strings.HasSuffix(lines[0], " pull") || failure == "1" && len(lines) != 1 || failure == "0" && (len(lines) != 4 || !strings.HasPrefix(lines[1], "stop ") || !strings.HasPrefix(lines[2], "rm -f ") || !strings.HasSuffix(lines[3], " up -d")) {
				t.Errorf("%s %s: %v %s %s", user, failure, err, out, data)
			}
		}
	}
}

func TestDatabaseDefaults(t *testing.T) {
	for table, key := range map[string]string{"standalone_postgresqls": "postgres_password", "standalone_dragonflies": "dragonfly_password"} {
		a, r, f := fixture(t, table, map[string]any{key: "example"})
		a.DB.Update(a.DB.One("projects", "name='Example'"), map[string]any{"name": "Shop $live"})
		for _, enabled := range []bool{true, false} {
			a.DB.Update(r, map[string]any{"include_coolify_default_variables": enabled})
			service, _ := generatedService(t, a, r, f)
			entries := service.List("environment")
			if !slices.Contains(entries, any("COOLIFY_RESOURCE_UUID="+r.UUID())) || !slices.Contains(entries, any("COOLIFY_CONTAINER_NAME="+r.UUID())) || slices.Contains(entries, any("COOLIFY_PROJECT_NAME=Shop $$live")) != enabled || slices.Contains(entries, any("COOLIFY_APP_NAME=test")) != enabled {
				t.Error(table, enabled, entries)
			}
		}
		a.DB.Update(r, map[string]any{"include_coolify_default_variables": true})
		a.DB.Create("environment_variables", map[string]any{"key": "COOLIFY_APP_NAME", "value": "custom", "is_runtime": true, "resourceable_type": app.Class(table), "resourceable_id": r.ID()})
		service, _ := generatedService(t, a, r, f)
		var names []string
		for _, entry := range service.List("environment") {
			if v := store.String(entry); strings.HasPrefix(v, "COOLIFY_APP_NAME=") {
				names = append(names, v)
			}
		}
		if !slices.Equal(names, []string{"COOLIFY_APP_NAME=custom"}) {
			t.Error(table, names)
		}
	}
}
