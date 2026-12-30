package service

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"

	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/compose"
	"github.com/zontaggio/jangada/internal/doc"
)

func TestTemplates(t *testing.T) {
	if len(catalog()) != 407 || len(Templates()) != 376 {
		t.Fatal(len(catalog()), len(Templates()))
	}
	if name, _, ok := Lookup("denoKV"); !ok || name != "deno-kv" {
		t.Fatal(name)
	}
	_, altcha, ok := Lookup("altcha")
	if !ok || altcha.Port != "8080" || altcha.Logo != "svgs/altcha.svg" || altcha.Category != "security" || strings.Contains(altcha.Compose, "busybox wget") {
		t.Fatal("invalid ALTCHA template")
	}
	for _, part := range []string{"ghcr.io/altcha-org/sentinel:${ALTCHA_VERSION:-1.43.0}", "SERVICE_URL_ALTCHA_8080", "DEFAULT_ROOT_PASSWORD=${SERVICE_PASSWORD_ALTCHA}", "altcha-data:/data", "grep -q ':1F90 ' /proc/net/tcp /proc/net/tcp6", "volumes:\n  altcha-data:"} {
		if !strings.Contains(altcha.Compose, part) {
			t.Error("missing ALTCHA setting", part)
		}
	}
	const file = "testdata/templates.json.gz"
	expected := map[string]string{}
	full := map[string]string{}
	if source := os.Getenv("TEMPLATE_RECORD"); source != "" {
		data, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
			key, raw, ok := bytes.Cut(line, []byte("\t"))
			var name string
			if !ok || json.Unmarshal(key, &name) != nil {
				t.Fatal("invalid template record")
			}
			full[name] = canonical(t, raw)
			expected[name] = fmt.Sprintf("%x", sha256.Sum256([]byte(full[name])))
		}
		if len(expected) != 407 {
			t.Fatal("incomplete PHP recording", len(expected))
		}
		var out bytes.Buffer
		gz := gzip.NewWriter(&out)
		if err := json.NewEncoder(gz).Encode(expected); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, out.Bytes(), 0644); err != nil {
			t.Fatal(err)
		}
	} else {
		f, err := os.Open(file)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		gz, err := gzip.NewReader(f)
		if err != nil {
			t.Fatal(err)
		}
		defer gz.Close()
		if err := json.NewDecoder(gz).Decode(&expected); err != nil {
			t.Fatal(err)
		}
	}
	db := apptest.New(t).DB
	server := db.Find("servers", 0)
	db.Update(server, map[string]any{"ip": "10.0.0.1", "name": "reference-server"})
	db.Update(app.SettingsOf(db, server), map[string]any{"generate_exact_labels": false})
	p := db.Create("projects", map[string]any{"name": "test", "team_id": 0})
	e := db.One("environments", "project_id = ?", p.ID())
	dest := db.One("standalone_dockers", "server_id = 0")
	httpVar := regexp.MustCompile(`(?m)^\s*(?:- SERVICE_(?:URL|FQDN)_([A-Z0-9_]+)$|SERVICE_(?:URL|FQDN)_([A-Z0-9_]+):)`)
	port := regexp.MustCompile(`_[0-9]+$`)
	removed := regexp.MustCompile(`(?m)^\s*image:\s*['"]?(?:(?:quay|docker)\.io/)?minio/(?:minio|mc)(?:[:@'"]|$)`)
	for name, template := range catalog() {
		if removed.MatchString(template.Compose) {
			t.Error(name, "removed MinIO image")
		}
		for _, m := range httpVar.FindAllStringSubmatch(template.Compose, -1) {
			if !port.MatchString(m[1]+m[2]) && !template.Ignore && template.Port == "" {
				t.Error(name, "missing HTTP port", m[0])
			}
		}
		t.Run(name, func(t *testing.T) {
			raw, err := doc.ParseMap(template.Compose)
			if err != nil {
				t.Fatal(err)
			}
			if err = compose.Validate(raw); err != nil {
				t.Fatal(err)
			}
			r := db.Create("services", map[string]any{"name": name, "service_type": name, "docker_compose_raw": template.Compose, "server_id": 0, "environment_id": e.ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": dest.ID()})
			db.Update(r, map[string]any{"uuid": "referenceservice00000001"})
			parsed, err := compose.Parse(db, r, 0)
			if err != nil || parsed.Map("services").Len() == 0 {
				t.Fatalf("%s: %v", name, err)
			}
			b, _ := json.Marshal(parsed)
			text := string(b)
			for _, part := range Parts(db, r) {
				text = strings.ReplaceAll(text, part.UUID(), "part-"+part.Str("name"))
			}
			got := canonical(t, []byte(text))
			if sum := fmt.Sprintf("%x", sha256.Sum256([]byte(got))); sum != expected[name] {
				if want := full[name]; want != "" {
					t.Logf("PHP %s\nGo %s", want, got)
				}
				t.Errorf("%s got %s want %s", name, sum, expected[name])
			}
			db.Purge(r)
		})
	}
}

// Sort mapping keys, preserve list order, and replace randomly generated
// credentials by their length. All remaining values come from the parser.
func canonical(t *testing.T, b []byte) string {
	var root map[string]any
	if err := json.Unmarshal(b, &root); err != nil {
		t.Fatal(err)
	}
	for _, item := range root["services"].(map[string]any) {
		vars := item.(map[string]any)["environment"].(map[string]any)
		for k, v := range vars {
			if value, ok := v.(string); ok && (strings.HasPrefix(k, "SERVICE_PASSWORD_") || strings.HasPrefix(k, "SERVICE_USER_")) && !strings.Contains(value, "$") {
				vars[k] = fmt.Sprintf("<generated:%d>", len(value))
			}
		}
	}
	data, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func BenchmarkParse(b *testing.B) {
	db := apptest.New(b).DB
	p := db.Create("projects", map[string]any{"name": "test", "team_id": 0})
	e := db.One("environments", "project_id=?", p.ID())
	r := db.Create("services", map[string]any{"name": "supabase", "service_type": "supabase", "server_id": 0, "environment_id": e.ID(), "docker_compose_raw": catalog()["supabase"].Compose})
	b.ReportAllocs()
	for b.Loop() {
		parsed, err := compose.Parse(db, r, 0)
		if err != nil || parsed.Map("services").Len() < 5 {
			b.Fatal(err)
		}
	}
}

func TestLiveKit(t *testing.T) {
	_, item, ok := Lookup("livekit")
	if !ok || item.Port != "7880" || item.Logo != "svgs/livekit.svg" {
		t.Fatal(ok, item.Port, item.Logo)
	}
	root, err := doc.ParseMap(item.Compose)
	if err != nil {
		t.Fatal(err)
	}
	svc := root.Map("services")
	live, redis := svc.Map("livekit"), svc.Map("redis")
	env := live.Map("environment")
	if !env.Has("SERVICE_URL_LIVEKIT_7880") || env.Str("SERVICE_URL_LIVEKIT_7880") != "" || env.Str("LIVEKIT_KEYS") != "${SERVICE_USER_LIVEKIT}: ${SERVICE_PASSWORD_64_LIVEKIT}" || env.Str("NODE_IP") != "${LIVEKIT_NODE_IP:-}" || fmt.Sprint(live.List("ports")) != "[7881:7881/tcp 7882-7889:7882-7889/udp]" || redis.Has("ports") || !strings.Contains(fmt.Sprint(redis.List("command")), "${SERVICE_PASSWORD_64_REDIS}") || live.Map("depends_on").Map("redis").Str("condition") != "service_healthy" {
		t.Fatal("LiveKit ports or credentials changed")
	}
	if strings.TrimSpace(env.Str("LIVEKIT_CONFIG")) != "port: 7880\nrtc:\n  tcp_port: 7881\n  udp_port: 7882-7889\n  use_external_ip: ${LIVEKIT_USE_EXTERNAL_IP:-true}" {
		t.Fatal(env.Str("LIVEKIT_CONFIG"))
	}
}

func TestTemplateRefresh(t *testing.T) {
	a := apptest.New(t)
	defer downloaded.Store(nil)
	registerTemplates(a)
	const kind = "pull_templates_from_cdn"
	if a.Jobs.Has(kind) {
		t.Fatal("download without a URL")
	}
	a.TemplatesURL = "https://templates.example.test/services.json"
	registerTemplates(a)
	for _, body := range []string{`{"buzz":{"compose":"YWJj","envs":"WD0x"}}`, "", "{}", "<html>", "[]", `{"bad":{"compose":"***"}}`, "503"} {
		a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
			if r.URL.String() != a.TemplatesURL {
				t.Fatal(r.URL)
			}
			if body == "503" {
				return 503, ""
			}
			return 200, body
		})
		if err := a.Jobs.Kind(kind).Run(app.Job{Context: t.Context()}); err != nil {
			t.Fatal(err)
		}
		if _, v, ok := Lookup("buzz"); !ok || v.Compose != "abc" || v.Envs != "X=1" {
			t.Fatal(v)
		}
	}
	downloaded.Store(nil)
	registerTemplates(a)
	if _, _, ok := Lookup("buzz"); !ok {
		t.Fatal("no local fallback")
	}
}

func TestSupabaseTemplate(t *testing.T) {
	stack, err := doc.ParseMap(catalog()["supabase"].Compose)
	if err != nil {
		t.Fatal(err)
	}
	services := stack.Map("services")
	files := map[string]string{}
	for _, name := range services.Keys() {
		for _, volume := range services.Map(name).List("volumes") {
			if m, ok := volume.(*doc.Map); ok {
				files[m.Str("source")] = m.Str("content")
			}
		}
	}
	env := func(name string) string { return fmt.Sprint(services.Map(name).List("environment")) }
	first := env(services.Keys()[0])
	jwt := strings.Index(first, "${SERVICE_PASSWORD_JWT}")
	if jwt < 0 || jwt >= strings.Index(first, "${SERVICE_SUPABASEANON_KEY}") || jwt >= strings.Index(first, "${SERVICE_SUPABASESERVICE_KEY}") {
		t.Error("JWT order")
	}
	check := func(raw string, fields ...string) {
		t.Helper()
		for _, field := range fields {
			if !strings.Contains(raw, field) {
				t.Error("missing", field)
			}
		}
	}
	listeners := files["./volumes/api/envoy/lds.template.yaml"]
	check(listeners, "prefix: /realtime/v1/api/tenants", "prefix: /realtime/v1/api/openapi", "local_reply_config:", `value: 'Basic realm="Supabase Studio"'`, "append_action: OVERWRITE_IF_EXISTS", `["access-control-allow-origin"] = "*",`)
	_, route, _ := strings.Cut(listeners, "prefix: /functions/v1/")
	check(route[:min(2000, len(route))], "envoy.filters.http.cors:\n")
	if sql, ok := files["./volumes/db/jwt.sql"]; !ok || strings.Contains(sql, "jwt_secret") || strings.Contains(env("supabase-rest"), "PGRST_APP_SETTINGS_JWT_SECRET") {
		t.Error("JWT setting")
	}
	for _, service := range []string{"supabase-rest", "supabase-studio"} {
		check(env(service), "PGRST_DB_SCHEMAS=${PGRST_DB_SCHEMAS:-public,graphql_public}")
	}
	check(files["./volumes/db/webhooks.sql"], "GRANT USAGE ON SCHEMA extensions TO supabase_functions_admin;")
	check(files["./volumes/functions/main/index.ts"], "/home/deno/functions/deno.jsonc", "import { startMemoryPressureLoop } from './memory-pressure.ts'", "...ERROR_CORS_HEADERS,")
	check(files["./volumes/functions/deno.jsonc"], "@supabase/server")
	check(files["./volumes/functions/main/memory-pressure.ts"], "EdgeRuntime.userWorkers.tryCleanupIdleWorkers")
	if services.Map("supabase-edge-functions").Str("mem_limit") != "${FUNCTIONS_MEMORY_LIMIT:-2g}" {
		t.Error("memory limit")
	}
	clusters := files["./volumes/api/envoy/cds.yaml"]
	if n := strings.Count(clusters, "health_checks:"); n == 0 || n != strings.Count(clusters, "ignore_health_on_host_removal: true") {
		t.Error("cluster removal")
	}
	check(files["./volumes/logs/vector.yml"], "include_labels:", "com.docker.compose.project=${COOLIFY_RESOURCE_UUID?COOLIFY_RESOURCE_UUID is required}", "${LOGFLARE_PUBLIC_ACCESS_TOKEN")
	check(env("supabase-vector"), "VECTOR_DANGEROUSLY_ALLOW_ENV_VAR_INTERPOLATION=true")
	check(env("supabase-auth"), "GOTRUE_JWT_KEYS=${JWT_KEYS:-[]}")
	check(env("supabase-rest"), "PGRST_JWT_SECRET=${PGRST_JWT_SECRET:-${SERVICE_PASSWORD_JWT}}")
	check(env("realtime-dev"), `API_JWT_JWKS=${JWT_JWKS:-{"keys":[]}}`)
	check(env("supabase-storage"), `JWT_JWKS=${JWT_JWKS:-{"keys":[]}}`)
	check(env("supabase-edge-functions"), "FUNCTIONS_MEMORY_LIMIT=${FUNCTIONS_MEMORY_LIMIT:-2g}", `SUPABASE_JWKS=${JWT_JWKS:-{"keys":[]}}`)
	for service, image := range map[string]string{"supabase-analytics": "supabase/logflare:1.50.15", "realtime-dev": "supabase/realtime:v2.158.3", "supabase-db": "supabase/postgres:17.11.0.019"} {
		if services.Map(service).Str("image") != image {
			t.Error(service)
		}
	}
	if services.Map("supabase-vector").Map("depends_on").Map("supabase-analytics").Str("condition") != "service_healthy" {
		t.Error("Vector dependency")
	}

	visiting := map[string]bool{}
	var visit func(string)
	visit = func(name string) {
		if visiting[name] {
			t.Fatal("dependency cycle", name)
		}
		visiting[name] = true
		for _, dep := range services.Map(name).Map("depends_on").Keys() {
			visit(dep)
		}
		delete(visiting, name)
	}
	defaults := map[string]string{}
	for _, name := range services.Keys() {
		visit(name)
		for _, v := range services.Map(name).List("environment") {
			entry := doc.Text(v)
			for i := range entry {
				if !strings.HasPrefix(entry[i:], "${") {
					continue
				}
				depth := 1
				for j := i + 2; j < len(entry); j++ {
					if entry[j] == '{' {
						depth++
					}
					if entry[j] == '}' {
						depth--
					}
					if depth == 0 {
						key, _, _ := strings.Cut(entry[i+2:j], ":-")
						value := entry[i+2 : j]
						if prior, ok := defaults[key]; ok && prior != value {
							t.Error(prior, value)
						}
						defaults[key] = value
						break
					}
				}
			}
		}
	}
}

func TestTemplateSpelling(t *testing.T) {
	m, err := decodeBundle([]byte(`{"denoKV":{"slogan":"test","template_last_updated_at":"2026-05-31T12:34:00Z"}}`))
	if err != nil {
		t.Fatal(err)
	}
	defer downloaded.Store(nil)
	downloaded.Store(&m)
	if name, item, ok := Lookup("denoKV"); !ok || name != "denoKV" || item.LastUpdated != "2026-05-31T12:34:00Z" {
		t.Fatal(name, item)
	}
}
