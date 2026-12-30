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

	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/compose"
	"jangada/internal/doc"
)

func TestTemplates(t *testing.T) {
	if len(catalog()) != 407 || len(Templates()) != 376 {
		t.Fatal(len(catalog()), len(Templates()))
	}
	if name, _, ok := Lookup("denoKV"); !ok || name != "deno-kv" {
		t.Fatal(name)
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
