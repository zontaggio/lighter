package compose

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/doc"
)

func TestEmptyServices(t *testing.T) {
	db := apptest.New(t).DB
	for _, raw := range []string{"services:\n", "services: web\n"} {
		result, err := Parse(db, db.New("services", map[string]any{"docker_compose_raw": raw}), 0)
		if err != nil || result.Len() != 0 {
			t.Error(raw, err)
		}
	}
}

func TestSavedStorage(t *testing.T) {
	db := apptest.New(t).DB
	project := db.Create("projects", map[string]any{"name": "test", "team_id": 0})
	e := db.One("environments", "project_id=?", project.ID())
	const raw = `services:
  web:
    image: nginx
    volumes:
      - data:/data
      - ${HOST:-./local}:/host
      - ${CACHE:-cache}:/cache
    environment:
      - FOO # visible
      - BAR="a # inside"
`
	r := db.Create("services", map[string]any{"name": "test", "environment_id": e.ID(), "server_id": 0, "docker_compose_raw": raw})
	if _, err := Parse(db, r, 0); err != nil {
		t.Fatal(err)
	}
	if !db.Exists("environment_variables", "key='FOO' AND comment='visible'") {
		t.Fatal("missing comment")
	}
	for _, k := range []string{"HOST", "CACHE"} {
		db.Create("environment_variables", map[string]any{"key": k, "value": "/new", "resourceable_type": app.Class("services"), "resourceable_id": r.ID()})
	}
	db.Update(r, map[string]any{"docker_compose_raw": raw + "volumes:\n  data: {external: true, name: other}\n"})
	var warnings []string
	m, err := ParseWithWarnings(db, r, 0, "", func(w string) { warnings = append(warnings, w) })
	if err != nil || len(warnings) != 3 {
		t.Fatal(err, warnings)
	}
	if m.Map("services").Map("web").Has("exclude_from_hc") {
		t.Fatal("custom field in output")
	}
	mounts := m.Map("services").Map("web").List("volumes")
	if mounts[0] != r.UUID()+"_data:/data" || mounts[1] != "/data/coolify/services/"+r.UUID()+"/local:/host" || mounts[2] != r.UUID()+"_cache:/cache" {
		t.Fatal(mounts)
	}
	if !db.Exists("local_file_volumes", "variable_fs_path='/new'") {
		t.Fatal("variable path missing")
	}
	if !strings.Contains(warnings[0], "Docker volume 'other'") {
		t.Fatal(warnings)
	}
}

func TestLegacyVolumes(t *testing.T) {
	db := apptest.New(t).DB
	for _, tc := range []struct{ version, dir, name string }{{"1", "./file", "Data"}, {"2", "./file", "id-Data"}, {"3", "/data/coolify/applications/id/file", "id_data"}, {"4", "/data/coolify/services/id/file", "id_data"}} {
		p := parser{r: db.New("services", map[string]any{"uuid": "id", "compose_parsing_version": tc.version}), service: true}
		if got := p.bindPath("./file"); got != tc.dir {
			t.Error(tc.version, got)
		}
		p.service = false
		if got := p.volumeName("Data"); got != tc.name {
			t.Error(tc.version, got)
		}
	}
}

func TestEnvironmentComments(t *testing.T) {
	c := environmentComments(`services:
  web:
    environment:
      # full line
      TOKEN: "text # inside"
      SERVICE_URL_WEB: http://a:80#fragment # URL # note
      EMPTY: val #
      SINGLE: 'val # text' # quoted
      NONE: # no value
      KEY: ok # keep
      VALUE: |
        text # hidden
  worker:
    environment:
      - WORKER=value # worker
      - 'PASSWORD=value # private'
      - RAW # passthrough
      - TARGET=http://b:123 # endpoint
    ports:
      - "80:80" # port
`)
	if len(c) != 7 || c["RAW"] != "passthrough" || c["TARGET"] != "endpoint" || c["SINGLE"] != "quoted" || c["NONE"] != "no value" || c["SERVICE_URL_WEB"] != "URL # note" || c["KEY"] != "keep" || c["WORKER"] != "worker" {
		t.Fatal(c)
	}
}

func TestComposeLongBindOptions(t *testing.T) {
	db := apptest.New(t).DB
	proj := db.Create("projects", map[string]any{"team_id": 0, "name": "project"})
	e := db.One("environments", "project_id=?", proj.ID())
	const raw = `# keep the header
services:
  web:
    image: nginx
    exclude_from_hc: true
    environment:
      - FOO # keep this too
    volumes:
      - type: bind
        source: '${MOUNT:-./file}'
        target: /fixture:ro
        content: |
          line one
          line two
        is_directory: false
        isDirectory: false
        bind:
          create_host_path: true
      - type: volume
        source: '${DATA_VOLUME:-pgdata}'
        target: /db
`
	r := db.Create("services", map[string]any{"name": "test", "server_id": 0, "environment_id": e.ID(), "docker_compose_raw": raw})
	parse := func() *doc.Map {
		t.Helper()
		m, err := Parse(db, r, 0)
		if err != nil {
			t.Fatal(err)
		}
		if m.Map("services").Map("web").Has("exclude_from_hc") {
			t.Fatal("custom field in output")
		}
		mounts := m.Map("services").Map("web").List("volumes")
		if mounts[1].(*doc.Map).Str("source") != r.UUID()+"_data-volume-pgdata" {
			t.Fatal(mounts)
		}
		return mounts[0].(*doc.Map)
	}
	v := parse()
	if v.Str("target") != "/fixture" || v.Get("read_only") != true || v.Has("content") || v.Has("is_directory") || v.Has("isDirectory") {
		t.Fatal(v)
	}
	updated := r.Str("docker_compose_raw")
	if !strings.HasPrefix(updated, "# keep") || !strings.Contains(updated, "# keep this too") || strings.Contains(updated, "line one") {
		t.Fatal(updated)
	}
	if !db.Exists("local_file_volumes", "mount_path='/fixture' AND is_directory=0") {
		t.Fatal("not a file")
	}
	db.Update(r, map[string]any{"docker_compose_raw": strings.Replace(updated, "create_host_path: true", "create_host_path: false", 1)})
	parse()
	if db.Exists("local_file_volumes", "mount_path='/fixture'") {
		t.Fatal("still managing missing path")
	}
	variable := db.Create("environment_variables", map[string]any{"resourceable_type": app.Class("services"), "resourceable_id": r.ID(), "key": "MOUNT", "value": "/mnt/data"})
	if parse().Str("source") != "/mnt/data" {
		t.Fatal("override not used")
	}
	db.Update(variable, map[string]any{"value": "$BASE/file"})
	if parse().Str("source") != "${MOUNT:-./file}" {
		t.Fatal("unresolved reference was replaced")
	}
	for _, bad := range []string{"../../../../../../../outside", "/mnt;bad"} {
		db.Update(variable, map[string]any{"value": bad})
		if _, err := Parse(db, r, 0); err == nil {
			t.Error("accepted invalid bind path")
		}
	}
}

func TestServicePrerequisites(t *testing.T) {
	db := apptest.New(t).DB
	proj := db.Create("projects", map[string]any{"team_id": 0, "name": "project"})
	e := db.One("environments", "project_id=?", proj.ID())
	for _, tc := range []struct{ kind, name, image, flag string }{
		{"beszel", "beszel", "example/beszel", "is_gzip_enabled"},
		{"appwrite", "appwrite", "example/appwrite", "is_stripprefix_enabled"},
		{"appwrite", "appwrite-console", "example/console", "is_stripprefix_enabled"},
		{"appwrite", "appwrite-realtime", "example/realtime", "is_stripprefix_enabled"},
		{"rybbit", "rybbit_backend", "example/analytics", "is_stripprefix_enabled"},
		{"custom", "store", "example/pocketbase:latest", "is_gzip_enabled"},
	} {
		r := db.Create("services", map[string]any{"name": tc.kind, "service_type": tc.kind, "server_id": 0, "environment_id": e.ID(), "docker_compose_raw": "services:\n  " + tc.name + ":\n    image: " + tc.image + "\n"})
		db.Update(r, map[string]any{"name": tc.kind + "-" + r.UUID()})
		if _, err := Parse(db, r, 0); err != nil {
			t.Fatal(err)
		}
		part := db.One("service_applications", "service_id=? AND name=?", r.ID(), tc.name)
		if part == nil || part.Bool(tc.flag) {
			t.Error(tc.name, tc.flag)
		}
	}
}

func TestBareDefaults(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"$DB ${DB:-umami}", "umami"}, {"${DB} ${DB-test} ${DB:-test}", "test"},
		{"$DB ${DB:-a} ${DB:-b}", ""}, {"$$DB ${DB:-a}", ""}, {"$DB ${DB:+a}", ""},
		{"$DB ${DB:-${OTHER}}", ""}, {"$DB ${DB:?required} ${DB:-a}", ""},
		{"$DB ${DB:-a} ${DB:+b}", "a"}, {"$DB_NAME ${DB:-a}", ""},
	} {
		if got := bareDefaults(tc.raw)["DB"]; got != tc.want {
			t.Errorf("%s: %q", tc.raw, got)
		}
	}
}

func TestCompressionLabels(t *testing.T) {
	d := apptest.New(t).DB
	r := d.New("applications", map[string]any{"uuid": "app", "name": "example"})
	server := d.Find("servers", 0)
	p := parser{db: d, r: r, server: server, settings: app.SettingsOf(d, server), options: d.New("application_settings", nil), domains: doc.New()}
	for _, enabled := range []bool{true, false} {
		p.options.Set("is_gzip_enabled", enabled)
		for _, url := range []string{"https://example.com", "https://example.com/api", "http://example.com", "http://example.com/api"} {
			labels := strings.Join(p.labels("web", doc.New(), "app", url, p.options), "\n")
			if !enabled {
				if strings.Contains(labels, "gzip") {
					t.Error(url)
				}
				continue
			}
			for _, s := range []string{"gzip-no-media.compress.excludedcontenttypes=", "text/event-stream", "video/mp4", "video/webm", "video/quicktime", "audio/mpeg", "application/octet-stream", ".middlewares="} {
				if !strings.Contains(labels, s) {
					t.Error(url, s)
				}
			}
			if !slices.ContainsFunc(strings.Split(labels, "\n"), func(l string) bool {
				return strings.Contains(l, ".middlewares=") && strings.Contains(l, "gzip-no-media")
			}) {
				t.Error("missing compression middleware")
			}
			for _, s := range []string{"text/html", "application/json", "video/*", "middlewares.gzip.", "middlewares.gzip-sse."} {
				if strings.Contains(labels, s) {
					t.Error(url, s)
				}
			}
		}
	}
}

func TestServiceResolver(t *testing.T) {
	db := apptest.New(t).DB
	h := db.Find("servers", 0)
	st := app.SettingsOf(db, h)
	st.Set("traefik_certificate_resolver", "parent")
	r := db.New("services", map[string]any{"name": "stack", "uuid": "stack"})
	sub := db.New("service_applications", map[string]any{"name": "web", "uuid": "web"})
	p := parser{db: db, r: r, server: h, settings: st, options: db.New("application_settings"), service: true}
	for value, want := range map[string]string{"": "parent", "none": "", "custom": "custom"} {
		sub.Set("traefik_certificate_resolver", value)
		labels := strings.Join(p.labels("web", doc.New("image", "nginx"), "web", "https://example.com", sub), "\n")
		if strings.Contains(labels, "tls.certresolver=") != (want != "") || want != "" && !strings.Contains(labels, "tls.certresolver="+want) {
			t.Fatal(value, labels)
		}
	}
}

func TestVolumeFields(t *testing.T) {
	p := parser{}
	for _, tc := range []struct{ raw, src, dst, mode string }{
		{"gitea:/data", "gitea", "/data", ""}, {" ./config:/etc/config:ro ", "./config", "/etc/config", "ro"},
		{"${DATA:-./data}:/app/data:ro", "./data", "/app/data", "ro"}, {"${DATA:-}:/data", "${DATA}", "/data", ""},
		{"C:/Program Files/data:/data", "C:/Program Files/data", "/data", ""}, {"D:/projects/app:/app:rw", "D:/projects/app", "/app", "rw"},
		{"myvolume", "myvolume", "myvolume", ""}, {"source:/path:8080", "source", "/path:8080", ""}, {"data:/var/lib/docker:data:backup", "data", "/var/lib/docker:data:backup", ""},
		{"/var/run/docker.sock:/var/run/docker.sock:ro", "/var/run/docker.sock", "/var/run/docker.sock", "ro"},
	} {
		src, dst, mode := splitVolume(tc.raw)
		if p.expandSource(src, false) != tc.src || dst != tc.dst || mode != tc.mode {
			t.Error(tc.raw, src, dst, mode)
		}
	}
	for _, mode := range strings.Fields("ro rw z Z rslave rprivate rshared slave private shared cached delegated consistent ro,z") {
		if _, target, m := splitVolume("data:/app:" + mode); target != "/app" || mode != m {
			t.Error(mode)
		}
	}
}

func TestComposeValidation(t *testing.T) {
	check := func(raw string, ok bool) {
		t.Helper()
		m, err := doc.ParseMap(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err = Validate(m); (err == nil) != ok {
			t.Errorf("%s: %v", raw, err)
		}
	}
	for _, ok := range []bool{false, true} {
		sources := []string{"${DATA:+/srv/app}", "${DATA:-${HOME}/config.yml}", "${DATA:-/srv/app}/file", "${DATA:?missing}", "${DATA?missing}", "${DATA-/srv/app}", "${DATA+/srv/app}", "${DATA:-/tmp/evil$(id)}", "${DATA:-/tmp/evil;id}", "${DATA:-/tmp/evil|id}", "/tmp/evil\x60id\x60"}
		if ok {
			sources = []string{"${DATA}", "${DATA}/config", "${DATA}//config", "${DATA:-/srv/app/data}", "/srv/$HOME/config.yml", "$HOME/$FILE", "${DATA:-/srv/$HOME/config.yml}"}
		}
		for _, src := range sources {
			check("services: {web: {volumes: ['safe:/safe', {type: bind, source: '"+src+"', target: /app}]}}", ok)
		}
	}
	for _, bad := range []string{";id", "&id", "|id", "$(id)", "\x60id\x60", ">file", "<file", "\t", "\n"} {
		for _, v := range []string{"/tmp/" + bad + ":/data", "volume:/data" + bad} {
			src, dst, _ := splitVolume(v + "x")
			if err := validateMount(src, dst); err == nil || !strings.Contains(err.Error(), "Invalid Docker volume definition") || bad == "\x60id\x60" && !strings.Contains(err.Error(), "backtick") {
				t.Error(v, err)
			}
		}
	}
	for _, v := range []string{"'/tmp/a;b:/app'", "'./path:/data>file'", "'/tmp/$(id):/app'", "'/tmp/`id`:/app'", "'${DATA:-/a;b}:/data'", `"/tmp/a\nb:/data"`, "{type: bind, source: '/tmp/a|id', target: /data}", "{type: bind, source: /tmp, target: '${DEST}'}", "'./safe:/data:ro;bad'"} {
		check("services: {updater: {image: nginx, volumes: ["+v+"]}}", false)
	}
	check("services: {web: {volumes: [{type: bind, source: ../outside/app.conf, target: /app.conf, content: hello}]}}", true)
	check("services: {web: {volumes: ['../out;side:/data']}}", false)
	check("services: {base: null}", true)
	check("services: {base: false}", false)
	for _, raw := range []string{"volumes: {}", "services: {'bad|name': {}}", "services: {'a;id': {}}", "services: {web: {networks: [bad/name]}}", "services: {web: {networks: {'bad/name': {}}}}", "services: {web: {}}\nnetworks: {shared: {name: 'bad$(id)'}}", "services: {web: {}}\nvolumes: {data: {external: true, name: 'bad;name'}}"} {
		check(raw, false)
	}
	check("services: {web: {volumes: []}, db: {volumes: ['${SRC:-./data}:/data:ro'], networks: ['${NET:-main}']}}\nnetworks: {shared: {name: '${NET:-main}_default'}}\nvolumes: {data: {external: true, name: '${DATA:-name}'}}", true)
}

func TestPreviewStorage(t *testing.T) {
	db := apptest.New(t).DB
	project := db.Create("projects", map[string]any{"name": "test", "team_id": 0})
	e := db.One("environments", "project_id=?", project.ID())
	const raw = `services:
  app:
    image: nginx
    volumes:
      - ./data:/app/data
      - type: bind
        source: ./config/app.conf
        target: /etc/app.conf
        content: 'listen 8080;'
`
	r := db.Create("applications", map[string]any{"name": "test", "environment_id": e.ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": 0, "git_repository": "org/repo", "git_branch": "main", "build_pack": "dockercompose", "docker_compose_raw": raw})
	dir := "/data/coolify/applications/" + r.UUID()
	p := parser{r: r}
	for source, want := range map[string]string{"./scripts": dir + "/scripts", "../config": "/data/coolify/applications/config", "~/data": dir + "/data", "/absolute": "/absolute"} {
		if !localPath(source) || p.bindPath(source) != want {
			t.Error(source, p.bindPath(source))
		}
	}
	if localPath("volume") {
		t.Error("named volume")
	}
	for _, pr := range []int64{7, 0, 1, 9999, 7} {
		m, err := Parse(db, r, pr)
		if err != nil {
			t.Fatal(err)
		}
		mounts := m.Map("services").Map("app").List("volumes")
		suffix := ""
		if pr != 0 {
			suffix = fmt.Sprintf("-pr-%d", pr)
		}
		if mounts[0] != dir+"/data"+suffix+":/app/data" || mounts[1].(*doc.Map).Str("source") != dir+"/config/app.conf"+suffix {
			t.Error(pr, mounts)
		}
		if db.Count("local_file_volumes", "1") != 2 || db.Count("local_file_volumes", "fs_path IN (?,?)", dir+"/data", dir+"/config/app.conf") != 2 {
			t.Error("preview changed persisted paths")
		}
	}
}

func TestPublicComposeValues(t *testing.T) {
	db := apptest.New(t).DB
	p := db.Create("projects", map[string]any{"name": "demo", "team_id": 0})
	e := db.One("environments", "project_id=?", p.ID())
	const raw = `services:
  web:
    image: nginx
    environment:
      DATABASE_PASSWORD: $DB_PASSWORD
      MAIL_PASSWORD: $SMTP_PASSWORD
      PGRST_JWT_SECRET: ${SERVICE_PASSWORD_JWT}
      ANON_KEY: ${SERVICE_SUPABASEANON_KEY}
      SERVICE_ROLE_KEY: ${SERVICE_SUPABASESERVICE_KEY}
      SERVICE_FQDN_WEB_8080:
      INPUT:
      CONFIG: ${REQUIRED:?missing}
    volumes:
      - ./one:/app/settings
      - ./two:/app/settings
  worker:
    image: nginx
    volumes:
      - ./one:/app/settings
`
	r := db.Create("applications", map[string]any{"name": "demo", "environment_id": e.ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": 0, "git_repository": "org/repo", "git_branch": "main", "build_pack": "dockercompose", "docker_compose_raw": raw, "compose_parsing_version": 3})
	db.Exec("UPDATE application_settings SET is_pr_deployments_public_enabled=1,is_preview_deployments_enabled=1")
	db.Create("application_previews", map[string]any{"application_id": r.ID(), "pull_request_id": 7, "pull_request_html_url": "https://example.org/pull/7", "is_same_repository": false})
	for _, k := range []string{"DB_PASSWORD", "SMTP_PASSWORD"} {
		db.Create("environment_variables", map[string]any{"resourceable_type": app.Class("applications"), "resourceable_id": r.ID(), "key": k, "value": "production-" + k})
	}
	for _, pr := range []int64{0, 7, 0} {
		m, err := Parse(db, r, pr)
		if err != nil {
			t.Fatal(err)
		}
		if pr == 7 {
			b, _ := m.MarshalJSON()
			if strings.Contains(string(b), "production-") {
				t.Fatal("production values in preview")
			}
		}
		if n := db.Count("local_file_volumes", "mount_path='/app/settings'"); n != 2 {
			t.Fatal("sibling mounts", n)
		}
	}
	value := func(key string, preview bool) string {
		row := db.One("environment_variables", "resourceable_id=? AND key=? AND is_preview=?", r.ID(), key, preview)
		if row == nil {
			t.Fatal("missing", key, preview)
		}
		return row.Str("value")
	}
	if value("SERVICE_PASSWORD_JWT", false) == value("SERVICE_PASSWORD_JWT", true) {
		t.Fatal("reused signing key")
	}
	for _, preview := range []bool{false, true} {
		for _, key := range []string{"SERVICE_SUPABASEANON_KEY", "SERVICE_SUPABASESERVICE_KEY"} {
			token := value(key, preview)
			data, sig, ok := strings.Cut(token, ".")
			payload, signature, present := strings.Cut(sig, ".")
			mac := hmac.New(sha256.New, []byte(value("SERVICE_PASSWORD_JWT", preview)))
			mac.Write([]byte(data + "." + payload))
			if !ok || !present || base64.RawURLEncoding.EncodeToString(mac.Sum(nil)) != signature {
				t.Error("wrong signing key", key, preview)
			}
		}
	}
	if Domains(db.Find("applications", r.ID())).Map("web").Str("domain") == "" {
		t.Error("missing service domain")
	}
	value("INPUT", false)
	value("REQUIRED", false)
}

func TestVariableParts(t *testing.T) {
	for _, tc := range []struct{ raw, name, op, value string }{
		{"${}", "", "", ""}, {"${{VAR}}", "{VAR}", "", ""}, {":-default", "", ":-", "default"},
		{"${_MY_VAR_:-https://db:5432/a-b?x=y}", "_MY_VAR_", ":-", "https://db:5432/a-b?x=y"},
		{"${A:-${B:?${C:-${D}}}}", "A", ":-", "${B:?${C:-${D}}}"},
		{"${A:-${B}/${C}/${D}}", "A", ":-", "${B}/${C}/${D}"},
		{"${API:-${URL}:${PORT}/api}", "API", ":-", "${URL}:${PORT}/api"},
		{"${A:-${B:-${C}}}", "A", ":-", "${B:-${C}}"},
		{"${API_URL:-${SERVICE_URL_YOLO?missing}/api/v${VERSION:-1}}", "API_URL", ":-", "${SERVICE_URL_YOLO?missing}/api/v${VERSION:-1}"},
		{"${_APP_DOMAIN:-$SERVICE_FQDN_APPWRITE}", "_APP_DOMAIN", ":-", "$SERVICE_FQDN_APPWRITE"},
		{"${VAR:-}", "VAR", ":-", ""}, {"${VAR}", "VAR", "", ""}, {"$VAR", "VAR", "", ""}, {"${VAR", "VAR", "", ""}, {"{VAR", "VAR", "", ""}, {"{VAR}", "VAR", "", ""}, {"not_a_variable", "not_a_variable", "", ""},
	} {
		if name, op, value := variableParts(tc.raw); name != tc.name || op != tc.op || value != tc.value {
			t.Error(tc, name, op, value)
		}
	}
	for _, op := range []string{"-", "?", "+", ":-", ":?", ":+"} {
		if key, got, v := variableParts("${KEY" + op + "${VAR:-}/path}"); key != "KEY" || got != op || v != "${VAR:-}/path" {
			t.Error(op, key, got, v)
		}
	}
	for _, name := range []string{"", "VAR123", strings.Repeat("V", 1024)} {
		if got, end := braced("${"+name+"}}", 0); got != name || end != len(name)+2 {
			t.Error(name)
		}
	}
	if _, end := braced("${VAR}", 22); end != -1 {
		t.Fatal("past end")
	}
	const raw = "foo ${VAR} ${B:-${C}}"
	if a, i := braced(raw, 4); a != "VAR" || i != 9 {
		t.Fatal(a, i)
	} else if b, end := braced(raw, i+2); b != "B:-${C}" || end != len(raw)-1 {
		t.Fatal(b, end)
	}
	for _, bad := range []string{"VAR", "${VAR", "", "$", "{", "}", "${", "${A:-${B:-${C}"} {
		if _, end := braced(bad, 0); end != -1 {
			t.Error(bad)
		}
	}
}

func TestBuildArgMerge(t *testing.T) {
	result := assignments(doc.New("environment", doc.New("SENTRY_CONF", "/etc/sentry", "SENTRY_IMAGE", "getsentry/sentry"), "build", doc.New("args", []any{"SENTRY_IMAGE", "DOCKER_PLATFORM", "FOO=bar"})))
	if result.Str("SENTRY_CONF") != "/etc/sentry" || result.Str("SENTRY_IMAGE") != "getsentry/sentry" || !result.Has("DOCKER_PLATFORM") || result.Get("DOCKER_PLATFORM") != nil || result.Str("FOO") != "bar" {
		t.Fatal(result)
	}
}

func TestComposeEdits(t *testing.T) {
	for _, table := range []string{"services", "applications"} {
		d := apptest.New(t).DB
		p := d.Create("projects", map[string]any{"team_id": 0, "name": "sample"})
		e := d.One("environments", "project_id=?", p.ID())
		attrs := map[string]any{"name": "web", "environment_id": e.ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": 0}
		if table == "services" {
			attrs["server_id"] = 0
		} else {
			attrs["build_pack"] = "dockercompose"
			attrs["git_repository"] = "org/demo"
			attrs["git_branch"] = "main"
		}
		const raw = `services:
  web:
    image: busybox
    environment:
      - SIMPLE=${SIMPLE}
      - WITH_DEFAULT=${WITH_DEFAULT:-from-compose}
      - REQUIRED=${REQUIRED:?}
      - HARDCODED=`
		attrs["docker_compose_raw"] = raw + "v1"
		r := d.Create(table, attrs)
		if _, err := Parse(d, r, 0); err != nil {
			t.Fatal(err)
		}
		vars := map[string]string{"SIMPLE": "${SIMPLE}", "WITH_DEFAULT": "${WITH_DEFAULT:-from-compose}", "REQUIRED": "${REQUIRED:?}"}
		for k := range vars {
			if d.Count("environment_variables", "key=? AND is_preview=0", k) != 1 {
				t.Fatal(table, k)
			}
			d.Update(d.One("environment_variables", "key=? AND is_preview=0", k), map[string]any{"value": "saved-" + k})
		}
		d.Update(r, map[string]any{"docker_compose_raw": raw + "v2"})
		m, err := Parse(d, r, 0)
		if err != nil {
			t.Fatal(err)
		}
		values := m.Map("services").Map("web").Map("environment")
		if values.Str("HARDCODED") != "v2" {
			t.Error(table, values)
		}
		for k, ref := range vars {
			if got := d.One("environment_variables", "key=? AND is_preview=0", k).Str("value"); got != "saved-"+k || values.Str(k) != ref {
				t.Error(table, k, got, values.Str(k))
			}
		}
	}
}

func TestNetworkVariables(t *testing.T) {
	db := apptest.New(t).DB
	project := db.Create("projects", map[string]any{"name": "test", "team_id": 0})
	e := db.One("environments", "project_id=?", project.ID())
	const raw = `services:
  web:
    image: nginx
    networks: [shared,other,plain]
networks:
  shared:
    external: true
    name: ${SHARED_NETWORK:-traefik_public}
  other:
    external: true
    name: ${OTHER_NETWORK}
  plain:
    name: fixed-network
`
	r := db.Create("services", map[string]any{"name": "stack", "environment_id": e.ID(), "server_id": 0, "docker_compose_raw": raw})
	for _, want := range []string{"traefik_public", "changed"} {
		if _, err := Parse(db, r, 0); err != nil {
			t.Fatal(err)
		}
		v := db.One("environment_variables", "key='SHARED_NETWORK'")
		other := db.One("environment_variables", "key='OTHER_NETWORK'")
		if v == nil || v.Str("value") != want || other == nil || !other.Blank("value") || !strings.Contains(r.Str("docker_compose"), "${SHARED_NETWORK:-traefik_public}") || db.Exists("environment_variables", "key LIKE '%fixed%'") {
			t.Fatal(want)
		}
		db.Update(v, map[string]any{"value": "changed"})
	}
}

func TestServiceNames(t *testing.T) {
	for _, c := range " `$();|&<>\n\r/\\'\"" {
		if safeName.MatchString("web" + string(c) + "app") {
			t.Error(c)
		}
	}
	for _, name := range []string{"web", "db-1", "node_2", "api.v2"} {
		if !safeName.MatchString(name) {
			t.Error(name)
		}
	}
}

func TestServiceDomainOwner(t *testing.T) {
	db := apptest.New(t).DB
	p := db.Create("projects", map[string]any{"name": "test", "team_id": 0})
	e := db.One("environments", "project_id=?", p.ID())
	const raw = `services:
  storage:
    image: nginx
    environment: [SERVICE_URL_STORAGE_3900, SERVICE_URL_STORAGE_3902]
  worker:
    image: nginx
    environment: [SERVICE_FQDN_STORAGE_3900]
`
	r := db.Create("services", map[string]any{"name": "stack", "environment_id": e.ID(), "server_id": 0, "docker_compose_raw": raw, "compose_parsing_version": 3})
	if _, err := Parse(db, r, 0); err != nil {
		t.Fatal(err)
	}
	owner := db.One("service_applications", "name='storage'")
	worker := db.One("service_applications", "name='worker'")
	if !worker.Blank("fqdn") {
		t.Fatal("duplicate domain")
	}
	db.Update(owner, map[string]any{"fqdn": "https://s3.example.com:3900,https://books.example.com:3902"})
	db.Update(worker, map[string]any{"fqdn": "https://worker.example.com"})
	if _, err := Parse(db, r, 0); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{"SERVICE_URL_STORAGE": "https://s3.example.com", "SERVICE_URL_STORAGE_3900": "https://s3.example.com:3900", "SERVICE_URL_STORAGE_3902": "https://books.example.com:3902", "SERVICE_FQDN_STORAGE_3902": "books.example.com:3902"} {
		v := db.One("environment_variables", "key=?", key)
		if v == nil || v.Str("value") != want {
			t.Error(key, v.Str("value"))
		}
	}
}

func TestServiceRouting(t *testing.T) {
	db := apptest.New(t).DB
	project := db.Create("projects", map[string]any{"name": "p", "team_id": 0})
	e := db.One("environments", "project_id=?", project.ID())
	raw := "services:\n  app:\n    image: nginx\n"
	r := db.Create("services", map[string]any{"name": "stack", "server_id": 0, "environment_id": e.ID(), "docker_compose_raw": raw})
	if _, err := Parse(db, r, 0); err != nil {
		t.Fatal(err)
	}
	part := db.One("service_applications", "service_id=?", r.ID())
	db.Update(part, map[string]any{"fqdn": "https://[2001:db8::1]:8080"})
	for _, network := range []string{"", "traefik.docker.network=custom", "traefik.docker.network"} {
		raw := "services:\n  app:\n    image: postgres:17\n"
		if network != "" {
			raw += "    labels: ['" + network + "']\n"
		}
		db.Update(r, map[string]any{"docker_compose_raw": raw})
		m, err := Parse(db, r, 0)
		if err != nil {
			t.Fatal(err)
		}
		labels := fmt.Sprint(m.Map("services").Map("app").List("labels"))
		if network == "" {
			network = "traefik.docker.network=" + r.UUID()
		}
		if strings.Count(labels, "traefik.docker.network") != 1 || !strings.Contains(labels, network) || !strings.Contains(labels, "coolify.service.subType=application") || !strings.Contains(labels, "Host(\x602001:db8::1\x60)") || !strings.Contains(labels, "https://[2001:db8::1]") {
			t.Fatal(labels)
		}
	}
}

func TestCaddyTraffic(t *testing.T) {
	db := apptest.New(t).DB
	server := db.Find("servers", 0)
	settings := app.SettingsOf(db, server)
	for _, tc := range []struct {
		tag                         string
		pending, enabled, appendLog bool
	}{
		{"2.8", false, true, false}, {"2.9", false, true, true}, {"2.10", false, true, true}, {"2.11.4-alpine", false, true, true}, {"3.0", false, true, true}, {"latest", false, true, false}, {"3.0", true, true, false}, {"2.9", false, false, false},
	} {
		proxy := map[string]any{"type": "CADDY", "status": "running", "last_saved_proxy_configuration": "services:\n  caddy:\n    image: docker.io/lucaslorentz/caddy-docker-proxy:" + tc.tag}
		if tc.pending {
			proxy["last_saved_settings"] = "new"
			proxy["last_applied_settings"] = "old"
		}
		db.Update(server, map[string]any{"proxy": proxy})
		db.Update(settings, map[string]any{"is_traffic_analytics_enabled": tc.enabled, "generate_exact_labels": false})
		for _, kind := range []string{"services", "applications"} {
			r := db.New(kind, map[string]any{"uuid": "sample", "name": "test"})
			opt := db.New("service_applications", nil)
			p := parser{db: db, server: server, r: r, options: r, settings: settings, service: kind == "services", domains: doc.New(), network: "sample"}
			if !p.service {
				p.pr = 42
				p.network += "-42"
			}
			for _, legacy := range []bool{true, false} {
				p.legacy = legacy
				labels := strings.Join(p.labels("web.app", doc.New("image", "web"), "web", "https://example.org:80", opt), "\n")
				key := p.network + "-" + serviceKey("web.app")
				if strings.Contains(labels, ".log_append=coolify_app_id "+key) != tc.appendLog || !strings.Contains(labels, "-"+key+".") {
					t.Fatal(tc, labels)
				}
				for _, line := range []string{"format=json", "output=file /traffic/access.log", "output.roll_size=20MiB", "output.roll_keep=5", "output.roll_keep_for=168h"} {
					if strings.Contains(labels, ".log."+line) != tc.enabled {
						t.Error(tc, line)
					}
				}
			}
		}
	}
	if !strings.Contains(strings.Join(CaddyTraffic("caddy_0", "app uuid\n{x}", 209), "\n"), "coolify_app_id app-uuid-x-") {
		t.Fatal("unsafe key")
	}
}

func TestServiceDomainPairs(t *testing.T) {
	for _, tc := range []struct{ list, url, host string }{
		{"http://user:secret@git.example.com:80", "http://git.example.com", "git.example.com"},
		{" https://one.example:5678/v1 ,http://two:80", "https://one.example/v1", "one.example/v1"},
		{"git.example.com:80", "git.example.com", "git.example.com"},
		{"not-a-url", "not-a-url", "not-a-url"},
		{"", "", ""},
	} {
		m := doc.New()
		setDomainEntries(m, firstDomain(tc.list), true)
		if m.Str("COOLIFY_URL") != tc.url || m.Str("COOLIFY_FQDN") != tc.host {
			t.Error(tc, m)
		}
	}
}

func TestBindReparse(t *testing.T) {
	for _, table := range []string{"applications", "services"} {
		d := apptest.New(t).DB
		project := d.Create("projects", map[string]any{"name": "project", "team_id": 0})
		e := d.One("environments", "project_id=?", project.ID())
		raw := "# keep header\nservices:\n  first:\n    image: nginx # keep image\n    volumes: [{type: bind, source: ./first.conf, target: /settings, content: example, is_directory: false}]\n"
		attrs := map[string]any{"name": "example", "environment_id": e.ID(), "destination_id": 0, "destination_type": app.Class("standalone_dockers")}
		if table == "services" {
			attrs["server_id"] = 0
		} else {
			attrs["git_repository"] = "org/repo"
			attrs["git_branch"] = "main"
			attrs["build_pack"] = "dockercompose"
			raw += "  second:\n    image: nginx\n    volumes: ['./second.conf:/settings']\n"
		}
		attrs["docker_compose_raw"] = raw
		r := d.Create(table, attrs)
		parse := func() {
			t.Helper()
			if _, err := Parse(d, r, 0); err != nil {
				t.Fatal(err)
			}
		}
		parse()
		clean := r.Str("docker_compose_raw")
		if !strings.Contains(clean, "# keep header") || !strings.Contains(clean, "# keep image") || strings.Contains(clean, "content:") {
			t.Error(table, clean)
		}
		first := d.One("local_file_volumes", "fs_path LIKE '%/first.conf'")
		if first == nil || first.Str("content") != "example" || first.Bool("is_directory") {
			t.Fatal("missing first file", table)
		}
		if table == "applications" {
			second := d.One("local_file_volumes", "fs_path LIKE '%/second.conf'")
			if second == nil || !second.Bool("is_directory") {
				t.Fatal("sibling mount missing")
			}
			d.Update(second, map[string]any{"content": "", "is_directory": false})
		}
		d.Update(r, map[string]any{"docker_compose_raw": strings.Replace(clean, "./first.conf", "./changed.conf", 1)})
		parse()
		parse()
		row := d.Find(first.T.Name, first.ID())
		if row == nil || row.Str("content") != "example" || !strings.HasSuffix(row.Str("fs_path"), "/changed.conf") || row.Bool("is_directory") || row.Str("fs_path_hash") != fmt.Sprintf("%x", sha256.Sum256([]byte(row.Str("fs_path")))) {
			t.Error(table, "lost file on rename")
		}
		if table == "applications" && !d.Exists("local_file_volumes", "fs_path LIKE '%/second.conf' AND is_directory=0") {
			t.Fatal("lost empty sibling")
		}
	}
}

func TestComposeInputs(t *testing.T) {
	for _, bad := range []string{"", "bad: [", "volumes: {}", "services: {app: {image: nginx}}"} {
		if a, in := Environment(bad); len(a)+len(in) != 0 {
			t.Error(bad)
		}
	}
	raw := `services:
  app:
    image: nginx
    environment:
      URL: https://${HOST:-${INNER_HOST:-localhost}/api}
      TOKEN_PATH: ${TOKEN?TOKEN is required}/v1
      BARE:
      EMPTY: ''
      ESCAPED: $$ESCAPED
      LITERAL: demo # literal comment
      TZ: ${TZ:?UTC}
      LEVEL: ${LEVEL:-info}
  db:
    image: postgres
    environment:
      - PASSTHROUGH
      - EMPTY_STRING=
      - DB_NAME=shop # Database
      - DB_URL=$HOST
`
	entries, in := Environment(raw)
	if len(entries) != 12 || !entries[2].Passthrough || entries[3].Passthrough || !entries[8].Passthrough || entries[9].Passthrough || entries[5].Comment != "literal comment" || entries[10].Comment != "Database" {
		t.Fatal(entries)
	}
	for _, key := range []string{"EMPTY", "ESCAPED", "LITERAL", "EMPTY_STRING", "DB_NAME"} {
		if _, ok := in[key]; ok {
			t.Error(key)
		}
	}
	if h := in["HOST"]; len(h.Services) != 2 || h.Default != "${INNER_HOST:-localhost}/api" || h.Operator != ":-" || h.Required || !in["TOKEN"].Required || in["TOKEN"].Operator != "?" || in["TOKEN"].Default != "" || in["INNER_HOST"].Default != "localhost" {
		t.Fatal(in)
	}
	d := apptest.New(t).DB
	p := d.Create("projects", map[string]any{"team_id": 0, "name": "Shop"})
	r := d.Create("services", map[string]any{"name": "web", "environment_id": d.One("environments", "project_id=?", p.ID()).ID(), "server_id": 0, "docker_compose_raw": raw})
	parse := func() {
		t.Helper()
		if _, err := Parse(d, r, 0); err != nil {
			t.Fatal(err)
		}
	}
	parse()
	tz := d.One("environment_variables", "key='TZ'")
	if tz == nil || !tz.Bool("is_required") || tz.Str("value") != "UTC" || !d.Exists("environment_variables", "key='LEVEL' AND value IS NULL") || d.Exists("environment_variables", "key='ESCAPED'") {
		t.Fatal("template inputs")
	}
	d.Update(tz, map[string]any{"value": "configured"})
	parse()
	d.Update(r, map[string]any{"docker_compose_raw": strings.Replace(raw, "TZ:?UTC", "TZ:-local", 1)})
	parse()
	if v := d.Find(tz.T.Name, tz.ID()); v.Bool("is_required") || v.Str("value") != "configured" {
		t.Error("stale required flag or overwritten value")
	}
}

func TestComposePreviewValues(t *testing.T) {
	db := apptest.New(t).DB
	p := db.Create("projects", map[string]any{"team_id": 0, "name": "app"})
	e := db.One("environments", "project_id=?", p.ID())
	db.Create("shared_environment_variables", map[string]any{"type": "team", "team_id": 0, "key": "KEY", "value": "shared-value"})
	r := db.Create("applications", map[string]any{"name": "app", "build_pack": "dockercompose", "environment_id": e.ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": 0, "git_repository": "org/app", "git_branch": "main", "docker_compose_raw": `services: {web: {image: nginx, environment: {SAME: '', CHANGED: '', DIRECT: '{{team.KEY}}'}}}`})
	db.Create("application_previews", map[string]any{"application_id": r.ID(), "pull_request_id": 7, "pull_request_html_url": "https://example.org/pull/7", "is_same_repository": false})
	for key, value := range map[string]string{"SAME": "{{ team.KEY }}", "CHANGED": "production"} {
		db.Create("environment_variables", map[string]any{"resourceable_type": app.Class("applications"), "resourceable_id": r.ID(), "key": key, "value": value})
		db.Update(db.One("environment_variables", "key=? AND is_preview=1", key), map[string]any{"value": "{{team.KEY}}"})
	}
	for _, tc := range []struct {
		pr                    int64
		enabled, public       bool
		same, changed, direct string
	}{
		{0, true, true, "shared-value", "production", "shared-value"},
		{7, true, false, "shared-value", "shared-value", "shared-value"},
		{7, true, true, "", "shared-value", "{{team.KEY}}"},
		{7, false, true, "shared-value", "shared-value", "shared-value"},
	} {
		db.Exec("UPDATE application_settings SET is_preview_deployments_enabled=?,is_pr_deployments_public_enabled=?", tc.enabled, tc.public)
		m, err := Parse(db, r, tc.pr)
		if err != nil {
			t.Fatal(err)
		}
		values := m.Map("services").Map("web").Map("environment")
		if values.Str("SAME") != tc.same || values.Str("CHANGED") != tc.changed || values.Str("DIRECT") != tc.direct {
			t.Error(tc, values.Str("SAME"), values.Str("CHANGED"), values.Str("DIRECT"))
		}
	}
}

func TestExternalVolumes(t *testing.T) {
	const raw = `services:
  web:
    image: nginx
    volumes:
      - shared:/data:ro
      - {type: volume, source: shared, target: /other}
      - remote:/nfs
volumes:
  remote: {driver: local, driver_opts: {type: nfs, device: ':/shared'}}
  shared: `
	for _, table := range []string{"applications", "services"} {
		db := apptest.New(t).DB
		project := db.Create("projects", map[string]any{"name": "test", "team_id": 0})
		e := db.One("environments", "project_id=?", project.ID())
		args := map[string]any{"name": "test", "environment_id": e.ID(), "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "docker_compose_raw": raw + "{external: true}"}
		if table == "services" {
			args["server_id"] = 0
		} else {
			args["build_pack"] = "dockercompose"
			args["git_repository"] = "org/repo"
			args["git_branch"] = "main"
		}
		r := db.Create(table, args)
		for _, bad := range []string{"$(id)", "shared-$", "$$NAME", "${NAME:?required}", "${NAME:-a b}", "bad name"} {
			r.Set("docker_compose_raw", raw+"{external: true, name: '"+bad+"'}")
			if _, err := Parse(db, r, 0); err == nil || !strings.Contains(err.Error(), "Invalid external") {
				t.Fatal(bad, err)
			}
		}
		for _, version := range []int{5, 2, 1} {
			db.Update(r, map[string]any{"compose_parsing_version": version})
			for _, name := range []string{"live", "${SHARED:-live}", "stack-${STACK}_data", "$SHARED"} {
				decl := "{external: true, name: '" + name + "'}"
				if name == "$SHARED" {
					decl = "{external: {name: '" + name + "'}}"
				}
				db.Update(r, map[string]any{"docker_compose_raw": raw + decl})
				parse := func(pr int64, want, warn string) {
					t.Helper()
					var warnings []string
					m, err := ParseWithWarnings(db, r, pr, "", func(w string) { warnings = append(warnings, w) })
					if err != nil {
						t.Fatal(err)
					}
					services := m.Map("services")
					mounts := services.Map(services.Keys()[0]).List("volumes")
					if mounts[0] != want+":/data:ro" || mounts[1].(*doc.Map).Str("source") != want || pr == 0 && mounts[2] != "remote:/nfs" {
						t.Fatal(table, version, mounts)
					}
					if warn == "" && len(warnings) != 0 || warn != "" && (len(warnings) != 1 || !strings.Contains(warnings[0], warn) || !strings.Contains(warnings[0], name)) {
						t.Fatal(table, version, warnings, warn)
					}
					if pr != 0 && (m.Map("volumes").Has("shared") || m.Map("volumes").Map(want).Str("name") != want) {
						t.Fatal("shared preview")
					}
				}
				if table == "applications" && version < 3 {
					if version == 1 {
						parse(0, "shared", "")
					} else {
						parse(0, r.UUID()+"-shared", "old Compose parser")
					}
					if len(ExternalMounts(db, r, r)) != 0 {
						t.Fatal("legacy external mount")
					}
					continue
				}
				parse(0, "shared", "")
				owner := r
				if table == "services" {
					owner = db.One("service_applications", "service_id=? AND name='web'", r.ID())
				}
				if got := ExternalMounts(db, r, owner); len(got) != 2 || got["web /data"] != name {
					t.Fatal(got)
				}
				old := r.UUID() + "_shared"
				v := db.Create("local_persistent_volumes", map[string]any{"resource_type": app.Class(owner.T.Name), "resource_id": owner.ID(), "mount_path": "/data", "name": old})
				parse(0, old, "delete the storage entry")
				if table == "applications" {
					parse(42, old+"-pr-42", "")
				}
				db.Purge(v)
				parse(0, "shared", "")
			}
		}
	}
}

func TestNamedDomainOwner(t *testing.T) {
	for _, copy := range []string{"SERVICE_URL_TWENTY_3000", "SERVICE_FQDN_TWENTY_3000"} {
		d := apptest.New(t).DB
		p := d.Create("projects", map[string]any{"team_id": 0, "name": "owner"})
		e := d.One("environments", "project_id=?", p.ID())
		raw := "services:\n  worker: {image: nginx, environment: [" + copy + "]}\n  twenty: {image: nginx, environment: [SERVICE_URL_TWENTY_3000]}\n  web: {build: {context: ., args: [SERVICE_URL_APPWRITE_3000=/admin]}}\n  appwrite: {image: nginx, environment: [SERVICE_URL_APPWRITE=/v1]}\n  console: {image: nginx, environment: [SERVICE_URL_APPWRITE_3000=/]}\n  realtime: {image: nginx, environment: [SERVICE_URL_APPWRITE=/v1/realtime]}\n"
		r := d.Create("services", map[string]any{"name": "stack", "environment_id": e.ID(), "server_id": 0, "docker_compose_raw": raw, "compose_parsing_version": 3})
		parse := func() {
			if _, err := Parse(d, r, 0); err != nil {
				t.Fatal(err)
			}
		}
		parse()
		domain := func(n string) string { return d.One("service_applications", "name=?", n).Str("fqdn") }
		if domain("worker") != "" || domain("twenty") == "" || domain("appwrite") != domain("console")+"/v1" || domain("realtime") != domain("console")+"/v1/realtime" || !strings.HasSuffix(domain("web"), "/admin") {
			t.Fatal(domain("worker"), domain("twenty"), domain("appwrite"), domain("console"), domain("realtime"), domain("web"))
		}
		for name, host := range map[string]string{"worker": "https://stale.example.org", "twenty": "https://crm.example.org"} {
			d.Update(d.One("service_applications", "name=?", name), map[string]any{"fqdn": host})
		}
		d.Update(d.One("environment_variables", "key='SERVICE_URL_TWENTY'"), map[string]any{"value": "https://stale.example.org"})
		parse()
		for k, want := range map[string]string{"SERVICE_URL_TWENTY": "https://crm.example.org", "SERVICE_FQDN_TWENTY": "crm.example.org", "SERVICE_URL_TWENTY_3000": "https://crm.example.org:3000", "SERVICE_FQDN_TWENTY_3000": "crm.example.org:3000"} {
			if got := d.One("environment_variables", "key=?", k).Str("value"); got != want || domain("worker") != "https://stale.example.org" {
				t.Error(k, got)
			}
		}
	}
}
