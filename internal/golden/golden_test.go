// Package golden compares what the program does on a server with what the official Coolify does there: each command,
// each file, and each HTTP call. testdata comes unchanged from tests/Fixtures/golden of Coolify, and the format is
// described in tests/Golden/Support/GoldenHarness.php there.
package golden

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/sshkey"
	"github.com/zontaggio/lighter/internal/store"
)

// operations run what a user action starts. The row is the database, or the queued deployment. The answer is "" or
// the error that the user sees.
var operations = map[string]func(a *app.App, row *store.Row) string{}

func TestGolden(t *testing.T) {
	files, _ := filepath.Glob("testdata/*/*.yaml")
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		base, err := doc.ParseMap(string(raw))
		if err != nil {
			t.Fatal(file, err)
		}
		variants := base.Map("variants")
		base.Delete("variants")
		for _, v := range append([]string{""}, variants.Keys()...) {
			fixture := base.Clone()
			name := strings.TrimSuffix(filepath.Base(file), ".yaml")
			if v != "" {
				merge(fixture, variants.Map(v))
				name += "-" + v
			}
			area := filepath.Base(filepath.Dir(file))
			t.Run(area+"/"+name, func(t *testing.T) {
				run := operations[fixture.Str("operation")]
				if run == nil {
					t.Skip("no operation " + fixture.Str("operation"))
				}
				want, err := os.ReadFile(filepath.Join("testdata", area, "expected", name+".yaml"))
				if err != nil {
					t.Fatal(err)
				}
				expected, err := doc.ParseMap(string(want))
				if err != nil {
					t.Fatal(err)
				}
				compare(t, expected, play(t, fixture, run))
			})
		}
	}
}

func merge(base, over *doc.Map) {
	for _, k := range over.Keys() {
		if m := over.Map(k); m != nil && base.Map(k) != nil {
			merge(base.Map(k), m)
		} else {
			base.Set(k, doc.Clone(over.Get(k)))
		}
	}
}

func compare(t *testing.T, want, got *doc.Map) {
	t.Helper()
	if w, g := want.Get("error"), got.Get("error"); doc.Text(w) != doc.Text(g) {
		t.Errorf("error is %q, want %q", doc.Text(g), doc.Text(w))
	}
	list := func(name string) {
		w, g := want.List(name), got.List(name)
		for i := range max(len(w), len(g)) {
			a, b := "(nothing)", "(nothing)"
			if i < len(w) {
				a = doc.Dump(w[i], 9, 2)
			}
			if i < len(g) {
				b = doc.Dump(g[i], 9, 2)
			}
			if a != b {
				t.Errorf("%s %d differs:\n%s", name, i, lines(a, b))
				return // the next ones only follow from this one
			}
		}
	}
	list("calls")
	list("http")
	w, g := want.Map("files"), got.Map("files")
	for _, k := range w.Keys() {
		if !g.Has(k) {
			t.Errorf("file %s is not written", k)
		} else if w.Str(k) != g.Str(k) {
			t.Errorf("file %s differs:\n%s", k, lines(w.Str(k), g.Str(k)))
		}
	}
	for _, k := range g.Keys() {
		if !w.Has(k) {
			t.Errorf("file %s should not be written", k)
		}
	}
}

// lines shows the first lines that differ.
func lines(want, got string) string {
	w, g := strings.Split(strings.ReplaceAll(want, `\n`, "\n"), "\n"), strings.Split(strings.ReplaceAll(got, `\n`, "\n"), "\n")
	i := 0
	for i < len(w) && i < len(g) && w[i] == g[i] {
		i++
	}
	part := func(l []string) string { return strings.Join(l[min(i, len(l)):min(i+6, len(l))], "\n  ") }
	return fmt.Sprintf("line %d\nwant:\n  %s\ngot:\n  %s", i+1, part(w), part(g))
}

type process struct {
	call   remote.Call
	upload string // the path on the server
	data   string
}

// recorder answers calls from the fixture instead of a server.
type recorder struct {
	fixture   *doc.Map
	processes []process
	requests  []any
	replies   map[int]int
	recording bool
	now       time.Time
}

func (r *recorder) Do(_ context.Context, c remote.Call) (remote.Result, error) {
	if !r.recording {
		return remote.Result{}, nil
	}
	r.processes = append(r.processes, process{call: c})
	text := "ssh " + c.Command + "\n" + c.Input
	if c.Command == "" {
		text = "ssh\n" + c.Script + "\n"
	}
	for i, v := range r.fixture.List("server_replies") {
		reply := v.(*doc.Map)
		if h := reply.Str("host"); h != "" && h != c.Server.Str("ip") || !strings.Contains(text, reply.Str("match")) {
			continue
		}
		out := reply.Get("stdout")
		if list, ok := out.([]any); ok {
			out = list[min(r.replies[i], len(list)-1)]
			r.replies[i]++
		}
		r.now = r.now.Add(time.Duration(store.ToInt(reply.Get("duration"))) * time.Second)
		res := remote.Result{Stdout: doc.Text(out), Stderr: reply.Str("stderr"), Code: int(store.ToInt(reply.Get("exit_code")))}
		if c.Output != nil {
			if res.Stdout != "" {
				c.Output(false, res.Stdout)
			}
			if res.Stderr != "" {
				c.Output(true, res.Stderr)
			}
		}
		return res, nil
	}
	return remote.Result{}, nil
}

func (r *recorder) Upload(_ context.Context, server *store.Row, local, path string) error {
	raw, err := os.ReadFile(local)
	r.processes = append(r.processes, process{call: remote.Call{Server: server}, upload: path, data: string(raw)})
	return err
}

func (r *recorder) Download(context.Context, *store.Row, string, string) error { return nil }

func (r *recorder) Sleep(d time.Duration) {
	if store.ToBool(r.fixture.Get("sleeps_move_time")) {
		r.now = r.now.Add(d)
	}
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	body := ""
	if req.Body != nil {
		raw, _ := io.ReadAll(req.Body)
		body = string(raw)
	}
	entry := doc.New("method", req.Method, "url", req.URL.String())
	if body != "" {
		entry.Set("body", body)
	}
	r.requests = append(r.requests, entry)
	status, text := 200, ""
	for _, v := range r.fixture.List("http_replies") {
		reply := v.(*doc.Map)
		if strings.Contains(req.Method+" "+req.URL.String(), reply.Str("match")) {
			if s := reply.Get("status"); s != nil {
				status = int(store.ToInt(s))
			}
			text = reply.Str("body")
			break
		}
	}
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader([]byte(text))), Request: req}, nil
}

const hostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"

func values(m *doc.Map) map[string]any {
	out := map[string]any{}
	for _, k := range m.Keys() {
		out[k] = m.Get(k)
	}
	return out
}

func or(v, fallback any) any {
	if v == nil {
		return fallback
	}
	return v
}

func play(t *testing.T, f *doc.Map, run func(*app.App, *store.Row) string) *doc.Map {
	r := &recorder{fixture: f, replies: map[int]int{}, now: store.ParseTime(f.Str("now"))}
	version, clock := app.Version, store.Now
	app.Version, store.Now = f.Map("versions").Str("coolify"), func() time.Time { return r.now }
	t.Cleanup(func() { app.Version, store.Now = version, clock })
	helper := f.Map("versions").Str("helper")
	a, err := app.New(app.Config{DataDir: t.TempDir(), BasePath: "/data/coolify", AppKey: "base64:MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE=", RegistryURL: "docker.io",
		HelperImage: "docker.io/coollabsio/coolify-helper", HelperVersion: helper})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	a.Remote, a.HTTP = r, &http.Client{Transport: r}
	w := &world{t: t, DB: a.DB}
	a.UpdateSettings(map[string]any{"helper_version": helper})

	key, _, _ := sshkey.Generate(0)
	team := w.Create("teams", map[string]any{"name": or(f.Map("team").Get("name"), "Golden Team")})
	private := w.Create("private_keys", map[string]any{"name": "golden", "team_id": team.ID(), "private_key": key})
	server := func(s *doc.Map, settings map[string]any) *store.Row {
		row := w.Create("servers", map[string]any{"uuid": s.Get("uuid"), "name": s.Get("name"), "ip": s.Get("ip"), "user": or(s.Get("user"), "root"), "port": or(s.Get("port"), 22),
			"team_id": team.ID(), "private_key_id": private.ID(), "proxy": map[string]any{"type": or(s.Get("proxy"), "TRAEFIK"), "redirect_enabled": true}})
		settings["is_reachable"], settings["is_usable"], settings["ssh_host_key"] = true, true, hostKey
		w.Update(app.SettingsOf(a.DB, row), settings)
		w.names[row.Str("ip")] = row.Str("name")
		return a.DB.Find("servers", row.ID())
	}
	w.names = map[string]string{}
	w.server = server(f.Map("server"), values(f.Map("server").Map("settings")))
	if _, err := app.CreateCA(a.DB, w.server.ID()); err != nil {
		t.Fatal(err)
	}
	w.destination = w.One("standalone_dockers", "server_id = ?", w.server.ID())
	if n := f.Map("destination").Get("network"); n != nil {
		w.Update(w.destination, map[string]any{"network": n})
	}
	if s := f.Map("build_server"); s != nil {
		server(s, map[string]any{"server_role": "build", "is_build_server": true})
	}
	for _, v := range f.List("projects") {
		p := v.(*doc.Map)
		env := w.environment(p)
		for _, d := range p.List("databases") {
			w.database(d.(*doc.Map), env)
		}
	}
	for _, v := range f.List("members") {
		m := v.(*doc.Map)
		u := w.Create("users", map[string]any{"name": m.Get("email"), "email": m.Get("email"), "password": "x"})
		w.Create("team_user", map[string]any{"team_id": team.ID(), "user_id": u.ID(), "role": or(m.Get("role"), "member"), "access": m.Get("access")})
	}
	var row *store.Row
	switch {
	case f.Has("database"):
		row = w.database(f.Map("database"), w.environment(f.Map("project")))
	case f.Has("application"):
		row = w.deployment(f, w.environment(f.Map("project")))
	}

	r.recording = true
	r.requests = []any{}
	message := run(a, row)
	r.recording = false

	calls, files := w.decode(r.processes)
	n := w.normalizer(f)
	for i, c := range calls {
		calls[i] = c.(*doc.Map).Clone()
		for _, k := range c.(*doc.Map).Keys() {
			calls[i].(*doc.Map).Set(k, n(c.(*doc.Map).Str(k)))
		}
	}
	clean := doc.New()
	for _, k := range files.Keys() {
		clean.Set(n(k), n(files.Str(k)))
	}
	out := doc.New("calls", calls, "files", clean, "http", r.requests, "error", nil)
	if message != "" {
		out.Set("error", message)
	}
	return out
}

type world struct {
	*store.DB
	t           *testing.T
	names       map[string]string // address: server name
	server      *store.Row
	destination *store.Row
}

func (w *world) environment(p *doc.Map) *store.Row {
	project := w.Create("projects", map[string]any{"uuid": p.Get("uuid"), "name": p.Get("name"), "team_id": w.server.Get("team_id")})
	name := or(p.Get("environment"), "production")
	if e := w.One("environments", "project_id = ? AND name = ?", project.ID(), name); e != nil {
		return e
	}
	return w.Create("environments", map[string]any{"project_id": project.ID(), "name": name})
}

func (w *world) place(v map[string]any, env *store.Row) map[string]any {
	v["environment_id"], v["destination_id"], v["destination_type"] = env.ID(), w.destination.ID(), app.Class("standalone_dockers")
	return v
}

func (w *world) variables(list any, owner *store.Row) {
	items, _ := list.([]any)
	for _, v := range items {
		row := values(v.(*doc.Map))
		row["resourceable_type"], row["resourceable_id"] = app.Class(owner.T.Name), owner.ID()
		w.Create("environment_variables", row)
	}
}

func (w *world) database(d *doc.Map, env *store.Row) *store.Row {
	table := map[string]string{"redis": "standalone_redis", "dragonfly": "standalone_dragonflies"}[d.Str("type")]
	if table == "" {
		table = "standalone_" + d.Str("type") + "s"
	}
	v := w.place(values(d), env)
	variables := v["environment_variables"]
	delete(v, "type")
	delete(v, "environment_variables")
	row := w.Create(table, v)
	w.variables(variables, row)
	return w.Find(table, row.ID())
}

func (w *world) deployment(f *doc.Map, env *store.Row) *store.Row {
	v := map[string]any{"git_repository": "", "git_branch": ""}
	for k, x := range values(f.Map("application")) {
		v[k] = x
	}
	if d, ok := v["domains"]; ok {
		v["fqdn"] = d
	}
	variables, settings, storages := v["environment_variables"], v["settings"], v["file_storages"]
	for _, k := range []string{"domains", "settings", "environment_variables", "file_storages"} {
		delete(v, k)
	}
	row := w.Create("applications", w.place(v, env))
	if s, ok := settings.(*doc.Map); ok {
		w.Update(w.One("application_settings", "application_id = ?", row.ID()), values(s))
	}
	w.variables(variables, row)
	list, _ := storages.([]any)
	for _, s := range list {
		x := values(s.(*doc.Map))
		x["resource_type"], x["resource_id"] = app.Class("applications"), row.ID()
		w.Create("local_file_volumes", x)
	}
	if p := f.Map("preview"); p != nil {
		x := values(p)
		x["application_id"] = row.ID()
		w.Create("application_previews", x)
	}
	d := f.Map("deployment")
	return w.Create("application_deployment_queues", map[string]any{"application_id": row.ID(), "deployment_uuid": d.Get("uuid"), "commit": or(d.Get("commit"), "HEAD"),
		"pull_request_id": or(d.Get("pull_request_id"), 0), "is_webhook": or(d.Get("is_webhook"), false), "status": "queued", "server_id": w.server.ID(), "destination_id": w.destination.ID()})
}

// The patterns of GoldenDecoder.
var (
	base64Write    = regexp.MustCompile(`echo '([A-Za-z0-9+/=]*)' \| ((?:sudo )?base64 -d \| (?:sudo )?tee (?:-a )?)('(?:[^']|'\\'')*'|[^\s;|&>]+)`)
	textWrite      = regexp.MustCompile(`echo '((?:[^']|'\\'')*)' \| ((?:sudo )?tee (?:-a )?)('(?:[^']|'\\'')*'|[^\s;|&>]+)`)
	containerShell = regexp.MustCompile(`(?m)^(?:sudo )?docker exec (?:-i )?\S+ (?:bash|sh) -c '.*$`)
	quotedWrite    = regexp.MustCompile(`echo '\\''([A-Za-z0-9+/=]*)'\\'' \| ((?:sudo )?base64 -d \| (?:sudo )?tee (?:-a )?)([^\s;|&>']+)`)
	containerInput = regexp.MustCompile(`^(?:sudo )?docker exec -i \S+ tee (\S+)(?: > /dev/null)?$`)
	inputWrite     = regexp.MustCompile(`^(?:sudo )?tee ('(?:[^']|'\\'')*'|\S+)(?: > /dev/null)?$`)
)

func replace(p *regexp.Regexp, s string, f func(m []string) string) string {
	return p.ReplaceAllStringFunc(s, func(part string) string { return f(p.FindStringSubmatch(part)) })
}

func unquote(s string) string {
	if strings.HasPrefix(s, "'") {
		return strings.ReplaceAll(s[1:len(s)-1], `'\''`, "'")
	}
	return s
}

func decoded(s string) string { raw, _ := base64.StdEncoding.DecodeString(s); return string(raw) }

func (w *world) decode(processes []process) ([]any, *doc.Map) {
	calls, files := []any{}, map[string]string{}
	for _, p := range processes {
		c := p.call
		host := w.names[c.Server.Str("ip")]
		switch {
		case p.upload != "":
			files[host+":"+p.upload] = p.data
			calls = append(calls, doc.New("via", "scp", "host", host, "upload", p.upload))
		case c.Command == "":
			script := replace(containerShell, strings.TrimRight(c.Script, "\n"), func(line []string) string {
				return replace(quotedWrite, line[0], func(m []string) string {
					files["helper:"+m[3]] = decoded(m[1])
					return `echo '\''<file ` + m[3] + `>'\'' | ` + m[2] + m[3]
				})
			})
			script = replace(base64Write, script, func(m []string) string {
				path := unquote(m[3])
				files[host+":"+path] = decoded(m[1])
				return "echo '<file " + path + ">' | " + m[2] + m[3]
			})
			script = replace(textWrite, script, func(m []string) string {
				path := unquote(m[3])
				files[host+":"+path] = strings.ReplaceAll(m[1], `'\''`, "'") + "\n"
				return "echo '<file " + path + ">' | " + m[2] + m[3]
			})
			calls = append(calls, doc.New("via", "batch", "host", host, "script", script))
		default:
			input := c.Input
			if m := containerInput.FindStringSubmatch(c.Command); m != nil && input != "" {
				files["helper:"+m[1]], input = input, "<file "+m[1]+">"
			} else if m := inputWrite.FindStringSubmatch(c.Command); m != nil && input != "" {
				path := unquote(m[1])
				files[host+":"+path], input = input, "<file "+path+">"
			}
			call := doc.New("via", "stdin", "host", host, "command", c.Command)
			if input != "" {
				call.Set("input", input)
			}
			calls = append(calls, call)
		}
	}
	out := doc.New()
	names := make([]string, 0, len(files))
	for k := range files {
		names = append(names, k)
	}
	slices.Sort(names)
	for _, k := range names {
		out.Set(k, files[k])
	}
	return calls, out
}

var (
	pemBlock = regexp.MustCompile(`(?s)-----BEGIN ([A-Z0-9 ]+)-----\n.*?\n-----END [A-Z0-9 ]+-----`)
	random   = []struct {
		pattern *regexp.Regexp
		text    string
	}{
		{regexp.MustCompile(`\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}`), "<bcrypt>"},
		{regexp.MustCompile(`\$argon2(?:id|i|d)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+`), "<argon2>"},
		{regexp.MustCompile(`/tmp/coolify-upload-[A-Za-z0-9]+`), "/tmp/coolify-upload-<tmp>"},
		{regexp.MustCompile(`/tmp/[a-z0-9]{24}\b`), "/tmp/<checkout>"},
		{regexp.MustCompile(`COOLIFY_BUILD_SECRETS_HASH=[0-9a-f]{64}`), "COOLIFY_BUILD_SECRETS_HASH=<hash>"},
	}
)

// normalizer replaces what a fixture cannot fix: generated ids, certificates, and salted hashes.
func (w *world) normalizer(f *doc.Map) func(string) string {
	text := doc.Dump(f, 20, 2)
	var ids []string
	for _, r := range w.Rows("SELECT m.name FROM sqlite_master m JOIN pragma_table_info(m.name) c ON c.name = 'uuid' WHERE m.type = 'table'") {
		for _, u := range w.Rows("SELECT uuid FROM " + store.String(r[0]) + " WHERE uuid IS NOT NULL") {
			if id := store.String(u[0]); id != "" && !strings.Contains(text, id) {
				ids = append(ids, regexp.QuoteMeta(id))
			}
		}
	}
	pattern := regexp.MustCompile(strings.Join(ids, "|"))
	names, pems, count := map[string]string{}, map[string]string{}, map[string]int{}
	return func(s string) string {
		s = replace(pemBlock, s, func(m []string) string {
			if pems[m[0]] == "" {
				count[m[1]]++
				pems[m[0]] = fmt.Sprintf("<pem:%s:%d>", strings.ReplaceAll(m[1], " ", "_"), count[m[1]])
			}
			return pems[m[0]]
		})
		for _, r := range random {
			s = r.pattern.ReplaceAllStringFunc(s, func(part string) string {
				if strings.HasPrefix(part, "/tmp/golden") {
					return part
				}
				return r.text
			})
		}
		return pattern.ReplaceAllStringFunc(s, func(id string) string {
			if names[id] == "" {
				names[id] = fmt.Sprintf("<cuid:%d>", len(names)+1)
			}
			return names[id]
		})
	}
}
