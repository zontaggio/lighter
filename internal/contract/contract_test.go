// Package contract compares the API with the official Coolify. A scenario in testdata/*.yaml is a list of requests.
// Its answers were recorded from the official image, and the test expects the same answers from this program.
//
//	go test ./internal/contract                                  compare with the recordings
//	bench/contract.sh projects                                    record again
//
// Recording needs the baseline: bench/baseline/run.sh up.
// A scenario must delete what it makes, so that the next recording starts from the same state.
package contract

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

type step struct {
	Headers map[string]string // sha256:<fixture> signs the exact bytes sent to either server

	Do     string            // "POST /projects": the path is below /api/v1, unless it starts with /api/
	As     string            // the token: root (default), read, write, deploy, delete, read:sensitive, otherTeamRoot, member (reads), none
	Body   any               // sent as JSON; a string is sent as it is
	Save   map[string]string // variable: path in the answer. Use a variable as $name in Do and Body
	Ignore []string          // paths in the answer that are not compared; "*" matches each element. Say why in a comment

	// Only for this program, not for the recording:
	Remote map[string]string // part of a command on a server: what the command prints
	HTTP   map[string]any    // part of a URL of another service: its answer
	Jobs   []string          // the kinds of the jobs that the request must queue, in order
}

func (s *step) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		s.Do = n.Value
		return nil
	}
	type plain step
	return n.Decode((*plain)(s))
}

type answer struct {
	Do     string `json:"do"`
	Status int    `json:"status"`
	Body   any    `json:"body"`
}

type send func(s step, method, path, token, body string) (int, []byte)

func TestContract(t *testing.T) {
	slog.SetDefault(slog.New(slog.NewTextHandler(testWriter{t}, &slog.HandlerOptions{Level: slog.LevelError})))
	files, _ := filepath.Glob("testdata/*.yaml")
	for _, file := range files {
		name := strings.TrimSuffix(filepath.Base(file), ".yaml")
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			var steps []step
			if err := yaml.Unmarshal(raw, &steps); err != nil {
				t.Fatal(err)
			}
			recorded := filepath.Join("testdata/recorded", name+".jsonl")
			if base := os.Getenv("CONTRACT_RECORD"); base != "" {
				var out bytes.Buffer
				for _, a := range run(t, steps, official(t, base)) {
					line, _ := json.Marshal(a)
					out.Write(append(line, '\n'))
				}
				if err := os.WriteFile(recorded, out.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			raw, err = os.ReadFile(recorded)
			if err != nil {
				t.Fatal("no recording: ", err)
			}
			lines := bytes.Split(bytes.TrimSpace(raw), []byte("\n"))
			if len(lines) != len(steps) {
				t.Fatalf("the recording has %d answers for %d steps: record it again", len(lines), len(steps))
			}
			for i, got := range run(t, steps, ours(t)) {
				var want answer
				json.Unmarshal(product.ReplaceAll(lines[i], []byte("${1}Lighter")), &want)
				raw, _ := json.Marshal(got.Body)
				got.Body = nil
				json.Unmarshal(product.ReplaceAll(raw, []byte("${1}Lighter")), &got.Body)
				at := fmt.Sprintf("step %d, %s", i+1, steps[i].Do)
				if got.Status != want.Status {
					t.Errorf("%s: status %d, want %d: %.300s", at, got.Status, want.Status, raw)
					continue
				}
				for _, d := range diff("", want.Body, got.Body) {
					t.Errorf("%s: %s", at, d)
				}
			}
		})
	}
}

// product finds the name of the official product in its messages. The fork uses its own name there.
var product = regexp.MustCompile(`(^|[^-\w])Coolify\b`)

type testWriter struct{ t *testing.T }

func (w testWriter) Write(b []byte) (int, error) {
	w.t.Log(strings.TrimSpace(string(b)))
	return len(b), nil
}

func run(t *testing.T, steps []step, do send) []answer {
	vars := map[string]string{}
	// The localhost server has a different generated UUID on every installation.
	for _, stepIn := range steps {
		if slices.Contains(variable.FindAllString(fmt.Sprint(stepIn.Body)+stepIn.Do, -1), "$localhost") {
			status, raw := do(step{}, "GET", "/api/v1/servers", "read", "")
			var servers []struct{ UUID string }
			if status != 200 || json.Unmarshal(raw, &servers) != nil || len(servers) == 0 {
				t.Fatalf("cannot find localhost server: %d", status)
			}
			vars["localhost"] = servers[0].UUID
			break
		}
	}
	fill := func(s string) string {
		return variable.ReplaceAllStringFunc(s, func(name string) string {
			if v, ok := vars[name[1:]]; ok {
				return v
			}
			return name
		})
	}
	var out []answer
	for _, s := range steps {
		method, path, _ := strings.Cut(s.Do, " ")
		body := ""
		if text, ok := s.Body.(string); ok {
			body = fill(text)
		} else if s.Body != nil {
			raw, err := json.Marshal(s.Body)
			if err != nil {
				t.Fatal(s.Do, err)
			}
			body = fill(string(raw))
		}
		if s.As == "" {
			s.As = "root"
		}
		if !strings.HasPrefix(path, "/api/") && !strings.HasPrefix(path, "/webhooks/") && path != "/mcp" {
			path = "/api/v1" + path
		}
		for k, v := range s.Headers {
			v = fill(v)
			if key, ok := strings.CutPrefix(v, "sha256:"); ok {
				mac := hmac.New(sha256.New, []byte(key))
				mac.Write([]byte(body))
				v = fmt.Sprintf("sha256=%x", mac.Sum(nil))
			}
			s.Headers[k] = v
		}
		status, raw := do(s, method, fill(path), s.As, body)
		var v any
		if json.Unmarshal(raw, &v) != nil {
			v = string(raw)
		}
		for name, at := range s.Save {
			found, _ := get(v, at)
			if vars[name] = store.String(store.Normalize(found)); vars[name] == "" {
				t.Fatalf("%s: no %s in the answer %d %.500s", s.Do, at, status, raw)
			}
		}
		for _, at := range s.Ignore {
			remove(v, strings.Split(at, "."))
		}
		out = append(out, answer{s.Do, status, normal(v, "", vars)})
	}
	return out
}

func get(v any, path string) (any, bool) {
	for _, p := range strings.Split(path, ".") {
		switch x := v.(type) {
		case map[string]any:
			v = x[p]
		case []any:
			var i int
			if fmt.Sscan(p, &i); i >= len(x) {
				return nil, false
			}
			v = x[i]
		}
	}
	return v, true
}

func remove(v any, path []string) {
	switch x := v.(type) {
	case map[string]any:
		if len(path) == 1 {
			if _, ok := x[path[0]]; ok {
				x[path[0]] = "<ignored>"
			}
			return
		}
		remove(x[path[0]], path[1:])
	case []any:
		for _, item := range x {
			remove(item, path[1:])
		}
	}
}

var (
	variable   = regexp.MustCompile(`\$[a-z][a-zA-Z0-9]*`)
	uuidText   = regexp.MustCompile(`\b[a-z0-9]{24}\b`)
	timeText   = regexp.MustCompile(`\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(\.\d+)?(Z|\+00:00)?`)
	secretText = regexp.MustCompile(`\b[A-Za-z0-9]{40,64}\b`)
)

// normal replaces the parts of an answer that differ each time.
func normal(v any, key string, vars map[string]string) any {
	switch x := v.(type) {
	case map[string]any:
		// The disposable host has run an SSH probe and started its proxy.
		// Keep the server shape and configuration, omit only live observations.
		if x["is_coolify_host"] == true {
			for _, k := range strings.Fields("detected_traefik_version sentinel_updated_at sentinel_waiting_since") {
				remove(x, []string{k})
			}
			if proxy, ok := x["proxy"].(map[string]any); ok {
				for _, k := range strings.Fields("certificates_restart_required last_applied_settings last_saved_proxy_configuration last_saved_settings status") {
					delete(proxy, k)
				}
			}
			for _, k := range strings.Fields("docker_version docker_version_checked_at compose_version compose_version_checked_at ssh_host_key ssh_host_key_pending ssh_host_key_source ssh_host_key_trusted_at") {
				remove(x, []string{"settings", k})
			}
		}
		for k, item := range x {
			x[k] = normal(item, k, vars)
		}
	case []any:
		for i, item := range x {
			x[i] = normal(item, key, vars)
		}
	case float64:
		if x != 0 && (key == "laravel_through_key" || key == "id" || strings.HasSuffix(key, "_id")) {
			return "<number>"
		}
	case string:
		switch key {
		case "public_key":
			if strings.HasPrefix(x, "ssh-") {
				return strings.Fields(x)[0] + " <key>" + strings.TrimPrefix(x, strings.TrimRight(x, " "))
			}
		case "fingerprint", "sentinel_token", "sentinel_custom_url", "ssh_host_key", "ssh_host_key_fingerprint":
			if x != "" {
				return "<generated>"
			}
		}
		names := make([]string, 0, len(vars))
		for k := range vars {
			names = append(names, k)
		}
		slices.Sort(names)
		for _, k := range names {
			if len(vars[k]) > 7 {
				x = strings.ReplaceAll(x, vars[k], "$"+k)
			}
		}
		if strings.HasPrefix(x, "http://127.0.0.1:") && strings.Contains(x, "/api/v1/audit-events") {
			x = x[strings.Index(x, "/api/v1/"):]
		}
		x = timeText.ReplaceAllString(x, "<time>")
		x = uuidText.ReplaceAllString(x, "<uuid>")
		return secretText.ReplaceAllString(x, "<secret>")
	}
	return v
}

func diff(at string, want, got any) []string {
	switch w := want.(type) {
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok {
			break
		}
		var out []string
		for k := range w {
			if _, ok := g[k]; !ok {
				out = append(out, fmt.Sprintf("%s.%s is missing, want %.200s", at, k, show(w[k])))
			} else {
				out = append(out, diff(at+"."+k, w[k], g[k])...)
			}
		}
		for k := range g {
			if _, ok := w[k]; !ok {
				out = append(out, fmt.Sprintf("%s.%s should not be there: %.200s", at, k, show(g[k])))
			}
		}
		slices.Sort(out)
		return out
	case []any:
		g, ok := got.([]any)
		if !ok || len(g) != len(w) {
			break
		}
		var out []string
		for i := range w {
			out = append(out, diff(fmt.Sprintf("%s.%d", at, i), w[i], g[i])...)
		}
		return out
	}
	if reflect.DeepEqual(want, got) {
		return nil
	}
	return []string{fmt.Sprintf("%s is %.600s, want %.600s", at, show(got), show(want))}
}

func show(v any) string { raw, _ := json.Marshal(v); return string(raw) }

func official(t *testing.T, base string) send {
	raw, err := os.ReadFile("../../bench/baseline/.tokens" + os.Getenv("SLOT") + ".json")
	if err != nil {
		t.Fatal(err)
	}
	tokens := map[string]string{}
	if err := json.Unmarshal(raw, &tokens); err != nil {
		t.Fatal(err)
	}
	return func(st step, method, path, token, body string) (int, []byte) {
		for k, endpoint := range map[string]string{"$localhostUUID": "/servers", "$hostKeyUUID": "/security/keys"} {
			if strings.Contains(body, k) {
				res, err := http.DefaultClient.Do(request("GET", base+"/api/v1"+endpoint, tokens["read"], ""))
				if err != nil {
					t.Fatal(err)
				}
				var rows []struct {
					ID   int64
					UUID string
				}
				err = json.NewDecoder(res.Body).Decode(&rows)
				res.Body.Close()
				if err != nil {
					t.Fatal(err)
				}
				for _, row := range rows {
					if row.ID == 0 {
						body = strings.ReplaceAll(body, k, row.UUID)
					}
				}
			}
		}
		req := request(method, base+path, tokens[token], body)
		for k, v := range st.Headers {
			req.Header.Set(k, v)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		return res.StatusCode, raw
	}
}

func request(method, url, token, body string) *http.Request {
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		panic(err)
	}
	req.Header.Set("Accept", "application/json")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req
}

func ours(t *testing.T) send {
	a := apptest.New(t)
	s := api.New(a)
	a.UpdateSettings(map[string]any{"is_api_enabled": true, "public_ipv4": "192.0.2.1"})
	a.DB.Exec("UPDATE servers SET ip='host', proxy=json_set(proxy,'$.force_stop',json('false')) WHERE id=0")
	a.DB.Exec("UPDATE users SET name='Root User', email='root@example.com' WHERE id=0")
	// The same users, teams, and tokens as in bench/baseline/run.sh.
	a.DB.Exec("UPDATE teams SET show_boarding = 0")
	tokens := map[string]string{}
	for name, abilities := range map[string][]string{"root": {"root"}, "read": {"read"}, "read:sensitive": {"read", "read:sensitive"}, "write": {"write"}, "delete": {"delete"}, "deploy": {"deploy"}} {
		tokens[name], _ = api.CreateToken(a.DB, 0, 0, name, abilities, nil)
	}
	other := a.DB.Create("teams", map[string]any{"name": "e2e-other-team"})
	a.DB.Create("team_user", map[string]any{"team_id": other.ID(), "user_id": 0, "role": "owner"})
	member := a.DB.Create("users", map[string]any{"name": "Member", "email": "member@example.com", "password": "x"})
	a.DB.Create("team_user", map[string]any{"team_id": 0, "user_id": member.ID(), "role": "member"})
	tokens["member"], _ = api.CreateToken(a.DB, member.ID(), 0, "member", []string{"read"}, nil)
	tokens["otherTeamRoot"], _ = api.CreateToken(a.DB, 0, other.ID(), "other", []string{"root"}, nil)
	return func(st step, method, path, token, body string) (int, []byte) {
		if st.Do == "" && path == "/api/v1/servers" {
			return 200, []byte(show([]any{map[string]any{"uuid": a.DB.Find("servers", 0).UUID()}}))
		}
		a.Remote = &apptest.Remote{Reply: func(command string) remote.Result {
			for part, out := range st.Remote {
				if strings.Contains(command, part) {
					return remote.Result{Stdout: out}
				}
			}
			return remote.Result{}
		}}
		a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
			for part, out := range st.HTTP {
				if strings.Contains(r.URL.String(), part) {
					return 200, show(out)
				}
			}
			t.Errorf("%s calls %s %s: put its answer in http", st.Do, r.Method, r.URL)
			return 500, ""
		})
		a.DB.Exec("DELETE FROM jobs")
		w := httptest.NewRecorder()
		body = strings.NewReplacer("$localhostUUID", a.DB.Find("servers", 0).UUID(), "$hostKeyUUID", a.DB.Find("private_keys", 0).UUID()).Replace(body)
		req := request(method, path, tokens[token], body)
		req.Host = "127.0.0.1:18000"
		for k, v := range st.Headers {
			req.Header.Set(k, v)
		}
		var handler http.Handler = s
		if strings.HasPrefix(path, "/webhooks/") {
			handler = s.Webhooks()
		}
		handler.ServeHTTP(w, req)
		if st.Jobs != nil {
			var kinds []string
			for _, r := range a.DB.Rows("SELECT kind FROM jobs ORDER BY id") {
				kinds = append(kinds, store.String(r[0]))
			}
			if !slices.Equal(kinds, st.Jobs) {
				t.Errorf("%s queues %v, want %v", st.Do, kinds, st.Jobs)
			}
		}
		return w.Code, w.Body.Bytes()
	}
}
