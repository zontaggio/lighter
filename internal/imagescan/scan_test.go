package imagescan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/store"
)

func id(n int) string { return fmt.Sprintf("sha256:%064x", n) }

const (
	exploited = `{"id":"CVE-2025-1111","pkg":"libssl","ver":"1","sev":"high","kev":true,"fix":"fixed","sugg":"2","type":"apk"}`
	serious   = `{"id":"CVE-2025-2222","pkg":"zlib","ver":"1","sev":"critical","fix":"fixed","sugg":"2","type":"apk"}`
	exposed   = `{"id":"CVE-2025-3333","pkg":"curl","ver":"1","sev":"high","kev":true,"type":"apk"}`
)

// machine answers the commands of the scanner like a server does.
type machine struct {
	*apptest.Remote
	images     map[string]string // the ID of each reference that is on the server
	registry   map[string]string // the digest of each reference in the registry
	findings   map[string]string // the output of Grype for each image ID or digest, and for "host"
	tags       string
	size, free int64
	built      time.Time
	containers string
	answers    map[string]string // another output of a step
	steps      []string
	mu         sync.Mutex
}

var (
	stepName  = regexp.MustCompile(`coolify-scan-exit ([a-z-]+)`)
	usedSBOM  = regexp.MustCompile(`sboms/([a-z0-9-]+)\.json,dst=/sbom`)
	inspected = regexp.MustCompile(`docker image inspect --format \S+ '?([^' ]+)`)
	asked     = regexp.MustCompile(`'digest' '([^']+)'`)
	gateRef   = regexp.MustCompile(`\{\{end\}\}' '?([^' ]+)`)
	pulled    = regexp.MustCompile(`docker pull '?([^' ]+)`)
)

func (m *machine) reply(text string) (res remote.Result) {
	m.mu.Lock()
	defer m.mu.Unlock()
	text = strings.ReplaceAll(text, `'\''`, "'")
	name := ""
	if f := stepName.FindStringSubmatch(text); f != nil {
		name = f[1]
	}
	step := name
	switch {
	case strings.Contains(text, "df -P -B1"):
		return remote.Result{Stdout: fmt.Sprintf("%d %d\n", m.free, m.free)}
	case strings.Contains(text, "{{range .RepoDigests}}"): // the gate
		ref := gateRef.FindStringSubmatch(text)[1]
		if image := m.images[ref]; image != "" {
			name, _, _ := strings.Cut(ref, ":")
			return remote.Result{Stdout: image + " " + name + "@" + image + " \n"}
		}
		return remote.Result{Code: 1}
	case strings.Contains(text, "uname -r"):
		return remote.Result{Stdout: "6.8.0-50-generic\n"}
	case strings.Contains(text, "coolify-scan-exit pull-syft"):
		step = "prepare"
	case strings.Contains(text, "coolify-scan-exit db-update"):
		step = "db-update"
	case name == "":
		return res
	}
	m.steps = append(m.steps, step)
	ok := func(payload string) remote.Result {
		return remote.Result{Stdout: fmt.Sprintf("coolify-scan-exit %s 0 %d\ncoolify-scan-payload\n%s", name, len(payload), payload)}
	}
	if out, found := m.answers[step]; found {
		return remote.Result{Stdout: out}
	}
	switch step {
	case "prepare":
		return remote.Result{Stdout: "coolify-scan-exit pull-syft 0\ncoolify-scan-exit pull-grype 0\ncoolify-scan-exit pull-regctl 0\ncoolify-scan-exit pull-init 0\ncoolify-scan-exit db-volume 0"}
	case "db-update":
		return remote.Result{Stdout: "coolify-scan-exit db-volume 0\ncoolify-scan-exit db-update 0"}
	case "db-status":
		return ok(fmt.Sprintf(`{"built":%q,"valid":true}`, m.built.Format(time.RFC3339)))
	case "inspect":
		ref := inspected.FindStringSubmatch(text)[1]
		image := m.images[ref]
		if imageID.MatchString(ref) {
			image = ref
		}
		if image == "" {
			return remote.Result{Stdout: "coolify-scan-exit inspect 1\ncoolify-scan-payload\n"}
		}
		return ok(fmt.Sprintf("%s|repo@%s|linux/amd64|%d", image, image, m.size))
	case "pull":
		ref := pulled.FindStringSubmatch(text)[1]
		if m.registry[ref] == "" {
			return remote.Result{Stdout: "coolify-scan-exit pull 1"}
		}
		m.images[ref] = m.registry[ref]
	case "save", "copy", "sbom":
		return remote.Result{Stdout: "coolify-scan-exit " + step + " 0\ncoolify-scan-exit sbom 0"}
	case "packages":
		return ok(`{"id":"a","name":"zlib","version":"1","type":"apk","licenses":["MIT"]}`)
	case "grype":
		name := usedSBOM.FindStringSubmatch(text)[1]
		return ok(m.findings[strings.Replace(name, strings.Repeat("0", 48), "sha256:"+strings.Repeat("0", 48), 1)])
	case "tags":
		return ok(m.tags)
	case "digest":
		if d := m.registry[asked.FindStringSubmatch(text)[1]]; d != "" {
			return ok(d)
		}
		return remote.Result{Stdout: "coolify-scan-exit digest 1 0\ncoolify-scan-payload\n"}
	case "containers":
		return remote.Result{Stdout: "coolify-scan-exit containers 0\ncoolify-scan-payload\n" + m.containers}
	case "packages-size":
		return remote.Result{Stdout: "coolify-scan-exit packages-size 0 4000"}
	case "disk-db":
		return remote.Result{Stdout: "coolify-scan-exit disk-db 0 3000\ncoolify-scan-exit disk-sboms 0 20"}
	}
	return remote.Result{Stdout: "coolify-scan-exit " + step + " 0"}
}

// ran returns the steps since the last time.
func (m *machine) ran() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := strings.Join(m.steps, " ")
	m.steps = nil
	return out
}

// kit is an app with scanning turned on, a project, and jobs that wait in the table.
type kit struct {
	*testing.T
	*app.App
	*machine
	env int64
}

func newKit(t *testing.T) *kit {
	t.Helper()
	a := apptest.New(t)
	m := &machine{Remote: &apptest.Remote{}, images: map[string]string{}, registry: map[string]string{}, findings: map[string]string{}, answers: map[string]string{}, size: 50 << 20, free: 100 << 30, built: time.Now().Add(-24 * time.Hour)}
	m.Remote.Reply = m.reply
	a.Remote = m.Remote
	for _, kind := range []string{"notify", "server_check"} {
		a.Jobs.Register(kind, app.Kind{Run: func(app.Job) error { return nil }})
	}
	Register(a)
	a.DB.Update(a.DB.Find("servers", 0), Fields{"name": "localhost"})
	a.DB.Update(a.DB.One("server_settings", "server_id = 0"), Fields{"is_image_scan_enabled": true, "is_reachable": true, "is_usable": true})
	a.DB.Exec("DELETE FROM jobs")
	a.ImageScans.Clear()
	p := a.DB.Create("projects", Fields{"team_id": 0, "name": "demo"})
	return &kit{t, a, m, a.DB.One("environments", "project_id = ?", p.ID()).ID()}
}

func (k *kit) host() *store.Row { return k.DB.Find("servers", 0) }

func (k *kit) database(image string) *store.Row {
	return k.DB.Create("standalone_postgresqls", Fields{"name": "db", "image": image, "environment_id": k.env, "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "postgres_password": "test"})
}

func (k *kit) application(pack string, more Fields) *store.Row {
	f := Fields{"environment_id": k.env, "name": "web", "git_repository": "a/b", "git_branch": "main", "build_pack": pack, "ports_exposes": "80", "destination_type": app.Class("standalone_dockers"), "destination_id": 0}
	for key, v := range more {
		f[key] = v
	}
	r := k.DB.Create("applications", f)
	k.DB.Update(k.DB.One("application_settings", "application_id = ?", r.ID()), Fields{"is_image_scan_enabled": true})
	return r
}

func (k *kit) deployment(r *store.Row, status string, more Fields) *store.Row {
	f := Fields{"application_id": r.ID(), "deployment_uuid": store.RandomString(20, "abcdefgh"), "status": status, "server_id": 0, "commit": "HEAD"}
	for key, v := range more {
		f[key] = v
	}
	return k.DB.Create("application_deployment_queues", f)
}

func (k *kit) scanOf(r *store.Row, image int, raw string, more Fields) *store.Row {
	report := Parse(raw, 100)
	f := Fields{"server_id": 0, "resource_type": app.Class(r.T.Name), "resource_id": r.ID(), "image_id": id(image), "repo_digest": id(image), "image_ref": "nginx:1.21", "status": "completed", "scanned_at": store.Now(), "grype_db_built_at": store.Now(), "findings": report.Findings, "summary": Fields{"eol_distro": report.EOL}}
	for key, v := range more {
		f[key] = v
	}
	return k.DB.Create("image_scans", f)
}

// job runs one job of a kind like the queue does and returns its error.
func (k *kit) job(run func(*app.App) func(app.Job) error, args Fields, attempt int) error {
	return run(k.App)(app.Job{Args: args, Attempt: attempt, Context: k.Context()})
}

func (k *kit) queued(kind string) int64 {
	return store.ToInt(k.DB.Value("SELECT count(*) FROM jobs WHERE kind = ?", kind))
}

func (k *kit) same(name string, got, want any) {
	k.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		k.Errorf("%s:\n got %v\nwant %v", name, got, want)
	}
}

func code(err error) string {
	var f *Failure
	if errors.As(err, &f) {
		return f.Code
	}
	return fmt.Sprint(err)
}

func TestScan(t *testing.T) {
	k := newKit(t)
	r := k.database("postgres:15")
	k.images["postgres:15"], k.findings[id(1)] = id(1), exploited+"\n"+`{"eol":{"name":"alpine","version":"3.15"}}`
	run := func(more ...func(*work)) (*store.Row, error) {
		w := work{server: k.host(), image: "postgres:15", targets: []target{{r, "postgres:15"}}}
		for _, f := range more {
			f(&w)
		}
		rows, err := scan(t.Context(), k.App, w)
		if err != nil {
			return nil, err
		}
		return rows[0], nil
	}
	row, err := run()
	if err != nil {
		t.Fatal(err)
	}
	k.same("steps", k.ran(), "db-status inspect save packages grype")
	k.same("row", []any{row.Str("status"), row.Str("image_id"), row.Str("repo_digest"), row.Bool("is_baseline"), len(row.List("findings")), row.Map("summary")["eol_distro"], row.Null("grype_db_built_at")},
		[]any{"completed", id(1), id(1), true, 1, map[string]any{"name": "alpine", "version": "3.15"}, false})
	sbom := k.DB.Find("image_sboms", row.Get("image_sbom_id"))
	k.same("sbom", []any{sbom.Str("platform"), len(sbom.List("packages"))}, []any{"linux/amd64", 1})
	k.same("candidate check", needsCheck(k.DB, row), true)
	calls := k.Calls()
	for _, text := range calls {
		if strings.Contains(text, "docker run") && !strings.HasPrefix(strings.TrimSpace(text[strings.Index(text, "docker rm -f"):]), "docker rm -f coolify-scan-") {
			t.Error("a list starts without a cleanup:", text)
		}
	}
	if last := calls[len(calls)-1]; !strings.Contains(last, "-name 'tmp-*' -mmin +60") {
		t.Error("no cleanup at the end:", last)
	}

	// The stored package list is used again; when its file is gone, it is made again.
	if _, err = run(); err != nil || k.ran() != "db-status inspect grype" {
		t.Fatal(err)
	}
	k.answers["grype"] = "coolify-scan-exit grype 125 0\ncoolify-scan-payload\n"
	if _, err = run(); code(err) != "unknown" {
		t.Error(err)
	}
	k.same("made again", k.ran(), "db-status inspect grype save packages grype")
	delete(k.answers, "grype")

	// A failure keeps the complete result and shows why.
	for _, tc := range []struct{ step, output, code, text string }{
		{"grype", "coolify-scan-exit grype 124 0\ncoolify-scan-payload\n", "timeout", "Grype took too long and was stopped. Raise the Grype time limit on the Vulnerabilities page of localhost."},
		{"grype", "coolify-scan-exit grype 137 0\ncoolify-scan-payload\n", "timeout", "Grype took too long"},
		{"grype", "coolify-scan-oom grype\ncoolify-scan-exit grype 137 0\ncoolify-scan-payload\n", "out_of_memory", "ran out of memory"},
		{"db-status", "coolify-scan-exit db-status 124 0\ncoolify-scan-payload\n", "timeout", "The check of the vulnerability database took too long"},
		{"db-status", "coolify-scan-exit db-status 1 0\ncoolify-scan-payload\n", "db_missing", "is not on localhost yet"},
		{"inspect", "coolify-scan-exit inspect 1\ncoolify-scan-payload\n", "image_missing", "The image is not on localhost."},
		{"inspect", "", "unknown", "The scan could not run."},
	} {
		k.answers[tc.step] = tc.output
		_, err := run()
		delete(k.answers, tc.step)
		_, failed := ProgressOf(k.App, r)
		if code(err) != tc.code || failed == nil || !strings.Contains(failed.Message, tc.text) {
			t.Error(tc, err, failed)
		}
		if tc.code == "db_missing" && strings.Count(k.ran(), "db-update") != 1 {
			t.Error("the database is updated once when it is missing")
		}
	}
	k.built = time.Now().Add(-9 * 24 * time.Hour)
	if _, err = run(); code(err) != "db_too_old" || !strings.Contains(err.Error(), "9 days old") {
		t.Error(err)
	}
	k.built = time.Now()
	k.images["postgres:15"], k.free = id(2), 1<<29
	if _, err = run(); code(err) != "disk_space" || !strings.Contains(err.Error(), "2 GB needed") {
		t.Error(err)
	}
	k.same("results", []any{k.DB.Count("image_scans", "status = 'completed'"), k.DB.Count("image_scans", "status = 'failed' AND error_code = 'disk_space'")}, []any{1, 1})
	k.free = 100 << 30
	if _, err = run(); err != nil {
		t.Fatal(err)
	}
	if running, failed := ProgressOf(k.App, r); running != nil || failed != nil {
		t.Error("the error stays after a complete scan", running, failed)
	}
	k.same("updated", k.DB.Count("image_scans", "status = 'completed'"), 2)

	// An ID that a container runs is scanned as it is. Output over the limit is marked.
	k.ran()
	k.answers["grype"] = fmt.Sprintf("coolify-scan-exit grype 0 %d\ncoolify-scan-payload\n%s\n{\"id\":\"cut", outputLimit+1, serious)
	if row, err = run(func(w *work) { w.image = id(1) }); err != nil || row.Map("summary")["truncated"] != true || len(row.List("findings")) != 1 {
		t.Error(row, err)
	}
	delete(k.answers, "grype")

	// Nothing runs without a reason to.
	k.ran()
	if _, err = run(func(w *work) { w.image = "Bad Image" }); code(err) != "unknown" || k.ran() != "" {
		t.Error(err)
	}
	k.DB.Update(k.DB.One("server_settings", "server_id = 0"), Fields{"is_image_scan_enabled": false})
	if _, err = run(); code(err) != "scanning_off" || k.ran() != "" {
		t.Error(err)
	}
}

func TestScanPull(t *testing.T) {
	k := newKit(t)
	r := k.application("dockerimage", Fields{"docker_registry_image_name": "nginx", "docker_registry_image_tag": "1.21"})
	built := k.application("nixpacks", nil)
	for _, tc := range []struct {
		r            *store.Row
		ref, digest  string
		pull         bool
		code, answer string
	}{
		{r, "nginx:1.21", id(5), false, "image_missing", ""},
		{r, "nginx:1.21", "", true, "pull_failed", ""},
		{r, "nginx:1.21", id(5), true, "timeout", "coolify-scan-exit pull 124"},
		{built, built.UUID() + ":abc", id(5), true, "image_missing", ""}, // Coolify builds it
		{r, "nginx:1.21", id(5), true, "<nil>", ""},
	} {
		k.registry[tc.ref] = tc.digest
		if tc.answer != "" {
			k.answers["pull"] = tc.answer
		}
		_, err := scan(t.Context(), k.App, work{server: k.host(), image: tc.ref, pull: tc.pull, targets: []target{{tc.r, tc.ref}}})
		delete(k.answers, "pull")
		if code(err) != tc.code {
			t.Error(tc, err)
		}
	}
	k.DB.Update(k.DB.One("application_settings", "application_id = ?", r.ID()), Fields{"is_image_scan_enabled": false})
	if _, err := scan(t.Context(), k.App, work{server: k.host(), image: "nginx:1.21", targets: []target{{r, "nginx:1.21"}}}); code(err) != "scanning_off" {
		t.Error(err)
	}
}

// The result of a scan belongs to the deployment that runs, and a preview never takes it.
func TestScanDeployment(t *testing.T) {
	k := newKit(t)
	r := k.application("dockerimage", Fields{"docker_registry_image_name": "nginx", "docker_registry_image_tag": "1.21"})
	k.images["nginx:1.21"], k.images["nginx:pr"] = id(1), id(2)
	run := func(ref string, q *store.Row) int64 {
		t.Helper()
		rows, err := scan(t.Context(), k.App, work{server: k.host(), image: ref, deployment: q, base: "alpine:3", targets: []target{{r, ref}}})
		if err != nil {
			t.Fatal(err)
		}
		return rows[0].Int("deployment_queue_id")
	}
	first := k.deployment(r, "finished", nil)
	k.same("latest finished", run("nginx:1.21", nil), first.ID())
	second := k.deployment(r, "finished", nil)
	k.same("deployment", run("nginx:1.21", second), second.ID())
	k.same("rescan", run("nginx:1.21", nil), second.ID())
	preview := k.deployment(r, "in_progress", Fields{"pull_request_id": 7})
	k.same("same image in a preview", run("nginx:1.21", preview), second.ID())
	k.same("image of the preview", run("nginx:pr", preview), preview.ID())
	k.same("base image", k.DB.Count("image_scans", "base_image_ref = 'alpine:3'"), 2)
}

func TestTurns(t *testing.T) {
	k := newKit(t)
	s := k.host()
	release, ok := acquire(t.Context(), k.App, s, 0)
	if _, again := acquire(t.Context(), k.App, s, 0); !ok || again {
		t.Fatal("two scans at once")
	}
	r := k.database("postgres:15")
	if _, err := scan(t.Context(), k.App, work{server: s, image: "postgres:15", targets: []target{{r, "postgres:15"}}}); code(err) != "lock_busy" {
		t.Error(err)
	}
	if _, failed := ProgressOf(k.App, r); failed != nil || k.ran() != "" {
		t.Error("a scan that waits for its turn leaves an error")
	}
	got := make(chan bool)
	go func() {
		release, ok := acquire(context.Background(), k.App, s, time.Minute)
		got <- ok
		<-got
		release()
	}()
	v, _ := k.ImageScans.Load("turn:0")
	for v.(*turn).waiting.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	release()
	if !<-got {
		t.Error("the deployment did not get its turn")
	}
	if _, ok = acquire(t.Context(), k.App, s, 0); ok {
		t.Error("a background scan took the turn of the deployment")
	}
	got <- true
	ctx, cancel := context.WithCancel(t.Context())
	hold, _ := acquire(t.Context(), k.App, s, time.Second)
	cancel()
	if _, ok = acquire(ctx, k.App, s, time.Minute); ok {
		t.Error("a cancelled deployment still waits")
	}
	hold()
}

func TestPrepareScanner(t *testing.T) {
	k := newKit(t)
	s, settings := k.host(), k.DB.One("server_settings", "server_id = 0")
	run := func(attempt int) error { return k.job(prepareJob, Fields{"server": int64(0)}, attempt) }
	state := func() string { x := ScannerOf(k.App, s); return strings.TrimSpace(x.State + " " + x.Failed) }
	k.same("unknown", state(), "")

	k.DB.Update(settings, Fields{"is_image_scan_enabled": false})
	k.DB.Update(settings, Fields{"is_image_scan_enabled": true})
	k.same("turned on", []any{state(), k.queued("prepare_image_scanner")}, []any{"pulling", 1})
	if err := run(1); err != nil {
		t.Fatal(err)
	}
	got := ScannerOf(k.App, s)
	k.same("ready", []any{got.State, got.Disk, got.Built.IsZero(), k.ran()}, []any{"ready", 3020, false, "prepare db-update db-status scanner-images disk-db"})
	k.answers["db-status"] = "coolify-scan-exit db-status 1"
	if err := run(1); err != nil || state() != "ready" || ScannerOf(k.App, s).Disk != 3020 {
		t.Fatal("preparation did not complete without optional metadata", err, ScannerOf(k.App, s))
	}
	delete(k.answers, "db-status")
	for _, previous := range []Scanner{{State: "pulling"}, {State: "updating_database"}, {State: "failed", Failed: "pulling"}} {
		setScanner(k.App, s, previous)
		k.answers["scanner-images"] = "coolify-scan-exit scanner-images 1"
		newScanner(t.Context(), k.App, s).ready(false)
		got := ScannerOf(k.App, s)
		if got.State != previous.State || got.Failed != previous.Failed || got.Built.IsZero() || got.Disk != 3020 {
			t.Fatal(previous, got)
		}
	}
	delete(k.answers, "scanner-images")
	for _, tc := range []struct{ step, output, want string }{
		{"prepare", "", "failed connection"},
		{"prepare", "coolify-scan-exit pull-syft 0\ncoolify-scan-exit pull-grype 1\ncoolify-scan-exit pull-regctl 0\ncoolify-scan-exit pull-init 0\ncoolify-scan-exit db-volume 1", "failed pulling"},
		{"prepare", "coolify-scan-exit pull-syft 0\ncoolify-scan-exit pull-grype 0\ncoolify-scan-exit pull-regctl 0\ncoolify-scan-exit pull-init 0\ncoolify-scan-exit db-volume 1", "failed setup"},
		{"db-update", "coolify-scan-exit db-update 1", "failed updating_database"},
	} {
		k.answers[tc.step] = tc.output
		if err := run(1); err != nil || state() != tc.want {
			t.Error(tc, err, state())
		}
		delete(k.answers, tc.step)
	}
	release, _ := acquire(t.Context(), k.App, s, 0)
	var later app.Later
	if err := run(1); !errors.As(err, &later) {
		t.Error(err)
	}
	if err := run(attempts); err != nil || state() != "failed busy" {
		t.Error(err, state())
	}
	if DeleteData(t.Context(), k.App, s) == nil {
		t.Error("deleted while a scan runs")
	}
	release()

	r := k.database("postgres:15")
	k.images["postgres:15"] = id(1)
	if _, err := scan(t.Context(), k.App, work{server: s, image: "postgres:15", targets: []target{{r, "postgres:15"}}}); err != nil {
		t.Fatal(err)
	}
	k.ImageScans.Clear()
	k.same("after a restart", state(), "ready")
	k.Calls()
	if err := DeleteData(t.Context(), k.App, s); err != nil {
		t.Fatal(err)
	}
	if text := strings.Join(k.Calls(), "\n"); !strings.Contains(text, "docker volume rm -f coolify-grype-db") {
		t.Error(text)
	}
	k.same("deleted", []any{state(), k.DB.Count("image_sboms", ""), k.DB.Count("image_scans", "status = 'completed'"), k.DB.One("server_settings", "server_id = 0").Bool("is_image_scan_enabled")}, []any{"", 0, 1, false})
}

func TestScanResource(t *testing.T) {
	k := newKit(t)
	r := k.database("postgres:15")
	k.registry["postgres:15"], k.findings[id(1)] = id(1), exploited
	run := func(r *store.Row, more Fields, attempt int) error {
		args := Fields{"table": r.T.Name, "id": r.ID()}
		for key, v := range more {
			args[key] = v
		}
		return k.job(resourceJob, args, attempt)
	}
	ScanAfterStart(k.App, r)
	k.same("after a start", k.queued("scan_resource_images"), 1)

	// The start may still pull the image. The error shows only when it does not come.
	var later app.Later
	if err := run(r, Fields{"after_start": true}, 1); !errors.As(err, &later) {
		t.Fatal(err)
	}
	if _, failed := ProgressOf(k.App, r); failed != nil {
		t.Error(failed)
	}
	if err := run(r, Fields{"after_start": true}, 3); err != nil {
		t.Error(err)
	}
	k.ImageScans.Clear() // a restart
	_, failed := ProgressOf(k.App, r)
	if failed == nil || failed.Code != "image_missing" || !strings.HasPrefix(failed.Message, "The image is not on localhost.") {
		t.Error("the reason did not survive a restart", failed)
	}
	k.DB.Exec("UPDATE image_scan_state SET until = 1")
	if _, failed = ProgressOf(k.App, r); failed != nil {
		t.Error("an old reason shows", failed)
	}

	// Scan now pulls it, once a minute.
	k.DB.Exec("DELETE FROM jobs")
	if err := ScanNow(k.App, r); err != nil {
		t.Fatal(err)
	}
	if err := ScanNow(k.App, r); err == nil || err.Error() != "A scan is already running." {
		t.Error(err)
	}
	k.DB.Exec("DELETE FROM jobs")
	if err := ScanNow(k.App, r); err == nil || !strings.Contains(err.Error(), "less than a minute ago") {
		t.Error(err)
	}
	if err := run(r, Fields{"pull": true}, 1); err != nil {
		t.Fatal(err)
	}
	k.same("scanned", []any{k.DB.Count("image_scans", "status = 'completed'"), k.queued("refresh_candidates")}, []any{1, 1})

	// Each part of a service has its own result. What is done stays done when another scan runs.
	service := k.DB.Create("services", Fields{"name": "stack", "environment_id": k.env, "server_id": 0, "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "docker_compose_raw": "services: {}"})
	k.DB.Create("environment_variables", Fields{"key": "TAG", "value": "9", "resourceable_type": app.Class("services"), "resourceable_id": service.ID(), "is_preview": false})
	for i, image := range []string{"nginx:${TAG}", "redis:${NONE:-7}", "job:1"} {
		k.DB.Create("service_applications", Fields{"name": fmt.Sprint("part", i), "service_id": service.ID(), "image": image, "exclude_from_status": i == 2})
	}
	k.images["nginx:9"], k.images["redis:7"] = id(8), id(9)
	release, _ := acquire(t.Context(), k.App, k.host(), 0)
	done := []any{"service_applications:1:nginx:9"}
	if err := run(service, Fields{"done": done}, 1); !errors.As(err, &later) || fmt.Sprint(later.Args["done"]) != fmt.Sprint(done) {
		t.Error(err, later.Args)
	}
	release()
	events, stop := k.Events.Subscribe(0)
	if err := run(service, Fields{"done": done}, 2); err != nil {
		t.Fatal(err)
	}
	stop()
	// Pages know the service, not its parts, and tell a step of a scan from its result.
	seen := map[string]bool{}
	for len(events) > 0 {
		m := <-events
		seen[m.Type] = seen[m.Type] || m.UUID == service.UUID()
	}
	if !seen["image_scan_progress"] || !seen["image_scan_updated"] {
		t.Error(seen)
	}
	k.same("only the rest", k.DB.Count("image_scans", "resource_type = ?", app.Class("service_applications")), 1)
	if err := run(service, nil, 1); err != nil {
		t.Fatal(err)
	}
	k.same("all parts", k.DB.Rows("SELECT image_ref FROM image_scans WHERE resource_type = ? ORDER BY image_ref", app.Class("service_applications")), "[[nginx:9] [redis:7]]")
}

// The containers of an application decide what is scanned: its tag can point to another build by now.
func TestScanApplicationImages(t *testing.T) {
	k := newKit(t)
	r := k.application("dockerimage", Fields{"docker_registry_image_name": "nginx", "docker_registry_image_tag": "1.21"})
	k.same("nothing deployed", ScanNow(k.App, r), "Deploy the app first.")
	q := k.deployment(r, "finished", nil)
	k.images["nginx:1.21"] = id(2)
	old := k.scanOf(r, 7, exploited, Fields{"deployment_queue_id": q.ID()})
	running := ""
	k.machine.Remote.Reply = func(text string) remote.Result {
		if strings.Contains(text, "container_ids=") {
			return remote.Result{Stdout: running}
		}
		return k.reply(text)
	}
	list := func(w work, given any) string {
		w.server = k.host()
		var out []string
		for _, x := range targets(t.Context(), k.App, w, r, given) {
			out = append(out, x.ref+"="+x.image)
		}
		return strings.Join(out, " ")
	}
	running = id(1) + " nginx:1.21\n" + id(3) + " nginx:1.21\n"
	k.same("containers", list(work{}, nil), "nginx:1.21="+id(1)+" nginx:1.21="+id(3))
	k.same("history", k.DB.Find("image_scans", old.ID()).Null("deployment_queue_id"), true)
	k.same("deployment", list(work{deployment: q}, []any{"nginx:1.21"}), "nginx:1.21="+id(3))
	running = ""
	k.same("no container", list(work{deployment: q}, []any{"nginx:1.21"}), "nginx:1.21=nginx:1.21")
	k.DB.Delete(old)
	k.same("no result yet", list(work{}, nil), "nginx:1.21=nginx:1.21")
}

func TestRescan(t *testing.T) {
	k := newKit(t)
	s := k.host()
	one, two := k.database("postgres:15"), k.database("postgres:15")
	web := k.application("dockerimage", Fields{"docker_registry_image_name": "nginx", "docker_registry_image_tag": "1.21"})
	q := k.deployment(web, "finished", nil)
	line := func(n int, ref, labels string) string {
		return fmt.Sprintf(`{"id":%q,"ref":%q,"labels":{%s}}`, id(n), ref, labels) + "\n"
	}
	database := func(r *store.Row) string {
		return fmt.Sprintf(`"coolify.type":"database","coolify.databaseId":"%d","coolify.resourceUuid":%q,"com.docker.compose.project":%q,"com.docker.compose.service":%q`, r.ID(), r.UUID(), r.UUID(), r.UUID())
	}
	application := fmt.Sprintf(`"coolify.applicationId":"%d","coolify.type":"application","coolify.applicationUuid":%q`, web.ID(), web.UUID())
	k.containers = line(1, "postgres:15", database(one)) + line(1, "postgres:15", database(two)) + line(2, "nginx:1.21", application+`,"coolify.pullRequestId":"0"`) +
		line(3, "nginx:pr", application+`,"coolify.pullRequestId":"9"`) + line(4, "other:1", "") + "not JSON\n"
	images, order := runningImages(k.DB, s, k.containers)
	k.same("owners", []any{order, len(images[id(1)]), len(images[id(2)])}, []any{[]string{id(1), id(2)}, 2, 1})

	k.findings[id(1)] = exploited
	for n := range 8 { // old results: five stay besides those that run
		k.scanOf(one, 100+n, "", Fields{"scanned_at": store.Now().AddDate(0, 0, -n-1)})
	}
	stale := k.DB.Create("image_sboms", Fields{"server_id": 0, "image_id": id(50), "platform": "linux/amd64", "packages": []any{}, "last_used_at": store.Now().AddDate(0, 0, -31)})
	args := Fields{"server": int64(0)}
	if err := k.job(rescanJob, args, 1); err != nil {
		t.Fatal(err)
	}
	k.same("steps", k.ran(), "db-update db-status scanner-images disk-db containers db-status inspect save packages grype db-status inspect save packages grype sbom-delete")
	k.same("results", k.DB.Rows("SELECT resource_id, image_id FROM image_scans WHERE image_id IN (?,?) ORDER BY image_id, resource_id", id(1), id(2)), [][]any{{one.ID(), id(1)}, {two.ID(), id(1)}, {web.ID(), id(2)}})
	k.same("joins the deployment", k.DB.One("image_scans", "image_id = ?", id(2)).Int("deployment_queue_id"), q.ID())
	k.same("kept", k.DB.Count("image_scans", "resource_type = ? AND resource_id = ?", app.Class(one.T.Name), one.ID()), keepScans)
	k.same("unused package list", k.DB.Find("image_sboms", stale.ID()) == nil, true)
	k.same("no failure", failuresOf(k.DB, s).Days, 0)
	k.same("next jobs", []any{k.queued("refresh_candidates"), k.queued("scan_host_packages")}, []any{2, 1})

	// Another scan delays the rest only. A list that cannot be read deletes nothing.
	release, _ := acquire(t.Context(), k.App, s, 0)
	var later app.Later
	if err := k.job(rescanJob, Fields{"server": int64(0), "database": true, "done": []any{id(1)}}, 1); !errors.As(err, &later) || fmt.Sprint(later.Args["done"]) != fmt.Sprint([]any{id(1)}) {
		t.Error(err, later.Args)
	}
	release()
	k.answers["containers"] = "coolify-scan-exit containers 1\ncoolify-scan-payload\n"
	before := k.DB.Count("image_scans", "")
	k.DB.Exec("DELETE FROM jobs")
	if err := k.job(rescanJob, Fields{"server": int64(0), "database": true}, 1); err == nil || k.DB.Count("image_scans", "") != before {
		t.Error(err)
	}
	k.same("a failed day, and the host all the same", []any{failuresOf(k.DB, s).Days, k.queued("scan_host_packages")}, []any{1, 1})
	k.answers["db-update"] = "coolify-scan-exit db-update 1"
	delete(k.answers, "containers")
	if err := k.job(rescanJob, Fields{"server": int64(0)}, 1); err != nil {
		t.Error("a failed update of the database stops the rescan:", err)
	}
	k.same("works again", failuresOf(k.DB, s).Days, 0)
	k.answers["save"] = "coolify-scan-exit save 1"
	k.DB.Exec("DELETE FROM image_scans")
	k.DB.Exec("DELETE FROM image_sboms")
	k.job(rescanJob, Fields{"server": int64(0)}, 1)
	k.same("no image could be scanned", failuresOf(k.DB, s).Days, 1)
	k.ran()
	k.DB.Update(k.DB.One("server_settings", "server_id = 0"), Fields{"is_image_scan_enabled": false})
	if err := k.job(rescanJob, Fields{"server": int64(0)}, 1); err != nil || k.ran() != "" {
		t.Error("scanned with scanning off", err)
	}
}

// The cleanup of Docker keeps images to roll back to, so their results stay too. Those of closed previews go.
func TestScanRetention(t *testing.T) {
	k := newKit(t)
	r := k.application("nixpacks", nil)
	k.DB.Update(k.DB.One("application_settings", "application_id = ?", r.ID()), Fields{"docker_images_to_keep": 2})
	for n := range 9 {
		q := k.deployment(r, "finished", Fields{"commit": fmt.Sprintf("c%d", n), "created_at": store.Now().AddDate(0, 0, n-20)})
		k.scanOf(r, n, "", Fields{"deployment_queue_id": q.ID(), "image_ref": fmt.Sprintf("%s:c%d", r.UUID(), n), "scanned_at": store.Now().AddDate(0, 0, -n)})
	}
	k.scanOf(r, 20, "", Fields{"image_ref": r.UUID() + ":pr-4-abc"})
	retain(k.DB, k.host(), map[string][]target{id(8): {{r, r.UUID() + ":c8"}}})
	var left []string
	for _, row := range k.DB.All("image_scans", "1=1 ORDER BY image_id") {
		_, tag, _ := strings.Cut(row.Str("image_ref"), ":")
		left = append(left, tag)
	}
	k.same("left", left, []string{"c0", "c1", "c2", "c3", "c6", "c7", "c8"})
}

func TestScanHost(t *testing.T) {
	k := newKit(t)
	k.findings["host"] = strings.Join([]string{serious, exposed, exploited,
		`{"id":"CVE-2025-4444","pkg":"linux-image-6.8.0-40-generic","ver":"6.8.0-40.40","sev":"high","kev":true,"fix":"fixed","sugg":"6.8.0-51.52","type":"deb"}`,
		`{"id":"CVE-2025-5555","pkg":"vim","ver":"1","sev":"low","type":"deb"}`}, "\n")
	run := func(attempt int) error { return k.job(hostJob, Fields{"server": int64(0)}, attempt) }
	row := func() *store.Row { return k.DB.One("server_host_scans", "server_id = 0") }
	if err := run(1); err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, f := range row().List("findings") {
		order = append(order, store.String(f.(Fields)["package"]))
	}
	k.same("order", order, []string{"libssl", "curl", "zlib", "linux-image-6.8.0-40-generic"})
	sum := row().Map("summary")
	k.same("summary", []any{sum["total"], sum["exploited"], sum["fixable"], sum["other_kernels"], sum["critical"], sum["running_kernel"]}, []any{5, 2, 2, 1, 1, "6.8.0-50-generic"})
	k.same("steps", k.ran(), "db-status packages-size copy grype")
	for _, tc := range []struct{ step, output, code string }{
		{"copy", "coolify-scan-exit copy 1\ncoolify-scan-exit sbom 1", "no_package_database"},
		{"copy", "coolify-scan-exit copy 2\ncoolify-scan-exit sbom 0", "unknown"},
		{"packages-size", "coolify-scan-exit packages-size 1 0", "unknown"},
	} {
		k.answers[tc.step] = tc.output
		run(1)
		delete(k.answers, tc.step)
		if row().Str("error_code") != tc.code || len(row().List("findings")) != 4 {
			t.Error(tc, row().Str("error_code"))
		}
	}
	k.free = 1 << 20
	run(1)
	k.same("disk", row().Str("error_code"), "disk_space")
	k.free = 100 << 30
	k.built = time.Now().AddDate(0, 0, -8)
	run(1)
	k.same("old database", []any{row().Str("error_code"), row().Map("error_context")["n"], row().Map("error_context")["server"]}, []any{"db_too_old", 8, "localhost"})
	k.built = time.Now()
	run(1)
	k.same("clear", row().Null("error_code"), true)
	release, _ := acquire(t.Context(), k.App, k.host(), 0)
	var later app.Later
	if err := run(1); !errors.As(err, &later) || !row().Null("error_code") {
		t.Error(err)
	}
	run(6)
	k.same("busy", row().Str("error_code"), "lock_busy")
	release()
	for range 2 { // the second one only adds to a scan that runs
		if err := ScanHostNow(k.App, k.host()); err != nil || !HostScanRuns(k.App, k.host()) {
			t.Error(err)
		}
	}
	k.same("one waits", k.queued("scan_host_packages"), 1)
	run(1)
	ScanHostNow(k.App, k.host())
	k.same("another one after it", k.queued("scan_host_packages"), 2)
	k.ran()
	k.DB.Update(k.DB.One("server_settings", "server_id = 0"), Fields{"is_image_scan_enabled": false})
	if err := ScanHostNow(k.App, k.host()); err == nil || run(1) != nil || k.ran() != "" {
		t.Error("scanned with scanning off", err)
	}
	if !slices.Contains(hostPaths, "/lib/apk/db/installed") {
		t.Error("the packages of Alpine are missing")
	}
}

// A server is named once for each run of failures, an ignore once for each end date, also after a restart.
func TestDigest(t *testing.T) {
	k := newKit(t)
	s := k.host()
	sent := func() Fields {
		t.Helper()
		k.DB.Exec("DELETE FROM jobs")
		k.ImageScans.Clear()
		if err := digest(k.App, 0); err != nil {
			t.Fatal(err)
		}
		out := Fields{}
		json.Unmarshal([]byte(store.String(k.DB.Value("SELECT args FROM jobs WHERE kind = 'notify'"))), &out)
		return out
	}
	yesterday := func(days int) {
		saveState(k.DB, key("rescan", s), failures{Days: days, Last: store.Now().AddDate(0, 0, -1).Format(time.DateOnly)}, store.Now().AddDate(0, 0, 6))
	}
	recordRescan(k.DB, s, false)
	recordRescan(k.DB, s, false)
	k.same("one day", []any{failuresOf(k.DB, s).Days, len(sent())}, []any{1, 0})
	yesterday(1)
	recordRescan(k.DB, s, false)
	k.DB.Update(k.DB.One("server_settings", "server_id = 0"), Fields{"is_image_scan_enabled": false})
	k.same("scanning is off", len(sent()), 0)
	k.DB.Update(k.DB.One("server_settings", "server_id = 0"), Fields{"is_image_scan_enabled": true})
	k.same("two days", sent()["servers"], []any{0})
	k.same("once", len(sent()), 0)
	saveState(k.DB, key("rescan", s), failures{Days: 5, Last: store.Now().AddDate(0, 0, -2).Format(time.DateOnly)}, store.Now().AddDate(0, 0, 5))
	recordRescan(k.DB, s, false)
	k.same("a day without a failure between", failuresOf(k.DB, s).Days, 1)
	recordRescan(k.DB, s, true)
	k.same("works again", failuresOf(k.DB, s).Days, 0)

	r := k.database("a:1")
	other := k.DB.Create("teams", Fields{"name": "other"})
	ends := func(days int, more Fields) *store.Row {
		f := Fields{"team_id": 0, "reason": "x", "expires_at": store.Now().AddDate(0, 0, days)}
		for name, v := range more {
			f[name] = v
		}
		return k.DB.Create("image_scan_ignores", f)
	}
	soon := ends(3, Fields{"vulnerability_id": "CVE-2026-0300", "resource_type": app.Class(r.T.Name), "resource_id": r.ID()})
	ends(20, Fields{"package": "zlib"})
	ends(-1, Fields{"package": "curl"})
	ends(2, Fields{"vulnerability_id": "CVE-2026-0301", "team_id": other.ID()})
	got := sent()
	k.same("ends soon", got["ignores"], []any{Fields{"id": "CVE-2026-0300", "package": nil, "resource": "db", "expires_at": soon.Time("expires_at").Format(time.DateOnly)}})
	k.same("once for a date", len(sent()), 0)
	k.DB.Update(soon, Fields{"expires_at": store.Now().AddDate(0, 0, 5)})
	k.same("another date", len(list(sent()["ignores"])), 1)
}
