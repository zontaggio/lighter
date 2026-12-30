package imagescan

import (
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/store"
	"strings"
	"testing"
	"time"
)

func TestReport(t *testing.T) {
	report := Parse(`not JSON
{"eol":{"name":"demo","version":"1"}}
{"id":"bad/id"}
{"id":"demo","sev":"negligible","risk":90}
{"id":"GHSA-test","pkg":"lib","sev":"HIGH","rel":["CVE-2025-1234","CVE-2025-1234"],"fix":"fixed","fixv":["2"],"kev":true,"cvss":[{"version":2,"score":10},{"version":3,"score":7},{"source":"NVD","version":4,"score":9}]}
{"id":"sample","sev":"critical","epss":0.2}`, 2)
	if !report.Truncated || len(report.Findings) != 2 || report.EOL["name"] != "demo" {
		t.Fatal(report)
	}
	f := report.Findings[0]
	if f["displayId"] != "CVE-2025-1234" || f["fixedIn"] != "2" || f["cvssScore"] != 7.0 || len(list(f["aliases"])) != 1 || signal(report.Findings[1]) != 1 {
		t.Error(report)
	}
}
func TestCurrentAndIgnores(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	p := d.Create("projects", Fields{"team_id": 0, "name": "demo"})
	r := d.Create("standalone_postgresqls", Fields{"name": "db", "environment_id": d.One("environments", "project_id = ?", p.ID()).ID(), "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "postgres_password": "test"})
	if got := Load(d, 0, r); got.Off != "server" {
		t.Fatal(got)
	}
	d.Update(d.One("server_settings", "server_id = 0"), Fields{"is_image_scan_enabled": true})
	for _, id := range []string{"v1", "v2"} {
		d.Create("image_scans", Fields{"image_id": id, "server_id": 0, "resource_type": app.Class(r.T.Name), "resource_id": r.ID(), "status": "completed", "image_ref": id, "scanned_at": store.Now(), "findings": Parse(`{"id":"GHSA-test","rel":["CVE-2025-1234"],"kev":true,"sugg":"2","pkg":"lib","sev":"high"}`, 5).Findings})
	}
	check := func(want string) {
		t.Helper()
		got := Load(d, 0, r)
		if len(got.Findings) != 1 || got.Findings[0]["state"] != want || got.Images[0]["image_ref"] != "v2" {
			t.Fatal(got)
		}
	}
	check("fixed")
	rule := d.Create("image_scan_ignores", Fields{"team_id": 0, "vulnerability_id": "cve-2025-1234", "reason": "sample"})
	check("ignored")
	d.Update(rule, Fields{"created_at": time.Now().AddDate(0, 0, -91)})
	check("fixed")
	f := Fields{"id": "GHSA-test", "aliases": []any{"CVE-2025-1234"}, "package": "lib", "kev": true}
	fresh := d.Create("image_scan_ignores", Fields{"team_id": 0, "resource_type": app.Class(r.T.Name), "resource_id": r.ID(), "package": "lib", "reason": "new"})
	check("ignored")
	d.Update(fresh, Fields{"expires_at": store.Now().Add(-time.Minute)})
	check("fixed")
	if ignore(f, []*store.Row{fresh}) != nil {
		t.Fatal("expired rule")
	}
	f["kev"] = false
	if ignore(f, []*store.Row{rule}) == nil {
		t.Fatal("plain finding")
	}
	for _, tc := range []struct {
		id, pkg string
		match   bool
	}{{"", "", false}, {"", "Lib", false}, {"", "lib", true}, {"ghsa-test", "", true}, {"other", "lib", false}, {"CVE-2025-1234", "other", false}, {"CVE-2025-1234", "lib", true}} {
		candidate := d.New("image_scan_ignores", Fields{"vulnerability_id": tc.id, "package": tc.pkg})
		if (ignore(f, []*store.Row{candidate}) != nil) != tc.match {
			t.Error(tc)
		}
	}
	d.Update(fresh, Fields{"expires_at": nil, "resource_id": r.ID() + 1})
	check("fixed")
	other := d.Create("teams", Fields{"name": "other"})
	d.Update(fresh, Fields{"resource_id": nil, "resource_type": nil, "team_id": other.ID()})
	check("fixed")
	if len(Resolve(d, 0, d.New("applications", Fields{})).Ignores) != 0 {
		t.Fatal("orphan inherited root ignores")
	}
}

func TestPackages(t *testing.T) {
	line := `{"name":".postgresql-rundeps","type":"apk","id":"pkg","layer":"sha256:1","purl":"pkg:apk/alpine/.postgresql-rundeps@1","version":"` + strings.Repeat("v", 300) + `"}` + "\n"
	inventory := strings.Repeat(line, 46) + `{"layers":["sha256:1"]}`
	all, truncated := Packages(inventory, 46)
	if truncated || len(all) != 46 || all[0]["type"] != "apk" || all[0]["version"] != strings.Repeat("v", 128) || all[0]["purl"] != "pkg:apk/alpine/.postgresql-rundeps@1" {
		t.Fatal("invalid package list")
	}
	if over, cut := Packages(line+strings.Repeat("x", 10<<20), 46); !cut || len(over) != 0 {
		t.Fatal("accepted oversized inventory")
	}

	rows, cut := Packages("bad\n"+`{"layers":[]}
{"id":"pkg","name":"a\u202eb","licenses":["MIT",null,""],"layer":"layer1"}
{"id":"other","name":"other"}`, 1)
	if !cut || len(rows) != 1 || rows[0]["name"] != "ab" || rows[0]["layerId"] != "layer1" || len(rows[0]["licenses"].([]string)) != 1 {
		t.Fatal(rows)
	}
}
func TestGate(t *testing.T) {
	running := Parse(`{"id":"example","rel":["alias"]}`, 1)
	for _, tc := range []struct {
		mode, raw              string
		medium, missing, block bool
		carried                int
	}{
		{"off", `{"id":"new","kev":true}`, false, false, false, 0},
		{"on", `{"id":"new","kev":true}`, false, false, true, 0},
		{"on", `{"id":"ALIAS","kev":true}`, false, false, false, 1},
		{"on", `{"id":"new","kev":true}`, false, true, false, 1},
		{"on", `{"id":"new","kev":true,"ns":"nvd:cpe","type":"deb"}`, false, false, false, 0},
		{"on", `{"id":"new","epss":0.1,"sev":"high"}`, false, false, true, 0},
		{"strict", `{"id":"new","sev":"medium","fix":"fixed","sugg":"2"}`, false, false, false, 0},
		{"strict", `{"id":"new","sev":"medium","fix":"fixed","sugg":"2"}`, true, false, true, 0},
		{"strict", `{"eol":{"name":"demo"}}`, false, false, true, 0},
	} {
		next := Parse(tc.raw, 10)
		d := (Policy{Mode: tc.mode, CountMedium: tc.medium}).Evaluate(&next, &running, tc.missing)
		if d.Blocked != tc.block || len(d.Carried) != tc.carried || !d.ScanRan {
			t.Error(tc, d)
		}
	}
	for _, r := range []*Report{nil, {Truncated: true}} {
		if d := (Policy{Mode: "on", OnError: "block"}).Evaluate(r, nil, false); d.ScanRan || !d.Blocked || d.Error == "" {
			t.Error(d)
		}
	}
}
func TestPolicyInheritance(t *testing.T) {
	a := apptest.New(t)
	db := a.DB
	p := db.Create("projects", Fields{"team_id": 0, "name": "test"})
	r := db.Create("applications", Fields{"environment_id": db.One("environments", "project_id = ?", p.ID()).ID(), "name": "example", "git_repository": "a/b", "git_branch": "main", "build_pack": "static", "ports_exposes": "80", "destination_type": app.Class("standalone_dockers"), "destination_id": 0})
	host := db.Find("servers", 0)
	if initial := Resolve(db, 0, r); initial.Mode != "off" || initial.OnError != "deploy" || initial.CountMedium || Enabled(db, r, host) {
		t.Fatal(initial)
	}
	db.Update(app.SettingsOf(db, host), Fields{"is_image_scan_enabled": true})
	setting := db.One("application_settings", "application_id=?", r.ID())
	db.Update(setting, Fields{"is_image_scan_enabled": true})
	if !Enabled(db, r, host) {
		t.Fatal("scan disabled")
	}
	db.Update(setting, Fields{"is_image_scan_enabled": false})
	if Enabled(db, r, host) {
		t.Fatal("app opted out")
	}
	db.Create("image_scan_policies", Fields{"gate_mode": "on", "count_medium": true})
	db.Create("image_scan_policies", Fields{"gate_mode": "strict", "count_medium": false})
	if got := Resolve(db, 0, r); got.Mode != "on" || !got.CountMedium {
		t.Fatal(got)
	}
	db.Create("image_scan_policies", Fields{"scope_type": app.Class("teams"), "scope_id": 0, "on_scan_error": "block"})
	db.Create("image_scan_policies", Fields{"scope_type": app.Class("servers"), "scope_id": 0, "gate_mode": "strict"})
	db.Create("image_scan_policies", Fields{"scope_type": app.Class("applications"), "scope_id": r.ID(), "count_medium": false})
	policy := Resolve(db, 0, r)
	if policy.Mode != "strict" || policy.CountMedium || policy.OnError != "block" || policy.Sources["count_medium"] != "app" || policy.Sources["gate_mode"] != "server" || policy.Sources["on_scan_error"] != "team" {
		t.Fatal(policy)
	}
	db.Update(db.One("image_scan_policies", "scope_type=?", app.Class("applications")), Fields{"gate_mode": "off"})
	if got := Resolve(db, 0, r); got.Mode != "off" || got.Sources["gate_mode"] != "app" {
		t.Fatal(got)
	}
	svc := db.Create("services", Fields{"environment_id": r.Int("environment_id"), "server_id": 0, "name": "stack", "docker_compose_raw": "services: {}"})
	part := db.Create("service_applications", Fields{"service_id": svc.ID(), "name": "web", "image": "nginx"})
	for _, row := range []*store.Row{svc, part, db.New("standalone_postgresqls", Fields{"environment_id": r.Int("environment_id"), "destination_type": app.Class("standalone_dockers"), "destination_id": 0})} {
		if got := Resolve(db, 0, row); got.Mode != "off" || got.OnError != "block" || !got.CountMedium || !Enabled(db, row, host) {
			t.Fatal(row.T.Name, got)
		}
	}
}

func TestDeploymentGate(t *testing.T) {
	a := apptest.New(t)
	db := a.DB
	p := db.Create("projects", Fields{"team_id": 0, "name": "test"})
	r := db.Create("applications", Fields{"environment_id": db.One("environments", "project_id = ?", p.ID()).ID(), "name": "example", "git_repository": "a/b", "git_branch": "main", "build_pack": "static", "ports_exposes": "80", "destination_type": app.Class("standalone_dockers"), "destination_id": 0})
	db.Update(db.One("server_settings", "server_id = 0"), Fields{"is_image_scan_enabled": true})
	db.Update(db.One("application_settings", "application_id = ?", r.ID()), Fields{"is_image_scan_enabled": true})
	db.Create("image_scan_policies", Fields{"gate_mode": "strict", "on_scan_error": "block"})
	q := db.Create("application_deployment_queues", Fields{"application_id": r.ID(), "deployment_uuid": "test"})
	check := func(image string) error {
		g := Gate{App: a, Queue: q, Row: r, Server: db.Find("servers", 0), Log: func(string, string) {}}
		_, err := g.Check(t.Context(), image)
		return err
	}
	if err := check("missing"); err == nil {
		t.Fatal("missing report allowed")
	}
	for _, ref := range []string{"first", "second"} {
		findings := []Fields{}
		if ref == "first" {
			findings = Parse(`{"id":"demo","kev":true}`, 1).Findings
		}
		db.Create("image_scans", Fields{"image_id": ref, "server_id": 0, "resource_type": app.Class("applications"), "resource_id": r.ID(), "deployment_queue_id": q.ID(), "status": "completed", "image_ref": ref, "scanned_at": store.Now(), "findings": findings})
	}
	if err := check("first"); err == nil || q.Map("scan_gate_result")["image_id"] != "first" {
		t.Fatal(err, q.Map("scan_gate_result"))
	}
	if len(Current(db, r)) != 0 {
		t.Fatal("blocked deployment became current")
	}
	if err := check("second"); err != nil {
		t.Fatal(err)
	}
}

func TestAlertState(t *testing.T) {
	a := apptest.New(t)
	db := a.DB
	a.Jobs.Register("notify", app.Kind{Run: func(app.Job) error { return nil }})
	Register(a)
	p := db.Create("projects", Fields{"team_id": 0, "name": "test"})
	r := db.Create("standalone_postgresqls", Fields{"name": "db", "environment_id": db.One("environments", "project_id = ?", p.ID()).ID(), "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "postgres_password": "test"})
	db.Update(db.One("server_settings", "server_id = 0"), Fields{"is_image_scan_enabled": true})
	scan := db.Create("image_scans", Fields{"image_id": "base", "server_id": 0, "resource_type": app.Class(r.T.Name), "resource_id": r.ID(), "status": "completed", "image_ref": "test", "scanned_at": store.Now(), "findings": Parse(`{"id":"demo","kev":true,"rel":["alias"]}`, 1).Findings})
	if db.Value("SELECT count(*) FROM jobs WHERE kind='image_scan_alert_check'") != int64(1) {
		t.Fatal("no check")
	}
	check := func(raw string, want int64) {
		t.Helper()
		db.Update(scan, Fields{"findings": Parse(raw, 10).Findings})
		db.Tx(func(d *store.DB) error { updateAlerts(a, d, r, d.Find("image_scans", scan.ID()), false); return nil })
		if n := db.Value("SELECT count(*) FROM jobs WHERE kind='notify'"); n != want {
			t.Fatal(n, want)
		}
	}
	check(`{"id":"demo","kev":true,"rel":["alias"]}`, 0)
	check(`{"id":"ALIAS","kev":true}`, 0)
	check(`{"id":"new","kev":true,"fix":"fixed","sugg":"2"}`, 1)
	check(`{"id":"new","kev":true,"fix":"fixed","sugg":"2"}`, 1)
	if err := digest(a, 0); err != nil {
		t.Fatal(err)
	}
	if err := digest(a, 0); err != nil {
		t.Fatal(err)
	}
	if n := db.Value("SELECT count(*) FROM jobs WHERE kind='notify'"); n != int64(2) {
		t.Fatal("duplicate digest", n)
	}
}

func TestRelevant(t *testing.T) {
	for _, tc := range []struct {
		raw            string
		signal         int
		counts, medium bool // by default, and when the team counts medium problems
	}{
		{`{"id":"a","sev":"low","kev":true}`, 2, true, true},
		{`{"id":"a","sev":"medium","kev":true}`, 2, true, true},
		{`{"id":"a","sev":"high","epss":0.1}`, 1, true, true},
		{`{"id":"a","sev":"high","epss":0.09}`, 0, true, true},
		{`{"id":"a","sev":"medium","epss":0.9,"cvss":[{"version":3.1,"score":6.5}]}`, 0, true, true},
		{`{"id":"a","sev":"medium","epss":0.1,"cvss":[{"version":3.1,"score":7}]}`, 1, true, true},
		{`{"id":"a","sev":"medium"}`, 0, false, true},
		{`{"id":"a","sev":"low"}`, 0, false, false},
		{`{"id":"a","sev":"critical"}`, 0, true, true},
		{`{"id":"a","sev":"critical","kev":true,"ns":"nvd:cpe","type":"deb"}`, 2, false, false},
	} {
		f := Parse(tc.raw, 1).Findings
		if signal(f[0]) != tc.signal || relevant(f[0], false) != tc.counts || relevant(f[0], true) != tc.medium {
			t.Error(tc, f)
		}
	}
	f := Parse(`{"id":"GHSA-A","rel":["CVE-1"],"sev":"high"}`, 1).Findings
	if got := ids(f, true); len(got) != 2 || len(keys(f[0])) != 2 || keys(f[0])[1] != "cve-1" {
		t.Error(got)
	}
}

func TestDeletedResource(t *testing.T) {
	k := newKit(t)
	one, two := k.database("a:1"), k.database("b:1")
	class := app.Class(one.T.Name)
	for _, r := range []*store.Row{one, two} {
		k.scanOf(r, 1, "", nil)
		k.DB.Create("image_scan_ignores", Fields{"team_id": 0, "resource_type": class, "resource_id": r.ID(), "vulnerability_id": "x", "reason": "y"})
		k.DB.Create("image_scan_policies", Fields{"scope_type": class, "scope_id": r.ID(), "gate_mode": "on"})
	}
	app.PurgeResource(k.DB, one)
	for _, table := range []string{"image_scans", "image_scan_ignores", "image_scan_policies"} {
		column := "resource_id"
		if table == "image_scan_policies" {
			column = "scope_id"
		}
		k.same(table, []any{k.DB.Count(table, column+" = ?", one.ID()), k.DB.Count(table, column+" = ?", two.ID())}, []any{0, 1})
	}
}

func TestReportText(t *testing.T) {
	for _, tc := range []struct{ own, related, want string }{
		{"First issue affects all clients. Next sentence.", "", "First issue affects all clients."},
		{"Summary: description: hidden text affects all clients", "", "Hidden text affects all clients"},
		{"Fix [the parser](https://example.org) with **bold** and __two words__", "", "Fix the parser with bold and two words"},
		{"The `parse()` call and the (`) character fail in `a b` mode", "", "The parse() call and the (`) character fail in a b mode"},
		{"Issue at (see https://example.org/a). Another sentence follows.", "", "Issue at (see )."},
		{"A test (e.g. A sample) might fail. Next one.", "", "A test (e.g. A sample) might fail."},
		{"[1.2] - Fix a crash in the parser [Orabug: 45] - Other fix", "", "Fix a crash in the parser"},
		{"[1.2] - Fix a crash [CVE-2025-1212]", "A better description from another source", "A better description from another source"},
		{"short text", "", "demo 1: low vulnerability"},
		{"", "Only four visible\nwords\u202e", "Only four visible words"},
		{"Matching *.js uses __proto__ and 2**3 then 4**5", "", "Matching *.js uses __proto__ and 2**3 then 4**5"},
		{strings.Repeat("word ", 40), "", strings.TrimSpace(strings.Repeat("word ", 23)) + "…"},
	} {
		got := reportTitle(Fields{"desc": tc.own, "rdesc": tc.related}, "demo", "1", "low")
		if got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
	if got := storedTitle(Fields{"title": "[1.0] - Update", "package": " open  ssl ", "version": " 1.0 "}); got != "open ssl 1.0: unknown vulnerability" {
		t.Error(got)
	}
	for _, tc := range []struct {
		input    string
		limit, n int
		cut      bool
	}{
		{strings.Repeat("x", 10<<20+1), 5, 0, true},
		{`{"id":"demo","x":[[[[[[[1]]]]]]]}`, 3, 0, false},
		{`{"id":"a"}` + "\n" + `{"eol":{"name":"test"}}`, 1, 1, false},
		{`{"id":"a"}` + "\n" + `{"eol":{"name":"test"}}`, 0, 0, true},
	} {
		got := Parse(tc.input, tc.limit)
		if len(got.Findings) != tc.n || got.Truncated != tc.cut || strings.Contains(tc.input, "eol") && got.EOL["name"] != "test" {
			t.Error(got)
		}
	}
}

func TestReportFields(t *testing.T) {
	const scores = `"cvss":[{"source":"NVD","version":"4.0","score":"9.2"},{"version":"3.0","score":6.4},{"version":"3.1","score":7.1}]`
	for _, tc := range []struct {
		fields string
		want   any
	}{
		{scores, 7.1}, {`"ns":"nvd:cpe",` + scores, 9.2},
		{`"rcvss":[{"source":"nvd","version":"3.1","score":8.6}]`, 8.6},
		{`"cvss":[{"version":2,"score":10},{"version":3,"score":11}]`, nil},
	} {
		f := Parse(`{"id":"GHSA-example","pkg":"test","sev":"negligible","fix":"fixed","sugg":"2","fixv":["1"],"mt":"exact","rel":["CVE-2025-1234"],`+tc.fields+`}`, 1).Findings[0]
		if f["cvssScore"] != tc.want || f["displayId"] != "CVE-2025-1234" || f["layer"] != "app" || f["fixedIn"] != "2" || f["severity"] != "low" || f["risk"] != nil || f["epss"] != nil || f["matchType"] != "exact" {
			t.Error(f)
		}
	}
	desc := strings.Repeat("word ", 80)
	f := Parse(`{"id":"test","sev":"missing","pkg":"`+strings.Repeat("x", 220)+`","desc":"`+desc+`","risk":"NaN"}`, 1).Findings[0]
	if f["severity"] != "unknown" || f["risk"] != nil || f["summary"] != desc[:300] || len(f["package"].(string)) != 214 || !strings.HasSuffix(f["title"].(string), "…") {
		t.Error(f)
	}
}

func TestGateDetails(t *testing.T) {
	next := Parse(`{"id":"a","sev":"high","epss":0.4}
{"id":"a","pkg":"other","kev":true}
{"id":"b","kev":true}
{"id":"c","kev":true}
{"id":"d","kev":true}
{"id":"e","kev":true}
{"id":"f","kev":true}`, 20)
	d := (Policy{Mode: "on"}).Evaluate(&next, nil, false)
	top := gateRows(d.New)
	if !d.Blocked || len(d.New) != 6 || len(top) != 5 || top[0]["id"] != "b" || top[0]["score"] != nil || !strings.Contains(d.Headline, "6 security problems") || strings.Contains(d.HeadlinePlain, "6") {
		t.Fatal(d)
	}
	next = Parse(`{"id":"old","kev":true}`, 5)
	if !(Policy{Mode: "strict"}).Evaluate(&next, &next, false).Blocked {
		t.Error("strict ignored carried finding")
	}
	if (Policy{Mode: "on", OnError: "deploy"}).Evaluate(nil, nil, false).Blocked {
		t.Error("scan failure blocked deploy")
	}
}

func TestCandidateShapes(t *testing.T) {
	db := apptest.New(t).DB
	items := []any{Fields{"ref": "postgres:15-alpine"}, Fields{"ref": "postgres:16-alpine"}}
	for _, raw := range []any{items, Fields{"entries": items, "status": "ok"}} {
		r := db.New("image_scans", Fields{"candidates": raw})
		got := entries(candidateResult(r))
		if len(got) != 2 || got[0]["ref"] != "postgres:15-alpine" || got[1]["ref"] != "postgres:16-alpine" {
			t.Fatal(got)
		}
	}
	check := candidateResult(db.New("image_scans", Fields{"candidates": Fields{"status": "auth_required", "entries": []any{}}}))
	if len(entries(check)) > 0 || check["status"] != "auth_required" {
		t.Fatal(check)
	}
}
