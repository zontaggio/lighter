package imagescan

import (
	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/store"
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
	db.Create("image_scan_policies", Fields{"gate_mode": "on", "count_medium": true})
	db.Create("image_scan_policies", Fields{"scope_type": app.Class("teams"), "scope_id": 0, "on_scan_error": "block"})
	db.Create("image_scan_policies", Fields{"scope_type": app.Class("servers"), "scope_id": 0, "gate_mode": "strict"})
	db.Create("image_scan_policies", Fields{"scope_type": app.Class("applications"), "scope_id": r.ID(), "count_medium": false})
	policy := Resolve(db, 0, r)
	if policy.Mode != "strict" || policy.CountMedium || policy.OnError != "block" || policy.Sources["count_medium"] != "app" {
		t.Fatal(policy)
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
	if err := CheckImageGate(t.Context(), a, q, []string{"missing"}); err == nil {
		t.Fatal("missing report allowed")
	}
	for _, ref := range []string{"first", "second"} {
		findings := []Fields{}
		if ref == "first" {
			findings = Parse(`{"id":"demo","kev":true}`, 1).Findings
		}
		db.Create("image_scans", Fields{"image_id": ref, "server_id": 0, "resource_type": app.Class("applications"), "resource_id": r.ID(), "deployment_queue_id": q.ID(), "status": "completed", "image_ref": ref, "scanned_at": store.Now(), "findings": findings})
	}
	if err := CheckImageGate(t.Context(), a, q, []string{"first", "second"}); err == nil || q.Map("scan_gate_result")["image_id"] != "first" {
		t.Fatal(err, q.Map("scan_gate_result"))
	}
	if len(Current(db, r)) != 0 {
		t.Fatal("blocked deployment became current")
	}
	if err := CheckImageGate(t.Context(), a, q, []string{"second"}); err != nil {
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

func TestSecurityRules(t *testing.T) {
	for _, tc := range []struct {
		severity    string
		epss, score any
		kev, count  bool
		level       int
		want        bool
	}{
		{"low", nil, nil, true, false, 2, true}, {"low", nil, nil, false, true, 0, false},
		{"high", .1, 7, false, false, 1, true}, {"critical", .09, 9.8, false, false, 0, true},
		{"medium", .2, 6.5, false, false, 0, true}, {"medium", nil, nil, false, true, 0, true}, {"medium", nil, nil, false, false, 0, false},
		{"high", .1, nil, false, false, 1, true},
	} {
		f := Fields{"severity": tc.severity, "epss": tc.epss, "cvssScore": tc.score, "kev": tc.kev}
		if signal(f) != tc.level || relevant(f, tc.count) != tc.want {
			t.Error(tc)
		}
		f["type"], f["namespace"] = "apk", "nvd:cpe"
		if relevant(f, true) {
			t.Error("CPE-only match")
		}
	}
}

func TestSecurityActions(t *testing.T) {
	db := apptest.New(t).DB
	r := db.New("applications", Fields{"build_pack": "dockerfile"})
	f := Fields{"id": "ghsa-123", "aliases": []any{"CVE-2026-001"}, "fixState": "fixed", "fixedIn": "3.0.0", "version": "2.0.0", "package": "lib", "type": "apk"}
	for _, tc := range []struct {
		kind   string
		better bool
		want   string
	}{
		{"line", true, "update_image"}, {"same_tag", true, "pull_latest"}, {"major", true, ""}, {"line", false, ""},
	} {
		entry := Fields{"kind": tc.kind, "better": tc.better, "ref": "image:1.1", "fixed_ids": []any{"cve-2026-001"}}
		s := db.New("image_scans", Fields{"candidates": Fields{"entries": []any{entry}}})
		if got := store.String(recommendation(r, s, f, nil)["type"]); got != tc.want {
			t.Error(tc, got)
		}
	}
	s := db.New("image_scans", Fields{"builds_image": true})
	for _, tc := range []struct{ pack, kind, want string }{
		{"dockerfile", "apk", "rebuild"}, {"dockerfile", "npm", "upgrade_package"}, {"dockerfile", "binary", ""}, {"dockerimage", "rpm", "rebuild_in_ci"}, {"static", "deb", ""},
	} {
		r.Set("build_pack", tc.pack)
		f["type"] = tc.kind
		if got := store.String(recommendation(r, s, f, nil)["type"]); got != tc.want {
			t.Error(tc, got)
		}
	}
}

func TestSecuritySentences(t *testing.T) {
	action := Fields{"type": "update_image", "sentence": "Update to 16.4-alpine.", "fixed_ids": []any{"one", "two"}}
	for _, tc := range []struct {
		status string
		n, kev int
		want   string
	}{
		{"update_now", 1, 1, "This image has a security problem that attackers are using. Update to 16.4-alpine to fix it."},
		{"update_now", 3, 1, "This image has 3 security problems that attackers are using. Update to 16.4-alpine to fix 2 of them."},
		{"update_now", 2, 0, "This image has 2 security problems that attackers are likely to use. Update to 16.4-alpine to fix them."},
		{"update_available", 3, 0, "Update to 16.4-alpine. This fixes 3 serious problems (1 critical, 2 high). Attackers are not known to use them."},
	} {
		if got := headline(tc.status, action, tc.n, 2, tc.kev, 1, 2, 0); got != tc.want {
			t.Error(got)
		}
	}
}

func TestRebuildRecommendations(t *testing.T) {
	db := apptest.New(t).DB
	p := db.Create("projects", Fields{"team_id": 0, "name": "demo"})
	r := db.Create("applications", Fields{"environment_id": db.One("environments", "project_id=?", p.ID()).ID(), "name": "example", "git_repository": "a/b", "git_branch": "main", "build_pack": "dockerfile", "ports_exposes": "80", "destination_type": app.Class("standalone_dockers"), "destination_id": 0})
	db.Update(db.One("server_settings", "server_id=0"), Fields{"is_image_scan_enabled": true})
	db.Update(db.One("application_settings", "application_id=?", r.ID()), Fields{"is_image_scan_enabled": true})
	f := Fields{"id": "CVE-2025-1234", "package": "lib", "type": "apk", "severity": "high", "kev": true, "fixState": "fixed", "fixedIn": "1.4"}
	scan := func(id string, pr int, force bool, findings ...Fields) {
		q := db.Create("application_deployment_queues", Fields{"application_id": r.ID(), "deployment_uuid": id, "status": "finished", "pull_request_id": pr, "force_rebuild": force})
		db.Create("image_scans", Fields{"image_id": id, "image_ref": "local:latest", "server_id": 0, "resource_type": app.Class("applications"), "resource_id": r.ID(), "deployment_queue_id": q.ID(), "builds_image": true, "status": "completed", "scanned_at": store.Now(), "findings": findings})
	}
	check := func(want string) {
		t.Helper()
		result := Load(db, 0, r).Security
		actions := list(result["actions"])
		if result["status"] != "update_now" || len(actions) == 0 || actions[0].(Fields)["type"] != want || result["problem_count"] != 1 {
			t.Fatal(result)
		}
	}
	scan("initial", 0, false, f)
	check("rebuild")
	scan("preview", 1, true)
	f["id"], f["aliases"] = "GHSA-test", []string{"CVE-2025-1234"}
	other := Fields{"id": "OTHER", "type": "apk", "severity": "critical", "package": "curl", "fixState": "fixed", "fixedIn": "3"}
	scan("forced", 0, true, other, f, f)
	check("upgrade_in_dockerfile")
	scan("cached", 0, false, f)
	check("upgrade_in_dockerfile")
	db.Update(r, Fields{"build_pack": "railpack"})
	result := Load(db, 0, r).Security
	if result["status"] != "no_fix" || !strings.Contains(store.String(result["action"]), "builder update") {
		t.Fatal(result)
	}
}

func TestActionVersions(t *testing.T) {
	db := apptest.New(t).DB
	r := db.New("applications", Fields{"build_pack": "dockerfile"})
	s := db.New("image_scans", Fields{"builds_image": true})
	var plans []*plan
	for _, version := range []string{"v2.4.0", "2.10.0", "2.6.0"} {
		f := Fields{"id": version, "package": "lib", "type": "npm", "version": "1.0", "fixState": "fixed", "fixedIn": version, "severity": "high"}
		plans = addAction(plans, recommendation(r, s, f, nil), f, nil)
	}
	if len(plans) != 1 || plans[0].action["copy"] != "lib 2.10.0" || len(list(plans[0].action["fixed_ids"])) != 3 {
		t.Fatal(plans)
	}
}
