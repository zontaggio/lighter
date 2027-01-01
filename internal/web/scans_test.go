package web

import (
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/imagescan"
	"github.com/zontaggio/lighter/internal/store"
)

func TestImageScanPages(t *testing.T) {
	x := start(t)
	pages := x.resources()
	db := x.app.DB
	b := x.root()
	b.sees("/settings/image-scanning", "Gate mode")
	b.sees("/team/image-scanning", "Scan images on new servers")
	const path = "/ui/image-scanning/"
	b.must("PATCH", path+"instance/default", body{"gate_mode": "on", "on_scan_error": "block"})
	b.must("PATCH", path+"team/current", body{"scan_images_on_new_servers": true, "count_medium": true})
	r := db.One("applications", "name='web'")
	server := db.Find("servers", 0)
	b.must("PATCH", path+"server/"+server.UUID(), body{"is_image_scan_enabled": true})
	policy := imagescan.Resolve(db, 0, r)
	if !policy.CountMedium || policy.Mode != "on" || policy.OnError != "block" {
		t.Fatal(policy)
	}
	resource := path + "application/" + r.UUID()
	b.refused(422, "", "PATCH", resource, body{"gate_mode": "invalid"})
	b.must("PATCH", resource, body{"gate_mode": "strict"})
	sbom := db.Create("image_sboms", body{"server_id": 0, "image_id": "demo", "platform": "linux/arm64", "packages": []body{{"name": "sample-package", "version": "1.0", "licenses": []string{"MIT", "MIT", "BSD-2-Clause"}, "layerId": "private-layer"}, {"name": "second", "licenses": []string{"invalid expression"}}}, "last_used_at": store.Now()})
	scan := db.Create("image_scans", body{"server_id": 0, "image_id": "demo", "image_sbom_id": sbom.ID(), "resource_type": app.Class("applications"), "resource_id": r.ID(), "status": "completed", "image_ref": "web:v1", "scanned_at": store.Now(), "findings": imagescan.Parse(`{"id":"GHSA-test","rel":["CVE-2025-1234"],"pkg":"lib","sev":"high"}`, 5).Findings})
	for _, p := range []string{"/vulnerabilities", pages["server"] + "/security/vulnerabilities"} {
		b.sees(p, pages["application"]+"/vulnerabilities", "Search by CVE, GHSA, or package")
	}
	page := pages["application"] + "/vulnerabilities"
	b.sees(page, "web:v1", "CVE-2025-1234", "sample-package", "Copy as Markdown table", "Copy IDs", "Download CSV")
	if status, _ := b.open(strings.Replace(page, "/environment/", "/environment/wrong", 1) + "/export/json"); status != 404 {
		t.Fatal("wrong environment", status)
	}
	download := page + "/sbom/" + scan.UUID() + "/"
	for f, want := range map[string]string{"cyclonedx": "CycloneDX", "spdx": "MIT AND BSD-2-Clause"} {
		status, data := b.open(download + f)
		if status != 200 || !strings.Contains(data, want) || !strings.Contains(data, "sample-package") || strings.Contains(data, "private-layer") || f == "spdx" && strings.Contains(data, "invalid expression") {
			t.Fatal(status, data)
		}
	}
	for _, u := range []string{download + "unknown", page + "/sbom/stale/spdx", strings.Replace(download, "/environment/", "/environment/wrong", 1) + "spdx"} {
		if status, _ := b.open(u); status != 404 {
			t.Fatal(status, u)
		}
	}
	pathW := resource + "/waivers"
	b.refused(422, "Choose an advisory", "POST", pathW, body{"reason": "approval"})
	b.must("POST", pathW, body{"vulnerability_id": "CVE-2025-1234", "reason": "test waiver", "days": 2})
	b.sees(page, "test waiver", "ignored")
	w := db.One("image_scan_ignores", "team_id=0")
	if w == nil || w.Null("expires_at") {
		t.Fatal("missing waiver expiry")
	}
	b.refused(404, "", "DELETE", path+"team/current/waivers/"+w.UUID(), nil)
	other := x.login(x.user("other@example.com").Str("email"), rootPassword)
	if status, _ := other.open(download + "spdx"); status != 404 {
		t.Fatal("other team", status)
	}
	db.Create("image_scans", body{"server_id": 0, "image_id": "replacement", "resource_type": app.Class("applications"), "resource_id": r.ID(), "image_ref": "web:v2", "status": "completed", "scanned_at": store.Now()})
	if status, _ := b.open(download + "spdx"); status != 404 {
		t.Fatal("stale inventory", status)
	}
	other.refused(404, "", "PATCH", resource, body{"gate_mode": "off"})
	other.refused(403, "", "PATCH", path+"instance/default", body{"gate_mode": "off"})
	b.must("DELETE", pathW+"/"+w.UUID(), nil)
	if _, html := b.open(page); strings.Contains(html, "test waiver") {
		t.Fatal("waiver remains")
	}
}

func TestScanActions(t *testing.T) {
	x := start(t)
	pages, db, b := x.resources(), x.app.DB, x.root()
	digest := func(n string) string { return "sha256:" + strings.Repeat(n, 64) }
	db.Update(db.One("server_settings", "server_id = 0"), body{"is_image_scan_enabled": true, "is_reachable": true, "is_usable": true})
	db.Exec("UPDATE application_settings SET is_image_scan_enabled = 1")
	app1, pg, blog := db.One("applications", "name='web'"), db.One("standalone_postgresqls", "name='pg'"), db.One("services", "name='blog'")
	db.Update(blog, body{"docker_compose_raw": "services:\n  web:\n    image: nginx:1\n"})
	part := db.Create("service_applications", body{"name": "web", "service_id": blog.ID(), "image": "nginx:1"})
	entry := func(ref string) body {
		return body{"status": "ok", "checked_at": store.Now().Format("2006-01-02T15:04:05Z07:00"), "entries": []any{body{"kind": "line", "ref": ref, "digest": digest("2"), "better": true, "fixed_ids": []any{"CVE-2025-1234"}}}}
	}
	for r, refs := range map[*store.Row][2]string{app1: {"nginx:alpine", "nginx:1.29"}, pg: {"postgres:17", "postgres:17.9"}, part: {"nginx:1", "nginx:1.29"}} {
		db.Create("image_scans", body{"server_id": 0, "image_id": digest("1"), "resource_type": app.Class(r.T.Name), "resource_id": r.ID(), "status": "completed", "image_ref": refs[0], "scanned_at": store.Now(), "grype_db_built_at": store.Now(), "candidates": entry(refs[1]), "findings": imagescan.Parse(`{"id":"CVE-2025-1234","pkg":"lib","sev":"high","kev":true}`, 5).Findings})
	}
	const path = "/ui/image-scanning/"
	key := func(r *store.Row) body { return body{"key": imagescan.Load(db, 0, r).Actions[0].Key()} }
	jobs := func(kind string) any { return db.Value("SELECT count(*) FROM jobs WHERE kind = ?", kind) }
	member := x.user("reader@example.com")
	db.Exec("INSERT INTO team_user (team_id, user_id, role) VALUES (0, ?, 'member')", member.ID())
	other := x.login(x.user("stranger@example.com").Str("email"), rootPassword)

	for r, want := range map[*store.Row]string{app1: "Update to 1.29.", pg: "Update to 17.9.", blog: "Update to 1.29."} {
		out := b.must("GET", "/v1/"+map[string]string{"applications": "applications", "services": "services", pg.T.Name: "databases"}[r.T.Name]+"/"+r.UUID()+"/vulnerabilities", nil)
		security, _ := out["security"].(body)
		if findings, _ := out["findings"].([]any); len(findings) != 1 || security["status"] != "update_now" || security["action"] != want {
			t.Error(r.T.Name, out)
		}
	}
	b.sees(pages["application"]+"/vulnerabilities", "Update now", "This image has a security problem that attackers are using. Update to 1.29 to fix it.", "Update to 1.29</button>", "Scan now", "Fixed by this update", "used by attackers", `href="https://nvd.nist.gov/vuln/detail/CVE-2025-1234"`,
		"How Lighter knows: 1.29 is the newest 1.x release on Docker Hub. Lighter scanned it", "it fixes these problems and adds none that attackers use.", "nginx:alpine 111111111111 → nginx:1.29")
	b.sees(pages["database"]+"/vulnerabilities", "This is a patch release of PostgreSQL 17. Your data stays as it is. The database restarts and is unavailable for a few seconds.", "Restart the database.")
	db.Create("service_applications", body{"name": "cache", "service_id": blog.ID(), "image": "redis:7"})
	b.sees(pages["service"]+"/vulnerabilities", "1 of 2 images needs an update", "web · nginx:1", "cache · redis:7", "redis:7 has not been checked yet.", "One-click services pin versions that work together.")
	other.refused(404, "", "POST", path+"application/"+app1.UUID()+"/update", key(app1))
	b.refused(409, "no longer offered", "POST", path+"application/"+app1.UUID()+"/update", body{"key": "old"})
	b.must("POST", path+"application/"+app1.UUID()+"/update", key(app1))
	if got := db.Find("applications", app1.ID()).Str("docker_registry_image_tag"); got != "1.29" || !db.Exists("application_deployment_queues", "application_id = ?", app1.ID()) {
		t.Error("no deployment of the new version", got)
	}
	b.must("POST", path+"database/"+pg.UUID()+"/update", key(pg))
	b.must("POST", path+"service/"+blog.UUID()+"/update", key(blog))
	if db.Find(pg.T.Name, pg.ID()).Str("image") != "postgres:17.9" || jobs("database_restart") != int64(1) || !strings.Contains(db.Find("services", blog.ID()).Str("docker_compose_raw"), "nginx:1.29") || jobs("restart_service") != int64(1) {
		t.Error("the new versions do not start")
	}

	b.must("POST", path+"database/"+pg.UUID()+"/scan", body{})
	b.refused(409, "already running", "POST", path+"database/"+pg.UUID()+"/scan", body{})
	b.sees(pages["database"]+"/vulnerabilities", "A scan is running: queued.")
	b.refused(404, "", "POST", path+"team/current/scan", body{})

	// A build runs again with the commit that runs now.
	rebuild := path + "application/" + app1.UUID() + "/rebuild"
	b.refused(409, "Deploy the app first.", "POST", rebuild, body{})
	db.Exec("DELETE FROM application_deployment_queues")
	db.Update(app1, body{"build_pack": "nixpacks"})
	q := db.Create("application_deployment_queues", body{"application_id": app1.ID(), "deployment_uuid": "done", "status": "finished", "server_id": 0, "destination_id": 0, "commit": "HEAD"})
	b.refused(409, "which commit runs now", "POST", rebuild, body{})
	db.Update(q, body{"commit": "abc123"})
	b.must("POST", rebuild, body{})
	if !db.Exists("application_deployment_queues", "\"commit\" = 'abc123' AND force_rebuild = 1") {
		t.Error("no rebuild")
	}

	db.Update(app1, body{"build_pack": "dockercompose", "docker_compose_raw": "services:\n  web:\n    image: nginx:1\n", "docker_compose_image_overrides": body{"web": body{"from": "nginx:1", "to": "nginx:2"}}})
	b.sees(pages["application"]+"/vulnerabilities", "Runs nginx:2 instead of nginx:1 of the compose file.")
	b.must("DELETE", path+"application/"+app1.UUID()+"/override/web", nil)
	b.refused(404, "", "DELETE", path+"application/"+app1.UUID()+"/override/web", nil)

	server := db.Find("servers", 0)
	b.must("POST", path+"server/"+server.UUID()+"/scan", body{})
	b.sees(pages["server"]+"/security/host-vulnerabilities", "A scan is running.")
	b.must("POST", path+"server/"+server.UUID()+"/scanner", body{})
	b.sees(pages["server"]+"/image-scanning", "Pulling", "Delete scanner data")
	other.refused(404, "", "DELETE", path+"server/"+server.UUID()+"/scanner", nil)
	b.must("DELETE", path+"server/"+server.UUID()+"/scanner", nil)
	b.refused(409, "Turn on image scanning first.", "POST", path+"server/"+server.UUID()+"/scanner", body{})
	b.refused(409, "Turn on image scanning for this server first.", "POST", path+"server/"+server.UUID()+"/scan", body{})
	b.refused(409, "Image scanning is off", "POST", path+"service/"+blog.UUID()+"/scan", body{})
}

func TestScanExport(t *testing.T) {
	x := start(t)
	pages, db, b := x.resources(), x.app.DB, x.root()
	db.Update(db.One("server_settings", "server_id = 0"), body{"is_image_scan_enabled": true, "is_reachable": true, "is_usable": true,
		"patch_check_result": body{"package_manager": "apt", "updates": []any{body{"package": "libbrotli-dev", "new_version": "1.1.0-2+deb13u1"}}}})
	db.Exec("UPDATE application_settings SET is_image_scan_enabled = 1")
	r := db.One("applications", "name='web'")
	db.Create("image_scans", body{"server_id": 0, "image_id": "demo", "resource_type": app.Class("applications"), "resource_id": r.ID(), "status": "completed", "image_ref": "nginx:1.27", "scanned_at": store.Now(), "findings": imagescan.Parse(
		`{"id":"CVE-2024-0001","pkg":"openssl","ver":"3.0.1","sev":"critical","kev":true,"fix":"fixed","sugg":"3.0.2","desc":"A bug."}
{"id":"CVE-2024-0002","pkg":"curl","ver":"8.0.0","sev":"low","fix":"fixed","sugg":"8.0.1"}
{"id":"CVE-2024-0003","pkg":"zlib","ver":"1.3","sev":"high"}`, 5).Findings})
	db.Create("server_host_scans", body{"server_id": 0, "scanned_at": store.Now(), "findings": []any{
		body{"id": "CVE-2026-111497", "severity": "critical", "package": "libbrotli-dev", "version": "1.1.0-2+b7", "fixedIn": "1.1.0-2+deb13u1", "kev": true},
		body{"id": "CVE-2026-2000", "severity": "low", "package": "curl", "version": "8.0.0"}}})
	page, host := pages["application"]+"/vulnerabilities", pages["server"]+"/security/host-vulnerabilities"
	b.sees(page, `Export the 3 findings in this list`, "Copy as Markdown table", "Copy IDs", "Download CSV", "Download JSON", "Copied 3 findings as Markdown.")
	b.sees(page+"?state=no_fix", `Export the 1 finding in this list`, page+`/export/csv?state=no_fix`)
	b.sees(host, `Export the 2 findings in this list`, "Update available: 1.1.0-2&#43;deb13u1")
	b.sees("/vulnerabilities?status=check_needed", `Export the 1 resource in this list`)
	if _, html := b.open("/vulnerabilities"); strings.Contains(html, "Copy IDs") {
		t.Error("a list of resources has no IDs")
	}

	server := db.Find("servers", 0).Str("name")
	for path, want := range map[string]string{
		page + "/export/markdown?state=fixed":                         "(2 findings, Fix available upstream)**",
		page + "/export/markdown":                                     "| [CVE-2024-0001](https://nvd.nist.gov/vuln/detail/CVE-2024-0001) | Critical, known exploited | openssl | 3.0.1 | 3.0.2 |",
		page + "/export/csv?state=fixed":                              "CVE-2024-0001,Critical,yes,openssl,3.0.1,3.0.2,,nginx:1.27,Fix available upstream,",
		page + "/export/json?severity=low":                            `"count": 1,`,
		host + "/export/markdown":                                     "Vulnerabilities of the server " + server + " (2 findings)",
		host + "/export/markdown?search=brot":                         "| [CVE-2026-111497](https://nvd.nist.gov/vuln/detail/CVE-2026-111497) | Critical, known exploited | libbrotli-dev | 1.1.0-2+b7 | 1.1.0-2+deb13u1 |",
		host + "/export/csv":                                          "CVE-2026-2000,Low,no,curl,",
		"/vulnerabilities/export/markdown":                            "| Resource | Project / Environment | Server | Status | Action |",
		"/vulnerabilities/export/csv":                                 "resource,type,project,environment,server,status,action,images,checked_at,url\nweb,application,",
		"/vulnerabilities/export/json":                                `"resources": [`,
		pages["server"] + "/security/vulnerabilities/export/markdown": "**Security of " + server + " (",
	} {
		if status, text := b.open(path); status != 200 || !strings.Contains(text, want) {
			t.Error(path, status, text)
		}
	}
	for path, want := range map[string]string{page + "/export/ids?severity=low": "CVE-2024-0002\n", page + "/export/ids?state=no_fix": "CVE-2024-0003\n", host + "/export/ids?search=CURL": "CVE-2026-2000\n"} {
		if _, text := b.open(path); text != want {
			t.Errorf("%s: %q", path, text)
		}
	}
	for path, name := range map[string]string{page: "web-vulnerabilities-", host: slug(server) + "-host-vulnerabilities-", "/vulnerabilities": "-security-"} {
		res, err := b.http.Get(b.url + path + "/export/csv")
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if got := res.Header.Get("Content-Disposition"); !strings.HasPrefix(got, "attachment;") || !strings.Contains(got, name+store.Now().Format("2006-01-02")+".csv") {
			t.Error(got)
		}
	}
	for _, path := range []string{page + "/export/html", "/vulnerabilities/export/ids"} {
		if status, _ := b.open(path); status != 404 {
			t.Error(status, path)
		}
	}
	member := x.user("reader@example.com")
	db.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", member.ID())
	m := x.login("reader@example.com", rootPassword)
	m.must("POST", "/ui/team/switch", body{"team": 0})
	if status, _ := m.open(host + "/export/markdown"); status != 403 {
		t.Error("a member exports the packages of a server", status)
	}
	if status, _ := m.open(page + "/export/ids"); status != 200 {
		t.Error("a member reads the findings of a resource", status)
	}
	db.Exec("DELETE FROM team_user WHERE team_id = 0 AND user_id = ?", member.ID())
	if status, _ := m.open(page + "/export/ids"); status != 404 && status != 302 {
		t.Error("access ended", status)
	}

	jobs := "/ui" + pages["server"] + "/jobs/update_packages"
	b.refused(422, "This package has no update in the last check.", "POST", jobs, body{"vulnerable": "curl"})
	kernel := func(n string) body {
		return body{"package": "linux-image-6.8.0-" + n + "-generic", "version": "6.8.0-" + n + "." + n, "release": "6.8.0-" + n + "-generic"}
	}
	db.Update(db.One("server_settings", "server_id = 0"), body{"patch_check_result": body{"package_manager": "apt",
		"updates": []any{body{"package": "libbrotli-dev", "new_version": "1.1.0-2+deb13u1"}, body{"package": "linux-image-generic", "new_version": "6.8.0-150.150", "risk": "kernel"}},
		"kernels": body{"running": "6.8.0-130-generic", "boot": "6.8.0-139-generic", "installed": []any{kernel("130"), kernel("139"), kernel("100")}}}})
	var findings []any
	for _, n := range []string{"130", "139", "100"} {
		findings = append(findings, body{"id": "CVE-2026-3" + n, "severity": "high", "package": "linux-modules-6.8.0-" + n + "-generic", "version": "6.8.0-" + n + "." + n, "fixedIn": "6.8.0-135.1"})
	}
	db.Update(db.One("server_host_scans", "server_id = 0"), body{"findings": findings, "summary": body{"running_kernel": "6.8.0-130-generic"}})
	b.sees(host+"?other=1", "The fixed kernel 6.8.0-139-generic is installed and starts at the next reboot.", "Fix installed, reboot needed", "Runs after the reboot", "Kernel not running", "Kernel update available", "Lighter updates linux-image-generic to 6.8.0-150.150.", "Needs a reboot to apply.")
	b.must("POST", jobs, body{"vulnerable": "linux-modules-6.8.0-130-generic"})
	if p := db.One("activity_log", "event = 'packages'").Map("properties"); store.String(p["packages"].([]any)[0]) != "linux-image-generic" {
		t.Error(p)
	}
}

func TestScanGuards(t *testing.T) {
	x := start(t)
	x.resources()
	db, b := x.app.DB, x.root()
	const base = "/ui/image-scanning/"
	b.must("PATCH", base+"instance/default", body{"gate_mode": "strict"})
	for _, key := range []string{"gate_mode", "on_scan_error", "count_medium"} {
		b.refused(422, key, "PATCH", base+"instance/default", body{key: nil})
	}
	if p := scanPolicy(db, nil); p.Str("gate_mode") != "strict" || p.Str("on_scan_error") != "deploy" {
		t.Fatal("instance defaults changed")
	}
	r := db.One("applications", "name='web'")
	path := base + "application/" + r.UUID() + "/waivers"
	db.Create("image_scans", body{"server_id": 0, "resource_id": r.ID(), "resource_type": app.Class("applications"), "image_id": "demo", "image_ref": "web:v1", "scanned_at": store.Now(), "status": "completed", "findings": imagescan.Parse(`{"id":"first","pkg":"lib"}
{"id":"second","rel":["CVE-2026-1234"],"pkg":"lib","kev":true}`, 5).Findings})
	b.refused(422, "current scan", "POST", path, body{"vulnerability_id": "CVE-2026-0000", "reason": "missing"})
	b.refused(422, "90 days", "POST", path, body{"package": "lib", "reason": "all"})
	b.refused(422, "90 days", "POST", path, body{"vulnerability_id": "CVE-2026-1234", "days": 91, "reason": "alias"})
	b.must("POST", path, body{"vulnerability_id": "CVE-2026-1234", "days": 90, "reason": "alias"})
	if db.Count("image_scan_ignores", "team_id=0") != 1 {
		t.Fatal("unexpected waivers")
	}
	h := app.ServerOf(db, r)
	db.Update(h, body{"server_metadata": body{"transfer": body{"status": "transferred"}}})
	b.refused(409, "managed", "PATCH", base+"server/"+h.UUID(), body{"is_image_scan_enabled": true})
}
