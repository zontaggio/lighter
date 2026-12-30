package web

import (
	"strings"
	"testing"

	"jangada/internal/app"
	"jangada/internal/imagescan"
	"jangada/internal/store"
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
		b.sees(p, pages["application"]+"/vulnerabilities", "Security status")
	}
	page := pages["application"] + "/vulnerabilities"
	b.sees(page, "web:v1", "CVE-2025-1234", "sample-package")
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
