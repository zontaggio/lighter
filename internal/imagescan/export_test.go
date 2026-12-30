package imagescan

import (
	"encoding/csv"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func listed(more Fields) Fields {
	f := Fields{"id": "CVE-2024-0001", "display_id": "CVE-2024-0001", "aliases": []any{"CVE-2024-0001", "GHSA-aaaa-bbbb-cccc"}, "severity": "high", "package": "openssl", "version": "3.0.1",
		"package_type": "apk", "fixed_in": "3.0.2", "state": "fixed", "epss": .2, "summary": "A bug.", "advisory_url": "https://nvd.nist.gov/vuln/detail/CVE-2024-0001", "image_ref": "nginx:1.27"}
	for k, v := range more {
		f[k] = v
	}
	return f
}

func TestExport(t *testing.T) {
	has := func(text string, parts ...string) {
		t.Helper()
		for _, p := range parts {
			if !strings.Contains(text, p) {
				t.Errorf("no %q in\n%s", p, text)
			}
		}
	}
	first := listed(Fields{"package": "a|b", "kev": true})
	ignored := listed(Fields{"display_id": "ALPINE-1", "id": "ALPINE-1", "advisory_url": nil, "fixed_in": nil, "image_ref": "redis:7", "state": "ignored", "ignore": Fields{"reason": "Not used | test\nonly", "expires_at": "2027-01-02T03:04:05+00:00"}})
	has(ExportFindings("Title", nil, []Fields{first}, false, false).Markdown(), "**Title**\n\n| ID | Severity | Package | Version | Fixed in |\n| --- | --- | --- | --- | --- |\n",
		`| [CVE-2024-0001](https://nvd.nist.gov/vuln/detail/CVE-2024-0001) | High, known exploited | a\|b | 3.0.1 | 3.0.2 |`)
	has(ExportFindings("Title", nil, []Fields{first, ignored}, true, true).Markdown(), "| ID | Severity | Package | Version | Fixed in | Image | Ignored because |",
		`| ALPINE-1 | High | openssl | 3.0.1 |  | redis:7 | Not used \| test only |`)

	if got := ExportFindings("", nil, []Fields{first, listed(nil), listed(Fields{"display_id": "CVE-2024-0002"})}, false, false).IDs(); got != "CVE-2024-0001\nCVE-2024-0002\n" {
		t.Error(got)
	}
	if got := ExportFindings("", nil, nil, false, false).IDs(); got != "" {
		t.Error(got)
	}

	formula := listed(Fields{"package": `=HYPERLINK("http://x")`, "summary": "@SUM(1)", "kev": true})
	rows, err := csv.NewReader(strings.NewReader(ExportFindings("", nil, []Fields{formula, ignored}, false, false).CSV())).ReadAll()
	want := [][]string{
		{"id", "severity", "known_exploited", "package", "version", "fixed_in", "package_type", "image", "fix_state", "epss", "cvss", "aliases", "ignored_reason", "ignored_until", "url", "summary"},
		{"CVE-2024-0001", "High", "yes", `'=HYPERLINK("http://x")`, "3.0.1", "3.0.2", "apk", "nginx:1.27", "Fix available upstream", "0.2", "", "GHSA-aaaa-bbbb-cccc", "", "", "https://nvd.nist.gov/vuln/detail/CVE-2024-0001", "'@SUM(1)"},
		{"ALPINE-1", "High", "no", "openssl", "3.0.1", "", "apk", "redis:7", "No fix yet", "0.2", "", "CVE-2024-0001 GHSA-aaaa-bbbb-cccc", "Not used | test\nonly", "2027-01-02", "", "A bug."},
	}
	if err != nil || !reflect.DeepEqual(rows, want) {
		t.Errorf("%v\n%q", err, rows)
	}

	var got struct {
		Resource, Findings any
		Count              int
	}
	json.Unmarshal([]byte(ExportFindings("", Fields{"type": "application", "name": "web", "uuid": "u1"}, []Fields{listed(Fields{"kev": true})}, false, false).JSON()), &got)
	one := got.Findings.([]any)[0].(Fields)
	if got.Count != 1 || got.Resource.(Fields)["name"] != "web" || one["known_exploited"] != true || one["severity"] != "High" || one["ignored"] != nil || one["url"] != first["advisory_url"] || !reflect.DeepEqual(one["aliases"], []any{"GHSA-aaaa-bbbb-cccc"}) {
		t.Error(got)
	}
}
