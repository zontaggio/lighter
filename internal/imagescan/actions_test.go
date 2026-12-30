package imagescan

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/store"
)

func find(ids ...string) string {
	out := ""
	for _, id := range ids {
		sev, signal := "high", ""
		if strings.HasPrefix(id, "K") { // attackers use it
			signal = `,"kev":true`
		}
		if strings.HasPrefix(id, "m") {
			sev = "medium"
		}
		out += fmt.Sprintf(`{"id":%q,"pkg":"lib","ver":"1","sev":%q,"fix":"fixed","sugg":"2","type":"apk"%s}`+"\n", id, sev, signal)
	}
	return out
}

const oldSystem = `{"eol":{"name":"alpine","version":"3.15"}}`

func TestBetter(t *testing.T) {
	rules := Policy{}
	for _, tc := range []struct {
		name, now, next string
		want            bool
	}{
		{"fewer problems", find("a", "b"), find("c"), true},
		{"as many problems", find("a"), find("c"), false},
		{"existing signal changed", find("a", "b"), `{"id":"a","sev":"high","epss":0.9}`, true},
		{"new signal", find("a", "b"), `{"id":"c","sev":"high","epss":0.9}`, false},
		{"fixes an exploited one", find("Ka"), find("c", "d", "e"), true},
		{"adds an exploited one", find("Ka", "b", "c"), find("Kd"), false},
		{"known under an alias", find("Ka", "b"), `{"id":"other","rel":["ka"],"kev":true,"sev":"high"}`, true},
		{"no longer supported before", find("a") + oldSystem, find("c", "d"), true},
		{"no longer supported after", find("a"), oldSystem, false},
		{"medium does not count", find("ma", "mb"), "", false},
	} {
		if got := rules.better(Parse(tc.now, 100), Parse(tc.next, 100)); got != tc.want {
			t.Error(tc.name, got)
		}
	}
	if next := Parse("", 1); (Policy{}).better(Parse(find("a"), 1), Report{Findings: next.Findings, Truncated: true}) {
		t.Error("an incomplete report is better")
	}
	if !(Policy{CountMedium: true}).better(Parse(find("ma"), 1), Parse("", 1)) {
		t.Error("medium problems count with this rule")
	}
	now, next := Parse(`{"id":"GHSA-a","rel":["CVE-1"],"sev":"high","sugg":"2","fix":"fixed"}`+"\n"+find("b", "mc"), 9), Parse(find("b", "n"), 9)
	e := rules.entry(first(ParseRef("nginx:2")), id(1), "line", true, now.Findings, now.Findings, next)
	if fmt.Sprint(e["fixed_ids"], e["fixes"], e["left"], e["added"]) != "[GHSA-a CVE-1 mc] map[critical:0 high:1 medium:0] map[critical:0 high:2 medium:0] 1" {
		t.Error(e)
	}
}

func (k *kit) check(scan *store.Row) (Fields, string) {
	k.Helper()
	k.DB.Update(scan, Fields{"candidates": nil})
	k.ran()
	if err := refreshCandidates(k.Context(), k.App, scan, false); err != nil {
		k.Fatal(err)
	}
	found := k.DB.Find("image_scans", scan.ID()).Map("candidates")
	return found, summary(found)
}

func summary(found Fields) string {
	out := []string{store.String(found["status"])}
	if found["error"] != nil {
		out[0] += "/" + store.String(found["error"])
	}
	for _, e := range entries(found) {
		_, tag, _ := strings.Cut(store.String(e["ref"]), ":")
		text := store.String(e["kind"]) + ":" + tag
		if e["better"] == true {
			text += "+"
		}
		if e["digest"] == nil {
			text += "?"
		}
		out = append(out, text)
	}
	return strings.Join(out, " ")
}

func TestCandidates(t *testing.T) {
	k := newKit(t)
	r := k.application("dockerimage", Fields{"docker_registry_image_name": "nginx", "docker_registry_image_tag": "1.21.0"})
	sbom := k.DB.Create("image_sboms", Fields{"server_id": 0, "image_id": id(1), "platform": "linux/amd64", "packages": []any{}, "last_used_at": store.Now()})
	scanned := func(raw, ref string) *store.Row {
		k.DB.Exec("DELETE FROM image_scans")
		return k.scanOf(r, 1, raw, Fields{"image_ref": ref, "image_sbom_id": sbom.ID()})
	}
	scan := scanned(find("Ka", "b"), "nginx:1.21.0")
	for n, tag := range []string{"1.21.0", "1.21.6", "1.29.1", "2.3.0"} {
		k.registry["docker.io/library/nginx:"+tag], k.registry["nginx:"+tag] = id(n+1), id(n+1)
	}
	k.tags = "1.21.0\n1.21.6\n1.29.1\n2.3.0\nlatest\n1.29.1-perl"
	used := func() int64 {
		return store.ToInt(k.DB.Value("SELECT image_candidate_scans_today FROM server_settings WHERE server_id = 0"))
	}
	for _, tc := range []struct {
		name, patch, line, major string
		want                     string
		scans                    int64
	}{
		{"the patch is better", "", "", "", "ok line:1.21.6+ major:2.3.0?", 1},
		{"the line is better", find("Kz"), "", "", "ok line:1.21.6 line:1.29.1+ major:2.3.0?", 1},
		{"nothing is better", find("Kz"), find("Ka", "b"), "", "no_better line:1.21.6 line:1.29.1 major:2.3.0?", 0},
	} {
		k.findings[id(2)], k.findings[id(3)], k.findings[id(4)] = tc.patch, tc.line, tc.major
		before := used()
		_, got := k.check(scan)
		k.same(tc.name, got, tc.want)
		k.same(tc.name+": new images", used()-before, tc.scans)
	}
	k.same("fixes", texts(entries(k.DB.Find("image_scans", scan.ID()).Map("candidates"))[1]["fixed_ids"]), []string{})
	k.same("fresh", needsCheck(k.DB, k.DB.Find("image_scans", scan.ID())), false)
	k.DB.Exec("DELETE FROM image_sboms WHERE id != ?", sbom.ID())

	// A newer build of the same tag, and the limits of a day.
	k.registry["nginx:1.21.0"], k.registry["docker.io/library/nginx:1.21.0"] = id(9), id(9)
	k.findings[id(2)], k.findings[id(9)] = find("Ka", "b"), find("b")
	_, got := k.check(scan)
	k.same("newer build", got, "ok same_tag:1.21.0+ line:1.21.6 line:1.29.1 major:2.3.0?")
	settings := k.DB.One("server_settings", "server_id = 0")
	k.DB.Exec("DELETE FROM image_sboms WHERE id != ?", sbom.ID())
	k.DB.Update(settings, Fields{"image_candidate_scans_today": dailyScans, "image_candidate_scans_date": store.Now().Format(time.DateOnly)})
	_, got = k.check(scan)
	k.same("daily limit", got, "failed/daily_limit major:2.3.0?")
	k.DB.Update(settings, Fields{"image_candidate_scans_date": store.Now().AddDate(0, 0, -1).Format(time.DateOnly)})
	_, got = k.check(scan)
	k.same("next day", got, "ok same_tag:1.21.0+ line:1.21.6 line:1.29.1 major:2.3.0?")
	k.DB.Exec("DELETE FROM image_sboms WHERE id != ?", sbom.ID())
	k.free = 1 << 20
	_, got = k.check(scan)
	k.same("disk", got, "failed/disk major:2.3.0?")
	k.free = 100 << 30

	// The newest major version is only looked at when nothing else helps.
	k.registry["nginx:1.21.0"] = id(1)
	k.tags, k.findings[id(4)] = "1.21.0\n2.3.0", ""
	found, got := k.check(scan)
	k.same("major", got, "no_better major:2.3.0")
	k.same("major fixes", entries(found)[0]["fixes_problems"], true)

	// Versions that cannot be compared.
	for ref, want := range map[string]string{"nginx:alpine": "cannot_compare", "nginx@" + id(1): "cannot_compare"} {
		k.registry[ref] = id(1)
		_, got = k.check(scanned(find("Ka"), ref))
		k.same(ref, got, want)
	}

	// An application that Jangada builds, and an image without problems, need no check.
	k.same("no problems", needsCheck(k.DB, scanned("", "nginx:1.21.0")), false)
	k.same("old system", needsCheck(k.DB, scanned(oldSystem, "nginx:1.21.0")), true)
	k.DB.Update(r, Fields{"build_pack": "nixpacks"})
	k.same("built", needsCheck(k.DB, scanned(find("Ka"), "nginx:1.21.0")), false)
}

func TestCandidateRegistry(t *testing.T) {
	k := newKit(t)
	r := k.application("dockerimage", Fields{"docker_registry_image_name": "ghcr.io/a/b", "docker_registry_image_tag": "1.0"})
	sbom := k.DB.Create("image_sboms", Fields{"server_id": 0, "image_id": id(1), "platform": "linux/amd64", "packages": []any{}, "last_used_at": store.Now()})
	config, refuse := "", ""
	k.machine.Remote.Reply = func(text string) remote.Result {
		if strings.Contains(text, "/.docker/config.json") && !strings.Contains(text, "coolify-scan") {
			return remote.Result{Stdout: config}
		}
		if refuse != "" && strings.Contains(text, "coolify-scan-exit tags") && !strings.Contains(text, "DOCKER_CONFIG=/auth") {
			return remote.Result{Stdout: refuse}
		}
		return k.reply(text)
	}
	k.tags = "1.0"
	k.registry["ghcr.io/a/b:1.0"], k.registry["nginx:1.0"] = id(1), id(1)
	const failed = "coolify-scan-exit tags 1 0\ncoolify-scan-payload\n"
	for _, tc := range []struct{ name, ref, refuse, config, want string }{
		{"anonymous", "ghcr.io/a/b:1.0", "", `{"auths":{"ghcr.io":{"auth":"dTpw"}}}`, "no_better"},
		{"login", "ghcr.io/a/b:1.0", failed, `{"auths":{"ghcr.io":{"auth":"dTpw"}}}`, "no_better"},
		{"no login", "ghcr.io/a/b:1.0", failed, "", "auth_required/registry_auth"},
		{"helper", "ghcr.io/a/b:1.0", failed, `{"credHelpers":{"ghcr.io":"x"}}`, "auth_required/registry_auth"},
		{"official image", "nginx:1.0", failed, "", "failed/registry"},
		{"certificate", "ghcr.io/a/b:1.0", "coolify-scan-tls tags\n" + failed, "", "failed/registry_tls"},
	} {
		k.DB.Exec("DELETE FROM image_scans")
		scan := k.scanOf(r, 1, find("Ka"), Fields{"image_ref": tc.ref, "image_sbom_id": sbom.ID()})
		refuse, config = tc.refuse, tc.config
		k.Calls()
		_, got := k.check(scan)
		k.same(tc.name, got, tc.want)
		if read := strings.Contains(strings.Join(k.Calls(), "\n"), `cat "$HOME/.docker/config.json"`); read != (tc.refuse != "" && tc.name != "certificate") {
			t.Error(tc.name, "read the login:", read)
		}
	}

	// Another scan delays the job; on the last try the result says so.
	k.tags, refuse = "1.0\n1.1", ""
	k.registry["ghcr.io/a/b:1.1"] = id(2)
	scan := k.scanOf(r, 3, find("Ka"), Fields{"image_ref": "ghcr.io/a/b:1.0", "image_sbom_id": sbom.ID()})
	release, _ := acquire(t.Context(), k.App, k.host(), 0)
	defer release()
	checkCandidates(k.App, scan)
	checkCandidates(k.App, scan)
	k.same("one job", k.queued("refresh_candidates"), 1)
	var later app.Later
	if err := k.job(candidatesJob, Fields{"scan": scan.ID()}, 1); !errors.As(err, &later) || !k.DB.Find("image_scans", scan.ID()).Null("candidates") {
		t.Error(err)
	}
	if err := k.job(candidatesJob, Fields{"scan": scan.ID()}, attempts); err != nil {
		t.Error(err)
	}
	k.same("last try", k.DB.Find("image_scans", scan.ID()).Map("candidates")["error"], "lock_busy")
}

func TestCandidateQueue(t *testing.T) {
	k := newKit(t)
	r := k.application("dockerfile", Fields{"dockerfile": "FROM alpine:3"})
	row := k.scanOf(r, 1, find("Ka"), Fields{"builds_image": true})
	checkCandidates(k.App, row)
	k.same("built locally", k.queued("refresh_candidates"), 0)
	k.DB.Update(row, Fields{"base_image_ref": "alpine:3"})
	checkCandidates(k.App, k.DB.Find("image_scans", row.ID()))
	k.same("check base", k.queued("refresh_candidates"), 1)
	k.DB.Update(row, Fields{"candidates": Fields{"status": "ok", "checked_at": store.Now().Format(time.RFC3339), "base": Fields{"status": "ok"}}})
	if err := k.job(candidatesJob, Fields{"scan": row.ID()}, 1); err != nil || k.ran() != "" {
		t.Fatal("repeated recent check", err, k.ran())
	}
}

func TestBaseCandidates(t *testing.T) {
	k := newKit(t)
	r := k.application("dockerfile", Fields{"dockerfile": "FROM node:20.1-alpine"})
	sbom := k.DB.Create("image_sboms", Fields{"server_id": 0, "image_id": id(1), "platform": "linux/amd64", "packages": []any{}, "last_used_at": store.Now()})
	k.registry["node:20.1-alpine"], k.registry["node:20.9-alpine"], k.registry["node:lts"] = id(5), id(6), id(5)
	k.findings[id(5)] = find("Ka")
	for _, tc := range []struct{ name, base, tags, newer, want, of string }{
		{"newer", "node:20.1-alpine", "20.1-alpine\n20.9-alpine", "", "ok line:20.9-alpine+", "[Ka]"},
		{"not better", "node:20.1-alpine", "20.1-alpine\n20.9-alpine", find("Kq"), "no_better line:20.9-alpine", "[Ka]"},
		{"newest", "node:20.1-alpine", "20.1-alpine", "", "no_better", "[Ka]"},
		{"no version", "node:lts", "", "", "cannot_compare", "[Ka]"},
		{"digest", "node@" + id(5), "", "", "cannot_compare", "[Ka]"},
		{"unknown", "node:7.7", "7.7", "", "failed/registry", "[]"},
	} {
		k.DB.Exec("DELETE FROM image_scans")
		scan := k.scanOf(r, 1, find("Ka", "own"), Fields{"image_ref": "x:1", "image_sbom_id": sbom.ID(), "base_image_ref": tc.base, "builds_image": true})
		k.tags, k.findings[id(6)] = tc.tags, tc.newer
		found, got := k.check(scan)
		base, _ := found["base"].(Fields)
		k.same(tc.name, []any{got, summary(base), texts(base["attributable_ids"]), base["image"]}, []any{"skipped", tc.want, tc.of, tc.base})
	}
}

func better(kind, ref, digest string, fixed ...any) Fields {
	return Fields{"ref": ref, "digest": digest, "kind": kind, "better": true, "fixed_ids": fixed}
}

func found(status string, entries ...any) Fields {
	return Fields{"status": status, "entries": entries, "checked_at": store.Now().Format(time.RFC3339)}
}

func TestActions(t *testing.T) {
	k := newKit(t)
	db := k.database("nginx:1.21")
	image := k.application("dockerimage", Fields{"docker_registry_image_name": "nginx", "docker_registry_image_tag": "1.21"})
	file := k.application("dockerfile", nil)
	pack := k.application("nixpacks", nil)
	npm := `{"id":"n","pkg":"lodash","ver":"3.1","sev":"high","kev":true,"fix":"fixed","sugg":"4.2","type":"npm"}` + "\n"
	fromBase := func(status string, ids []any, entries ...any) Fields {
		b := found(status, entries...)
		b["image"], b["attributable"], b["attributable_ids"] = "node:20", len(ids), ids
		return Fields{"status": "skipped", "base": b}
	}
	for _, tc := range []struct {
		name            string
		r               *store.Row
		raw             string
		candidates      Fields
		status, actions string
	}{
		{"newer version", db, find("Ka", "b"), found("ok", better("line", "nginx:1.29", id(2), "KA")), "update_now", "*Update to 1.29."},
		{"newer build", db, find("Ka"), found("ok", better("same_tag", "nginx:1.21", id(2), "Ka")), "update_now", "*Pull the newer build of nginx:1.21 and restart."},
		{"serious", db, find("b"), found("ok", better("line", "nginx:1.29", id(2), "b")), "update_available", "*Update to 1.29."},
		{"no version helps", db, find("Ka"), found("no_better"), "no_fix", ""},
		{"never a major version", db, find("Ka"), found("ok", better("major", "nginx:2", id(2), "Ka")), "no_fix", ""},
		{"another repository", db, find("Ka"), found("ok", better("line", "evil:1.29", id(2), "Ka")), "no_fix", ""},
		{"nothing relevant", db, find("mx"), nil, "ok", ""},
		{"old system", db, oldSystem, found("ok", better("line", "nginx:1.29", id(2))), "update_available", "*Update to 1.29."},
		{"not checked", db, find("Ka"), nil, "check_needed versions_unchecked", ""},
		{"check failed", db, find("Ka"), Fields{"status": "failed", "error": "registry"}, "check_needed versions_unchecked", ""},
		{"login needed", db, find("Ka"), found("auth_required"), "no_fix", ""},
		{"own image", image, find("Ka") + npm, found("no_better"), "update_now", "Upgrade lodash to 4.2 or later, then redeploy. This is a major version change. Check for breaking changes.|Rebuild the image in your CI, then redeploy."},
		{"new base", file, find("Ka"), fromBase("ok", []any{"Ka"}, better("line", "node:22", id(2), "Ka")), "update_now", "Change the base image to node:22 in your Dockerfile, then redeploy."},
		{"base without a fix", file, find("Ka"), fromBase("no_better", []any{"Ka"}), "no_fix", ""},
		{"rebuild", file, find("Ka"), fromBase("no_better", []any{}), "update_now", "*Rebuild without cache to get the fixed system packages."},
		{"base unknown", file, find("Ka"), nil, "check_needed versions_unchecked", ""},
		{"builder", pack, find("Ka"), nil, "no_fix", ""},
		{"package of a builder image", pack, npm, nil, "update_now", "Upgrade lodash to 4.2 or later, then redeploy. This is a major version change. Check for breaking changes."},
	} {
		k.DB.Exec("DELETE FROM image_scans")
		more := Fields{"candidates": tc.candidates, "builds_image": tc.r != db && tc.r.Str("name") == "web"}
		if tc.r == file {
			more["base_image_ref"] = "node:20"
		}
		got := Load(k.DB, 0, func() *store.Row { k.scanOf(tc.r, 1, tc.raw, more); return tc.r }())
		var sentences []string
		for _, x := range got.Actions {
			text := x.Sentence
			if x.Button {
				text = "*" + text
			}
			sentences = append(sentences, text)
		}
		status := strings.TrimSpace(store.String(got.Security["status"]) + " " + store.String(got.Security["check_reason"]))
		k.same(tc.name, []any{status, strings.Join(sentences, "|")}, []any{tc.status, tc.actions})
	}
}

func TestHeadlines(t *testing.T) {
	k := newKit(t)
	r := k.database("nginx:1.21")
	pack := k.application("nixpacks", nil)
	fix := found("ok", better("line", "nginx:1.29", id(2), "Ka", "b"))
	for _, tc := range []struct {
		name string
		r    *store.Row
		raw  string
		more Fields
		want string
	}{
		{"update now", r, find("Ka"), Fields{"candidates": fix}, "This image has a security problem that attackers are using. Update to 1.29 to fix it."},
		{"likely", r, `{"id":"Ka","sev":"high","epss":0.5}`, Fields{"candidates": fix}, "This image has a security problem that attackers are likely to use. Update to 1.29 to fix it."},
		{"update", r, find("b"), Fields{"candidates": fix}, "Update to 1.29. This fixes 1 serious problem (1 high). Attackers are not known to use it."},
		{"two of three", r, find("Ka", "Kb", "Kx"), Fields{"candidates": found("ok", better("line", "nginx:1.29", id(2), "Ka", "Kb"), better("same_tag", "nginx:1.21", id(3), "Kx"))}, "This image has 3 security problems that attackers are using. Update to 1.29 to fix 2 of them."},
		{"no fix", r, `{"id":"Kc","sev":"high","kev":true}`, Fields{"candidates": found("no_better")}, "This image has a security problem that attackers are using, and no fixed version exists yet. Jangada checks every day and tells you when a fix is out. Until then, limit who can reach this database, or ignore the problem if the affected part is not used."},
		{"fix not in the image", r, find("Kc"), Fields{"candidates": found("no_better")}, "This image has a security problem that attackers are using. The fix is not in the newest nginx 1.x image yet. Until then, limit access to this database, or ignore the problem if the part is not used."},
		{"builder", pack, find("Kc"), Fields{"builds_image": true}, "This image has a security problem that attackers are using. A fix exists, but it reaches this app only with a builder update"},
		{"fine", r, "", nil, "No action needed."},
		{"stale", r, "", Fields{"scanned_at": store.Now().AddDate(0, 0, -3)}, "Jangada needs to check this image again: the last check was 3 days ago."},
		{"old database", r, "", Fields{"grype_db_built_at": store.Now().AddDate(0, 0, -6)}, "the vulnerability database is out of date."},
		{"cut", r, "", Fields{"summary": Fields{"truncated": true}}, "the scan result was too large to read completely."},
		{"other image", r, "", Fields{"image_ref": "nginx:1.20"}, "the running image is not the checked image."},
		{"failed", r, "", Fields{"status": "failed"}, "This image has not been scanned yet."},
	} {
		k.DB.Exec("DELETE FROM image_scans")
		k.scanOf(tc.r, 1, tc.raw, tc.more)
		got := store.String(Load(k.DB, 0, tc.r).Security["action"])
		if _, cards := Load(k.DB, 0, tc.r).Cards(k.DB); len(cards) == 1 {
			got = cards[0].Lines[0]
		}
		if !strings.Contains(got, tc.want) {
			t.Errorf("%s: %s", tc.name, got)
		}
	}
}

// A result for a part of the images is not enough for a status.
func TestUncheckedImages(t *testing.T) {
	k := newKit(t)
	r := k.application("dockercompose", Fields{"docker_compose_raw": "services:\n  a:\n    image: nginx:1.21\n  b:\n    image: redis:7\n", "compose_parsing_version": "5"})
	q := k.deployment(r, "finished", nil)
	k.scanOf(r, 1, "", Fields{"deployment_queue_id": q.ID()})
	k.same("one of two", Load(k.DB, 0, r).Security["action"], "Check again: 1 of 2 images were checked.")
	k.scanOf(r, 2, "", Fields{"deployment_queue_id": q.ID(), "image_ref": "redis:7"})
	k.same("both", Load(k.DB, 0, r).Security["status"], "ok")
	k.scanOf(r, 3, "", Fields{"deployment_queue_id": q.ID(), "image_ref": "busybox:1", "status": "failed"})
	k.same("one failed", Load(k.DB, 0, r).Security["action"], "Check again: 2 of 3 images were checked.")
}

// A problem that stays after a build without cache needs a change of the Dockerfile.
func TestRebuildDidNotHelp(t *testing.T) {
	k := newKit(t)
	r := k.application("dockerfile", nil)
	action := func(force ...bool) string {
		k.DB.Exec("DELETE FROM image_scans")
		for n, forced := range force {
			q := k.deployment(r, "finished", Fields{"force_rebuild": forced})
			k.scanOf(r, n+1, find("Ka"), Fields{"deployment_queue_id": q.ID(), "builds_image": true, "image_ref": "x:latest", "scanned_at": store.Now().Add(time.Duration(n) * time.Second)})
		}
		return Load(k.DB, 0, r).Actions[0].Type
	}
	k.same("with cache", action(false, false), "rebuild")
	k.same("first build", action(true), "rebuild")
	k.same("without cache", action(false, true), "upgrade_in_dockerfile")
	k.same("later with cache", action(false, true, false), "upgrade_in_dockerfile")
}

func first(r Ref, _ error) Ref { return r }
