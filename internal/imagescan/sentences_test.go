package imagescan

import (
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zontaggio/jangada/internal/store"
)

// The status of one image as the rules leave it.
func needsUpdate(open int, x *Action) *state {
	x.signal = max(x.signal, 1)
	return &state{ref: "postgres:16.1-alpine", images: 1, scanned: 1, checked: store.Now(), signalled: x.signal, known: x.signal, open: open, actions: []*Action{x}}
}

func canUpdate(open, critical, high, medium int, x *Action) *state {
	x.critical, x.high, x.medium = critical, high, medium
	return &state{ref: "postgres:16.1-alpine", images: 1, scanned: 1, checked: store.Now(), relevant: critical + high + medium, open: open, actions: []*Action{x}}
}

func to(tag string) *Action { return &Action{Type: "update_image", Sentence: "Update to " + tag + "."} }

func pull(again string) *Action {
	return &Action{Type: "pull_latest", Sentence: "Pull the newer build of postgres:16-alpine and " + again + "."}
}

const (
	newTag       = "16.4-alpine"
	redeployPull = "A newer build of this image fixes it. Redeploy this app to pull it."
	fixedNoted   = " Jangada scanned it 2 hours ago: it fixes these problems and adds none that attackers use."
)

func TestSentences(t *testing.T) {
	k := newKit(t)
	db := k.database("mysql:8.0")
	scan := func(raw string, more Fields) *store.Row {
		k.DB.Exec("DELETE FROM image_scans")
		return k.scanOf(db, 1, raw, more)
	}
	some := func(n, first int) *state {
		x := to(newTag)
		s := needsUpdate(0, x)
		s.signalled, s.known, x.signal = n, n, first
		return s
	}
	likely := func(s *state) *state { s.known, s.openKnown = 0, 0; return s }
	eol := func(s *state) *state {
		s.eol, s.actions[0].eol = Fields{"name": "alpine", "version": "3.16", "fixed": true}, true
		return s
	}
	const using, use = "This image has a security problem that attackers are using. ", " Attackers are not known to use them."
	upgrade := &Action{Type: "upgrade_package", Sentence: "Upgrade lodash to 5.0.0 or later, then redeploy." + majorNote}
	for _, tc := range []struct {
		name string
		s    *state
		want string
	}{
		{"one", some(1, 1), using + "Update to 16.4-alpine to fix it."},
		{"three", some(3, 3), "This image has 3 security problems that attackers are using. Update to 16.4-alpine to fix them."},
		{"two of three", some(3, 2), "This image has 3 security problems that attackers are using. Update to 16.4-alpine to fix 2 of them."},
		{"likely", likely(some(2, 2)), "This image has 2 security problems that attackers are likely to use. Update to 16.4-alpine to fix them."},
		{"rebuild", needsUpdate(0, &Action{Type: "rebuild", Sentence: "Rebuild without cache to get the fixed system packages."}), using + "Rebuild without cache to get the fixed system packages."},
		{"own", needsUpdate(0, &Action{Type: "update_image", Sentence: ownText}), using + ownText},
		{"compose", needsUpdate(0, &Action{Type: "update_image", Sentence: "Change the version to 2.10.4 in the compose file of this app, then redeploy."}), using + "Change the version to 2.10.4 in the compose file of this app, then redeploy."},
		{"merged", needsUpdate(0, &Action{Type: "update_image", signal: 2, Sentence: "Update n8n and n8n runners to 2.10.4."}), "This image has 2 security problems that attackers are using. Update n8n and n8n runners to 2.10.4 to fix them."},
		{"pull", needsUpdate(0, pull("restart")), using + "A newer build of this image fixes it. Pull it and restart."},
		{"pull and redeploy", needsUpdate(0, pull("redeploy")), using + "A newer build of this image fixes it. Pull it and redeploy."},
		{"redeploy to pull", needsUpdate(0, &Action{Type: "pull_latest", Sentence: redeployPull}), using + redeployPull},
		{"pull own", needsUpdate(0, &Action{Type: "pull_latest", Sentence: ownText}), using + ownText},
		{"pull for three", needsUpdate(0, &Action{Type: "pull_latest", signal: 3, Sentence: pull("restart").Sentence}), "This image has 3 security problems that attackers are using. A newer build of this image fixes them. Pull it and restart."},
		{"off an old system", eol(needsUpdate(0, to(newTag))), using + "Update to 16.4-alpine to fix it. It moves off Alpine 3.16, which no longer gets security fixes."},

		{"serious", canUpdate(0, 1, 2, 0, to(newTag)), "Update to 16.4-alpine. This fixes 3 serious problems (1 critical, 2 high)." + use},
		{"one high", canUpdate(0, 0, 1, 0, to(newTag)), "Update to 16.4-alpine. This fixes 1 serious problem (1 high). Attackers are not known to use it."},
		{"critical", canUpdate(0, 2, 0, 0, to(newTag)), "Update to 16.4-alpine. This fixes 2 serious problems (2 critical)." + use},
		{"mixed", canUpdate(0, 1, 3, 2, to(newTag)), "Update to 16.4-alpine. This fixes 6 problems (1 critical, 3 high, 2 medium)." + use},
		{"one medium", canUpdate(0, 0, 0, 1, to(newTag)), "Update to 16.4-alpine. This fixes 1 problem (1 medium). Attackers are not known to use it."},
		{"an exploited one stays", canUpdate(1, 1, 2, 0, to(newTag)), "Update to 16.4-alpine. This fixes 3 serious problems (1 critical, 2 high)."},
		{"newer build", canUpdate(0, 1, 2, 0, pull("restart")), "A newer build of this image is available. Pull it and restart. This fixes 3 serious problems (1 critical, 2 high)." + use},
		{"newer build of a compose app", canUpdate(0, 1, 2, 0, &Action{Type: "pull_latest", Sentence: redeployPull}), "A newer build of this image is available. Redeploy this app to pull it. This fixes 3 serious problems (1 critical, 2 high)." + use},
		{"newer Jangada", canUpdate(0, 1, 2, 0, &Action{Type: "pull_latest", Sentence: ownText}), ownText + " This fixes 3 serious problems (1 critical, 2 high)." + use},
		{"major version", canUpdate(0, 1, 0, 0, upgrade), "Upgrade lodash to 5.0.0 or later, then redeploy. This fixes 1 serious problem (1 critical)." + majorNote + " Attackers are not known to use it."},
		{"update off an old system", eol(canUpdate(0, 1, 2, 0, to(newTag))), "Update to 16.4-alpine. This fixes 3 serious problems (1 critical, 2 high). It moves off Alpine 3.16, which no longer gets security fixes." + use},
	} {
		k.same(tc.name, tc.s.headline("this app"), tc.want)
	}
	stays := canUpdate(0, 1, 2, 0, to(newTag))
	stays.eol = Fields{"name": "alpine", "version": "3.16", "fixed": false}
	k.same("the old system stays", []any{strings.Contains(stays.headline("this app"), "no longer gets"), stays.lines()}, []any{false, []string{"Alpine 3.16 no longer gets security fixes."}})

	// What an update leaves.
	known := func(n int, s *state) *state { s.openKnown = n; return s }
	noFix := func(n int) *state {
		return &state{owner: db, images: 1, scanned: 1, checked: store.Now(), open: n, openKnown: n}
	}
	for want, s := range map[string]*state{
		"One more problem that attackers are using has no fix yet.":         known(1, needsUpdate(1, to(newTag))),
		"3 more problems that attackers are using have no fix yet.":         known(1, needsUpdate(3, to(newTag))),
		"2 more problems that attackers are using have no fix yet.":         known(1, canUpdate(2, 1, 0, 0, to(newTag))),
		"One more problem that attackers are likely to use has no fix yet.": needsUpdate(1, to(newTag)),
		"3 more problems that attackers are likely to use have no fix yet.": canUpdate(3, 1, 0, 0, to(newTag)),
	} {
		k.same("left", s.lines(), []string{want})
	}
	k.same("nothing left", []any{needsUpdate(0, to(newTag)).lines(), noFix(1).lines(), (&state{}).lines()}, []any{[]string{}, []string{}, []string{}})

	// Each reason for another check, also one that this version does not know.
	partly := &state{images: 3, scanned: 1, checked: store.Now()}
	old := &state{images: 1, scanned: 1, checked: store.Now().AddDate(0, 0, -4)}
	k.same("part", partly.headline(""), "Jangada needs to check this image again: 1 of 3 images were checked.")
	k.same("old", old.headline(""), "Jangada needs to check this image again: the last check was 4 days ago.")
	for reason, want := range map[string]string{"db_outdated": "the vulnerability database is out of date", "image_changed": "the running image is not the checked image", "versions_unchecked": "Jangada has not checked for newer versions yet", "something_new": "the last check is incomplete"} {
		k.same(reason, partly.why(reason), want)
	}
	k.same("no date", ago(time.Time{}), "a while ago")
	for want, past := range map[string]time.Duration{"30 seconds ago": 30 * time.Second, "1 minute ago": 90 * time.Second, "5 hours ago": 5 * time.Hour, "2 weeks ago": 15 * 24 * time.Hour, "1 month ago": 40 * 24 * time.Hour} {
		k.same("ago", ago(store.Now().Add(-past)), want)
	}
	k.same("more", []string{whyMore(0), whyMore(1), whyMore(4)}, []string{"", "and 1 more problem that this update fixes", "and 4 more problems that this update fixes"})
	k.same("images", []string{needingUpdate(2, 3), needingUpdate(1, 3), needingUpdate(0, 3)}, []string{"2 of 3 images need an update", "1 of 3 images needs an update", ""})
	k.same("digest", shortDigest("nginx@sha256:3f1a2b4c5d6e7f8091a2b3c4d5e6f708"), "3f1a2b4c5d6e")

	// A list names each image.
	for want, s := range map[string]*state{
		"postgres:16.1-alpine has a security problem that attackers are using. Update to 16.4-alpine to fix it.":             needsUpdate(0, to(newTag)),
		"postgres:16.1-alpine has 2 security problems that attackers are using. Update to 16.4-alpine to fix them.":          some(2, 2),
		"postgres:16.1-alpine has a security problem that attackers are using. A newer build fixes it. Pull it and restart.": needsUpdate(0, pull("restart")),
		"postgres:16.1-alpine has a newer build that fixes a critical problem.":                                              canUpdate(0, 1, 0, 0, pull("restart")),
		"postgres:16.1-alpine has a newer build that fixes 2 critical problems.":                                             canUpdate(0, 2, 0, 0, pull("restart")),
		"postgres:16.1-alpine has a newer build that fixes a serious problem. Redeploy this app to pull it.":                 canUpdate(0, 0, 1, 0, &Action{Type: "pull_latest", Sentence: redeployPull}),
		"postgres:16.1-alpine has 3 serious problems (1 critical, 2 high). Update to 16.4-alpine to fix them.":               canUpdate(0, 1, 2, 0, to(newTag)),
		"postgres:16.1-alpine has a medium problem. Update to 16.4-alpine to fix it.":                                        canUpdate(0, 0, 0, 1, to(newTag)),
		"postgres:16.1-alpine has 2 medium problems. Update to 16.4-alpine to fix them.":                                     canUpdate(0, 0, 0, 2, to(newTag)),
		"postgres:16.1-alpine has 6 problems (1 critical, 3 high, 2 medium). Update to 16.4-alpine to fix them.":             canUpdate(0, 1, 3, 2, to(newTag)),
		"postgres:16.1-alpine needs no action.":                                                                              {ref: "postgres:16.1-alpine", images: 1, scanned: 1, checked: store.Now()},
		"postgres:16.1-alpine has not been checked yet.":                                                                     {ref: "postgres:16.1-alpine"},
		"postgres:16.1-alpine needs another check: the running image is not the checked image.":                              {ref: "postgres:16.1-alpine", images: 1, scanned: 1, checked: store.Now(), reasons: []string{"image_changed"}},
	} {
		k.same("in a list", s.sentence(), want)
	}
	k.same("no attacks", []any{canUpdate(0, 1, 2, 0, to(newTag)).advices(""), canUpdate(0, 1, 0, 0, to(newTag)).advices(""), canUpdate(1, 1, 0, 0, to(newTag)).advices(""), needsUpdate(0, to(newTag)).advices(""), (&state{}).advices("")},
		[]any{[]string{"No known attacks on these problems."}, []string{"No known attacks on this problem."}, []string{}, []string{}, []string{}})
	k.same("until then", []any{noFix(1).advices("this app"), noFix(2).advices("this service")},
		[]any{[]string{"Until then, limit access to this app, or ignore the problem if the part is not used."}, []string{"Until then, limit access to this service, or ignore problems in unused parts."}})

	// An image that Jangada builds has only a commit as its tag.
	const built = "k8s0w4c:3f2a1c9e8b7d6a5f4e3d2c1b0a9f8e7d6c5b4a39"
	for _, tc := range []struct {
		pack   string
		builds bool
		want   string
	}{{"dockerfile", true, "This app"}, {"nixpacks", true, "This app"}, {"dockercompose", true, "This app"}, {"dockerimage", true, built}, {"dockercompose", false, built}} {
		app := k.application(tc.pack, nil)
		s := needsUpdate(0, to(newTag))
		s.owner, s.ref, s.scan = app, built, k.scanOf(app, 1, "", Fields{"image_ref": built, "builds_image": tc.builds})
		k.same(tc.pack, s.sentence(), tc.want+" has a security problem that attackers are using. Update to 16.4-alpine to fix it.")
	}

	// Without a better version, the stored findings and checks tell what is known about a fix.
	finding := func(id, fixed string) string {
		out := `{"id":"` + id + `","pkg":"openssl","ver":"3.5.8","sev":"high","kev":true,"type":"rpm"`
		if fixed != "" {
			out += `,"fix":"fixed","sugg":"` + fixed + `"`
		}
		return out + "}\n"
	}
	hoursAgo := func(n int) string { return store.Now().Add(-time.Duration(n) * time.Hour).Format(time.RFC3339) }
	check := func(status string, entries ...any) Fields {
		return Fields{"status": status, "checked_at": hoursAgo(3), "entries": entries}
	}
	worse := func(kind, ref string, fixed ...any) Fields {
		return Fields{"kind": kind, "ref": ref, "better": false, "fixed_ids": fixed}
	}
	const one, two = "CVE-2024-6119", "CVE-2024-0001"
	const runs = "Jangada checked Docker Hub 3 hours ago: you already run the newest 8.x version."
	const included = " The problem is in openssl. Fixed versions exist, but the image does not include them yet."
	const major = ", a new major version, fixes it. Jangada does not change major versions for you, because they can need a data migration or code changes: read its upgrade notes first."
	for _, tc := range []struct {
		name, raw, ref string
		check          Fields
		sentence       string // after "that attackers are using. "
		source         string
	}{
		{"no fixed package", finding(one, ""), "mysql:8.0", check("no_better"), noFixYet, runs + " The problem is in openssl, and no fixed version of it exists yet."},
		{"runs the newest", finding(one, "3.5.9"), "mysql:8.0", check("no_better"), "The fix is not in the newest mysql 8.x image yet.", runs + included},
		{"two packages", finding(one, "3.5.9") + strings.Replace(finding(one, "3.5.9"), "openssl", "openssl-libs", 1), "mysql:8.0", check("no_better"), "The fix is not in the newest mysql 8.x image yet.", runs + included},
		{"newer without the fix", finding(one, "3.5.9"), "mysql:8.0", check("no_better", worse("line", "mysql:8.4")), "The fix is not in the newest mysql 8.x image yet.", "Jangada checked Docker Hub 3 hours ago: 8.4 is newer, but not better." + included},
		{"newer with the fix", finding(one, "3.5.9"), "mysql:8.0", check("no_better", worse("line", "mysql:8.4", one)), "The image does not include the fix yet.", "Jangada checked Docker Hub 3 hours ago: 8.4 is newer, but not better." + included},
		{"two newer", finding(one, ""), "quay.io/keycloak/keycloak:26.0", check("no_better", worse("same_tag", "quay.io/keycloak/keycloak:26.0"), worse("line", "quay.io/keycloak/keycloak:26.4")), noFixYet,
			"Jangada checked Quay 3 hours ago: a newer build of 26.0 and 26.4 are newer, but not better. The problem is in openssl, and no fixed version of it exists yet."},
		{"no version in the tag", finding(one, "3.5.9"), "mysql:latest", check("no_better"), "The image does not include the fix yet.", "Jangada checked Docker Hub 3 hours ago: you already run the newest build of latest." + included},
		{"not checked", finding(one, "3.5.9") + finding(two, "3.5.9"), "mysql:8.0", Fields{"status": "auth_required"}, "The image does not include the fixes yet.", ""},
		{"one of two", finding(one, "3.5.9") + finding(two, ""), "mysql:8.0", check("no_better"), "The image does not include some of the fixes yet.",
			runs + " The problems are in openssl. Some of them have a fixed version that the image does not include yet."},
		{"major version", finding(one, ""), "mysql:8.0", check("no_better", Fields{"kind": "major", "ref": "mysql:26", "fixes_problems": true, "fixed_ids": []any{one}}), noFixYet,
			runs + " The problem is in openssl, and no fixed version of it exists yet. mysql:26" + major},
		{"major version for some", finding(one, "") + finding(two, ""), "mysql:8.0", check("no_better", Fields{"kind": "major", "ref": "mysql:26", "fixes_problems": true, "fixed_ids": []any{one}}), noFixYet,
			runs + " The problems are in openssl, and no fixed version of it exists yet. mysql:26" + strings.Replace(major, "fixes it", "fixes some of them", 1)},
		{"major version not better", finding(one, ""), "mysql:8.0", check("no_better", Fields{"kind": "major", "ref": "mysql:26", "fixes_problems": false, "fixed_ids": []any{one}}), noFixYet,
			runs + " The problem is in openssl, and no fixed version of it exists yet. The newest major version, mysql:26, is not better either."},
		{"major version fixes others", finding(one, ""), "mysql:8.0", check("no_better", Fields{"kind": "major", "ref": "mysql:26", "fixes_problems": true, "fixed_ids": []any{}}), noFixYet,
			runs + " The problem is in openssl, and no fixed version of it exists yet. The newest major version, mysql:26, is not better either."},
	} {
		k.DB.Update(db, Fields{"image": tc.ref})
		s := inspect(k.DB, scan(tc.raw, Fields{"image_ref": tc.ref, "candidates": tc.check}), db, Policy{})
		_, text, _ := strings.Cut(s.sentence(), "that attackers are using. ")
		k.same(tc.name, []string{text, s.provenance(nil)}, []string{tc.sentence, tc.source})
	}
	pack := k.application("nixpacks", nil)
	builder := inspect(k.DB, k.scanOf(pack, 1, find("Ka"), Fields{"builds_image": true, "candidates": check("ok")}), pack, Policy{})
	k.same("builder", []any{builder.sentence(), builder.advices("this app"), builder.provenance(nil), builder.security(nil)["action"]}, []any{"This app has a security problem that attackers are using. " + builderText, []string{}, "", "Needs a builder update in a Jangada release."})

	// Where a better version comes from.
	offer := func(kind, ref string, more Fields) Fields {
		e := Fields{"kind": kind, "ref": ref, "better": true, "fixed_ids": []any{"Ka"}, "scanned_at": hoursAgo(2)}
		for name, v := range more {
			e[name] = v
		}
		return e
	}
	for _, tc := range []struct {
		name, ref string
		entry     Fields
		want      string
	}{
		{"newer build", "postgres:16-alpine", offer("same_tag", "postgres:16-alpine", Fields{"added": 0}), "Docker Hub has a newer build of 16-alpine." + fixedNoted},
		{"adds three", "ghcr.io/n8n-io/n8n:1.68.0", offer("line", "ghcr.io/n8n-io/n8n:1.71.2", Fields{"added": 3}), "1.71.2 is the newest 1.x release on GitHub Container Registry." + fixedNoted + " It has 3 other problems that attackers are not known to use."},
		{"adds one", "ghcr.io/n8n-io/n8n:1.68.0", offer("line", "ghcr.io/n8n-io/n8n:1.71.2", Fields{"added": 1}), "1.71.2 is the newest 1.x release on GitHub Container Registry." + fixedNoted + " It has 1 other problem that attackers are not known to use."},
		{"old entry", "ghcr.io/n8n-io/n8n:1.68.0", offer("line", "ghcr.io/n8n-io/n8n:1.71.2", nil), "1.71.2 is the newest 1.x release on GitHub Container Registry." + fixedNoted},
		{"patch line", "mysql:8.0.40", offer("line", "mysql:8.0.45", nil), "8.0.45 is the newest 8.0.x release on Docker Hub." + fixedNoted},
	} {
		s := inspect(k.DB, scan(find("Ka"), Fields{"image_ref": tc.ref, "candidates": found("ok", tc.entry)}), db, Policy{})
		k.same(tc.name, s.provenance(s.actions[0]), tc.want)
	}
	file := k.application("dockerfile", nil)
	source := func(raw string, base Fields) string {
		k.DB.Exec("DELETE FROM image_scans")
		s := inspect(k.DB, k.scanOf(file, 1, raw, Fields{"builds_image": true, "base_image_ref": "node:20.11-alpine", "candidates": Fields{"status": "skipped", "base": base}}), file, Policy{})
		return s.provenance(s.actions[0])
	}
	k.same("base", source(find("Ka"), Fields{"image": "node:20.11-alpine", "status": "ok", "attributable": 1, "attributable_ids": []any{"Ka"}, "entries": []any{offer("line", "node:20.18-alpine", nil)}}), "node:20.18-alpine is the newest release of your base image."+fixedNoted)
	clean := Fields{"image": "node:20.11-alpine", "status": "no_better", "attributable": 0, "attributable_ids": []any{}}
	k.same("rebuild", source(find("Ka"), clean), "The current node:20.11-alpine image already has the fixed system packages.")
	k.same("package", source(`{"id":"n","pkg":"lodash","ver":"4.1","sev":"high","kev":true,"fix":"fixed","sugg":"4.17.21","type":"npm"}`, clean), "The advisory lists lodash 4.17.21 as the first fixed version.")
	nothing := inspect(k.DB, scan("", nil), db, Policy{})
	k.same("no stored check", nothing.provenance(to(newTag)), "")
	k.same("registry", []string{registryName("registry.example.com:5000/a/b:1"), registryName("Bad Image")}, []string{"registry.example.com:5000", "the registry"})

	// Before an update.
	to164 := func(image, tag string) *Action { return &Action{Type: "update_image", Image: image, Target: tag} }
	k.same("patch", to164("postgres:16.1-alpine", "16.4-alpine").Warning(db), "This is a patch release of PostgreSQL 16. Your data stays as it is. The database restarts and is unavailable for a few seconds.")
	k.same("patch with v", to164("postgres:v8.0.35", "v8.0.40").Warning(db), patchRelease("PostgreSQL", "8"))
	k.same("other tag", to164("postgres:latest", "16.4").Warning(db), "Check the release notes. Some updates need a data migration.")
}

// The page shows the sentences: one image explains itself, several have a row each.
func TestCards(t *testing.T) {
	k := newKit(t)
	r := k.application("dockercompose", Fields{"docker_compose_raw": "services:\n  proxy:\n    image: nginx:1.21\n  cache:\n    image: redis:7\n  mail:\n    image: mailpit:1\n", "compose_parsing_version": "5"})
	q := k.deployment(r, "finished", nil)
	raw := find("Ka", "b", "c", "d", "e")
	fix := better("line", "nginx:1.29", id(2), "Ka", "b", "c", "d", "e")
	k.scanOf(r, 1, raw, Fields{"deployment_queue_id": q.ID(), "candidates": found("ok", fix), "builds_image": false})
	k.scanOf(r, 2, find("Kx"), Fields{"deployment_queue_id": q.ID(), "image_ref": "redis:7", "builds_image": false})
	header, cards := Load(k.DB, 0, r).Cards(k.DB)
	var got []string
	for _, c := range cards {
		got = append(got, c.Name+" "+c.Label+": "+c.Lines[0])
	}
	k.same("rows", header+"\n"+strings.Join(got, "\n"), "1 of 3 images needs an update\nproxy Update now: nginx:1.21 has a security problem that attackers are using. Update to 1.29 to fix it.\ncache Check needed: redis:7 needs another check: Jangada has not checked for newer versions yet.\nmail Not checked: mailpit:1 has not been checked yet.")
	if x := cards[0]; len(x.Problems) != 3 || x.Problems[0]["id"] != "Ka" || x.More != "and 2 more problems that this update fixes" || !strings.HasPrefix(x.Source, "1.29 is the newest 1.x release on Docker Hub.") || x.Action == nil || x.Digest != shortDigest(id(1)) {
		t.Errorf("%+v", x)
	}
	checkCandidates(k.App, cards[1].Scan)
	if _, cards = Load(k.DB, 0, r).Cards(k.DB); cards[1].Label != "Checking" || cards[1].Lines[0] != "Jangada is checking for newer versions of redis:7." {
		t.Error(cards[1])
	}
}

// No sentence promises that something is safe.
func TestSentencesPromiseNothing(t *testing.T) {
	source, err := os.ReadFile("sentences.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range append(regexp.MustCompile(`"[^"\n]*"`).FindAllString(string(source), -1), ownText, builderText) {
		if strings.Contains(text, "—") || regexp.MustCompile(`(?i)\b(safe|secure)\b`).MatchString(text) {
			t.Error(text)
		}
	}
}
