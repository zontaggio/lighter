package imagescan

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/compose"
	"github.com/zontaggio/lighter/internal/store"
)

func (k *kit) offered(r *store.Row) *Action {
	k.Helper()
	x := Load(k.DB, 0, r).Actions
	if len(x) == 0 {
		k.Fatal("no action")
	}
	return x[0]
}

func started(*store.DB) error { return nil }

func TestUpdateImage(t *testing.T) {
	k := newKit(t)
	newer := Fields{"candidates": found("ok", better("line", "nginx:1.29", id(2), "Ka")), "builds_image": false}
	r := k.database("docker.io/library/nginx:1.21")
	k.scanOf(r, 1, find("Ka"), newer)
	x := k.offered(r)
	if err := Update(k.App, r, x, func(*store.DB) error { return app.Fail(409, "busy") }); err == nil || k.DB.Find(r.T.Name, r.ID()).Str("image") != "docker.io/library/nginx:1.21" {
		t.Error("the image changed without a start", err)
	}
	if err := Update(k.App, r, x, started); err != nil {
		t.Fatal(err)
	}
	k.same("the name stays as it was written", k.DB.Find(r.T.Name, r.ID()).Str("image"), "docker.io/library/nginx:1.29")
	if got := Load(k.DB, 0, k.DB.Find(r.T.Name, r.ID())); got.Security["check_reason"] != "image_changed" || k.offered(k.DB.Find(r.T.Name, r.ID())).Button {
		t.Error("an update of an image that no longer runs", got.Security)
	}

	image := k.application("dockerimage", Fields{"docker_registry_image_name": "nginx", "docker_registry_image_tag": "1.21"})
	k.scanOf(image, 1, find("Ka"), newer)
	if err := Update(k.App, image, k.offered(image), started); err != nil {
		t.Fatal(err)
	}
	k.same("tag", k.DB.Find("applications", image.ID()).Str("docker_registry_image_tag"), "1.29")
	if err := Update(k.App, k.application("nixpacks", nil), x, started); err == nil || !strings.Contains(err.Error(), "Lighter builds the image") {
		t.Error(err)
	}

	// Lighter's own database shows the problem without a button.
	own := k.DB.Create("standalone_postgresqls", Fields{"id": 0, "name": "coolify-db", "image": "nginx:1.21", "environment_id": k.env, "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "postgres_password": "test"})
	k.scanOf(own, 1, find("Ka"), newer)
	if x := k.offered(own); x.Button || x.Sentence != ownText {
		t.Error(x)
	}
}

func TestPins(t *testing.T) {
	k := newKit(t)
	r := k.database("nginx:1.21")
	k.scanOf(r, 1, find("Ka"), Fields{"candidates": found("ok", better("same_tag", "nginx:1.21", id(2), "Ka"))})
	if err := Update(k.App, r, k.offered(r), started); err != nil {
		t.Fatal(err)
	}
	k.ImageScans.Clear() // a restart
	k.same("the tag stays", k.DB.Find(r.T.Name, r.ID()).Str("image"), "nginx:1.21")
	one, two := k.host(), k.DB.Create("servers", Fields{"name": "two", "ip": "10.0.0.2", "user": "ubuntu", "team_id": 0, "private_key_id": 0})
	for n, on := range []*store.Row{one, two, one, two} {
		pins := TakePins(k.App, r, on)
		if got := PinFor(pins, "docker.io/library/nginx:1.21"); (got != "") != (n < 2) || n < 2 && !strings.HasSuffix(got, "nginx@"+id(2)) {
			t.Error("each server gets the build once", n, got)
		}
		if PinFor(pins, "nginx:1.22") != "" {
			t.Error("another tag got the build")
		}
	}
	k.same("use up", len(TakePins(k.App, r, nil)), 1)
	k.same("used up", len(TakePins(k.App, r, nil)), 0)
	const pull = "docker pull nginx@sha256:1 && docker tag nginx@sha256:1 'my image' || docker pull 'my image'"
	if got := PullPinned(one, "my image", "nginx@sha256:1"); strings.ReplaceAll(got, "'nginx@sha256:1'", "nginx@sha256:1") != pull {
		t.Error(got)
	}
	k.same("login of the user", strings.Count(PullPinned(two, "a", "b"), `DOCKER_CONFIG="$(find`), 3)

	x := k.offered(r)
	if err := Update(k.App, r, x, func(*store.DB) error { return errors.New("no") }); err == nil || len(TakePins(k.App, r, nil)) != 0 {
		t.Error("a build waits although nothing starts", err)
	}
	x.Parts[0].Digest = "latest"
	if err := Update(k.App, r, x, started); err == nil {
		t.Error("pinned without a digest")
	}
	if err := Update(k.App, r, k.offered(r), started); err != nil {
		t.Fatal(err)
	}
	k.DB.Exec("UPDATE image_scan_state SET until = 1")
	k.same("expired", len(TakePins(k.App, r, nil)), 0)
}

func TestUpdateService(t *testing.T) {
	k := newKit(t)
	const file = "services:\n  web:\n    image: %s\n  job:\n    image: %s\n  cache:\n    image: redis:7\n%s"
	for _, tc := range []struct {
		name, web, job, rest, value, scanned string
		refused                              string
		want                                 string
	}{
		{"all with the image", "nginx:1.21", "nginx:1.21", "", "", "nginx:1.21", "", "nginx:1.29 nginx:1.29 redis:7"},
		{"variable for the tag", "nginx:${TAG:-1.21}", "busybox:1", "", "", "nginx:1.21", "", "nginx:${TAG:-1.21} busybox:1 redis:7 TAG=1.29"},
		{"variable for the image", "${IMAGE}", "busybox:1", "", "nginx:1.21", "nginx:1.21", "", "${IMAGE} busybox:1 redis:7 IMAGE=nginx:1.29"},
		{"variable of two images", "nginx:${TAG:-1.21}", "busybox:${TAG:-1.21}", "", "", "nginx:1.21", "also sets the image of job", ""},
		{"variable in another place", "nginx:${TAG:-1.21}", "busybox:1", "x-info: v${TAG}\n", "", "nginx:1.21", "in another place too", ""},
		{"variable of a team", "nginx:${TAG}", "busybox:1", "", "{{team.TAG}}", "nginx:1.21", "", ""},
	} {
		s := k.DB.Create("services", Fields{"name": tc.name, "environment_id": k.env, "server_id": 0, "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "docker_compose_raw": fmt.Sprintf(file, tc.web, tc.job, tc.rest)})
		variable := "TAG"
		if strings.Contains(tc.web, "IMAGE") {
			variable = "IMAGE"
		}
		if tc.value != "" {
			k.DB.Create("environment_variables", Fields{"key": variable, "value": tc.value, "resourceable_type": app.Class("services"), "resourceable_id": s.ID(), "is_preview": false})
		}
		for name, image := range map[string]string{"web": tc.web, "job": tc.job, "cache": "redis:7"} {
			owner := k.DB.Create("service_applications", Fields{"name": name, "service_id": s.ID(), "image": image})
			if ref := configured(k.DB, owner); ref == tc.scanned {
				k.scanOf(owner, 1, find("Ka"), Fields{"candidates": found("ok", better("line", "nginx:1.29", id(2), "Ka"))})
			}
		}
		actions := Load(k.DB, 0, s).Actions
		if len(actions) == 0 {
			if tc.want != "" || tc.refused != "" {
				t.Error(tc.name, "no action")
			}
			continue
		}
		if len(actions) != 1 {
			t.Error(tc.name, "one update for one tag:", len(actions))
		}
		before := s.Str("docker_compose_raw")
		if err := Update(k.App, s, actions[0], func(*store.DB) error { return errors.New("no") }); err == nil || k.DB.Find("services", s.ID()).Str("docker_compose_raw") != before || k.DB.Exists("environment_variables", "resourceable_id = ? AND value LIKE '%1.29'", s.ID()) {
			t.Error(tc.name, "changed although nothing starts", err)
		}
		err := Update(k.App, s, actions[0], started)
		if tc.refused != "" {
			if err == nil || !strings.Contains(err.Error(), tc.refused) || k.DB.Exists("environment_variables", "resourceable_id = ? AND value LIKE '%1.29'", s.ID()) {
				t.Error(tc.name, err)
			}
			continue
		}
		if err != nil {
			t.Error(tc.name, err)
			continue
		}
		services := rawServices(k.DB.Find("services", s.ID()))
		got := []string{services.Map("web").Str("image"), services.Map("job").Str("image"), services.Map("cache").Str("image")}
		if row := variableRow(k.DB, s, variable); row != nil {
			got = append(got, variable+"="+row.Str("value"))
		}
		k.same(tc.name, strings.Join(got, " "), tc.want)
	}
}

func TestUpdateCompose(t *testing.T) {
	k := newKit(t)
	const file = "services:\n  web:\n    image: %s\n  api:\n    build: .\n"
	candidates := found("ok", better("line", "nginx:1.29", id(2), "Ka"))
	for _, tc := range []struct {
		name, image string
		more        Fields
		sentence    string
		button      bool
	}{
		{"override", "nginx:1.21", nil, "Update to 1.29.", true},
		{"variable", "nginx:${TAG:-1.21}", nil, "Update to 1.29.", true},
		{"written in another way", "nginx:1.${MINOR:-21}", nil, "Change the version to 1.29 in the compose file of this app, then redeploy.", false},
		{"custom command", "nginx:1.21", Fields{"docker_compose_custom_start_command": "docker compose up"}, "Change the version to 1.29 in the compose file of this app, then redeploy.", false},
	} {
		more := Fields{"docker_compose_raw": fmt.Sprintf(file, tc.image), "compose_parsing_version": "5"}
		for key, v := range tc.more {
			more[key] = v
		}
		r := k.application("dockercompose", more)
		q := k.deployment(r, "finished", nil)
		k.scanOf(r, 1, find("Ka"), Fields{"candidates": candidates, "builds_image": false, "deployment_queue_id": q.ID()})
		x := k.offered(r)
		k.same(tc.name, []any{x.Sentence, x.Button}, []any{tc.sentence, tc.button})
		err := Update(k.App, r, x, started)
		if (err == nil) != tc.button {
			t.Error(tc.name, err)
		}
		r = k.DB.Find("applications", r.ID())
		switch tc.name {
		case "override":
			k.same("file", r.Str("docker_compose_raw"), fmt.Sprintf(file, tc.image))
			k.same("runs", compose.ImageOverride(r, "web", "nginx:1.21"), "nginx:1.29")
			k.same("another image in Git", compose.ImageOverride(r, "web", "nginx:1.22"), "nginx:1.22")
			k.DB.Update(r, Fields{"docker_compose_raw": fmt.Sprintf(file, "nginx:1.22")})
			k.same("no longer used", len(compose.ImageOverrides(r)), 0)
		case "variable":
			k.same("variable", variableRow(k.DB, r, "TAG").Str("value"), "1.29")
		}
	}
	raw := k.application("dockercompose", Fields{"docker_compose_raw": fmt.Sprintf(file, "nginx:1.21"), "compose_parsing_version": "5"})
	k.DB.Update(k.DB.One("application_settings", "application_id = ?", raw.ID()), Fields{"is_raw_compose_deployment_enabled": true})
	if err := Update(k.App, raw, &Action{Button: true, Parts: []Part{{Owner: raw, Image: "nginx:1.21", Ref: "nginx:1.29"}}}, started); err == nil || !strings.Contains(err.Error(), "as written") {
		t.Error(err)
	}
}

// gate runs the gate for images like a deployment does.
func (k *kit) gate(r, q *store.Row, set func(*Gate), images ...string) (*Gate, string, error) {
	var log []string
	g := &Gate{App: k.App, Queue: q, Row: r, Server: k.host(), Log: func(text, _ string) { log = append(log, text) }}
	if set != nil {
		set(g)
	}
	for _, image := range images {
		if _, err := g.Check(k.Context(), image); err != nil {
			return g, strings.Join(log, "\n"), err
		}
	}
	return g, strings.Join(log, "\n"), nil
}

func TestGateScans(t *testing.T) {
	k := newKit(t)
	r := k.application("dockerimage", Fields{"docker_registry_image_name": "nginx", "docker_registry_image_tag": "1.21"})
	rule := k.DB.Create("image_scan_policies", Fields{"gate_mode": "on", "on_scan_error": "block"})
	mode := func(f Fields) { k.DB.Update(rule, f) }
	next := func(more Fields) *store.Row { return k.deployment(r, "in_progress", more) }
	k.images["nginx:1.21"], k.images["nginx:1.22"], k.images["nginx:1.23"] = id(1), id(2), id(3)
	k.findings[id(1)], k.findings[id(2)], k.findings[id(3)] = find("Ka"), find("Ka", "b"), find("Ka", "Kc")

	mode(Fields{"gate_mode": "off"})
	q := next(nil)
	if _, _, err := k.gate(r, q, nil, "nginx:1.21"); err != nil || k.ran() != "" || !q.Null("scan_gate_result") {
		t.Error("scanned with the gate off", err)
	}
	mode(Fields{"gate_mode": "on"})
	_, log, err := k.gate(r, q, nil, "nginx:1.21")
	result := q.Map("scan_gate_result")
	if err == nil || !strings.HasPrefix(err.Error(), "Deploy blocked:") || !strings.Contains(log, "Ka  High  lib 1  used by attackers") || result["blocked"] != true || result["image_id"] != id(1) {
		t.Error("the first deployment with an exploited problem", err, log, result)
	}

	// What the running image has already does not block, but a new problem does. The gate uses results that exist.
	k.DB.Update(q, Fields{"status": "finished"})
	q = next(nil)
	k.ran()
	g, log, err := k.gate(r, q, nil, "nginx:1.21")
	if err != nil || k.ran() != "" || !strings.Contains(log, "Already in the running image: a security problem that attackers are using.") {
		t.Error("a redeploy of the running image", err, log)
	}
	k.DB.Tx(func(d *store.DB) error { g.Finish(d, k.host(), []string{"nginx:1.21"}); return nil })
	k.DB.Update(q, Fields{"status": "finished"})
	k.same("the result moves on", k.DB.One("image_scans", "image_id = ?", id(1)).Int("deployment_queue_id"), q.ID())
	k.same("nothing left to scan", k.queued("scan_resource_images"), 0)
	if _, _, err = k.gate(r, next(nil), nil, "nginx:1.22"); err != nil {
		t.Error("a new problem that nobody uses", err)
	}
	blocked := next(nil)
	if _, log, err = k.gate(r, blocked, nil, "nginx:1.23"); err == nil || !strings.Contains(log, "Kc") {
		t.Error("a new exploited problem", err, log)
	}
	mode(Fields{"gate_mode": "strict"})
	if _, _, err = k.gate(r, next(nil), nil, "nginx:1.22"); err == nil {
		t.Error("strict mode lets a fixable problem through")
	}

	// Of several images the worst result stays.
	mode(Fields{"gate_mode": "on"})
	q = next(nil)
	if _, _, err = k.gate(r, q, nil, "nginx:1.22", "nginx:1.23"); err == nil || q.Map("scan_gate_result")["image_id"] != id(3) {
		t.Error(err, q.Map("scan_gate_result"))
	}

	// Deploy anyway, also for the other servers of the deployment.
	q = next(Fields{"scan_gate_bypassed_by": 0})
	_, log, err = k.gate(r, q, nil, "nginx:1.23")
	if err != nil || !strings.HasPrefix(log, "Deploy anyway by ") {
		t.Error(err, log)
	}
	if _, _, err = k.gate(r, next(Fields{"parent_deployment_uuid": q.Str("deployment_uuid")}), nil, "nginx:1.23"); err != nil {
		t.Error("a deployment on another server", err)
	}

	// A rollback may only start what ran before.
	k.DB.Update(k.DB.One("application_deployment_queues", "status = 'finished' ORDER BY id"), Fields{"commit": "abc"})
	k.DB.Update(blocked, Fields{"commit": "bad", "status": "failed"})
	for commit, want := range map[string]bool{"abc": true, "bad": false} {
		if _, _, err = k.gate(r, next(Fields{"rollback": true, "commit": commit}), nil, "nginx:1.23"); (err == nil) != want {
			t.Error("rollback to", commit, err)
		}
	}

	// Without a scan the rule for errors decides.
	k.images["nginx:1.24"] = id(4)
	k.answers["grype"] = "coolify-scan-exit grype 124 0\ncoolify-scan-payload\n"
	for rule, want := range map[string]bool{"block": false, "deploy": true} {
		mode(Fields{"on_scan_error": rule})
		q = next(nil)
		if _, log, err = k.gate(r, q, nil, "nginx:1.24"); (err == nil) != want || q.Map("scan_gate_result")["error"] != "timeout" || !strings.Contains(log, "Grype") {
			t.Error(rule, err, log)
		}
		q = next(nil)
		g := &Gate{App: k.App, Queue: q, Row: r, Server: k.host(), Log: func(string, string) {}}
		if err = g.Skip("custom_command"); (err == nil) != want || q.Map("scan_gate_result")["error"] != "custom_command" {
			t.Error(rule, err)
		}
	}
	k.DB.Update(k.DB.One("server_settings", "server_id = 0"), Fields{"is_image_scan_enabled": false})
	mode(Fields{"on_scan_error": "block"})
	for built, want := range map[bool]string{false: "scanning_off", true: "build_server_off"} {
		q = next(nil)
		if _, _, err = k.gate(r, q, func(g *Gate) { g.Built = built }, "nginx:1.24"); err == nil || q.Map("scan_gate_result")["error"] != want {
			t.Error(want, err, q.Map("scan_gate_result"))
		}
	}
}

// The log of a Compose deployment names each image: "this image" would not tell which one to update.
func TestGateNamesComposeImages(t *testing.T) {
	k := newKit(t)
	r := k.application("dockercompose", Fields{"docker_compose_raw": "services:\n  a:\n    image: nginx:1.21\n  b:\n    image: redis:7\n", "compose_parsing_version": "5"})
	rule := k.DB.Create("image_scan_policies", Fields{"gate_mode": "on", "on_scan_error": "block"})
	k.images["nginx:1.21"], k.images["redis:7"], k.images["mysql:8"] = id(1), id(2), id(3)
	k.findings[id(2)] = find("Ka")
	q := k.deployment(r, "in_progress", nil)
	_, log, err := k.gate(r, q, nil, "nginx:1.21", "redis:7")
	if want := "Deploy blocked: redis:7 has a security problem that attackers are using."; err == nil || err.Error() != want || !strings.Contains(log, "Image scan of nginx:1.21: passed.\n"+want) {
		t.Error(err, log)
	}
	k.same("stored for the interface", q.Map("scan_gate_result")["headline"], "Deploy blocked: this image has a security problem that attackers are using.")
	k.DB.Update(rule, Fields{"gate_mode": "strict"})
	k.findings[id(2)] = oldSystem
	k.DB.Exec("DELETE FROM image_scans")
	if _, log, _ = k.gate(r, k.deployment(r, "in_progress", nil), nil, "redis:7"); !strings.Contains(log, "  redis:7 uses ") {
		t.Error(log)
	}
	k.answers["grype"] = "coolify-scan-exit grype 124 0\ncoolify-scan-payload\n"
	if _, log, err = k.gate(r, k.deployment(r, "in_progress", nil), nil, "mysql:8"); err == nil || !strings.HasPrefix(log, "Deploy blocked: ") || !strings.HasSuffix(log, " Image: mysql:8.") {
		t.Error(err, log)
	}
}

// A blocked image never becomes the baseline of its next deployment.
func TestGateBaseline(t *testing.T) {
	k := newKit(t)
	r := k.application("dockerimage", Fields{"docker_registry_image_name": "nginx", "docker_registry_image_tag": "1.21"})
	k.DB.Create("image_scan_policies", Fields{"gate_mode": "on", "on_scan_error": "deploy"})
	k.images["nginx:1.21"], k.findings[id(1)] = id(1), find("Ka")
	k.deployment(r, "finished", nil) // before scanning was turned on
	q := k.deployment(r, "in_progress", nil)
	_, log, err := k.gate(r, q, nil, "nginx:1.21")
	if err != nil || !strings.Contains(log, "This deploy becomes the baseline.") || q.Map("scan_gate_result")["baseline_missing"] != true {
		t.Error(err, log)
	}
	k.DB.Exec("DELETE FROM image_scans")
	k.DB.Update(q, Fields{"status": "failed", "scan_gate_result": Fields{"blocked": true, "image_id": id(1)}})
	for range 2 { // the second time with its own result
		if _, _, err = k.gate(r, k.deployment(r, "in_progress", nil), nil, "nginx:1.21"); err == nil {
			t.Error("a blocked image was let through")
		}
	}
	k.DB.Exec("UPDATE image_scans SET deployment_queue_id = NULL")
	if _, _, err = k.gate(r, k.deployment(r, "in_progress", nil), nil, "nginx:1.21"); err == nil {
		t.Error("compared with its own result")
	}
}

func TestGateWaits(t *testing.T) {
	k := newKit(t)
	r := k.application("dockerimage", Fields{"docker_registry_image_name": "nginx", "docker_registry_image_tag": "1.21"})
	k.DB.Create("image_scan_policies", Fields{"gate_mode": "on", "on_scan_error": "deploy"})
	k.images["nginx:1.21"] = id(1)
	release, _ := acquire(t.Context(), k.App, k.host(), 0)
	log := func(text, _ string) {
		if strings.HasPrefix(text, "Another image scan is running on localhost. Waiting up to") {
			release()
		}
	}
	g := &Gate{App: k.App, Queue: k.deployment(r, "in_progress", nil), Row: r, Server: k.host(), Log: log}
	if _, err := g.Check(t.Context(), "nginx:1.21"); err != nil || !g.Scanned["nginx:1.21"] {
		t.Error(err)
	}
	k.images["nginx:1.22"] = id(2)
	release, _ = acquire(t.Context(), k.App, k.host(), 0)
	defer release()
	ctx, cancel := context.WithCancel(t.Context())
	g = &Gate{App: k.App, Queue: k.deployment(r, "in_progress", nil), Row: r, Server: k.host(), Log: func(text, _ string) { cancel() }}
	if _, err := g.Check(ctx, "nginx:1.22"); !errors.Is(err, context.Canceled) {
		t.Error("a cancelled deployment goes on", err)
	}
}
