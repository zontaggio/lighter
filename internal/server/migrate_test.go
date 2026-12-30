package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/store"
)

// target answers the calls of a transfer. An answer 0 means that the request did not arrive.
type target struct {
	check, imported, state func() (int, string)
	calls                  []string
	query                  url.Values
	bundle                 payload
	export                 string
	tokens                 map[string]bool
}

func (g *target) RoundTrip(r *http.Request) (*http.Response, error) {
	g.calls = append(g.calls, r.Method+" "+r.URL.Path)
	g.tokens[r.Header.Get("Authorization")] = true
	answer := g.state
	switch {
	case strings.HasSuffix(r.URL.Path, "/import/check"):
		answer, g.query = g.check, r.URL.Query()
	case r.Method == "POST":
		answer = g.imported
		var body payload
		json.NewDecoder(r.Body).Decode(&body)
		g.bundle = object(body["bundle"])
		g.export = store.String(g.bundle["export_id"])
	}
	status, body := answer()
	if status == 0 {
		return nil, errors.New(body)
	}
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(strings.ReplaceAll(body, "EXPORT", g.export))), Request: r}, nil
}

func reply(status int, body string) func() (int, string) {
	return func() (int, string) { return status, body }
}

func migrating(t *testing.T) (*app.App, *store.Row, *target) {
	interval, attempts := probeInterval, probeAttempts
	probeInterval, probeAttempts = time.Millisecond, 3
	t.Cleanup(func() { probeInterval, probeAttempts = interval, attempts })
	a := apptest.New(t)
	Register(a)
	a.Remote = &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Stdout: "up"} }}
	h := a.DB.Create("servers", payload{"name": "moved", "uuid": "moved", "ip": "192.0.2.71", "team_id": 0, "user": "root", "port": 2222, "private_key_id": 0})
	g := &target{tokens: map[string]bool{}, check: reply(200, `{"checks":[{"label":"the address is free","ok":true}]}`),
		imported: reply(201, `{"claimed":true,"server_uuid":"moved","export_id":"EXPORT","warnings":["Check the bucket."]}`),
		state:    reply(404, `{}`)}
	a.HTTP = &http.Client{Transport: g}
	return a, h, g
}

func migrationOf(a *app.App, h *store.Row) (payload, string) {
	m := object(a.DB.Find("servers", h.ID()).Map("server_metadata")["migration"])
	var log strings.Builder
	for _, line := range list(m["log"]) {
		fmt.Fprintln(&log, object(line)["level"], object(line)["message"])
	}
	return m, log.String()
}

func queued(a *app.App) int64 {
	return a.DB.Ints("SELECT count(*) FROM jobs WHERE kind='migrate_server_to_instance'")[0]
}

func contains(t *testing.T, text string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(text, w) {
			t.Errorf("%q is missing in:\n%s", w, text)
		}
	}
}

func TestMigrationSteps(t *testing.T) {
	a, h, g := migrating(t)
	g.imported = reply(201, `{"claimed":true,"server_uuid":"moved","export_id":"EXPORT","server_url":"https://target.test/server/moved","warnings":["Check the bucket.",7],"checklist":["Open {target_url}/server.",7]}`)
	if _, err := StartMigration(t.Context(), a, h, " https://target.test/ ", " Bearer secret "); err != nil {
		t.Fatal(err)
	}
	if _, err := StartMigration(t.Context(), a, a.DB.Find("servers", h.ID()), "https://target.test", "secret"); err == nil || !strings.Contains(err.Error(), "already running") || queued(a) != 1 {
		t.Error("a second transfer started", err)
	}
	a.Jobs.Drain()
	m, log := migrationOf(a, h)
	contains(t, log, "info Running checks before the transfer to https://target.test.", "success OK: this instance can connect to the server over SSH.", "success OK: the target instance accepts the API token.",
		"success OK: on the target: the address is free.", "info All checks passed. The transfer is queued.", "info Exporting the server configuration", "info Export "+g.export+" created.", "success The target imported the server", "success Transfer finished.")
	if m["status"] != "succeeded" || m["export_id"] != g.export || m["target_server_url"] != "https://target.test/server/moved" || fmt.Sprint(m["checklist"]) != "[Open https://target.test/server.]" || !slices.Contains(list(m["warnings"]), any("Check the bucket.")) || m["error"] != nil {
		t.Error(m)
	}
	if !Transferred(a.DB.Find("servers", h.ID())) || len(g.tokens) != 1 || !g.tokens["Bearer secret"] || g.query.Get("ip") != "192.0.2.71" || g.query.Get("port") != "2222" || g.query.Get("server_uuid") != "moved" {
		t.Error("handoff", g.tokens, g.query)
	}
	for _, address := range []string{"http://target.test/x", "javascript:alert(1)", "https://u:p@target.test/", "https:///x", ""} {
		if Linkable(address) {
			t.Error("links to", address)
		}
	}
}

func TestMigrationChecks(t *testing.T) {
	a, h, g := migrating(t)
	start := func(want ...string) string {
		t.Helper()
		_, err := StartMigration(t.Context(), a, a.DB.Find("servers", h.ID()), "https://target.test", "secret")
		if err == nil {
			t.Fatal("the transfer started")
		}
		m, log := migrationOf(a, h)
		if m["status"] != "failed" || m["phase"] != "checks" || m["error"] != err.Error() || queued(a) != 0 {
			t.Error("state", m)
		}
		contains(t, err.Error()+"\n"+log, want...)
		return log
	}
	accept := g.check
	for _, tc := range []struct {
		status     int
		body, want string
	}{
		{401, `{}`, "error FAILED: the target instance accepts the API token. The target instance does not accept the API token."},
		{403, `{"message":"Missing deploy."}`, "Use a token with the root permission, or the write and deploy permissions, from an admin or owner. Target response: Missing deploy."},
		{404, `<html>`, "error FAILED: the target instance supports server transfer."},
		{0, "no route", "error FAILED: the target instance at https://target.test can be reached. This instance cannot reach the target instance: no route."},
	} {
		g.check = reply(tc.status, tc.body)
		contains(t, start("1 of ", tc.want), "warning NOT CHECKED: the checks on the target instance.")
	}
	g.check = reply(500, `{"message":"broken"}`)
	start("The target instance answered with HTTP 500: broken")
	g.check = reply(422, `{"checks":[{"label":"the address is free","ok":false,"message":"In use."},{"label":"the version matches","ok":true}]}`)
	start("error FAILED: on the target: the address is free. In use.", "success OK: on the target: the version matches.")
	g.check = accept

	// Every problem is found at once.
	env := a.DB.Create("projects", payload{"name": "shop", "team_id": 0})
	envID := a.DB.One("environments", "project_id=?", env.ID()).ID()
	dest := a.DB.One("standalone_dockers", "server_id=?", h.ID())
	place := payload{"environment_id": envID, "destination_id": dest.ID(), "destination_type": app.Class("standalone_dockers")}
	with := func(more payload) payload {
		for k, v := range place {
			more[k] = v
		}
		return more
	}
	r := a.DB.Create("applications", with(payload{"name": "site", "build_pack": "nixpacks", "git_repository": "x/y", "git_branch": "main", "ports_exposes": "80"}))
	dbase := a.DB.Create("standalone_redis", with(payload{"name": "cache"}))
	volume := a.DB.Create("local_persistent_volumes", payload{"name": "data", "mount_path": "/data", "resource_type": app.Class("applications"), "resource_id": r.ID()})
	run := func(table string, plan payload, link string) *store.Row {
		plan["team_id"] = 0
		if table != "scheduled_tasks" {
			plan["frequency"] = "0 0 * * *"
		} else {
			plan["name"], plan["command"], plan["frequency"] = "t", "true", "0 0 * * *"
		}
		return a.DB.Create(strings.TrimSuffix(table, "s")+"_executions", payload{link: a.DB.Create(table, plan).ID(), "status": "running"})
	}
	runs := []*store.Row{
		run("scheduled_database_backups", payload{"database_type": app.Class("standalone_redis"), "database_id": dbase.ID()}, "scheduled_database_backup_id"),
		run("scheduled_volume_backups", payload{"backupable_type": app.Class("local_persistent_volumes"), "backupable_id": volume.ID()}, "scheduled_volume_backup_id"),
		run("scheduled_tasks", payload{"application_id": r.ID()}, "scheduled_task_id"),
	}
	deployment := a.DB.Create("application_deployment_queues", payload{"application_id": store.String(r.ID()), "deployment_uuid": "d1", "server_id": h.ID(), "status": "queued"})
	a.Remote = &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Code: 255, Stderr: "Connection refused"} }}
	start("5 of ", "1 deployment(s) on this server are queued or running.", "1 database backup(s) on this server are running.", "1 volume backup(s)", "1 scheduled task(s)", "This instance cannot connect to the server over SSH: ", "Connection refused")
	a.Remote = &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Stdout: "up"} }}
	a.DB.Update(deployment, payload{"status": "finished"})
	for _, run := range runs { // left over by a worker that stopped
		a.DB.Exec("UPDATE "+run.T.Name+" SET created_at='2020-01-01T00:00:00Z' WHERE id=?", run.ID())
	}

	// The user learns what stays here.
	other := a.DB.Create("servers", payload{"name": "stays", "ip": "192.0.2.72", "team_id": 0, "user": "root", "port": 22, "private_key_id": 0})
	place["destination_id"] = a.DB.One("standalone_dockers", "server_id=?", other.ID()).ID()
	a.DB.Create("standalone_redis", with(payload{"name": "elsewhere"}))
	src := a.DB.Create("github_apps", payload{"name": "Company app", "uuid": "wide", "team_id": 0, "html_url": "https://github.com", "api_url": "https://api.github.com", "private_key_id": 0, "is_system_wide": true})
	a.DB.Update(r, payload{"source_type": app.Class("github_apps"), "source_id": src.ID()})
	for _, missing := range []bool{false, true} {
		g.check = accept
		if missing {
			g.check = reply(200, `{"checks":[{"label":"x","ok":true}],"missing_system_sources":{"github":["wide"],"gitlab":[]}}`)
		}
		a.DB.Update(a.DB.Find("servers", h.ID()), payload{"server_metadata": payload{"migration": payload{"status": "running", "started_at": "2020-01-01T00:00:00Z"}}}) // left over as well
		if _, err := StartMigration(t.Context(), a, a.DB.Find("servers", h.ID()), "https://target.test", "secret"); err != nil {
			t.Fatal(err)
		}
		_, log := migrationOf(a, h)
		contains(t, log, "info NOTE: project 'shop' also has 1 resource on other servers.")
		if g.query.Get("system_github_apps[]") != "wide" || missing != strings.Contains(log, "the system-wide GitHub App 'Company app' of this instance is not transferred, and the target has no matching one. These applications need a new git source on the target: site.") {
			t.Error("system-wide source", missing, g.query, log)
		}
		a.DB.Exec("DELETE FROM jobs WHERE kind='migrate_server_to_instance'")
	}
}

func TestMigrationResult(t *testing.T) {
	claimed := `{"transfer":{"export_id":"EXPORT","status":"claimed"}}`
	for name, tc := range map[string]struct {
		imported, state func() (int, string)
		probes          int
		status, want    string
	}{
		"timeout, claimed":     {reply(0, "timeout"), reply(200, claimed), 1, "succeeded", "attempt 1 of 3"},
		"proxy, claimed":       {reply(502, "<html>"), reply(200, claimed), 1, "succeeded", "the target answered with HTTP 502"},
		"timeout, imported":    {reply(0, "timeout"), reply(200, strings.Replace(claimed, "claimed", "imported", 1)), 1, "failed", "could not take management of it. This instance still manages the server."},
		"timeout, other":       {reply(0, "timeout"), reply(200, strings.Replace(claimed, "EXPORT", "older", 1)), 3, "failed", "Could not reach target instance at https://target.test/api/v1/servers/import: timeout"},
		"timeout, never":       {reply(0, "timeout"), reply(503, ""), 3, "failed", "attempt 3 of 3"},
		"timeout, rejected":    {reply(0, "timeout"), reply(401, "{}"), 1, "failed", "Could not reach target instance"},
		"error":                {reply(422, `{"message":"The key is invalid."}`), nil, 0, "failed", "Target import failed (HTTP 422): The key is invalid."},
		"old target":           {reply(404, ``), nil, 0, "failed", "does not support server transfer"},
		"no answer body":       {reply(200, ``), nil, 0, "failed", "Invalid response from the target instance."},
		"not claimed":          {reply(201, `{"claimed":false,"server_uuid":"moved","export_id":"EXPORT","warnings":["No SSH."]}`), nil, 0, "failed", "Target warnings: No SSH."},
		"claimed another":      {reply(201, `{"claimed":true,"server_uuid":"other","export_id":"EXPORT"}`), nil, 0, "failed", "could not take management"},
		"claimed other export": {reply(201, `{"claimed":true,"server_uuid":"moved","export_id":"x"}`), nil, 0, "failed", "could not take management"},
	} {
		t.Run(name, func(t *testing.T) {
			a, h, g := migrating(t)
			g.imported, g.state = tc.imported, tc.state
			if _, err := StartMigration(t.Context(), a, h, "https://target.test", "secret"); err != nil {
				t.Fatal(err)
			}
			a.Jobs.Drain()
			m, log := migrationOf(a, h)
			contains(t, log, tc.want)
			if probes := len(g.calls) - 2; m["status"] != tc.status || Transferred(a.DB.Find("servers", h.ID())) != (tc.status == "succeeded") || probes != tc.probes || app.SettingsOf(a.DB, h).Bool("force_disabled") != (tc.status == "succeeded") {
				t.Error(m["status"], probes, g.calls)
			}
		})
	}
}

// A worker that stops in the middle must not send the server twice.
func TestMigrationInterrupted(t *testing.T) {
	for name, tc := range map[string]struct {
		export       string
		state        func() (int, string)
		status, want string
	}{
		"claimed":       {"sent", reply(200, `{"transfer":{"export_id":"sent","status":"claimed"}}`), "succeeded", "Transfer finished."},
		"imported":      {"sent", reply(200, `{"transfer":{"export_id":"sent","status":"imported"}}`), "failed", "The transfer stopped before it finished."},
		"absent":        {"sent", reply(404, `{}`), "failed", "The transfer stopped before it finished."},
		"other export":  {"sent", reply(200, `{"transfer":{"export_id":"x","status":"claimed"}}`), "failed", "The transfer stopped before it finished."},
		"unknown":       {"sent", reply(0, "down"), "unknown", "call POST /api/v1/servers/moved/transfer/complete on this instance"},
		"before export": {"", nil, "succeeded", "Transfer finished."},
	} {
		t.Run(name, func(t *testing.T) {
			a, h, g := migrating(t)
			if _, err := StartMigration(t.Context(), a, h, "https://target.test", "secret"); err != nil {
				t.Fatal(err)
			}
			g.calls, g.state = nil, tc.state
			started := store.String(object(a.DB.Find("servers", h.ID()).Map("server_metadata")["migration"])["started_at"])
			if tc.export != "" {
				if err := editMigration(a, h, started, func(m payload) { m["export_id"] = tc.export }); err != nil {
					t.Fatal(err)
				}
			}
			a.Jobs.Drain()
			m, log := migrationOf(a, h)
			contains(t, log, tc.want)
			if m["status"] != tc.status || slices.Contains(g.calls, "POST /api/v1/servers/import") != (tc.export == "") {
				t.Error(m["status"], g.calls)
			}
			if err := editMigration(a, h, "older", func(payload) { t.Error("an older transfer changed the state") }); !errors.Is(err, errMigrationChanged) {
				t.Error(err)
			}
		})
	}
	a, h, g := migrating(t) // The time of the job ends while the target imports the server.
	if _, err := StartMigration(t.Context(), a, h, "https://target.test", "secret"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	g.imported = func() (int, string) { <-ctx.Done(); return 0, "stopped" }
	g.state = reply(200, `{"transfer":{"export_id":"EXPORT","status":"claimed"}}`)
	var args payload
	json.Unmarshal([]byte(a.DB.Value("SELECT args FROM jobs WHERE kind='migrate_server_to_instance'").(string)), &args)
	if err := migrateHost(a, app.Job{Context: ctx, Args: args}, a.DB.Find("servers", h.ID())); err != nil {
		t.Fatal(err)
	}
	if m, _ := migrationOf(a, h); m["status"] != "succeeded" {
		t.Error("timeout", m)
	}
	if longest := importTimeout + time.Duration(20)*(15+15)*time.Second; migrationTimeout < longest || staleMigration < migrationTimeout {
		t.Error("the job ends before every probe ran", longest)
	}
}

func TestMigrationTarget(t *testing.T) {
	for address, ok := range map[string]bool{"https://coolify.example.com": true, "https://93.184.216.34:8443/base": true, "http://coolify.example.com": false, "https://localhost": false, "https://10.0.0.1": false, "https://192.168.1.4:8000": false,
		"https://127.0.0.1": false, "https://[::1]": false, "https://u:p@example.com": false, "https://example.com?x=1": false, "ftp://example.com": false, "example.com": false, "": false} {
		if (TargetError(address) == "") != ok {
			t.Error(address, TargetError(address))
		}
	}
	a := apptest.New(t)
	a.HTTP = &http.Client{}
	for _, address := range []string{"https://localhost:1/x", "https://127.0.0.1:1/x"} { // the name can point to a private address
		if _, _, err := transferRequest(t.Context(), a, time.Second, address, "x", nil); err == nil || !strings.Contains(err.Error(), "public IPv4") {
			t.Error(address, err)
		}
	}
}

func TestClaim(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	a.URL = "https://here.test"
	code := 1
	fake := &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Code: code, Stderr: "Read-only file system"} }}
	a.Remote = fake
	h := a.DB.Create("servers", payload{"name": "claimed", "ip": "192.0.2.77", "team_id": 0, "user": "root", "port": 22, "private_key_id": 0, "server_metadata": payload{"transfer": payload{"status": "transferred", "transfer_back": payload{"from": "x"}}}})
	a.DB.Update(app.SettingsOf(a.DB, h), payload{"force_disabled": true, "sentinel_token": "before"})
	fresh := func() (payload, *store.Row) {
		h = a.DB.Find("servers", h.ID())
		return object(h.Map("server_metadata")["transfer"]), app.SettingsOf(a.DB, h)
	}
	if _, err := Claim(t.Context(), a, h); err == nil {
		t.Fatal("claimed without an owner file")
	}
	if tr, st := fresh(); tr["status"] != "transferred" || !st.Bool("force_disabled") || st.Str("sentinel_token") != "before" {
		t.Error("a failed claim changed the server", tr)
	}
	code = 0
	fake.Calls()
	if _, err := Claim(t.Context(), a, h); err != nil {
		t.Fatal(err)
	}
	tr, st := fresh()
	claim := object(tr["claim"])
	id := store.String(claim["claim_id"])
	if tr["status"] != "claimed" || tr["transfer_back"] != nil || st.Bool("force_disabled") || !st.Bool("is_sentinel_enabled") || st.Str("sentinel_custom_url") != "https://here.test" || st.Str("sentinel_token") == "before" || claim["instance_url"] != "https://here.test" || !strings.Contains(strings.Join(fake.Calls(), "\n"), id) {
		t.Error("claim", tr, st)
	}
	if len(list(object(tr["finish"])["items"])) == 0 {
		t.Error("no finish list")
	}
	later, earlier := time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "2020-01-01T00:00:00Z"
	marker := func(id, at, address string) string {
		raw, _ := json.Marshal(payload{"claim_id": id, "claimed_at": at, "instance_url": address})
		return string(raw)
	}
	for _, tc := range []struct {
		raw      string
		conflict bool
	}{
		{"", false}, {"not json", false}, {`{"claim_id":7}`, false}, {marker("", later, "https://x.test"), false}, {marker("x", earlier, "https://x.test"), true}, {marker("x", store.String(claim["claimed_at"]), "https://x.test"), true},
		{marker("x", later, "ftp://x.test"), true}, {marker("x", later, "javascript:alert(1)"), true}, {marker("x", "soon", "https://x.test"), true}, {marker("x", later, ""), true},
	} {
		if released(a, h, tc.raw) {
			t.Error("released by", tc.raw)
		}
		if tr, _ := fresh(); (tr["owner_marker_conflict"] != nil) != tc.conflict {
			t.Error("conflict", tc.raw, tr["owner_marker_conflict"])
		}
		released(a, h, marker(id, earlier, "https://here.test")) // the file is ours again
		if tr, _ := fresh(); tr["owner_marker_conflict"] != nil {
			t.Error("the conflict stays")
		}
	}
	never := a.DB.Create("servers", payload{"name": "own", "ip": "192.0.2.78", "team_id": 0, "user": "root", "port": 22, "private_key_id": 0})
	if released(a, never, marker("x", later, "https://x.test")) {
		t.Error("released a server that was never claimed")
	}
	if !released(a, h, marker("x", later, "http://192.0.2.9:8000/")) {
		t.Fatal("not released")
	}
	if tr, st := fresh(); tr["status"] != "transferred" || tr["target_instance_url"] != "http://192.0.2.9:8000" || tr["claimed_by_marker"] != true || !st.Bool("force_disabled") || st.Bool("is_sentinel_enabled") {
		t.Error("release", tr)
	}
}
