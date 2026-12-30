package deploy

import (
	"strings"
	"testing"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/doc"
	"github.com/zontaggio/jangada/internal/imagescan"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/store"
)

// scanned is an application whose images have results: nginx:1 without problems, nginx:2 with an exploited one.
func scanned(t *testing.T, mode string) (*app.App, *store.Row, *apptest.Remote) {
	a, r := setup(t)
	a.Jobs.Register("notify", app.Kind{Run: func(app.Job) error { return nil }})
	imagescan.Register(a)
	db := a.DB
	db.Update(db.One("server_settings", "server_id = 0"), map[string]any{"is_image_scan_enabled": true, "is_reachable": true, "is_usable": true})
	db.Update(db.One("application_settings", "application_id = ?", r.ID()), map[string]any{"is_image_scan_enabled": true})
	db.Update(r, map[string]any{"build_pack": "dockerimage", "docker_registry_image_name": "nginx", "docker_registry_image_tag": "1", "ports_exposes": "80"})
	db.Create("image_scan_policies", map[string]any{"gate_mode": mode, "on_scan_error": "block"})
	for n, raw := range []string{"", `{"id":"CVE-2025-1","sev":"high","kev":true,"pkg":"lib"}`} {
		db.Create("image_scans", map[string]any{"server_id": 0, "resource_type": app.Class("applications"), "resource_id": r.ID(), "image_id": imageOf(n + 1), "image_ref": "nginx", "status": "completed", "scanned_at": store.Now(), "findings": imagescan.Parse(raw, 1).Findings})
	}
	db.Exec("DELETE FROM jobs")
	fake := &apptest.Remote{Reply: func(text string) remote.Result {
		for n, ref := range []string{"nginx:1", "nginx:2"} {
			if strings.Contains(text, "{{range .RepoDigests}}") && strings.Contains(text, ref) {
				return remote.Result{Stdout: imageOf(n+1) + " nginx@" + imageOf(n+1)}
			}
		}
		return remote.Result{}
	}}
	a.Remote = fake
	return a, r, fake
}

func imageOf(n int) string { return "sha256:" + strings.Repeat(string(rune('0'+n)), 64) }

func TestScanBeforeStart(t *testing.T) {
	for _, tc := range []struct {
		name, mode, tag string
		starts, pulls   bool
		image           string
	}{
		{"passes", "on", "1", true, false, "nginx@" + imageOf(1)},
		{"blocked", "on", "2", false, false, ""},
		{"no gate", "off", "2", true, true, "nginx:2"},
	} {
		a, r, fake := scanned(t, tc.mode)
		a.DB.Update(r, map[string]any{"docker_registry_image_tag": tc.tag})
		Queue(a, a.DB, r, Options{})
		q := a.DB.One(queues, "")
		failure := Run(a, q)
		calls := strings.Join(fake.Calls(), "\n")
		if starts := strings.Contains(calls, " up "); (failure == "") != tc.starts || starts != tc.starts {
			t.Error(tc.name, "started:", starts, failure)
		}
		if pulls := strings.Contains(calls, "docker compose --project-name "+r.UUID()+" --project-directory /artifacts/") && strings.Contains(calls, " pull\n"); pulls && !tc.pulls {
			t.Error(tc.name, "pulls the tag again")
		}
		if tc.image != "" && !strings.Contains(calls, "image: '"+tc.image+"'") && !strings.Contains(calls, "image: "+tc.image) {
			t.Error(tc.name, "does not start", tc.image)
		}
		q = a.DB.Find(queues, q.ID())
		if tc.mode == "on" && q.Map("scan_gate_result")["blocked"] == tc.starts {
			t.Error(tc.name, q.Map("scan_gate_result"))
		}
		// The result that the gate used becomes the current one; without a gate the scan comes after the start.
		if got := a.DB.Exists("image_scans", "deployment_queue_id = ?", q.ID()); got != (tc.name == "passes") {
			t.Error(tc.name, "result of the deployment:", got)
		}
		if later := a.DB.Value("SELECT 1 FROM jobs WHERE kind = 'scan_resource_images'") != nil; later != (tc.mode == "off") {
			t.Error(tc.name, "scan after the start:", later)
		}
	}
}

// An image that is only on the server starts although no registry has it.
func TestLocalImage(t *testing.T) {
	for _, local := range []bool{true, false} {
		a, r, fake := scanned(t, "off")
		reply := fake.Reply
		fake.Reply = func(text string) remote.Result {
			switch {
			case strings.Contains(text, "docker compose") && strings.Contains(text, " pull"):
				return remote.Result{Code: 1, Stderr: "pull access denied"}
			case strings.Contains(text, "docker image inspect --format '{{.Id}}' 'nginx:1'") && local:
				return remote.Result{Stdout: imageOf(1)}
			}
			return reply(text)
		}
		Queue(a, a.DB, r, Options{})
		q := a.DB.One(queues, "")
		failure := Run(a, q)
		logs := a.DB.Find(queues, q.ID()).Str("logs")
		if (failure == "") != local || strings.Contains(strings.Join(fake.Calls(), "\n"), " up ") != local || strings.Contains(logs, "Using the image that is already on the server.") != local {
			t.Error(local, failure, logs)
		}
	}
}

func TestStartPinnedBuild(t *testing.T) {
	a, r, fake := scanned(t, "off")
	fixes := map[string]any{"status": "ok", "checked_at": store.Now().Format("2006-01-02T15:04:05Z07:00"), "entries": []any{map[string]any{"kind": "same_tag", "ref": "nginx:1", "digest": imageOf(3), "better": true, "fixed_ids": []any{"CVE-2025-1"}}}}
	a.DB.Update(a.DB.One("image_scans", "image_id = ?", imageOf(2)), map[string]any{"image_ref": "nginx:1", "candidates": fixes, "scanned_at": store.Now().AddDate(0, 0, 1)})
	x := imagescan.Load(a.DB, 0, r).Actions
	if len(x) != 1 {
		t.Fatal(x)
	}
	if err := imagescan.Update(a, r, x[0], func(d *store.DB) error { Queue(a, d, r, Options{}); return nil }); err != nil {
		t.Fatal(err)
	}
	if failure := Run(a, a.DB.One(queues, "")); failure != "" {
		t.Fatal(failure)
	}
	if calls := strings.Join(fake.Calls(), "\n"); !strings.Contains(calls, "nginx@"+imageOf(3)) || !strings.Contains(calls, "docker tag ") {
		t.Error("the scanned build is not pulled")
	}
}

func TestScanCompose(t *testing.T) {
	const file = "services:\n  web:\n    image: nginx:%s\n  api:\n    build: .\n"
	for _, tc := range []struct {
		name, tag string
		more      map[string]any
		failure   string
	}{
		{"passes", "1", nil, ""},
		{"blocked", "2", nil, "blocked"},
		{"custom command", "1", map[string]any{"docker_compose_custom_start_command": "docker compose up"}, "custom"},
		{"image without a value", "$TAG", nil, "blocked"},
	} {
		a, r, fake := scanned(t, "on")
		a.DB.Update(r, map[string]any{"build_pack": "dockercompose"})
		a.DB.Exec("UPDATE image_scans SET image_ref = 'nginx:' || CASE image_id WHEN ? THEN '1' ELSE '2' END", imageOf(1))
		if tc.more != nil {
			a.DB.Update(r, tc.more)
		}
		Queue(a, a.DB, r, Options{})
		host := a.DB.Find("servers", 0)
		d := &deployment{a: a, ctx: t.Context(), r: r, s: a.DB.One("application_settings", "application_id=?", r.ID()), q: a.DB.One(queues, ""), server: host, builder: host, uuid: r.UUID(), id: "helper"}
		d.gate = imagescan.Gate{App: a, Queue: d.q, Row: r, Server: host, Log: func(string, string) {}}
		m, _ := doc.ParseMap(strings.ReplaceAll(strings.ReplaceAll(file, "%s", tc.tag), "    build: .\n", "    image: nginx:1\n"))
		failure := func() (text string) {
			defer func() {
				if v := recover(); v != nil {
					text = "blocked " + store.String(d.q.Map("scan_gate_result")["error"])
				}
			}()
			d.scanCompose(m, "/artifacts/docker-compose.yaml")
			return ""
		}()
		if (failure == "") != (tc.failure == "") || !strings.Contains(failure, tc.failure) {
			t.Error(tc.name, failure)
		}
		if never := strings.Contains(strings.Join(fake.Calls(), "\n"), "pull_policy: never"); never != (tc.failure == "") {
			t.Error(tc.name, "keeps Compose from pulling:", never)
		}
	}
}
