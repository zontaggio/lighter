package schedule

import (
	"errors"
	"io"
	"jangada/internal/app"
	"jangada/internal/apptest"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestReleaseChannels(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	const raw = `{"stable":{"coolify":{"version":"4.7.14"},"helper":{"version":"2.0.0"}},"preview":{"coolify":{"version":"4.7.15-beta.2"}},"nightly":{"coolify":{"version":"4.7.16-nightly"}}}`
	j := app.Job{Context: t.Context()}
	posts := 0
	body := raw
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		if r.Method == "POST" {
			posts++
		}
		return 200, body
	})
	b := a.DB.Create("scheduled_database_backups", args{"database_type": "instance", "database_id": 0, "team_id": 0, "frequency": "daily", "enabled": true})
	backups := 0
	a.Jobs.Register("database_backup", app.Kind{Run: func(job app.Job) error {
		backups++
		if job.Int("id") != b.ID() {
			t.Error("wrong backup")
		}
		return errors.New("disk full")
	}})
	a.Jobs.Push("update_coolify", nil)
	a.Jobs.Drain()
	if posts != 0 || a.Settings().Bool("new_version_available") {
		t.Fatal("updates enabled by default")
	}
	a.VersionsURL = "https://example.com/releases"
	a.UpdateURL = "https://example.com/update"
	if err := update(a, j, "update_coolify"); err == nil || posts != 0 || backups != 1 {
		t.Fatal("upgrade did not wait for backup", err)
	}
	a.UpdateSettings(args{"is_backup_before_update_enabled": false})
	for range 2 {
		if err := update(a, j, "update_coolify"); err != nil {
			t.Fatal(err)
		}
	}
	if posts != 1 || a.Settings().Str("helper_version") != "2.0.0" {
		t.Fatal(posts)
	}
	body = `{"stable":{"coolify":{"version":"4.7.13"}}}`
	if err := update(a, j, "check_for_updates"); err != nil || !a.Settings().Bool("new_version_available") {
		t.Fatal(err)
	}
	a.UpdateSettings(args{"update_channel": "preview"})
	if selectRelease([]byte(raw), a.Settings()).Coolify.Version != "4.7.15-beta.2" || !app.NewerVersion("4.7.15-beta.10", "4.7.15-beta.2") {
		t.Fatal("channel")
	}
	a.ChangelogURL = a.VersionsURL
	body = `[{"draft":true,"published_at":"2025-01-01T00:00:00Z"},{"tag_name":"v1","published_at":"2025-02-01T00:00:00Z"}]`
	if err := changelog(a, j); err != nil {
		t.Fatal(err)
	}
	if files, _ := os.ReadDir(filepath.Join(a.DataDir, "changelogs")); len(files) != 1 || files[0].Name() != "2025-02.json" {
		t.Fatal(files)
	}
}

func TestProxyVersionDispatch(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	var checks int
	a.Jobs.Register("check_traefik_version", app.Kind{Run: func(app.Job) error { checks++; return nil }})
	a.VersionsURL = "https://example.invalid/releases"
	a.HTTP = apptest.HTTP(func(*http.Request) (int, string) { return 200, `{"stable":{"coolify":{"version":"4.7.14"}}}` })
	a.Jobs.Push("check_for_updates", nil)
	a.Jobs.Drain()
	if checks != 1 {
		t.Fatal("missed scheduled proxy version check")
	}
}

type feedTransport func(*http.Request) *http.Response

func (f feedTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r), nil }
func TestFeedRetry(t *testing.T) {
	for _, tc := range []struct {
		code   int
		retry  string
		manual bool
		calls  int
	}{
		{503, "60", false, 2}, {502, "", false, 3}, {429, "300", false, 2}, {404, "", false, 1}, {503, "", true, 1},
	} {
		synctest.Test(t, func(t *testing.T) {
			calls := 0
			last := time.Now()
			client := &http.Client{Transport: feedTransport(func(r *http.Request) *http.Response {
				if calls > 0 {
					minWait := time.Second << calls
					if tc.retry != "" {
						minWait = time.Minute
					}
					if d := time.Since(last); d < minWait || d > 2*minWait {
						t.Error(tc, d)
					}
				}
				last = time.Now()
				calls++
				code := tc.code
				if tc.retry != "" && calls == 2 {
					code = 200
				}
				return &http.Response{StatusCode: code, Header: http.Header{"Retry-After": {tc.retry}}, Body: io.NopCloser(strings.NewReader("{}"))}
			})}
			_, err := fetch(&app.App{HTTP: client}, app.Job{Context: t.Context(), Args: args{"manual": tc.manual}}, "GET", "https://example.org", nil)
			if calls != tc.calls || (err == nil) != (tc.retry != "") {
				t.Error(tc, calls, err)
			}
		})
	}
}

func TestHelperVersion(t *testing.T) {
	a := apptest.New(t)
	a.HelperVersion = "1.0.19"
	Register(a)
	for _, version := range []string{"1.0.0", "1.0.19", "2.0.0; false", "2.0.0\n", "1.0.19-beta.1"} {
		a.UpdateSettings(args{"helper_version": version})
		if a.HelperTag() != "1.0.19" {
			t.Fatal(version)
		}
	}
	file := filepath.Join(a.DataDir, "versions.json")
	if err := os.WriteFile(file, []byte(`{"stable":{"helper":{"version":"1.0.20"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	a.HTTP = apptest.HTTP(func(*http.Request) (int, string) { calls++; return 503, "offline" })
	j := app.Job{Context: t.Context(), Args: args{"manual": true}}
	if err := a.Jobs.RunStep(t.Context(), "check_helper_image", nil); err != nil || calls != 0 || a.HelperTag() != "1.0.20" {
		t.Fatal(err, calls, a.HelperTag())
	}
	a.VersionsURL = "https://example.org/versions"
	if err := update(a, j, "refresh_versions_file"); err == nil || calls != 1 || a.HelperTag() != "1.0.20" {
		t.Fatal(err, calls, a.HelperTag())
	}
	a.HTTP = apptest.HTTP(func(*http.Request) (int, string) {
		return 200, `{"stable":{"coolify":{"version":"4.7.15"},"helper":{"version":"1.0.25"}}}`
	})
	if err := update(a, j, "check_for_updates"); err != nil || a.HelperTag() != "1.0.25" {
		t.Fatal(err, a.HelperTag())
	}
	a.HelperPinned = true
	if a.HelperTag() != "1.0.19" {
		t.Fatal("ignored explicit pin")
	}
}
