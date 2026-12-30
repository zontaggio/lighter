package schedule

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"jangada/internal/app"
	"jangada/internal/store"
)

// No release endpoints are configured on a new installation. The updater receives
// a version, never a shell command or an executable supplied by the feed.
func registerUpdates(a *app.App) {
	var mu sync.Mutex
	for _, kind := range []string{"check_for_updates", "refresh_versions_file", "pull_changelog", "check_helper_image", "update_coolify"} {
		a.Jobs.Register(kind, app.Kind{Run: func(j app.Job) error {
			mu.Lock()
			defer mu.Unlock()
			if kind == "pull_changelog" {
				if a.ChangelogURL == "" {
					return nil
				}
				return changelog(a, j)
			}
			if a.VersionsURL == "" || kind == "update_coolify" && a.UpdateURL == "" {
				return nil
			}
			return update(a, j, kind)
		}})
	}
}
func fetch(a *app.App, j app.Job, method, url string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(j.Context, method, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := *a.HTTP
	tries := 1
	if method == "GET" {
		if client.Timeout == 0 || client.Timeout > 10*time.Second {
			client.Timeout = 10 * time.Second
		}
		if !j.Bool("manual") {
			tries = 3
		}
	}
	for attempt := 1; ; attempt++ {
		res, err := client.Do(req)
		delay := 0
		if err == nil {
			if res.StatusCode/100 == 2 {
				defer res.Body.Close()
				return io.ReadAll(io.LimitReader(res.Body, 8<<20))
			}
			res.Body.Close()
			if attempt == tries || res.StatusCode != 429 && res.StatusCode/100 != 5 {
				return nil, errors.New("release server refused request")
			}
			delay, _ = strconv.Atoi(res.Header.Get("Retry-After"))
		} else if attempt == tries {
			return nil, errors.New("release server unavailable")
		}
		if delay <= 0 {
			delay = 1 << attempt
		}
		delay = min(delay, 60)
		select {
		case <-j.Context.Done():
			return nil, j.Context.Err()
		case <-time.After(time.Duration(delay+rand.IntN(delay+1)) * time.Second):
		}
	}
}
func replaceFile(path string, raw []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".release-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(raw)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

type release struct {
	Coolify struct{ Version string }
	Helper  struct{ Version string }
}

var versionPattern = regexp.MustCompile(`^v?([0-9]+)\.([0-9]+)\.([0-9]+)(?:-([A-Za-z0-9.-]+))?$`)

func newer(a, b string) bool {
	x, y := versionPattern.FindStringSubmatch(a), versionPattern.FindStringSubmatch(b)
	if x == nil {
		return false
	}
	if y == nil {
		return true
	}
	for i := 1; i <= 3; i++ {
		m, _ := strconv.Atoi(x[i])
		n, _ := strconv.Atoi(y[i])
		if m != n {
			return m > n
		}
	}
	if x[4] == "" || y[4] == "" {
		return x[4] == "" && y[4] != ""
	}
	left, right := strings.Split(x[4], "."), strings.Split(y[4], ".")
	for i := range min(len(left), len(right)) {
		if left[i] != right[i] {
			m, e := strconv.Atoi(left[i])
			n, f := strconv.Atoi(right[i])
			if e == nil && f == nil {
				return m > n
			}
			return left[i] > right[i]
		}
	}
	return len(left) > len(right)
}
func selectRelease(raw []byte, s *store.Row) release {
	var channels map[string]release
	if json.Unmarshal(raw, &channels) != nil {
		return release{}
	}
	order := []string{"stable", "preview", "nightly"}
	chosen := channels["stable"]
	current, _, _ := strings.Cut(app.Version, "-")
	for i, ch := range order {
		r := channels[ch]
		if newer(r.Coolify.Version, chosen.Coolify.Version) && (i <= slices.Index(order, s.Str("update_channel")) || i <= slices.Index(order, s.Str("previous_update_channel")) && newer(current, r.Coolify.Version)) {
			chosen = r
		}
	}
	return chosen
}
func update(a *app.App, j app.Job, kind string) error {
	file := filepath.Join(a.DataDir, "versions.json")
	old, _ := os.ReadFile(file)
	settings := a.Settings()
	r := selectRelease(old, settings)
	if kind != "check_helper_image" {
		raw, err := fetch(a, j, "GET", a.VersionsURL, nil)
		if err != nil {
			return err
		}
		fresh := selectRelease(raw, settings)
		if !versionPattern.MatchString(fresh.Coolify.Version) {
			return errors.New("invalid versions file")
		}
		if !newer(r.Coolify.Version, fresh.Coolify.Version) && !newer(app.Version, fresh.Coolify.Version) {
			if err = replaceFile(file, raw); err != nil {
				return err
			}
			r = fresh
		}
	}
	if kind == "check_for_updates" && a.Jobs.Has("check_traefik_version") {
		a.Jobs.Push("check_traefik_version", nil)
	}
	changes := args{}
	if newer(r.Helper.Version, settings.Str("helper_version")) {
		changes["helper_version"] = r.Helper.Version
	}
	available := settings.Str("update_channel") != "custom" && newer(r.Coolify.Version, app.Version)
	if kind == "check_for_updates" || kind == "update_coolify" {
		changes["new_version_available"] = available
	}
	if len(changes) > 0 {
		a.UpdateSettings(changes)
	}
	if kind == "update_coolify" && available && (j.Bool("manual") || settings.Bool("is_auto_update_enabled")) && settings.Str("auto_update_target_version") != r.Coolify.Version {
		if settings.Bool("is_backup_before_update_enabled") {
			if b := a.DB.One("scheduled_database_backups", "team_id=0 AND database_id=0 AND database_type='instance' AND enabled=1"); b != nil {
				if err := a.Jobs.RunStep(j.Context, "database_backup", args{"id": b.ID()}); err != nil {
					return errors.New("The database backup failed, so the update was not started. Error: " + err.Error())
				}
			}
		}
		raw, _ := json.Marshal(args{"version": r.Coolify.Version, "channel": settings.Str("update_channel"), "registry": settings.Str("docker_registry_url")})
		if _, err := fetch(a, j, "POST", a.UpdateURL, raw); err != nil {
			return err
		}
		a.UpdateSettings(args{"auto_update_target_version": r.Coolify.Version, "auto_update_started_at": store.Now()})
	}
	return nil
}

func changelog(a *app.App, j app.Job) error {
	raw, err := fetch(a, j, "GET", a.ChangelogURL, nil)
	if err != nil {
		return err
	}
	var rows []struct {
		Draft      bool
		Name, Body string
		Tag        string    `json:"tag_name"`
		Date       time.Time `json:"published_at"`
	}
	if err = json.Unmarshal(raw, &rows); err != nil {
		return err
	}
	groups := map[string][]args{}
	for _, r := range rows {
		if r.Draft || r.Date.IsZero() {
			continue
		}
		month := r.Date.UTC().Format("2006-01")
		groups[month] = append(groups[month], args{"tag_name": r.Tag, "title": cmp.Or(r.Name, r.Tag), "content": cmp.Or(r.Body, "No release notes available."), "published_at": r.Date.UTC().Format("2006-01-02T15:04:05.000000Z")})
	}
	for month, entries := range groups {
		slices.SortStableFunc(entries, func(x, y args) int {
			return strings.Compare(store.String(y["published_at"]), store.String(x["published_at"]))
		})
		data, _ := json.MarshalIndent(args{"entries": entries, "last_updated": store.Now().UTC()}, "", "    ")
		if err = replaceFile(filepath.Join(a.DataDir, "changelogs", month+".json"), data); err != nil {
			return err
		}
	}
	return nil
}

var channels = []string{"stable", "preview", "nightly"}

// SwitchChannel keeps the highest channel being followed while downgrading.
func SwitchChannel(settings *store.Row, changes map[string]any) {
	to, ok := changes["update_channel"].(string)
	from := settings.Str("update_channel")
	if !ok || from == to {
		return
	}
	changes["previous_update_channel"] = nil
	changes["new_version_available"] = false
	if rank := slices.Index(channels, to); rank >= 0 && rank < slices.Index(channels, from) {
		previous := settings.Str("previous_update_channel")
		if slices.Index(channels, previous) > slices.Index(channels, from) {
			from = previous
		}
		changes["previous_update_channel"] = from
	}
}
