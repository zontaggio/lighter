package app

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/store"
)

// CleanupAfterStop frees disk space one minute after a resource stops, so many stops in a row share one cleanup. It
// does nothing for an hour after a cleanup of the server.
func (a *App) CleanupAfterStop(server int64) {
	const kind = "docker_cleanup_after_stop"
	if last, ok := a.ServerProgress.Load(fmt.Sprint("cleaned:", server)); a.Jobs.Has(kind) && (!ok || store.Now().Sub(last.(time.Time)) > time.Hour) {
		a.Jobs.PushAt(time.Now().Add(time.Minute), "", kind, map[string]any{"server": server})
	}
}

func (a *App) Cleaned(server *store.Row) {
	a.ServerProgress.Store(fmt.Sprint("cleaned:", server.ID()), store.Now())
}

func (a *App) ExpectStop(r *store.Row, grace int64) {
	key := "expected-stop:" + r.UUID()
	a.Limits.Clear(key)
	a.Limits.Hit(key, 5*time.Minute+time.Duration(grace)*time.Second)
}

const DatabaseProxyVersion = "3"

var engineVersion = regexp.MustCompile(`^v?([0-9]+\.[0-9]+)(\.[0-9]+)?(?:[-+].*)?$`)

func DockerVersion(raw string) string {
	var info struct{ Server struct{ Version string } }
	if json.Unmarshal([]byte(raw), &info) != nil {
		return ""
	}
	parts := engineVersion.FindStringSubmatch(info.Server.Version)
	if parts == nil {
		return ""
	}
	if parts[2] == "" {
		parts[2] = ".0"
	}
	return parts[1] + parts[2]
}

// DockerStop takes already quoted container arguments. Engines before 28
// reject --timeout, so use the historical spelling until the version is known.
func DockerStop(db *store.DB, server *store.Row, seconds int64, names string) string {
	flag := "--time"
	if settings := SettingsOf(db, server); settings != nil {
		version := settings.Str("docker_version")
		major, _, _ := strings.Cut(strings.TrimPrefix(version, "v"), ".")
		if engineVersion.MatchString(version) && store.ToInt(major) >= 28 {
			flag = "--timeout"
		}
	}
	return fmt.Sprintf("docker stop %s=%d %s", flag, seconds, names)
}
