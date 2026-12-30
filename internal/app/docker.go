package app

import (
	"encoding/json"
	"fmt"
	"jangada/internal/store"
	"regexp"
	"strings"
)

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
