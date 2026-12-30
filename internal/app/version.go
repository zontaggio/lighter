package app

import (
	"os"
	"regexp"
	"strconv"
	"strings"
)

var versionPattern = regexp.MustCompile(`^v?([0-9]+)\.([0-9]+)\.([0-9]+)(?:-([A-Za-z0-9.-]+))?$`)

func NewerVersion(a, b string) bool {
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

// RcloneImage transfers files to and from storages.
func (a *App) RcloneImage() string {
	if image := os.Getenv("RCLONE_IMAGE"); image != "" {
		return image
	}
	registry := strings.TrimSuffix(a.RegistryURL, "/")
	if registry == "" || registry == "docker.io" {
		registry = a.Settings().Str("docker_registry_url")
	}
	if registry == "" {
		registry = "docker.io"
	}
	return registry + "/rclone/rclone:1.75.2@sha256:2687085f718d3c628f7fdfb77c52a1d344332aed543110bb88088f2c70d43eb5"
}

// HelperTag never downgrades the bundled helper or interpolates arbitrary
// text from instance settings in a remote command.
func (a *App) HelperTag() string {
	if a.HelperPinned {
		return a.HelperVersion
	}
	stored := a.Settings().Str("helper_version")
	if versionPattern.MatchString(a.HelperVersion) && NewerVersion(stored, a.HelperVersion) {
		return stored
	}
	return a.HelperVersion
}

func TraefikVersions() map[string]string {
	return map[string]string{"v3.8": "3.8.0", "v3.7": "3.7.20", "v3.6": "3.6.25", "v3.5": "3.5.6", "v3.4": "3.4.5", "v3.3": "3.3.7", "v3.2": "3.2.5", "v3.1": "3.1.7", "v3.0": "3.0.4", "v2.11": "2.11.60"}
}
