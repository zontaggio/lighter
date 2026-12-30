package app

import (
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
