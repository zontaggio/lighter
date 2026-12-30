package schedule

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/store"
)

type Upgrade struct {
	Status, Message string
	Running         bool
}

func UpgradeStatus(dir, running, target string) Upgrade {
	data, _ := os.ReadFile(filepath.Join(dir, ".upgrade-status"))
	parts := strings.Split(strings.TrimSpace(string(data)), "|")
	if len(parts) != 3 {
		return Upgrade{}
	}
	at, err := time.Parse(time.RFC3339, parts[2])
	if err != nil {
		return Upgrade{}
	}
	age := store.Now().Sub(at)
	step, err := strconv.Atoi(parts[0])
	u := Upgrade{Running: step >= 1 && step <= 5 && age <= 15*time.Minute}
	if age > 10*time.Minute {
		return u
	}
	if parts[0] == "error" {
		return Upgrade{Status: "error", Message: parts[1]}
	}
	if err != nil || step < 1 {
		return u
	}
	u.Status, u.Message = "in_progress", parts[1]
	if step >= 6 {
		if running == "" || target == "" || app.NewerVersion(target, running) {
			u.Message = "Waiting for Jangada " + target + " to come online."
		} else {
			u.Status = "complete"
		}
	}
	return u
}

// A stale application version must not discard newer releases of other components.
func normalizeFeed(raw []byte) []byte {
	var channels map[string]map[string]json.RawMessage
	if json.Unmarshal(raw, &channels) != nil {
		return nil
	}
	for _, c := range channels {
		if c == nil {
			continue
		}
		var core struct{ Version string }
		if json.Unmarshal(c["coolify"], &core) == nil && app.NewerVersion(app.Version, core.Version) && app.NewerVersion(core.Version, "") {
			c["coolify"], _ = json.Marshal(args{"version": app.Version})
		}
		for name, floor := range map[string]string{"helper": "1.0.19", "sentinel": "1.1.5", "sentinel-host": "1.1.5"} {
			var component struct{ Version, Digest string }
			_ = json.Unmarshal(c[name], &component)
			if strings.HasPrefix(component.Version, "1.") && app.NewerVersion(component.Version, floor) && (name != "sentinel-host" || strings.HasPrefix(component.Digest, "sha256:")) {
				continue
			}
			v := args{"version": floor}
			if name == "sentinel-host" {
				v["digest"] = "sha256:05530359731cc5e9aaa05cd85749945e2e6d414c0e36b95f8a17c4adb6ab13b4"
			}
			c[name], _ = json.Marshal(v)
		}
		var tr map[string]string
		_ = json.Unmarshal(c["traefik"], &tr)
		if tr == nil {
			tr = map[string]string{}
		}
		for line, floor := range app.TraefikVersions() {
			if !strings.HasPrefix(tr[line], strings.TrimPrefix(line, "v")+".") || !app.NewerVersion(tr[line], floor) {
				tr[line] = floor
			}
		}
		c["traefik"], _ = json.Marshal(tr)
	}
	out, _ := json.Marshal(channels)
	return out
}
