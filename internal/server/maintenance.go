package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/version"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

func registerMaintenance(a *app.App) {
	a.Jobs.Register("close_server_data_directories", app.Kind{Run: func(j app.Job) error {
		for _, h := range a.DB.All("servers", "user='root'") {
			if !Transferred(h) && !j.Bool("dry_run") {
				queueCheck(a, h, "close_server_data_directory")
			}
		}
		return nil
	}})
	a.Jobs.Register("close_server_data_directory", app.Kind{Timeout: time.Minute, Run: func(j app.Job) error {
		h := a.DB.Find("servers", j.Int("server"))
		if h == nil || Transferred(h) || h.Str("user") != "root" || !app.Functional(a.DB, h) {
			return nil
		}
		dir := remote.Quote(a.BasePath)
		remote.Try(j.Context, a.Remote, h, "mkdir -p "+dir+" && chmod 700 "+dir)
		return nil
	}})
	a.Jobs.Register("regenerate_ssl_cert", app.Kind{Tries: 3, Backoff: time.Minute, Run: func(j app.Job) error { return regenerate(a, j) }})
	a.Jobs.Register("check_traefik_version", app.Kind{Tries: 3, Run: func(j app.Job) error {
		versions := traefikVersions(a)
		for _, h := range a.DB.All("servers", "1") {
			if ProxyType(h) != "TRAEFIK" {
				if !h.Null("detected_traefik_version") || !h.Null("traefik_outdated_info") {
					a.DB.Update(h, map[string]any{"detected_traefik_version": nil, "traefik_outdated_info": nil})
				}
				continue
			}
			if app.Functional(a.DB, h) && !Transferred(h) {
				a.Jobs.Push("check_traefik_version_for_server", map[string]any{"server": h.ID(), "versions": versions})
			}
		}
		return nil
	}})
	a.Jobs.Register("check_traefik_version_for_server", app.Kind{Tries: 3, Timeout: time.Minute, Run: func(j app.Job) error {
		h := a.DB.Find("servers", j.Int("server"))
		if h == nil || Transferred(h) || app.SettingsOf(a.DB, h).Bool("force_disabled") {
			return nil
		}
		versions := object(j.Args["versions"])
		if len(versions) == 0 {
			versions = traefikVersions(a)
		}
		checkTraefik(a, h, j, versions)
		return nil
	}})
}
func regenerate(a *app.App, j app.Job) error {
	var failures []error
	var renewed []map[string]any
	for _, cert := range a.DB.All("ssl_certificates", "is_ca_certificate=0") {
		if j.Args["server"] != nil && j.Int("server") != cert.Int("server_id") || !j.Bool("force_regeneration") && cert.Time("valid_until").After(store.Now().AddDate(0, 0, 14)) {
			continue
		}
		h := a.DB.Find("servers", cert.Int("server_id"))
		r := app.Morph(a.DB, cert, "resource")
		if h == nil || r == nil || Transferred(h) || app.CA(a.DB, h.ID()) == nil || j.Args["team"] != nil && j.Int("team") != h.Int("team_id") {
			continue
		}
		var names []string
		for _, v := range cert.List("subject_alternative_names") {
			names = append(names, store.String(v))
		}
		err := a.DB.Tx(func(db *store.DB) error {
			_, e := app.CreateCertificate(db, r, h, cert.Str("common_name"), names, cert.Str("configuration_dir"), cert.Str("mount_path"), r.T.Name == "standalone_mongodbs")
			return e
		})
		if err != nil {
			failures = append(failures, err)
		} else {
			renewed = append(renewed, map[string]any{"table": r.T.Name, "id": r.ID()})
		}
	}
	if len(renewed) > 0 && j.Args["team"] != nil {
		a.Jobs.Push("notify", map[string]any{"team": j.Int("team"), "event": "ssl_expiration_notification", "resources": renewed})
	}
	return errors.Join(failures...)
}
func newerVersion(a, b string) bool {
	return version.Compare("go"+strings.TrimPrefix(a, "v"), "go"+strings.TrimPrefix(b, "v")) > 0
}
func traefikVersions(a *app.App) map[string]any {
	versions := map[string]any{}
	for k, v := range app.TraefikVersions() {
		versions[k] = v
	}
	raw, _ := os.ReadFile(filepath.Join(a.DataDir, "versions.json"))
	var channels map[string]struct{ Traefik map[string]string }
	if json.Unmarshal(raw, &channels) == nil {
		channel := a.Settings().Str("update_channel")
		if channels[channel].Traefik == nil {
			channel = "stable"
		}
		for k, v := range channels[channel].Traefik {
			if newerVersion(v, store.String(versions[k])) {
				versions[k] = v
			}
		}
	}
	return versions
}

var traefikRelease = regexp.MustCompile(`\b[0-9]+\.[0-9]+\.[0-9]+\b`)

var traefikImage = regexp.MustCompile(`(?i)(?:^|/)traefik:(v?[0-9]+\.[0-9]+(?:\.[0-9]+)?|latest)(?:@.*)?$`)

func traefikTag(image string) string {
	m := traefikImage.FindStringSubmatch(strings.TrimSpace(image))
	if m == nil {
		return ""
	}
	return m[1]
}

func traefikUpdate(current string, versions map[string]any) map[string]any {
	branch := "v" + current[:strings.LastIndexByte(current, '.')]
	target := branch
	latest := strings.TrimPrefix(store.String(versions[branch]), "v")
	for k, value := range versions {
		v := strings.TrimPrefix(store.String(value), "v")
		if newerVersion(k, target) && traefikRelease.FindString(v) == v && v != "" {
			target, latest = k, v
		}
	}
	if target == branch && !newerVersion(latest, current) {
		return nil
	}
	info := map[string]any{"current": current, "latest": latest, "type": "patch_update", "checked_at": store.Now().UTC().Format(time.RFC3339)}
	if target != branch {
		info["type"] = "minor_upgrade"
		info["upgrade_target"] = target
	}
	return info
}

var savedImage = regexp.MustCompile(`(?m)^\s*image:\s*['"]?([^\s'"#]+)`)

// TraefikWarnings tells which updates exist for the running Traefik. Before its version is known, the image of the
// applied configuration tells it.
func TraefikWarnings(a *app.App, h *store.Row) []string {
	proxy := h.Map("proxy")
	if ProxyType(h) != "TRAEFIK" {
		return nil
	}
	var configured string
	for _, m := range savedImage.FindAllStringSubmatch(store.String(proxy["last_saved_proxy_configuration"]), -1) {
		if tag := strings.TrimPrefix(traefikTag(m[1]), "v"); configured == "" && tag != "latest" {
			configured = tag
		}
	}
	source, current := "Running version", strings.TrimPrefix(h.Str("detected_traefik_version"), "v")
	if current == "" && proxy["status"] == "running" && store.String(proxy["last_saved_settings"]) == store.String(proxy["last_applied_settings"]) {
		source, current = "Configured image", configured
	}
	parts := strings.Split(current, ".")
	if len(parts) < 2 {
		return nil
	}
	versions, branch := traefikVersions(a), "v"+parts[0]+"."+parts[1]
	var out []string
	if latest := strings.TrimPrefix(store.String(versions[branch]), "v"); len(parts) == 3 && newerVersion(latest, current) {
		out = append(out, fmt.Sprintf("Traefik patch update available. %s v%s. The latest patch for this branch is v%s. Test the update before you apply it to production servers.", source, current, latest))
	}
	target := branch
	if c := strings.Split(configured, "."); len(c) > 1 && newerVersion("v"+c[0]+"."+c[1], branch) {
		target = "v" + c[0] + "." + c[1] // The saved configuration moves to this branch already.
	}
	known := target
	for k := range versions {
		if newerVersion(k, target) {
			target = k
		}
	}
	if target != known {
		out = append(out, fmt.Sprintf("New Traefik minor version available. %s is available (latest patch: v%s). Review the Traefik changelog for breaking changes before upgrading.", target, strings.TrimPrefix(store.String(versions[target]), "v")))
	}
	return out
}
func checkTraefik(a *app.App, h *store.Row, j app.Job, versions map[string]any) {
	before := h.Map("traefik_outdated_info")
	values := map[string]any{"detected_traefik_version": nil, "traefik_outdated_info": nil}
	if ProxyType(h) == "TRAEFIK" && h.Map("proxy")["status"] == "running" {
		current := traefikRelease.FindString(remote.Try(j.Context, a.Remote, h, "docker exec coolify-proxy traefik version"))
		image := remote.Try(j.Context, a.Remote, h, "docker inspect coolify-proxy --format '{{.Config.Image}}' 2>/dev/null")
		if current == "" {
			current = traefikRelease.FindString(strings.TrimPrefix(traefikTag(image), "v"))
			if current == "" {
				label := remote.Try(j.Context, a.Remote, h, `docker inspect coolify-proxy --format '{{index .Config.Labels "org.opencontainers.image.version"}}' 2>/dev/null`)
				current = traefikRelease.FindString(strings.TrimPrefix(label, "v"))
			}
		}
		if current != "" {
			values["detected_traefik_version"] = current
			if image != "" && !strings.Contains(strings.ToLower(image), ":latest") {
				if info := traefikUpdate(current, versions); info != nil {
					values["traefik_outdated_info"] = info
				}
			}
		}
	}
	a.DB.Update(h, values)
	if info := object(values["traefik_outdated_info"]); info != nil {
		field := "latest"
		if info["type"] == "minor_upgrade" {
			field = "upgrade_target"
		}
		if info["type"] != before["type"] || info[field] != before[field] {
			a.Jobs.PushAt(store.Now().Add(time.Minute), "traefik:"+h.Str("team_id"), "notify", map[string]any{"team": h.Int("team_id"), "event": "traefik_version_outdated", "group": true})
		}
	}
}
