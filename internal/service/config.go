package service

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"jangada/internal/app"
	"jangada/internal/doc"
	"jangada/internal/store"
)

// ConfigurationChanged upgrades legacy checksums when the settings still match.
func ConfigurationChanged(a *app.App, r *store.Row, save bool) bool {
	var domains, noindex, images []string
	var storage strings.Builder
	overrides := doc.New()
	for _, table := range []string{"service_applications", "service_databases"} {
		var group []string
		for _, item := range a.DB.All(table, "service_id = ? ORDER BY id", r.ID()) {
			group = append(group, item.Str("image"))
			if table == "service_applications" {
				domains = append(domains, item.Str("fqdn"))
				for _, d := range item.List("noindex_domains") {
					if store.String(d) != "" {
						noindex = append(noindex, store.String(d))
					}
				}
				ports := item.Map("domain_port_overrides")
				if len(ports) == 0 {
					overrides.Set(store.String(item.ID()), []any{})
				} else {
					overrides.Set(store.String(item.ID()), ports)
				}
			}
		}
		slices.Sort(group)
		images = append(images, group...)
		for _, v := range a.DB.All("local_persistent_volumes", "resource_type = ? AND resource_id IN (SELECT id FROM "+table+" WHERE service_id = ? AND deleted_at IS NULL) ORDER BY id", app.Class(table), r.ID()) {
			storage.WriteString(store.ParseTime(v.Str("updated_at")).Format("2006-01-02 15:04:05"))
		}
	}
	slices.Sort(domains)
	slices.Sort(noindex)
	values := doc.New()
	for i, v := range a.DB.All("environment_variables", "resourceable_type = ? AND resourceable_id = ? AND is_preview = 0 ORDER BY id", app.Class("services"), r.ID()) {
		values.Set(store.String(i), doc.New("value", v.Get("value")))
	}
	keys := values.Keys()
	slices.SortStableFunc(keys, func(x, y string) int { return strings.Compare(values.Map(x).Str("value"), values.Map(y).Str("value")) })
	sorted := doc.New()
	ordered := true
	for i, k := range keys {
		sorted.Set(k, values.Get(k))
		ordered = ordered && k == store.String(i)
	}
	vars := phpJSON(sorted)
	if ordered && len(keys) > 0 {
		list := make([]any, 0, len(keys))
		for _, k := range keys {
			list = append(list, values.Get(k))
		}
		vars = phpJSON(list)
	}
	data := []byte(strings.Join(images, ",") + strings.Join(domains, ",") + storage.String() + strings.Join(noindex, ",") + phpJSON(overrides) + r.Str("docker_compose_raw") + vars)
	mac := hmac.New(sha256.New, []byte(a.AppKey))
	mac.Write(data)
	hash := hex.EncodeToString(mac.Sum(nil))
	old := r.Str("config_hash")
	if hash == old {
		return false
	}
	legacy := md5.Sum(data)
	changed := old != hex.EncodeToString(legacy[:])
	if save || !changed {
		a.DB.Update(r, map[string]any{"config_hash": hash})
	}
	return changed
}

func phpJSON(m any) string {
	b, _ := json.Marshal(m)
	if string(b) == "{}" {
		return "[]"
	}
	return strings.ReplaceAll(string(b), "/", `\/`)
}
