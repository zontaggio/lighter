package service

import (
	"slices"
	"strings"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/env"
	"github.com/zontaggio/lighter/internal/store"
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
	return env.ConfigurationChanged(a, r, strings.Join(images, ",")+strings.Join(domains, ",")+storage.String()+strings.Join(noindex, ",")+env.ConfigJSON(overrides)+r.Str("docker_compose_raw"), save)
}
