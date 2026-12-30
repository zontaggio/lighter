package api

import (
	"cmp"
	"jangada/internal/access"
	"jangada/internal/app"
	"jangada/internal/imagescan"
	"jangada/internal/store"
	"jangada/internal/valid"
	"slices"
	"strings"
)

func (s *Server) vulnerabilityRoutes() {
	imagescan.Register(s.App)
	s.on("GET /vulnerabilities", "read", teamVulnerabilities)
	for _, kind := range []string{"application", "database", "service"} {
		s.on("GET /"+kind+"s/{uuid}/vulnerabilities", "read", func(c *Ctx) (int, any) {
			c.Check(nil, valid.Rules{"state": {"nullable", "string"}, "severity": {"nullable", "string"}, "image": {"nullable", "string", "max:1000"}, "search": {"nullable", "string", "max:200"}, "page": {"nullable", "integer", "min:1"}, "per_page": {"nullable", "integer", "min:1", "max:200"}})
			states := scanFilter(c, "state", []string{"fixed", "no_fix", "ignored"})
			severities := scanFilter(c, "severity", imagescan.Severities)
			resource := map[string]func(string) *store.Row{"application": c.Application, "database": c.Database, "service": c.Service}[kind](c.Param("uuid"))
			c.Authorize("view", resource)
			result := imagescan.Load(c.DB, c.Team, resource)
			var security any = result.Security
			if len(result.Images) == 0 {
				security = nil
			}
			search := strings.ToLower(c.Str("search"))
			findings := slices.DeleteFunc(result.Findings, func(f imagescan.Fields) bool {
				delete(f, "summary")
				if !states(f["state"]) || !severities(f["severity"]) || c.Filled("image") && f["image_ref"] != c.Str("image") {
					return true
				}
				keys := []string{store.String(f["id"]), store.String(f["package"]), store.String(f["version"])}
				aliases, _ := f["aliases"].([]any)
				for _, alias := range aliases {
					keys = append(keys, store.String(alias))
				}
				return !strings.Contains(strings.ToLower(strings.Join(keys, " ")), search)
			})
			page, size := max(1, store.ToInt(c.In["page"])), store.ToInt(c.In["per_page"])
			if size == 0 {
				size = 50
			}
			total := int64(len(findings))
			start := min(total, min(page-1, total)*size)
			return 200, map[string]any{"uuid": resource.UUID(), "type": kind, "off_reason": result.Off, "security": security, "images": result.Images, "findings": findings[start:min(total, start+size)], "pagination": map[string]any{"page": page, "per_page": size, "total": total}}
		})
	}
}

func scanFilter(c *Ctx, k string, allowed []string) func(any) bool {
	if _, ok := c.In[k].(string); !ok && c.Filled(k) {
		panic(app.Invalid(k, "The "+k+" must be a comma-separated string."))
	}
	values := map[any]bool{}
	for _, v := range strings.Split(strings.ToLower(c.Str(k)), ",") {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if !slices.Contains(allowed, v) {
			panic(app.Invalid(k, "Allowed values: "+strings.Join(allowed, ", ")+"."))
		}
		values[v] = true
	}
	return func(v any) bool { return len(values) == 0 || values[v] }
}

func teamVulnerabilities(c *Ctx) (int, any) {
	filter := scanFilter(c, "status", imagescan.Statuses)
	return 200, map[string]any{"resources": Fleet(c, filter)}
}

// Fleet lists visible resources in descending order of security urgency.
func Fleet(c *Ctx, filter func(any) bool) []imagescan.Fields {
	entries := []imagescan.Fields{}
	for _, table := range access.ResourceTables {
		where, values := c.Actor.Visible(table, c.Team)
		for _, r := range c.DB.All(table, "environment_id IN (SELECT e.id FROM environments e JOIN projects p ON e.project_id = p.id WHERE p.team_id = ?) AND "+where, append([]any{c.Team}, values...)...) {
			result := imagescan.Load(c.DB, c.Team, r)
			if !filter(result.Security["status"]) {
				continue
			}
			e := c.DB.Find("environments", r.Get("environment_id"))
			p := c.DB.Find("projects", e.Int("project_id"))
			var server any
			if s := app.ServerOf(c.DB, r); s != nil {
				server = s.UUID()
			}
			kind := app.Snake(table)
			if strings.HasPrefix(table, "standalone_") {
				kind = "database"
			}
			entries = append(entries, imagescan.Fields{"uuid": r.UUID(), "name": r.Str("name"), "type": kind, "project_uuid": p.UUID(), "environment_uuid": e.UUID(), "server_uuid": server, "images": imagescan.Fields{"update": result.Updates, "total": result.Total}, "security": result.Security})
		}
	}
	rank := func(m imagescan.Fields) int {
		return slices.Index(imagescan.Statuses, m["security"].(imagescan.Fields)["status"].(string))
	}
	slices.SortStableFunc(entries, func(a, b imagescan.Fields) int {
		return cmp.Or(rank(a)-rank(b), strings.Compare(store.String(a["name"]), store.String(b["name"])))
	})
	return entries
}
