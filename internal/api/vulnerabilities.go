package api

import (
	"cmp"
	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/imagescan"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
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
	filter, all := scanFilter(c, "status", imagescan.Statuses), []Scanned{}
	Fleet(c, func(x Scanned) {
		if filter(x.Security["status"]) {
			x.Findings = nil
			all = append(all, x)
		}
	})
	slices.SortStableFunc(all, func(a, b Scanned) int {
		return cmp.Or(a.Urgency()-b.Urgency(), strings.Compare(a.Row.Str("name"), b.Row.Str("name")))
	})
	out := []imagescan.Fields{}
	for _, x := range all {
		var server any
		if x.Server != nil {
			server = x.Server.UUID()
		}
		out = append(out, imagescan.Fields{"uuid": x.Row.UUID(), "name": x.Row.Str("name"), "type": x.Kind, "project_uuid": x.Project.UUID(), "environment_uuid": x.Environment.UUID(), "server_uuid": server, "images": imagescan.Fields{"update": x.Updates, "total": x.Total}, "security": x.Security})
	}
	return 200, map[string]any{"resources": out}
}

// Scanned is a resource with the results of its images. Server is nil when it has none.
type Scanned struct {
	Kind                              string
	Row, Project, Environment, Server *store.Row
	imagescan.Result
}

// Urgency is the place of the status in a list, the most urgent first.
func (x Scanned) Urgency() int {
	return slices.Index(imagescan.Statuses, store.String(x.Security["status"]))
}

// Fleet visits the resources of the team that the user may see, one at a time: the findings of all are too much to keep.
func Fleet(c *Ctx, visit func(Scanned)) {
	for _, r := range Resources(c) {
		x := Scanned{Kind: app.Snake(r.T.Name), Row: r, Server: app.ServerOf(c.DB, r), Result: imagescan.Load(c.DB, c.Team, r)}
		if strings.HasPrefix(r.T.Name, "standalone_") {
			x.Kind = "database"
		}
		x.Environment = c.DB.Find("environments", r.Get("environment_id"))
		x.Project = c.DB.Find("projects", x.Environment.Int("project_id"))
		visit(x)
	}
}

// Resources returns the resources of the team that the user may see.
func Resources(c *Ctx) (rows []*store.Row) {
	for _, table := range access.ResourceTables {
		where, values := c.Actor.Visible(table, c.Team)
		rows = append(rows, c.DB.All(table, "environment_id IN (SELECT e.id FROM environments e JOIN projects p ON e.project_id = p.id WHERE p.team_id = ?) AND "+where, append([]any{c.Team}, values...)...)...)
	}
	return rows
}
