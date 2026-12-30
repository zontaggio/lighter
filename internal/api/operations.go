package api

import (
	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
	"go.yaml.in/yaml/v3"
	"strconv"
	"strings"
)

func (s *Server) operationsRoutes() {
	s.on("GET /resources", "read", resourcesIndex)
	s.on("GET /audit-events", "read", auditEvents)
	s.on("GET /cloud-init-scripts", "read", cloudInit)
	s.on("POST /cloud-init-scripts", "write", cloudInit)
	s.on("GET /cloud-init-scripts/{uuid}", "read", cloudInit)
	s.on("PATCH /cloud-init-scripts/{uuid}", "write", cloudInit)
	s.on("DELETE /cloud-init-scripts/{uuid}", "delete", cloudInit)
}

func resourcesIndex(c *Ctx) (int, any) {
	out := []any{}
	for _, table := range access.ResourceTables {
		where, values := c.Actor.Visible(table, c.Team)
		for _, r := range c.DB.All(table, "environment_id IN (SELECT e.id FROM environments e JOIN projects p ON e.project_id = p.id WHERE p.team_id = ?) AND "+where, append([]any{c.Team}, values...)...) {
			show := c.Resource(r)
			r.With("laravel_through_key", c.DB.Value("SELECT project_id FROM environments WHERE id=?", r.Get("environment_id")))
			v := show.ToMap()
			v["type"] = strings.ReplaceAll(app.Snake(table), "_", "-")
			out = append(out, v)
		}
	}
	return 200, out
}

func cloudInit(c *Ctx) (int, any) {
	const table = "cloud_init_scripts"
	method := c.R.Method
	var r *store.Row
	if c.Param("uuid") == "" {
		c.AuthorizeCreate(table, nil)
		if method == "GET" {
			return 200, c.ShowAll(c.DB.All(table, "team_id = ? ORDER BY created_at DESC", c.Team), "id", "team_id")
		}
	} else {
		r = c.need(c.DB.One(table, "team_id = ? AND uuid = ?", c.Team, c.Param("uuid")), "Cloud-init script not found.")
		c.Authorize(map[string]string{"GET": "view", "DELETE": "delete", "PATCH": "update"}[method], r)
		if method == "GET" {
			return 200, c.Show(r, "id", "team_id")
		}
	}
	fields := []string{"name", "script"}
	meta := map[string]any{"team_id": c.Team}
	if method == "DELETE" {
		c.DB.Delete(r)
	} else {
		c.NeedJSON()
		rules := valid.Rules{"name": {"string", "max:255"}, "script": {"string", valid.Func(validCloudInit)}}
		if method == "POST" {
			for k, v := range rules {
				rules[k] = valid.Require(v)
			}
		}
		c.Check(fields, rules, valid.Messages{"required": "This field is required."})
		if method == "POST" {
			r = c.DB.Create(table, map[string]any{"name": c.Str("name"), "script": c.Str("script"), "team_id": c.Team})
		} else {
			r.Fill(c.Only(fields...))
			changed := auditFields(r)
			if len(changed) == 0 {
				return 200, c.Show(r, "id", "team_id")
			}
			c.DB.Save(r)
			meta["changed_fields"] = changed
		}
	}
	meta["cloud_init_script_uuid"], meta["cloud_init_script_name"] = r.UUID(), r.Str("name")
	c.Audit("api.cloud_init_script."+map[string]string{"POST": "created", "PATCH": "updated", "DELETE": "deleted"}[method], meta)
	if method == "DELETE" {
		return 200, msg("Cloud-init script deleted.")
	}
	if method == "POST" {
		return 201, c.Show(r, "id", "team_id")
	}
	return 200, c.Show(r, "id", "team_id")
}

func auditEvents(c *Ctx) (int, any) {
	if !c.Actor.Admin(c.Team) {
		c.Fail(403, "Only team admins and owners can view audit logs.")
	}
	c.Check(nil, valid.Rules{"page": {"integer", "min:1"}, "per_page": {"integer", "min:1", "max:100"}, "source": {"nullable", "string", "in:all,ui,api,mcp,webhook,system,scheduler"}, "action": {"nullable", "string", "max:255"}, "search": {"nullable", "string", "max:255"}})
	page, size := max(1, store.ToInt(c.In["page"])), store.ToInt(c.In["per_page"])
	if size == 0 {
		size = 25
	}
	where := "team_id = ?"
	params := []any{c.Team}
	for _, k := range []string{"source", "action"} {
		if c.Filled(k) && c.Str(k) != "all" {
			where += " AND " + k + " = ?"
			params = append(params, c.Str(k))
		}
	}
	if c.Filled("search") {
		cols := []string{"event", "description", "resource_name", "actor_name"}
		if c.Sensitive {
			cols = append(cols, "actor_email")
		}
		for i, col := range cols {
			cols[i] = col + " LIKE ?"
			params = append(params, "%"+c.Str("search")+"%")
		}
		where += " AND (" + strings.Join(cols, " OR ") + ")"
	}
	total := store.ToInt(c.DB.Value("SELECT count(*) FROM audit_events WHERE "+where, params...))
	last := max(1, (total+size-1)/size)
	offset := (page - 1) * size
	rows := c.DB.All("audit_events", where+" ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?", append(params, size, offset)...)
	fields := "id team_id event source action level actor_type actor_id actor_name resource_type resource_uuid resource_name description created_at"
	if c.Sensitive {
		fields += " actor_email actor_token_id actor_token_name metadata changes ip_address user_agent"
	}
	only := map[string]bool{}
	for _, k := range strings.Fields(fields) {
		only[k] = true
	}
	items := c.ShowAll(rows)
	for i := range items {
		items[i].Only = only
	}
	scheme := "http"
	if c.R.TLS != nil {
		scheme = "https"
	}
	path := scheme + "://" + c.R.Host + c.R.URL.Path
	link := func(n int64) any {
		if n <= 0 || n > last {
			return nil
		}
		return path + "?page=" + strconv.FormatInt(n, 10)
	}
	links := []any{}
	add := func(n int64, label string, active bool) {
		var number any
		if link(n) != nil {
			number = n
		}
		links = append(links, map[string]any{"url": link(n), "page": number, "label": label, "active": active})
	}
	add(page-1, "&laquo; Previous", false)
	for n := int64(1); n <= last; n++ {
		if last >= 14 && n > 2 && n < last-1 && !(page <= 6 && n <= 8 || page > last-6 && n >= last-7 || n >= page-3 && n <= page+3) {
			add(0, "...", false)
			n = min(last-2, max(n, page-4))
			if n > page {
				n = last - 2
			}
			continue
		}
		add(n, strconv.FormatInt(n, 10), n == page)
	}
	add(page+1, "Next &raquo;", false)
	var from, to any
	if len(items) > 0 {
		from = offset + 1
		to = offset + int64(len(items))
	}
	return 200, map[string]any{"current_page": page, "data": items, "first_page_url": link(1), "from": from, "last_page": last, "last_page_url": link(last), "links": links, "next_page_url": link(page + 1), "path": path, "per_page": size, "prev_page_url": link(page - 1), "to": to, "total": total}
}

// auditFields captures field names before Save resets the dirty flags. The
// values may include credentials and must stay out of the event metadata.
func auditFields(row *store.Row) []string {
	var names []string
	for _, col := range row.T.Cols {
		if row.Dirty(col.Name) {
			names = append(names, col.Name)
		}
	}
	return names
}

func validCloudInit(v any) []string {
	s, ok := v.(string)
	if !ok || strings.HasPrefix(s, "#!") {
		return nil
	}
	prefix := "The script must be either a valid bash script (starting with #!) or valid cloud-config YAML. YAML parse error: "
	if strings.HasPrefix(s, "#cloud-config") {
		prefix = "The script must be valid YAML format. Error: "
		s = strings.TrimSpace(strings.TrimPrefix(s, "#cloud-config"))
	}
	var doc any
	if err := yaml.Unmarshal([]byte(s), &doc); err != nil {
		return []string{prefix + err.Error()}
	}
	return nil
}
