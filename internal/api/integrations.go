package api

import (
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/dns"
	"github.com/zontaggio/jangada/internal/integration"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
	"maps"
	"net/url"
	"reflect"
	"regexp"
	"slices"
)

func (s *Server) integrationRoutes() {
	const path = "/security/integration-tokens"
	s.on("GET "+path, "read", integrationTokens)
	s.on("POST "+path, "write", integrationTokens)
	s.on("GET "+path+"/{uuid}", "read", integrationTokens)
	s.on("PATCH "+path+"/{uuid}", "write", integrationTokens)
	s.on("DELETE "+path+"/{uuid}", "delete", integrationTokens)
	s.on("POST "+path+"/{uuid}/sync-zones", "write", integrationTokens)
}
func tokenData(c *Ctx, t *store.Row) map[string]any {
	m := map[string]any{}
	for _, k := range []string{"name", "provider", "uuid", "created_at", "updated_at", "capabilities"} {
		m[k] = t.Get(k)
	}
	if t.Str("provider") == "cloudflare" {
		meta := t.Map("metadata")
		m["automatic_dns"] = meta["automatic_dns"] != false
		m["proxied_dns"] = meta["proxied_dns"] == true
		m["zones_synced_at"] = meta["zones_synced_at"]
		m["dns_zones_count"] = c.DB.Count("dns_provider_zones", "integration_token_id = ?", t.ID())
	}
	return m
}
func integrationTokens(c *Ctx) (int, any) {
	const table = "integration_tokens"
	method := c.R.Method
	var t *store.Row
	if c.Param("uuid") == "" {
		c.AuthorizeCreate(table, nil)
		if method == "GET" {
			out := []any{}
			for _, r := range c.DB.All(table, "team_id = ? ORDER BY created_at DESC", c.Team) {
				out = append(out, tokenData(c, r))
			}
			return 200, out
		}
		t = c.DB.New(table, map[string]any{"team_id": c.Team, "provider": c.Str("provider")})
	} else {
		t = c.need(c.DB.One(table, "team_id = ? AND uuid = ?", c.Team, c.Param("uuid")), "Integration token not found.")
		c.Authorize(map[string]string{"GET": "view", "PATCH": "update", "POST": "update", "DELETE": "delete"}[method], t)
		switch method {
		case "GET":
			return 200, tokenData(c, t)
		case "DELETE":
			if c.DB.Exists("secret_manager_links", "integration_token_id = ?", t.ID()) {
				c.Fail(409, "This token is used by one or more resources as a secret manager source. Remove those links first.")
			}
			if c.DB.Exists("managed_dns_records", "integration_token_id = ?", t.ID()) {
				c.Fail(409, "This token manages DNS records. Remove those domains or records first.")
			}
			c.DB.Delete(t)
			c.Audit("api.integration_token.deleted", map[string]any{"team_id": c.Team, "integration_token_uuid": t.UUID(), "provider": t.Str("provider")})
			return 200, msg("Integration token deleted.")
		case "POST":
			if t.Str("provider") != "cloudflare" {
				c.Fail(422, "Only Cloudflare tokens have DNS zones.")
			}
			count, err := dns.SyncZones(c.R.Context(), c.App, t)
			if err != nil {
				if p, ok := err.(*app.Problem); ok {
					panic(p)
				}
				c.Fail(400, err.Error())
			}
			return 200, map[string]any{"zones_count": count}
		}
	}
	c.NeedJSON()
	create := !t.Stored
	provider := t.Str("provider")
	cloud := provider == "cloudflare"
	fields := []string{"name", "token", "capabilities", "metadata", "automatic_dns", "proxied_dns"}
	rules := valid.Rules{"name": {"required", "string", "max:255"}, "token": {"required", "string"}, "capabilities": {"required", "array", "min:1"}, "capabilities.*": {"required", "in:secrets"}, "metadata": {"array"}, "automatic_dns": {"prohibited"}, "proxied_dns": {"prohibited"}}
	if cloud {
		rules["capabilities.*"] = []any{"required", "in:dns,tunnel"}
		rules["metadata"] = []any{"prohibited"}
		rules["automatic_dns"] = []any{"boolean"}
		rules["proxied_dns"] = []any{"boolean"}
	}
	if create {
		fields = append(fields, "provider")
		rules["provider"] = []any{"required", "in:cloudflare,doppler,infisical,vault"}
		if c.In["capabilities"] == nil {
			c.In["capabilities"] = []any{"secrets"}
			if cloud {
				c.In["capabilities"] = []any{"dns"}
			}
		}
	} else {
		rules["token"][0] = "nullable"
		for _, k := range []string{"name", "capabilities"} {
			if c.In[k] == nil {
				c.In[k] = t.Get(k)
			}
		}
	}
	old := t.Map("metadata")
	meta := map[string]any{}
	maps.Copy(meta, old)
	if m, ok := c.In["metadata"].(map[string]any); ok && !cloud {
		maps.Copy(meta, m)
		c.In["metadata"] = meta
	} else if !create && !cloud && !c.Has("metadata") {
		c.In["metadata"] = meta
	}
	switch provider {
	case "doppler":
		rules["token"] = append(rules["token"], regexp.MustCompile(`^dp\.(st|sa)\.`))
	case "vault", "infisical":
		rules["metadata.base_url"] = []any{"required", "url:http,https"}
		rules["metadata.timeout"] = []any{"nullable", "integer", "min:1", "max:300"}
		if provider == "vault" {
			rules["metadata.namespace"] = []any{"nullable", "string"}
		} else {
			rules["metadata.client_id"] = []any{"required", "string"}
		}
	}
	errs := c.Errors(fields, rules, valid.Messages{"required": "This field is required."})
	caps, _ := c.In["capabilities"].([]any)
	if slices.Contains(caps, any("tunnel")) && !slices.Contains(caps, any("dns")) {
		if errs == nil {
			errs = valid.Errors{}
		}
		errs.Add("capabilities", "Cloudflare Tunnel also needs the DNS capability.")
	}
	if len(errs) > 0 {
		panic(app.InvalidAll(errs))
	}
	if len(caps) == 0 {
		panic(app.Invalid("capabilities", "The capabilities field must be an array."))
	}
	unique := []any{}
	for _, v := range caps {
		if !slices.Contains(unique, v) {
			unique = append(unique, v)
		}
	}
	for k, v := range meta {
		if v == nil || v == "" {
			delete(meta, k)
		}
	}
	if cloud {
		if c.Bool("automatic_dns", old["automatic_dns"] != false) {
			delete(meta, "automatic_dns")
		} else {
			meta["automatic_dns"] = false
		}
		if c.Bool("proxied_dns", old["proxied_dns"] == true) {
			meta["proxied_dns"] = true
		} else {
			delete(meta, "proxied_dns")
		}
	}
	if !create && !c.Filled("token") {
		if provider == "vault" && (!reflect.DeepEqual(old["base_url"], meta["base_url"]) || !reflect.DeepEqual(old["namespace"], meta["namespace"])) {
			panic(app.Invalid("token", "Enter the token again when you change the base URL or the namespace."))
		}
		if provider == "infisical" && (!reflect.DeepEqual(old["base_url"], meta["base_url"]) || !reflect.DeepEqual(old["client_id"], meta["client_id"])) {
			panic(app.Invalid("token", "Enter the client secret again when you change the base URL or the client ID."))
		}
	}
	changed := !reflect.DeepEqual(t.List("capabilities"), unique) || c.Filled("token")
	t.Set("name", c.Str("name")).Set("capabilities", unique)
	if len(meta) > 0 {
		t.Set("metadata", meta)
	} else {
		t.Set("metadata", nil)
	}
	if c.Filled("token") {
		t.Set("token", c.Str("token"))
	}
	if changed || !reflect.DeepEqual(old, t.Map("metadata")) {
		if err := integration.Validate(c.App, t); err != nil {
			c.Fail(400, err.Error())
		}
	}
	names := auditFields(t)
	var zones map[string]dns.RemoteZone
	if cloud && changed {
		var err error
		if zones, err = dns.ListZones(c.R.Context(), c.App, t); err != nil {
			if p, ok := err.(*app.Problem); ok {
				panic(p)
			}
			c.Fail(400, err.Error())
		}
	}
	c.DB.Tx(func(d *store.DB) error {
		d.Save(t)
		if zones != nil {
			dns.SaveZones(d, t, zones)
		}
		return nil
	})
	action := "updated"
	if create {
		action = "created"
	}
	if create || len(names) > 0 {
		meta := map[string]any{"team_id": t.Int("team_id"), "integration_token_uuid": t.UUID(), "provider": provider}
		if !create {
			meta["changed_fields"] = names
		}
		c.Audit("api.integration_token."+action, meta)
		if !create && (provider == "vault" || provider == "infisical") && old["base_url"] != t.Map("metadata")["base_url"] {
			clean := func(raw any) any {
				if store.String(raw) == "" {
					return nil
				}
				u, err := url.Parse(store.String(raw))
				if err != nil || u.Host == "" || u.Scheme == "" {
					return "[invalid-url]"
				}
				return u.Scheme + "://" + u.Host + u.EscapedPath()
			}
			c.Audit("api.integration_token.base_url_changed", map[string]any{"team_id": t.Int("team_id"), "integration_token_uuid": t.UUID(), "integration_token_name": t.Str("name"), "provider": provider, "previous_base_url": clean(old["base_url"]), "base_url": clean(t.Map("metadata")["base_url"])}, "warning")
		}
	}
	if create {
		return 201, map[string]any{"uuid": t.UUID()}
	}
	return 200, tokenData(c, t)
}
