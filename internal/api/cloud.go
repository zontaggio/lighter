package api

import (
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/server"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
	"maps"
	"slices"
	"strconv"
	"strings"
)

var providerNames = map[string]string{"hetzner": "Hetzner", "digitalocean": "DigitalOcean", "vultr": "Vultr", "hostinger": "Hostinger"}

func (s *Server) cloudRoutes() {
	s.on("GET /cloud-tokens", "read", cloudTokens)
	s.on("POST /cloud-tokens", "write", cloudTokens)
	s.on("GET /cloud-tokens/{uuid}", "read", cloudTokens)
	s.on("PATCH /cloud-tokens/{uuid}", "write", cloudTokens)
	s.on("DELETE /cloud-tokens/{uuid}", "delete", cloudTokens)
	s.on("POST /cloud-tokens/{uuid}/validate", "write", cloudTokens)
	for p, resources := range map[string]string{"hetzner": "locations server-types images ssh-keys firewalls networks", "vultr": "regions plans os ssh-keys", "digitalocean": "regions sizes images ssh-keys", "hostinger": "data-centers catalog templates ssh-keys post-install-scripts"} {
		for _, r := range strings.Fields(resources) {
			s.on("GET /"+p+"/"+r, "read", func(c *Ctx) (int, any) {
				c.Check(nil, cloudTokenRules)
				token := providerToken(c, p)
				rows, e := server.CloudList(c.R.Context(), c.App, token, r, c.Str("location"))
				if e != nil {
					label := strings.ReplaceAll(r, "-", " ")
					if r == "post-install-scripts" {
						label = "post-install scripts"
					} else if r == "ssh-keys" {
						label = "SSH keys"
					}
					switch err := e.(type) {
					case *server.HetznerError:
						return 502, err.Response("Failed to fetch Hetzner " + label + ".")
					case server.Denied:
						c.Fail(403, "Hostinger denied access to "+label+": "+err.Error())
					case *server.RateLimitError:
						if err.RetryAfter > 0 {
							c.W.Header().Set("Retry-After", strconv.Itoa(err.RetryAfter))
						}
						c.Fail(429, err.Error())
					}
					c.Fail(500, "Failed to fetch "+providerNames[p]+" "+label+".")
				}
				return 200, rows
			})
		}
		s.on("POST /servers/"+p, "write", func(c *Ctx) (int, any) { return createCloudServer(c, p) })
	}
}
func cloudTokens(c *Ctx) (int, any) {
	show := func(t *store.Row) store.Show {
		return c.Show(t.With("servers_count", c.DB.Count("servers", "cloud_provider_token_id=?", t.ID())), "id")
	}
	if c.Param("uuid") == "" && c.R.Method == "GET" {
		if !c.Actor.Admin(c.Team) {
			c.Fail(403, "This action is unauthorized.")
		}
		out := []store.Show{}
		for _, t := range c.DB.All("cloud_provider_tokens", "team_id=?", c.Team) {
			out = append(out, show(t))
		}
		return 200, out
	}
	var values map[string]any
	if c.Param("uuid") == "" || c.R.Method == "PATCH" {
		create := c.Param("uuid") == ""
		rules := valid.Rules{"name": {"required", "string", "max:255"}}
		if c.Session != nil {
			rules["description"] = []any{"nullable", "string", "max:1000"}
		}
		if create {
			c.AuthorizeCreate("cloud_provider_tokens", nil)
			rules["token"] = []any{"required", "string"}
			rules["provider"] = []any{"required", "string", "in:hetzner,digitalocean,vultr,hostinger"}
		}
		c.NeedJSON()
		c.Check(slices.Sorted(maps.Keys(rules)), rules, valid.Messages{"name.required": "This field is required.", "token.required": "This field is required.", "provider.required": "This field is required."})
		values = c.Only("name")
		if c.Session != nil && c.Has("description") {
			values["description"] = nil
			if v := strings.TrimSpace(c.Str("description")); v != "" {
				values["description"] = v
			}
		}
		if create {
			if e := server.ValidateCloudToken(c.R.Context(), c.App, c.Str("provider"), c.Str("token")); e != nil {
				c.Fail(400, e.Error())
			}
			values["provider"], values["token"] = c.Str("provider"), c.Str("token")
			values["team_id"] = c.Team
			t := c.DB.Create("cloud_provider_tokens", values)
			c.Audit("api.cloud_token.created", map[string]any{"team_id": c.Team, "cloud_token_uuid": t.UUID(), "provider": t.Str("provider")})
			return 201, map[string]any{"uuid": t.UUID()}
		}
	}
	t := c.need(c.DB.One("cloud_provider_tokens", "team_id=? AND uuid=?", c.Team, c.Param("uuid")), "Cloud provider token not found.")
	switch c.R.Method {
	case "PATCH":
		c.Authorize("update", t)
		c.DB.Update(t, values)
		c.Audit("api.cloud_token.updated", map[string]any{"team_id": c.Team, "cloud_token_uuid": t.UUID(), "provider": t.Str("provider")})
		return 200, map[string]any{"uuid": t.UUID()}
	case "DELETE":
		c.Authorize("delete", t)
		if c.DB.Value("SELECT 1 FROM servers WHERE cloud_provider_token_id=? LIMIT 1", t.ID()) != nil {
			c.Fail(400, "Cannot delete token that is used by servers, or by a server delete that is still running. Try again when the delete is done.")
		}
		c.DB.Delete(t)
		c.Audit("api.cloud_token.deleted", map[string]any{"team_id": c.Team, "cloud_token_uuid": t.UUID(), "provider": t.Str("provider")})
		return 200, msg("Cloud provider token deleted.")
	case "POST":
		c.Authorize("view", t)
		err := server.ValidateCloudToken(c.R.Context(), c.App, t.Str("provider"), t.Str("token"))
		c.Audit("api.cloud_token.validated", map[string]any{"team_id": c.Team, "cloud_token_uuid": t.UUID(), "cloud_token_name": t.Str("name"), "provider": t.Str("provider"), "valid": err == nil})
		message := "Token is valid."
		if err != nil {
			message = err.Error()
		}
		return 200, map[string]any{"valid": err == nil, "message": message}
	}
	c.Authorize("view", t)
	return 200, show(t)
}

var cloudTokenRules = valid.Rules{"cloud_provider_token_uuid": {"required_without:cloud_provider_token_id", "string"}, "cloud_provider_token_id": {"required_without:cloud_provider_token_uuid", "string"}}

func providerToken(c *Ctx, p string) *store.Row {
	uuid := c.Str("cloud_provider_token_uuid")
	if uuid == "" {
		uuid = c.Str("cloud_provider_token_id")
	}
	token := c.need(c.DB.One("cloud_provider_tokens", "team_id=? AND provider=? AND uuid=?", c.Team, p, uuid), providerNames[p]+" cloud provider token not found.")
	c.Authorize("view", token)
	return token
}
func createCloudServer(c *Ctx, p string) (int, any) {
	c.AuthorizeCreate("servers", nil)
	c.NeedJSON()
	rules := maps.Clone(cloudTokenRules)
	maps.Copy(rules, providerRules[p])
	if c.Session != nil {
		rules["scan_images"] = []any{"boolean"}
	}
	fields := []string{}
	messages := valid.Messages{}
	for k := range rules {
		if !strings.Contains(k, ".") {
			fields = append(fields, k)
		}
		messages[k+".required"] = "This field is required."
	}
	c.Check(fields, rules, messages)
	if p == "vultr" && c.Bool("disable_public_ipv4", false) && !c.Bool("enable_ipv6", true) {
		panic(app.Invalid("enable_ipv6", "Enable IPv6 when public IPv4 is disabled."))
	}
	if p == "hetzner" && !c.Bool("enable_ipv4", true) && !c.Bool("enable_ipv6", true) {
		panic(app.InvalidAll(valid.Errors{"enable_ipv4": {"Enable at least one public IP protocol."}, "enable_ipv6": {"Enable at least one public IP protocol."}}))
	}
	for _, k := range []string{"cloud_init_script", p + "_ssh_key_ids", "public_key_ids", "post_install_script_id"} {
		if c.Filled(k) {
			requireServerDeploy(c, "A cloud-init script or extra SSH keys run as root on the new server, so it needs a token with the deploy permission.")
		}
	}
	instant := c.Bool("instant_validate", can(c.Actor.Token, "deploy") || can(c.Actor.Token, "root"))
	if instant {
		requireServerDeploy(c, "Instant validation installs Docker and starts the proxy on the new server, so it needs a token with the deploy permission.")
	}
	t := providerToken(c, p)
	k := c.need(c.DB.One("private_keys", "team_id=? AND uuid=?", c.Team, c.Str("private_key_uuid")), "Private key not found.")
	for _, name := range []string{"enable_ipv4", "enable_ipv6", "monitoring"} {
		if c.Has(name) {
			c.In[name] = c.Bool(name, true)
		}
	}
	if p == "hostinger" && c.Session != nil {
		items, err := server.CloudList(c.R.Context(), c.App, t, "catalog", "")
		if err != nil {
			c.Fail(422, "Could not verify the selected Hostinger plan.")
		}
		if !slices.ContainsFunc(server.HostingerPrices(items), func(v any) bool { return v.(map[string]any)["id"] == c.Str("item_id") }) {
			c.Fail(422, "Select an available Hostinger KVM plan.")
		}
	}
	host, result, e := server.Provision(c.R.Context(), c.App, c.DB, t, k, c.In)
	if e != nil {
		if err, ok := e.(*server.HetznerError); ok {
			return 502, err.Response("Failed to create Hetzner server.")
		}
		if limit, ok := e.(*server.RateLimitError); ok && p == "hostinger" {
			if limit.RetryAfter > 0 {
				c.W.Header().Set("Retry-After", strconv.Itoa(limit.RetryAfter))
			}
			c.Fail(429, limit.Error())
		}
		if _, ok := e.(*server.PendingOrder); ok {
			return 202, msg(e.Error())
		}
		c.Fail(500, "Failed to create "+providerNames[p]+" server.")
	}
	if c.Session != nil && c.Bool("scan_images", false) {
		c.DB.Update(app.SettingsOf(c.DB, host), map[string]any{"is_image_scan_enabled": true})
	}
	if instant {
		c.Jobs.Push("validate_new_cloud_server", map[string]any{"server": host.ID()})
	}
	return 201, result
}

var providerRules = map[string]valid.Rules{
	"hetzner": {"name": {"nullable", "string", "max:253", valid.Func(validHost)},
		"location":               {"required", "string"},
		"server_type":            {"required", "string"},
		"image":                  {"required", "integer"},
		"private_key_uuid":       {"required", "string"},
		"enable_ipv4":            {"nullable", "boolean"},
		"enable_ipv6":            {"nullable", "boolean"},
		"enable_backups":         {"nullable", "boolean"},
		"hetzner_ssh_key_ids":    {"nullable", "array"},
		"hetzner_ssh_key_ids.*":  {"integer"},
		"hetzner_firewall_ids":   {"nullable", "array"},
		"hetzner_firewall_ids.*": {"integer"},
		"hetzner_network_ids":    {"nullable", "array"},
		"hetzner_network_ids.*":  {"integer"},
		"instant_validate":       {"nullable", "boolean"},
		"cloud_init_script":      {"nullable", "string"},
	},
	"digitalocean": {"name": {"nullable", "string", "max:253", valid.Func(validHost)},
		"region":                     {"required", "string"},
		"size":                       {"required", "string"},
		"image":                      {"required"},
		"private_key_uuid":           {"required", "string"},
		"enable_ipv6":                {"nullable", "boolean"},
		"monitoring":                 {"nullable", "boolean"},
		"digitalocean_ssh_key_ids":   {"nullable", "array"},
		"digitalocean_ssh_key_ids.*": {"integer"},
		"instant_validate":           {"nullable", "boolean"},
		"cloud_init_script":          {"nullable", "string"},
	},
	"vultr": {"name": {"nullable", "string", "max:253", valid.Func(validHost)},
		"region":              {"required", "string"},
		"plan":                {"required", "string"},
		"os_id":               {"required", "integer"},
		"private_key_uuid":    {"required", "string"},
		"enable_ipv6":         {"nullable", "boolean"},
		"disable_public_ipv4": {"nullable", "boolean"},
		"vultr_ssh_key_ids":   {"nullable", "array"},
		"vultr_ssh_key_ids.*": {"string"},
		"instant_validate":    {"nullable", "boolean"},
		"cloud_init_script":   {"nullable", "string"},
	},
	"hostinger": {"name": {"nullable", "string", "max:253", valid.Func(validHost)},
		"item_id":                {"required", "string"},
		"data_center_id":         {"required", "integer"},
		"template_id":            {"required", "integer"},
		"private_key_uuid":       {"required", "string"},
		"enable_backups":         {"nullable", "boolean"},
		"public_key_ids":         {"nullable", "array"},
		"public_key_ids.*":       {"integer"},
		"post_install_script_id": {"nullable", "integer"},
		"instant_validate":       {"nullable", "boolean"},
	},
}
