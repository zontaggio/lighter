package web

import (
	"slices"
	"strings"

	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/server"
	"github.com/zontaggio/lighter/internal/store"
)

// catalogField identifies the provider collection and the value its create endpoint expects.
type catalogField struct{ name, collection, value string }

var providerFields = map[string][]catalogField{
	"hetzner":      {{"location", "locations", "name"}, {"server_type", "server-types", "name"}, {"image", "images", "id"}, {"hetzner_network_ids", "networks", "id"}, {"hetzner_firewall_ids", "firewalls", "id"}, {"hetzner_ssh_key_ids", "ssh-keys", "id"}},
	"vultr":        {{"region", "regions", "id"}, {"plan", "plans", "id"}, {"os_id", "os", "id"}, {"vultr_ssh_key_ids", "ssh-keys", "id"}},
	"digitalocean": {{"region", "regions", "slug"}, {"size", "sizes", "slug"}, {"image", "images", "slug"}, {"digitalocean_ssh_key_ids", "ssh-keys", "id"}},
	"hostinger":    {{"item_id", "catalog", "id"}, {"data_center_id", "data-centers", "id"}, {"template_id", "templates", "id"}, {"post_install_script_id", "post-install-scripts", "id"}, {"public_key_ids", "ssh-keys", "id"}},
}

func (s *Server) cloudForm(c *api.Ctx, page *Page, provider string, form *Form) {
	id := c.R.URL.Query().Get("token")
	token := Field{Name: "token", Label: "Cloud token", Type: "select", Value: id}
	var selected *store.Row
	for _, r := range c.DB.All("cloud_provider_tokens", "team_id=? AND provider=? ORDER BY name", c.Team, provider) {
		if !c.Actor.Allow("view", r) {
			continue
		}
		token.Options = append(token.Options, Option{Label: strings.TrimSpace(r.Str("name") + " " + r.Str("description")), Value: r.UUID()})
		if r.UUID() == id {
			selected = r
		}
	}
	if id != "" && selected == nil {
		c.Fail(404, "Cloud provider token not found.")
	}
	page.Body = append(page.Body, Query{Fields: []any{token}}, Fold{Label: "Add cloud token", Fields: []any{Form{Action: "POST /cloud-tokens", Then: "/servers/new/" + provider + "?token={uuid}", Extra: map[string]any{"provider": provider}, Fields: []any{Field{Name: "name", Label: "Name", Required: true}, Field{Name: "description"}, Field{Name: "token", Label: "Token", Type: "password", Required: true}}, Submit: "Save"}}})
	if selected != nil && c.R.URL.Query().Get("load") != "1" {
		page.Body = append(page.Body, Button{Label: "Load provider options", URL: "?token=" + id + "&load=1"})
		form.Submit = ""
		return
	}
	form.Action += "/" + provider
	form.Extra = map[string]any{"cloud_provider_token_uuid": id}
	form.Fields = append(form.Fields, Field{Name: "name", Label: "Name"})
	cloudFields(c, page, provider, selected, form)
	form.Submit = "Create server"
}

func cloudFields(c *api.Ctx, page *Page, provider string, selected *store.Row, form *Form) {
	var extra []any
	for _, def := range providerFields[provider] {
		f := Field{Name: def.name, Label: headline(def.name)}
		multi := strings.HasSuffix(def.name, "_ids")
		if selected != nil {
			rows, err := server.CloudList(c.R.Context(), c.App, selected, def.collection, "")
			if err != nil {
				page.Body = append(page.Body, Alert{Kind: "warn", Text: "Could not load " + f.Label + "."})
			}
			if provider == "hostinger" && def.collection == "catalog" {
				rows = server.HostingerPrices(rows)
			}
			for _, raw := range rows {
				row, _ := raw.(map[string]any)
				value := store.String(row[def.value])
				if value == "" {
					continue
				}
				label := store.String(row["name"])
				if label == "" {
					label = store.String(row["city"])
					if label == "" {
						label = store.String(row["description"])
					}
					if label == "" {
						label = store.String(row["title"])
					}
				}
				if label == "" {
					label = value
				} else if label != value {
					label += " (" + value + ")"
				}
				f.Options = append(f.Options, Option{Label: label, Value: value})
			}
		}
		if provider == "hostinger" && def.name == "template_id" {
			slices.SortFunc(f.Options, func(a, b Option) int { return strings.Compare(a.Label, b.Label) })
			var plain, apps []Option
			for _, o := range f.Options {
				if strings.HasPrefix(o.Label, "Ubuntu 24.04 LTS (") {
					f.Value = o.Value
				}
				if strings.Contains(o.Label, " with ") {
					apps = append(apps, o)
				} else {
					plain = append(plain, o)
				}
			}
			if len(apps) > 0 {
				f.Options = append(plain, Option{Header: true, Label: "Operating systems with applications"})
				f.Options = append(f.Options, apps...)
			}
		}
		if multi {
			if len(f.Options) > 0 {
				f.Type = "many"
				extra = append(extra, f)
			}
			continue
		}
		if len(f.Options) > 0 {
			f.Type = "select"
		} else if def.value == "id" && def.name != "item_id" && def.name != "region" && def.name != "plan" {
			f.Type = "number"
		}
		if def.name == "post_install_script_id" {
			extra = append(extra, f)
		} else {
			f.Required = true
			form.Fields = append(form.Fields, f)
		}
	}
	for _, key := range strings.Fields(map[string]string{"hetzner": "enable_ipv4 enable_ipv6 enable_backups", "digitalocean": "enable_ipv6 monitoring", "vultr": "enable_ipv6 disable_public_ipv4", "hostinger": "enable_backups"}[provider] + " instant_validate") {
		extra = append(extra, Field{Name: key, Label: headline(key), Type: "check", Value: key == "instant_validate" || key == "enable_ipv6" || key == "enable_ipv4"})
	}
	if provider != "hostinger" {
		extra = append(extra, Field{Name: "cloud_init_script", Label: "Cloud-init script", Type: "code"})
	}
	form.Fields = append(form.Fields, Fold{Label: "Advanced settings", Fields: extra})
}

func (s *Server) assignCloudToken(c *api.Ctx) (int, any) {
	h := s.placeOf(c, "server").Row
	c.Authorize("update", h)
	t := c.DB.One("cloud_provider_tokens", "team_id=? AND uuid=?", c.Team, c.Str("cloud_provider_token_uuid"))
	if t == nil || !c.Actor.Allow("view", t) {
		c.Fail(404, "Cloud provider token not found.")
	}
	if err := server.AssignCloudToken(c.R.Context(), c.App, h, t); err != nil {
		c.Fail(422, err.Error())
	}
	c.Audit("ui.server.cloud_token_assigned", map[string]any{"team_id": c.Team, "server_uuid": h.UUID(), "cloud_token_uuid": t.UUID(), "provider": t.Str("provider")})
	return 200, map[string]string{"toast": "Cloud token updated."}
}
