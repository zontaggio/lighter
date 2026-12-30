package web

import (
	"github.com/zontaggio/jangada/internal/api"
	"github.com/zontaggio/jangada/internal/store"
)

func (s *Server) scriptPage(c *api.Ctx) *Page {
	p := s.securityPage(c, "Cloud-init scripts")
	const base = "/security/cloud-init-scripts"
	id := c.Param("uuid")
	r := c.DB.New("cloud_init_scripts")
	form := Form{Action: "POST /cloud-init-scripts", Title: "New cloud-init script", Submit: "Create", Then: base + "/{uuid}"}
	if id != "" {
		r = c.DB.One("cloud_init_scripts", "team_id=? AND uuid=?", c.Team, id)
		if r == nil {
			c.Fail(404, "Cloud-init script not found.")
		}
		c.Authorize("update", r)
		form = Form{Title: r.Str("name"), Action: "PATCH /cloud-init-scripts/" + id, Submit: "Save", Done: "Cloud-init script saved."}
	} else {
		cards := Table{Empty: "No cloud-init scripts.", Head: []string{"Name", ""}}
		for _, row := range c.DB.All("cloud_init_scripts", "team_id=? ORDER BY name", c.Team) {
			if row.Blank("uuid") {
				c.DB.Exec("UPDATE cloud_init_scripts SET uuid=? WHERE id=? AND team_id=? AND (uuid IS NULL OR uuid='')", store.NewID(), row.ID(), c.Team)
				row = c.DB.One("cloud_init_scripts", "id=? AND team_id=?", row.ID(), c.Team)
				if row == nil {
					continue
				}
			}
			dialog := "cloud-script-" + row.UUID()
			at := "/cloud-init-scripts/" + row.UUID()
			cards.Rows = append(cards.Rows, Row{Cells: []any{Link{Label: row.Str("name"), URL: base + "/" + row.UUID()}, Button{Label: "Edit", Opens: dialog}}})
			p.Body = append(p.Body, Dialog{ID: dialog, Title: "Edit cloud-init script", Wide: true, Body: []any{
				Form{Action: "PATCH " + at, Submit: "Save", Fields: []any{Field{Name: "name", Label: "Name", Value: row.Str("name"), Required: true}, Field{Name: "script", Label: "Script", Type: "code", Required: true}}},
				Button{Label: "Delete", Kind: "danger", Action: "DELETE " + at, Confirm: &Confirm{Title: "Delete script?", Text: row.Str("name"), Password: true}},
			}})
		}
		p.Body = append(p.Body, cards)
	}
	form.Fields = []any{Field{Name: "name", Label: "Name", Value: r.Str("name"), Required: true}, Field{Name: "script", Label: "Script", Value: r.Str("script"), Type: "code", Help: "Start a shell script with #! or use cloud-config YAML.", Required: true}}
	p.Body = append(p.Body, form)
	if id != "" {
		p.Body = append(p.Body, Button{Label: "Delete", Kind: "danger", Action: "DELETE /cloud-init-scripts/" + id, Then: base, Confirm: &Confirm{Title: "Delete script?", Text: r.Str("name"), Password: true}})
	}
	return p
}

const integrationPath = "/security/integration-tokens"

func (s *Server) integrationPage(c *api.Ctx) *Page {
	p := s.securityPage(c, "Integration tokens")
	if id := c.Param("uuid"); id != "" {
		t := c.DB.One("integration_tokens", "team_id=? AND uuid=?", c.Team, id)
		if t == nil {
			c.Fail(404, "Integration token not found.")
		}
		c.Authorize("update", t)
		p.Body = []any{integrationForm(t)}
		if t.Str("provider") == "cloudflare" {
			for _, zone := range c.DB.All("dns_provider_zones", "integration_token_id=? ORDER BY name", t.ID()) {
				p.Body = append(p.Body, Text(zone.Str("name")))
			}
			p.Body = append(p.Body, Button{Label: "Sync zones", Action: "POST " + integrationPath + "/" + id + "/sync-zones", Done: "DNS zones synced."})
		}
		p.Body = append(p.Body, Button{Label: "Delete", Action: "DELETE " + integrationPath + "/" + id, Kind: "danger", Then: integrationPath, Confirm: &Confirm{Title: "Delete integration token?", Text: t.Str("name"), Password: true}})
		return p
	}
	cards := Cards{Empty: "No integration tokens."}
	for _, t := range c.DB.All("integration_tokens", "team_id=? ORDER BY name", c.Team) {
		description := headline(t.Str("provider"))
		for _, capability := range t.List("capabilities") {
			description += " · " + headline(text(capability))
		}
		cards.Items = append(cards.Items, Card{Title: t.Str("name"), Note: description, URL: integrationPath + "/" + t.UUID()})
	}
	p.Body = []any{cards}
	menu := Menu{Label: "New integration token"}
	for _, provider := range []string{"cloudflare", "doppler", "vault", "infisical"} {
		name := headline(provider)
		menu.Items = append(menu.Items, Button{Label: name, Opens: provider})
		p.Body = append(p.Body, Dialog{ID: provider, Title: "Connect " + name, Body: []any{integrationForm(c.DB.New("integration_tokens", body{"provider": provider}))}})
	}
	p.Actions = []any{menu}
	return p
}

func integrationForm(t *store.Row) Form {
	provider := t.Str("provider")
	f := Form{Action: "POST " + integrationPath, Extra: body{"provider": provider}, Submit: "Validate and save", Then: integrationPath + "/{uuid}"}
	if t.Stored {
		f = Form{Title: headline(provider), Action: "PATCH " + integrationPath + "/" + t.UUID(), Submit: "Save", Done: "Integration token saved."}
	}
	meta := t.Map("metadata")
	secret := "Token"
	if provider == "infisical" {
		secret = "Client secret"
	}
	f.Fields = []any{Field{Name: "name", Label: "Name", Required: true, Value: t.Str("name")}, Field{Name: "token", Type: "password", Label: secret, Required: !t.Stored, Complete: "new-password"}}
	switch provider {
	case "cloudflare":
		caps := []string{"dns"}
		if contains(t.List("capabilities"), "tunnel") {
			caps = append(caps, "tunnel")
		}
		f.Fields = append(f.Fields, Field{Name: "capabilities", Label: "Capabilities", Type: "many", Options: []Option{{Value: "dns", Label: "DNS"}, {Value: "tunnel", Label: "Tunnel"}}, Value: caps}, Field{Name: "automatic_dns", Label: "Automatic DNS", Type: "check", Value: meta["automatic_dns"] != false}, Field{Name: "proxied_dns", Label: "Proxy DNS records", Type: "check", Value: meta["proxied_dns"] == true})
	case "vault", "infisical":
		key := "namespace"
		label := "Namespace"
		if provider == "infisical" {
			key = "client_id"
			label = "Client ID"
		}
		f.Fields = append(f.Fields, Field{Name: "metadata.base_url", Label: "Base URL", Required: true, Value: meta["base_url"]}, Field{Name: "metadata." + key, Label: label, Value: meta[key], Required: provider == "infisical"}, Field{Name: "metadata.timeout", Type: "number", Label: "Timeout in seconds", Value: meta["timeout"]})
	}
	return f
}
