package web

import (
	"net/url"
	"slices"

	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

// smtpServers shows the server in use with the others, and starts a new one: "?new=name" empties the form or fills it from a
// template, and nothing changes until it is saved.
func smtpServers(c *api.Ctx, r *store.Row, path string) (part any, fresh body) {
	if name := c.R.URL.Query().Get("new"); name != "" {
		fresh = body{"new_smtp_server": name}
		for _, k := range api.SMTPColumns {
			fresh[k] = ""
		}
		fresh["smtp_encryption"] = "starttls"
		for _, p := range api.SMTPPresets {
			if p.Label == c.R.URL.Query().Get("template") {
				fresh["smtp_host"], fresh["smtp_port"], fresh["smtp_encryption"], fresh["smtp_username"] = p.Host, p.Port, p.Encryption, p.Username
			}
		}
		return Section{Title: "New SMTP server: " + name, Body: []any{Text("Enter the settings, then save. The server " + api.SMTPName(r) + " stays in the server list."), Button{Label: "Cancel", URL: path}}}, fresh
	}
	action := func(op string) string { return "POST /ui" + path + "/smtp/" + op }
	options := []Option{{Value: "active", Label: api.SMTPName(r)}}
	for _, v := range r.List("smtp_servers") {
		m := v.(map[string]any)
		options = append(options, Option{Value: text(m["id"]), Label: text(m["name"])})
	}
	templates := []Option{{Label: "None (enter the settings yourself)"}}
	for _, p := range api.SMTPPresets {
		templates = append(templates, Option{Value: p.Label, Label: p.Label})
	}
	const help = "Name to find this server in the SMTP server list."
	parts := []any{
		Form{Action: action("switch"), Auto: true, Fields: []any{Field{Name: "id", Label: "SMTP server", Type: "select", Options: options, Value: "active"}}},
		Button{Label: "Add server", Opens: "smtp-add"}, Dialog{ID: "smtp-add", Title: "Add SMTP server", Body: []any{Form{Action: action("new"), Submit: "Add server", Fields: []any{
			Field{Name: "name", Label: "Name", Required: true, Help: help},
			Field{Name: "template", Label: "Template", Type: "select", Options: templates, Help: "Fills in the host, port, and encryption of the provider. You then enter the username and password from the provider."}}}}},
		Button{Label: "Rename server", Opens: "smtp-rename"}, Dialog{ID: "smtp-rename", Title: "Rename SMTP server", Body: []any{Form{Action: action("rename"), All: true, Fields: []any{Field{Name: "name", Label: "Name", Value: api.SMTPName(r), Required: true, Help: help}}}}},
	}
	if len(options) > 1 {
		parts = append(parts, Button{Label: "Delete server", Kind: "danger", Action: action("delete"), Confirm: &Confirm{Title: "Delete SMTP server?", Text: "The SMTP server " + api.SMTPName(r) + " is deleted. The next server in the list is used then."}})
	}
	return Section{Title: "SMTP servers", Body: parts}, nil
}

// useSMTP makes a server the one in use. keep puts the one before it into the list.
func useSMTP(r *store.Row, id string, keep bool) bool {
	servers := slices.Clone(r.List("smtp_servers"))
	i := slices.IndexFunc(servers, func(v any) bool { return id == "" || v.(map[string]any)["id"] == id })
	if i < 0 {
		return false
	}
	next := servers[i].(map[string]any)
	r.Set("smtp_servers", slices.Delete(servers, i, i+1))
	if keep {
		api.KeepSMTP(r)
	}
	r.Set("smtp_server_name", next["name"])
	for _, k := range api.SMTPColumns {
		r.Set(k, next[k])
	}
	return true
}

func smtpAction(c *api.Ctx, r *store.Row, path string) (int, any) {
	c.Authorize("update", r)
	name := func() string {
		c.Check(nil, valid.Rules{"name": {"required", "string", "max:255"}})
		return c.Str("name")
	}
	message := ""
	switch op := c.Param("op"); op {
	case "new":
		c.Check([]string{"name", "template"}, valid.Rules{"template": {"nullable", "string"}})
		return 200, body{"redirect": path + "?" + (url.Values{"new": {name()}, "template": {c.Str("template")}}).Encode()}
	case "rename":
		r.Set("smtp_server_name", name())
		message = "SMTP server renamed."
	case "switch":
		if c.Str("id") == "active" {
			return 200, body{}
		}
		if !useSMTP(r, c.Str("id"), true) {
			c.Fail(422, "This SMTP server does not exist anymore. Reload the page.")
		}
		message = "Switched to SMTP server " + api.SMTPName(r) + "."
	case "delete":
		old := api.SMTPName(r)
		if !useSMTP(r, "", false) {
			c.Fail(422, "This is the only SMTP server. To stop using SMTP, select another provider.")
		}
		message = "SMTP server " + old + " deleted. Now using " + api.SMTPName(r) + "."
	default:
		c.Fail(404, "Not found.")
	}
	c.DB.Save(r)
	return 200, body{"toast": message}
}
