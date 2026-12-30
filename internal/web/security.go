package web

import (
	"regexp"
	"strings"
	"time"

	"github.com/zontaggio/jangada/internal/api"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/server"
	"github.com/zontaggio/jangada/internal/sshkey"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

func (s *Server) securityPages() {
	s.api.UI("POST /security/keys/{uuid}/rotate", api.Ready, rotateKey)
	s.api.UI("POST /security/keys/cleanup", api.Ready, func(c *api.Ctx) (int, any) {
		wholeTeam(c)
		if !admin(c) {
			c.Fail(403, "Only team administrators can clean up keys.")
		}
		c.NeedPassword()
		if err := c.DB.Tx(func(db *store.DB) error {
			for _, key := range db.All("private_keys", "team_id=?", c.Team) {
				if server.KeyInUse(db, key) || db.Value("SELECT 1 FROM jobs WHERE kind='rotate_private_key' AND ? IN (json_extract(args,'$.new_private_key_id'),json_extract(args,'$.old_private_key_id')) LIMIT 1", key.ID()) != nil {
					continue
				}
				c.Authorize("delete", key)
				db.Delete(key)
			}
			return nil
		}); err != nil {
			panic(err)
		}
		return 200, body{"toast": "Unused private keys removed."}
	})
	s.page(integrationPath, s.integrationPage)
	s.page(integrationPath+"/{uuid}", s.integrationPage)
	s.page("/security/cloud-init-scripts", s.scriptPage)
	s.page("/security/cloud-init-scripts/{uuid}", s.scriptPage)
	s.page("/security/private-key", s.keysPage)
	s.page("/security/private-key/{uuid}", func(*api.Ctx) *Page { return goTo("/security/private-key") })
	s.page("/security/private-key/{uuid}/details", s.keyPage)
	s.api.UI("POST /security/keys/{uuid}/reveal", api.Ready, revealKey)
	s.api.UI("POST /security/generate-key", api.Ready, func(c *api.Ctx) (int, any) {
		wholeTeam(c)
		if !admin(c) {
			c.Fail(403, "Only team administrators can generate keys.")
		}
		c.AuthorizeCreate("private_keys", nil)
		c.Check([]string{"name", "description", "type"}, valid.Rules{"name": {"required|string|max:255"}, "description": valid.Description, "type": {"required|in:ed25519,rsa"}})
		bits := 0
		if c.Str("type") == "rsa" {
			bits = 4096
		}
		key, public, err := sshkey.Generate(bits)
		if err != nil {
			panic(err)
		}
		r := c.DB.Create("private_keys", body{"name": c.Str("name"), "description": c.In["description"], "team_id": c.Team, "private_key": key})
		return 201, body{"uuid": r.UUID(), "show": body{"title": "Public key", "text": "Add this key to the server or Git provider.", "label": "Public key", "value": public}}
	})
	s.page("/security/cloud-tokens", s.cloudTokensPage)
	s.page("/security/cloud-tokens/{uuid}", s.cloudTokensPage)
}

func (s *Server) securityPage(c *api.Ctx, title string) *Page {
	wholeTeam(c)
	if !admin(c) {
		c.Fail(403, "Only team administrators can manage these credentials.")
	}
	return &Page{Heading: "Keys and tokens", Title: title, Tabs: s.securityTabs(c)}
}

func (s *Server) keysPage(c *api.Ctx) *Page {
	p := s.securityPage(c, "Private keys")
	p.Actions = []any{Menu{Label: "New key", Items: []Button{{Label: "Add manually", Opens: "manual-key"}, {Label: "Generate key", Opens: "generate-key"}}}}
	p.Actions = append(p.Actions, Button{Label: "Clean up unused keys", Action: "POST /ui/security/keys/cleanup", Kind: "danger", Confirm: &Confirm{Title: "Delete unused private keys?", Text: "This permanently deletes all private keys that this team is not using in Jangada.", Button: "Delete unused keys", Password: true}})
	fields := []any{Field{Name: "name", Label: "Name", Required: true}, Field{Name: "description", Label: "Description"}}
	p.Body = []any{
		Dialog{ID: "manual-key", Title: "Add Private Key Manually", Wide: true, Body: []any{Form{Action: "POST /security/keys", Submit: "Continue", Done: "Private key created successfully.", Then: "/security/private-key", Fields: append(fields, Field{Name: "private_key", Label: "Private key", Type: "code", Required: true})}}},
		Dialog{ID: "generate-key", Title: "Generate Private Key", Body: []any{Form{Action: "POST /ui/security/generate-key", Submit: "Generate", Done: "Private key created successfully.", Fields: append(fields, Field{Name: "type", Label: "Type", Type: "select", Options: []Option{{Label: "Ed25519", Value: "ed25519"}, {Label: "RSA 4096", Value: "rsa"}}})}}},
	}
	table := Table{Head: []string{"Name", "Fingerprint", "Used by", ""}, Search: "Search private keys", Empty: "No private keys."}
	for _, k := range c.DB.All("private_keys", "team_id=? ORDER BY name", c.Team) {
		var used []any
		for _, name := range strings.Fields("servers applications s3_storages github_apps gitlab_apps gitea_apps") {
			for _, r := range c.DB.All(name, "private_key_id=?", k.ID()) {
				if team, ok := c.TeamOf(c.DB, r); ok && team == c.Team && c.Actor.Allow("view", r) {
					if provider, ok := strings.CutSuffix(name, "_apps"); ok {
						used = append(used, Link{Label: r.Str("name"), URL: "/source/" + provider + "/" + r.UUID()})
					} else {
						used = append(used, r.Str("name"))
					}
				} else {
					used = append(used, "Another resource")
				}
			}
		}
		id := "key-" + k.UUID()
		path := "/security/keys/" + k.UUID()
		actions := []any{Button{Label: "Details", URL: "/security/private-key/" + k.UUID() + "/details"}, Button{Label: "Edit", Opens: id}}
		if c.DB.Exists("servers", "team_id=? AND private_key_id=?", c.Team, k.ID()) {
			menu := Menu{Label: "Rotate key"}
			for _, kind := range []string{"ed25519", "rsa"} {
				menu.Items = append(menu.Items, Button{Label: "Rotate to " + kind, Action: "POST /ui" + path + "/rotate", Body: body{"type": kind}, Done: "Key rotation started.", Confirm: &Confirm{Title: "Rotate server key?", Text: "Replace this key on the servers that use it. Git integrations keep their existing key.", Password: true}})
			}
			actions = append(actions, menu)
		}
		if !server.KeyInUse(c.DB, k) {
			actions = append(actions, Button{Label: "Delete", Kind: "danger", Action: "DELETE " + path, Confirm: &Confirm{Title: "Delete private key?", Text: k.Str("name"), Password: true}})
		}
		table.Rows = append(table.Rows, Row{Find: k.Str("name"), Cells: []any{k.Str("name"), k.Str("fingerprint"), used, actions}})
		p.Body = append(p.Body, Dialog{ID: id, Title: "Edit Private Key", Wide: true, Body: []any{Form{Action: "PATCH " + path, Submit: "Save", Done: "Private key updated.", Fields: []any{Field{Name: "name", Label: "Name", Value: k.Str("name")}, Field{Name: "description", Label: "Description", Value: k.Str("description")}, Field{Name: "private_key", Label: "Replace private key", Type: "code", Help: "Leave empty to keep the current key."}}}, Facts{{"Public key", sshkey.Public(k.Str("private_key"))}}}})
	}
	p.Body = append(p.Body, table)
	return p
}

func (s *Server) cloudTokensPage(c *api.Ctx) *Page {
	p := s.securityPage(c, "Cloud tokens")
	if id := c.Param("uuid"); id != "" {
		t := c.DB.One("cloud_provider_tokens", "team_id=? AND uuid=?", c.Team, id)
		if t == nil {
			c.Fail(404, "Cloud token not found.")
		}
		path := "/cloud-tokens/" + id
		p.Body = []any{Form{Title: t.Str("provider"), Action: "PATCH " + path, Fields: []any{Field{Name: "name", Label: "Name", Value: t.Str("name")}, Field{Name: "description", Value: t.Str("description")}}, Submit: "Save"}, Button{Label: "Validate", Action: "POST " + path + "/validate"}, Button{Label: "Delete", Kind: "danger", Action: "DELETE " + path, Then: "/security/cloud-tokens", Confirm: &Confirm{Title: "Delete cloud token?", Text: t.Str("name"), Password: true}}}
		cards := Cards{Empty: "No servers use this token."}
		for _, h := range c.DB.All("servers", "team_id=? AND cloud_provider_token_id=?", c.Team, t.ID()) {
			cards.Items = append(cards.Items, Card{Title: h.Str("name"), URL: "/server/" + h.UUID()})
		}
		p.Body = append(p.Body, cards)
		return p
	}
	cards := Cards{Empty: "No cloud tokens."}
	for _, r := range c.DB.All("cloud_provider_tokens", "team_id=? ORDER BY name", c.Team) {
		cards.Items = append(cards.Items, Card{Title: r.Str("name"), Note: strings.TrimSpace(r.Str("provider") + " " + r.Str("description")), URL: "/security/cloud-tokens/" + r.UUID()})
	}
	providers := []Option{}
	for _, provider := range []string{"Hetzner", "DigitalOcean", "Vultr", "Hostinger"} {
		providers = append(providers, Option{Label: provider, Value: strings.ToLower(provider)})
	}
	p.Body = []any{cards, Form{Title: "Add cloud token", Action: "POST /cloud-tokens", Then: "/security/cloud-tokens/{uuid}", Fields: []any{Field{Name: "provider", Label: "Provider", Type: "select", Options: providers}, Field{Name: "name", Label: "Name", Required: true}, Field{Name: "description"}, Field{Name: "token", Label: "Token", Type: "password", Required: true}}, Submit: "Validate and save"}}
	return p
}

var rotatedSuffix = regexp.MustCompile(`( \(rotated \d{4}-\d{2}-\d{2}\))+$`)

func rotateKey(c *api.Ctx) (int, any) {
	old := teamKey(c)
	c.Check([]string{"type"}, valid.Rules{"type": {"required|in:ed25519,rsa"}})
	if !c.DB.Exists("servers", "team_id=? AND private_key_id=?", c.Team, old.ID()) {
		c.Fail(422, "No server uses this key.")
	}
	key := "rotate-key:" + old.UUID()
	var next *store.Row
	if event := c.DB.One("audit_events", "team_id=? AND event='ui.private_key.rotation_started' AND resource_uuid=? ORDER BY id DESC", c.Team, old.UUID()); event != nil {
		next = c.DB.One("private_keys", "team_id=? AND uuid=?", c.Team, event.Map("metadata")["new_private_key_uuid"])
	}
	if next == nil {
		bits := 0
		if c.Str("type") == "rsa" {
			bits = 4096
		}
		private, _, err := sshkey.Generate(bits)
		if err != nil {
			panic(err)
		}
		base := []rune(rotatedSuffix.ReplaceAllString(old.Str("name"), ""))
		next = c.DB.New("private_keys", body{"name": string(base[:min(len(base), 200)]) + time.Now().Format(" (rotated 2006-01-02)"), "team_id": c.Team, "description": old.Get("description"), "private_key": private})
	}
	err := c.DB.Tx(func(db *store.DB) error {
		if db.Value("SELECT 1 FROM jobs WHERE key=?", key) != nil {
			c.Fail(409, "A rotation of this key is already running.")
		}
		if !next.Stored {
			db.Save(next)
		}
		c.Jobs.Enqueue(db, time.Now(), key, "rotate_private_key", body{"old_private_key_id": old.ID(), "new_private_key_id": next.ID()})
		return nil
	})
	if err != nil {
		panic(err)
	}
	c.Audit("ui.private_key.rotation_started", body{"team_id": c.Team, "private_key_uuid": old.UUID(), "private_key_name": old.Str("name"), "new_private_key_uuid": next.UUID()})
	return 200, body{}
}

func teamKey(c *api.Ctx) *store.Row {
	wholeTeam(c)
	if !admin(c) {
		c.Fail(403, "Only team administrators can manage private keys.")
	}
	key := c.DB.One("private_keys", "team_id=? AND uuid=?", c.Team, c.Param("uuid"))
	if key == nil {
		c.Fail(404, "Private Key not found.")
	}
	c.Authorize("update", key)
	return key
}

func (s *Server) keyPage(c *api.Ctx) *Page {
	k := teamKey(c)
	p := s.securityPage(c, k.Str("name"))
	path := "/security/keys/" + k.UUID()
	p.Body = []any{Facts{{"Name", k.Str("name")}, {"Fingerprint", k.Str("fingerprint")}, {"Public key", sshkey.Public(k.Str("private_key"))}},
		Form{Action: "PATCH " + path, Fields: []any{Field{Name: "name", Label: "Name", Value: k.Str("name")}, Field{Name: "description", Label: "Description", Value: k.Str("description")}, Field{Name: "private_key", Type: "code", Label: "Replace private key"}}, Submit: "Save", Done: "Private key updated."},
		Form{Action: "POST /ui" + path + "/reveal", Fields: []any{Field{Name: "password", Label: "Password", Type: "password", Required: true, Complete: "current-password"}}, Submit: "Reveal private key"}}
	var progress Facts
	queued := c.DB.Value("SELECT 1 FROM jobs WHERE key=?", "rotate-key:"+k.UUID()) != nil
	for _, h := range c.DB.All("servers", "team_id=? ORDER BY name", c.Team) {
		if status := server.Rotation(c.DB, h, k); status != "" {
			progress = append(progress, Fact{h.Str("name"), status})
		} else if queued && h.Int("private_key_id") == k.ID() {
			progress = append(progress, Fact{h.Str("name"), "Queued"})
		}
	}
	if len(progress) > 0 {
		p.Body = append(p.Body, Text("Key rotation"), progress)
	}
	if !server.KeyInUse(c.DB, k) {
		p.Body = append(p.Body, Button{Label: "Delete", Action: "DELETE " + path, Then: "/security/private-key", Kind: "danger", Confirm: &Confirm{Title: "Delete private key?", Text: k.Str("name"), Password: true}})
	}
	return p
}

func revealKey(c *api.Ctx) (int, any) {
	k := teamKey(c)
	if n, _ := c.Limits.Hit("private-key-reveal:"+c.Actor.User.Str("id"), time.Minute); n > 5 {
		c.Fail(429, "Too many attempts. Try again later.")
	}
	info := body{"team_id": c.Team, "private_key_uuid": k.UUID(), "private_key_name": k.Str("name")}
	if !app.CheckPassword(c.Actor.User.Str("password"), c.Str("password")) {
		c.App.Audit(c.DB, "ui.private_key.reveal_failed", info, "warning")
		panic(app.Invalid("password", "The provided password is incorrect."))
	}
	c.Audit("ui.private_key.revealed", info)
	return 200, body{"show": body{"title": "Private key", "label": "Private key", "value": k.Str("private_key")}}
}
