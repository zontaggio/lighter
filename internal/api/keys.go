package api

import (
	"encoding/base64"
	"github.com/zontaggio/lighter/internal/server"
	"github.com/zontaggio/lighter/internal/sshkey"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

func (s *Server) keyRoutes() {
	s.on("GET /security/keys", "read", func(c *Ctx) (int, any) {
		keys := c.DB.All("private_keys", "team_id=?", c.Team)
		out := make([]store.Show, len(keys))
		for i, k := range keys {
			out[i] = showKey(c, k)
		}
		return 200, out
	})
	s.on("GET /security/keys/{uuid}", "read", func(c *Ctx) (int, any) { return 200, showKey(c, keyFor(c, "view")) })
	s.on("POST /security/keys", "write", saveKey)
	s.on("PATCH /security/keys/{uuid}", "write", saveKey)
	s.on("DELETE /security/keys/{uuid}", "delete", func(c *Ctx) (int, any) {
		k := keyFor(c, "delete")
		if server.KeyInUse(c.DB, k) {
			return 422, map[string]any{"message": "Private Key is in use and cannot be deleted.", "details": "This private key is currently being used by servers, applications, or Git integrations."}

		}
		c.DB.Delete(k)
		return 200, msg("Private Key deleted.")
	})
}
func keyFor(c *Ctx, ability string) *store.Row {
	k := c.need(c.DB.One("private_keys", "team_id=? AND uuid=?", c.Team, c.Param("uuid")), "Private Key not found.")
	c.Authorize(ability, k)
	return k
}
func showKey(c *Ctx, k *store.Row) store.Show {
	key := k.Str("private_key")
	kind, bits := sshkey.Info(key)
	var except []string
	if c.Session != nil { // a page reveals a key with its own request, which asks for the password and is audited
		except = []string{"private_key"}
	}
	return c.Show(k.With("key_type", kind).With("key_bits", bits).With("is_weak", sshkey.Weak(key)).With("public_key", sshkey.Public(key)+" "), except...)
}
func saveKey(c *Ctx) (int, any) {
	create := c.R.Method == "POST"
	fields := []string{"name", "description", "private_key"}
	rules := valid.Rules{"name": valid.OptionalName[1:], "description": valid.Description, "private_key": {"string"}}
	if create {
		c.AuthorizeCreate("private_keys", nil)
		rules["private_key"] = []any{"required", "string"}
	}
	c.NeedJSON()
	if create {
		c.Check(nil, rules, valid.NameMessages, valid.Messages{"private_key.required": "This field is required."})
	} else {
		c.Check(fields, rules, valid.NameMessages)
	}
	var k *store.Row
	if !create {
		k = keyFor(c, "update")
	}
	values := c.Only(fields...)
	if c.Has("description") && !c.Filled("description") {
		values["description"] = nil
	}
	if c.Has("private_key") {
		key := c.Str("private_key")
		if decoded, e := base64.StdEncoding.DecodeString(key); create && e == nil {
			key = string(decoded)
		}
		if why := sshkey.Check(key, false); why != "" {
			c.Fail(422, why)
		}
		if other := c.DB.One("private_keys", "team_id=? AND fingerprint=?", c.Team, sshkey.Fingerprint(key)); other != nil && (create || other.ID() != k.ID()) {
			c.Fail(422, "Private key already exists.")
		}
		values["private_key"] = sshkey.Format(key)
	}
	if create {
		values["team_id"] = c.Team
		if !c.Filled("name") {
			values["name"] = "key-" + store.NewID()
		}
		if c.Session == nil && !c.Filled("description") {
			values["description"] = "Created by Lighter via API"
		}
		k = c.DB.Create("private_keys", values)
	} else {
		c.DB.Update(k, values)
	}
	return 201, map[string]any{"uuid": k.UUID()}
}
