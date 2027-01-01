package api

import (
	"maps"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/env"
	"github.com/zontaggio/lighter/internal/integration"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

func SecretSource(c *Ctx, r *store.Row) (int, any) {
	action := path.Base(c.R.URL.Path)
	read := c.R.Method == "GET" && action == "secret-manager"
	if read {
		c.Authorize("view", r)
	} else {
		c.Authorize("update", r)
	}
	link := env.New(c.DB, r).Link()
	audit := func(event string, data map[string]any) {
		kind := resourceKind(r)
		data["team_id"], data[kind+"_uuid"], data[kind+"_name"] = c.Team, r.UUID(), r.Str("name")
		c.Audit("api."+kind+".secret_manager."+event, data)
	}
	if read || c.R.Method == "PATCH" {
		available := []any{}
		out := map[string]any{"linked": link != nil, "provider": nil, "integration_token_uuid": nil, "settings": nil}
		var token *store.Row
		whole := c.Actor.DenyCreate("credentials", c.Team, nil) == ""
		for _, t := range c.DB.All("integration_tokens", "team_id = ? AND provider IN ('vault','doppler','infisical')", c.Team) {
			linked := link != nil && link.Int("integration_token_id") == t.ID()
			if linked {
				out["integration_token_uuid"], out["provider"], out["settings"] = t.UUID(), t.Str("provider"), link.Get("settings")
				if v, ok := out["settings"].(map[string]any); ok && len(v) == 0 {
					out["settings"] = []any{}
				}
			}
			if !slices.Contains(t.List("capabilities"), any("secrets")) {
				continue
			}
			if linked || whole {
				available = append(available, map[string]any{"name": t.Str("name"), "uuid": t.UUID(), "provider": t.Str("provider")})
			}
			if t.UUID() == c.Str("integration_token_uuid") {
				token = t
			}
		}
		if read {
			out["available_tokens"] = available
			return 200, out
		}
		c.NeedJSON()
		c.need(token, "Secret manager integration token not found.")
		rules := valid.Rules{"integration_token_uuid": {"required|string"}, "settings": {"array"}}
		switch token.Str("provider") {
		case "vault":
			rules["settings.mount"], rules["settings.path"] = []any{"required|string"}, []any{"required|string"}
		case "infisical":
			rules["settings.project_id"], rules["settings.environment"], rules["settings.secret_path"] = []any{"required|string"}, []any{"required|string"}, []any{"nullable|string"}
		case "doppler":
			if strings.HasPrefix(token.Str("token"), "dp.sa.") {
				rules["settings.project"], rules["settings.config"] = []any{"required|string"}, []any{"required|string"}
			}
		}
		// The web selector links a token before its provider fields are filled in.
		if supplied, ok := c.In["settings"].(map[string]any); c.Session != nil && ok && len(supplied) == 0 && (link == nil || link.Int("integration_token_id") != token.ID()) {
			rules = valid.Rules{"integration_token_uuid": {"required|string"}}
		}
		c.Check([]string{"integration_token_uuid", "settings"}, rules, commonRequired)
		c.AuthorizeCreate("credentials", nil)
		settings := map[string]any{}
		for k := range rules {
			if key, ok := strings.CutPrefix(k, "settings."); ok {
				if value, _ := valid.Get(c.In, k); value != nil {
					settings[key] = value
				}
			}
		}
		data := map[string]any{"integration_token_id": token.ID(), "settings": nil}
		if len(settings) > 0 {
			data["settings"] = settings
		}
		if link == nil {
			data["resourceable_id"], data["resourceable_type"] = r.ID(), app.Class(r.T.Name)
			link = c.DB.Create("secret_manager_links", data)
		} else {
			c.DB.Update(link, data)
		}
		audit("source_updated", map[string]any{"integration_token_uuid": token.UUID(), "provider": token.Str("provider")})
		return 200, map[string]any{"integration_token_uuid": token.UUID(), "provider": token.Str("provider"), "settings": link.Get("settings")}
	}
	c.need(link, "The resource has no secret manager source.")
	if c.R.Method == "DELETE" {
		c.DB.Delete(link)
		audit("source_removed", map[string]any{})
		return 200, msg("Secret manager source removed. Existing {{vault.*}} variables fail the next deployment until they are removed.")
	}
	single := action == "references"
	if single {
		c.NeedJSON()
		c.Check([]string{"key"}, valid.Rules{"key": {"required|string|max:255"}}, commonRequired)
	}
	if action == "keys" {
		keys := secretKeys(c, link)
		audit("keys_viewed", map[string]any{"key_count": len(keys)})
		return 200, map[string]any{"keys": append([]string{}, keys...)}
	}
	secrets, err := integration.FetchSecrets(c.DB, link)
	if err != nil {
		c.Fail(400, "Could not fetch keys: "+err.Error())
	}
	keys := slices.Sorted(maps.Keys(secrets))
	if single {
		key := c.Str("key")
		if _, ok := secrets[key]; !ok {
			panic(app.Invalid("key", key+" is not a key of the secret manager source."))
		}
		keys = []string{key}
	}
	imported, skipped := []string{}, []string{}
	c.DB.Tx(func(d *store.DB) error {
		for _, key := range keys {
			if !valid.EnvKeyPattern.MatchString(key) {
				if single {
					panic(app.Invalid("key", key+" is not a valid variable name."))
				}
				skipped = append(skipped, key)
				continue
			}
			if d.Exists("environment_variables", variableScope+" AND is_preview = 0 AND key = ?", app.Class(r.T.Name), r.ID(), key) {
				if single {
					panic(app.Invalid("key", "A variable with the key "+key+" already exists."))
				}
				continue
			}
			d.Create("environment_variables", map[string]any{"key": key, "value": "{{vault." + key + "}}", "resourceable_type": app.Class(r.T.Name), "resourceable_id": r.ID()})
			imported = append(imported, key)
		}
		return nil
	})
	if single {
		audit("reference_created", map[string]any{"secret_key": c.Str("key")})
		return 201, map[string]any{"key": c.Str("key"), "value": "{{vault." + c.Str("key") + "}}"}
	}
	audit("references_imported", map[string]any{"secret_keys": imported, "key_count": len(imported), "skipped_key_count": len(skipped)})
	return 200, map[string]any{"imported": imported, "skipped": skipped}
}

// Public API requests and imports always read the live source.
func secretKeys(c *Ctx, link *store.Row) []string {
	var key struct {
		link, token       int64
		settings, updated string
	}
	if c.Session != nil {
		token := c.need(c.DB.One("integration_tokens", "team_id=? AND id=?", c.Team, link.Int("integration_token_id")), "Integration token not found.")
		key.link, key.token = link.ID(), token.ID()
		key.settings, key.updated = string(store.AppendJSON(nil, link.Get("settings"))), token.Str("updated_at")
		if cached, ok := c.API.secretKeys.Load(key); ok {
			return *cached.(*[]string)
		}
		if n, _ := c.Limits.Hit("secret-manager-keys:"+c.Actor.User.Str("id"), time.Minute); n > 10 {
			c.Fail(429, "Too many secret manager key requests. Try again in a minute.")
		}
	}
	values, err := integration.FetchSecrets(c.DB, link)
	if err != nil {
		c.Fail(400, "Could not fetch keys: "+err.Error())
	}
	keys := slices.Sorted(maps.Keys(values))
	if c.Session != nil {
		cache := &c.API.secretKeys
		cache.Store(key, &keys)
		time.AfterFunc(time.Minute, func() { cache.CompareAndDelete(key, &keys) })
	}
	return keys
}
