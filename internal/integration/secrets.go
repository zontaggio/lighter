// Package integration checks provider credentials and resolves linked secrets.
package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/notify"
	"github.com/zontaggio/jangada/internal/store"
)

type object = map[string]any

func FetchSecrets(d *store.DB, link *store.Row) (map[string]string, error) {
	a, ok := d.Owner.(*app.App)
	if !ok {
		return nil, errors.New("no secret manager is available")
	}
	t := d.Find("integration_tokens", link.Int("integration_token_id"))
	team, ok := a.TeamOf(d, app.Morph(d, link, "resourceable"))
	if t == nil || !ok || team != t.Int("team_id") {
		return nil, errors.New("The secret manager token does not belong to the team of this resource.")
	}
	return fetch(a, t, link.Map("settings"))
}

func request(a *app.App, t *store.Row, path string, body object, bearer string) (object, int, error) {
	provider := t.Str("provider")
	meta := t.Map("metadata")
	base := strings.TrimRight(store.String(meta["base_url"]), "/")
	timeout := store.ToInt(meta["timeout"])
	if timeout < 1 || timeout > 300 {
		timeout = 10
	}
	switch provider {
	case "doppler":
		base = "https://api.doppler.com"
		bearer = t.Str("token")
	case "cloudflare":
		base = "https://api.cloudflare.com/client/v4"
		bearer = t.Str("token")
	case "infisical":
		if base == "" {
			base = "https://app.infisical.com"
		}
	case "vault":
	default:
		return nil, 0, errors.New("unsupported provider")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeout)*time.Second)
	defer cancel()
	method := "GET"
	var raw []byte
	if body != nil {
		method = "POST"
		raw, _ = json.Marshal(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(raw))
	if err != nil {
		return nil, 0, errors.New("invalid provider URL")
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if provider == "vault" {
		req.Header.Set("X-Vault-Token", t.Str("token"))
		if ns := store.String(meta["namespace"]); ns != "" {
			req.Header.Set("X-Vault-Namespace", ns)
		}
	} else if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := notify.DoWithTimeout(a, req, time.Duration(timeout)*time.Second)
	if err != nil {
		return nil, 0, errors.New("provider connection failed")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		if provider == "infisical" && path == "/api/v1/auth/universal-auth/login" {
			var problem struct{ Message string }
			json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&problem)
			if problem.Message == "" {
				problem.Message = fmt.Sprintf("HTTP %d", res.StatusCode)
			}
			return nil, res.StatusCode, fmt.Errorf("Infisical login failed: %s", strings.ReplaceAll(problem.Message, t.Str("token"), "[REDACTED]"))
		}
		return nil, res.StatusCode, fmt.Errorf("%s API error: HTTP %d", app.Headline(provider), res.StatusCode)
	}
	var result object
	dec := json.NewDecoder(io.LimitReader(res.Body, 8<<20))
	dec.UseNumber()
	if dec.Decode(&result) != nil {
		return nil, res.StatusCode, errors.New("invalid provider response")
	}
	return result, res.StatusCode, nil
}
func login(a *app.App, t *store.Row) (string, error) {
	res, _, err := request(a, t, "/api/v1/auth/universal-auth/login", object{"clientId": store.String(t.Map("metadata")["client_id"]), "clientSecret": t.Str("token")}, "")
	if err != nil {
		return "", err
	}
	token, _ := res["accessToken"].(string)
	if token == "" {
		return "", errors.New("Infisical login failed.")
	}
	return token, nil
}
func obj(v any) object { m, _ := v.(object); return m }
func list(v any) []any { l, _ := v.([]any); return l }
func fetch(a *app.App, t *store.Row, settings object) (map[string]string, error) {
	get := func(k string) string { return store.String(settings[k]) }
	out := map[string]string{}
	var values object
	switch t.Str("provider") {
	case "doppler":
		q := url.Values{"format": {"json"}}
		for _, k := range []string{"project", "config"} {
			if v := get(k); v != "" {
				q.Set(k, v)
			}
		}
		res, _, err := request(a, t, "/v3/configs/config/secrets/download?"+q.Encode(), nil, "")
		if err != nil {
			return nil, err
		}
		values = res
	case "vault":
		mount := strings.Trim(get("mount"), "/")
		if mount == "" {
			mount = "secret"
		}
		path := strings.Trim(get("path"), "/")
		parts := strings.Split(mount+"/data/"+path, "/")
		for i, v := range parts {
			if v == ".." || v == "." || v == "" {
				return nil, errors.New("invalid Vault path")
			}
			parts[i] = url.PathEscape(v)
		}
		res, _, err := request(a, t, "/v1/"+strings.Join(parts, "/"), nil, "")
		if err != nil {
			return nil, err
		}
		values = obj(obj(res["data"])["data"])
	case "infisical":
		token, err := login(a, t)
		if err != nil {
			return nil, err
		}
		path := get("secret_path")
		if path == "" {
			path = "/"
		}
		q := url.Values{"projectId": {get("project_id")}, "environment": {get("environment")}, "secretPath": {path}, "includeImports": {"true"}, "expandSecretReferences": {"true"}, "viewSecretValue": {"true"}}
		res, status, err := request(a, t, "/api/v4/secrets?"+q.Encode(), nil, token)
		if status == 404 {
			q.Del("projectId")
			q.Del("includeImports")
			q.Set("workspaceId", get("project_id"))
			q.Set("include_imports", "true")
			res, _, err = request(a, t, "/api/v3/secrets/raw?"+q.Encode(), nil, token)
		}
		if err != nil {
			return nil, err
		}
		for _, group := range append(list(res["imports"]), res) {
			for _, item := range list(obj(group)["secrets"]) {
				v := obj(item)
				out[store.String(v["secretKey"])] = store.String(v["secretValue"])
			}
		}
	default:
		return nil, errors.New("unsupported secret manager")
	}
	for k, v := range values {
		if s, ok := v.(string); ok {
			out[k] = s
		} else {
			raw, _ := json.Marshal(v)
			out[k] = string(raw)
		}
	}
	return out, nil
}

func Validate(a *app.App, t *store.Row) error {
	provider := t.Str("provider")
	var err error
	switch provider {
	case "vault":
		_, _, err = request(a, t, "/v1/auth/token/lookup-self", nil, "")
	case "doppler":
		_, _, err = request(a, t, "/v3/me", nil, "")
	case "infisical":
		_, err = login(a, t)
	case "cloudflare":
		check := func(path string) object {
			res, status, e := request(a, t, path, nil, "")
			if e != nil && status == 0 {
				res, status, e = request(a, t, path, nil, "")
			}
			if e != nil {
				if status == 0 {
					panic(app.Fail(502, "Could not connect to the Cloudflare API. Check the network connection of Jangada and try again."))
				}
				err = e
			}
			return res
		}
		if obj(check("/user/tokens/verify")["result"])["status"] != "active" {
			err = errors.New("inactive")
			break
		}
		zones := list(check("/zones?per_page=1")["result"])
		if len(zones) == 0 {
			err = errors.New("no zone")
			break
		}
		zone := obj(zones[0])
		id := store.String(zone["id"])
		if id == "" {
			err = errors.New("no zone")
			break
		}
		check("/zones/" + url.PathEscape(id) + "/dns_records?per_page=1")
		if err == nil && slices.Contains(t.List("capabilities"), any("tunnel")) {
			account := store.String(obj(zone["account"])["id"])
			if account == "" {
				err = errors.New("missing account")
				break
			}
			check("/accounts/" + url.PathEscape(account) + "/cfd_tunnel?per_page=1&is_deleted=false")
		}
	default:
		return errors.New("unsupported provider")
	}
	if err != nil {
		return errors.New(map[string]string{"cloudflare": "The token could not access the selected Cloudflare capabilities. Check its permissions and zone resources.", "doppler": "The Doppler token could not be verified. Check the token and its access.", "vault": "The Vault token could not be verified. Check the base URL, the namespace, and the token.", "infisical": "Infisical login failed. Check the base URL, the client ID, and the client secret."}[provider])
	}
	return nil
}
