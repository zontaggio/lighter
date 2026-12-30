package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"jangada/internal/app"
	"jangada/internal/sshkey"
	"jangada/internal/store"
)

type provider struct{ base, validate, machines, key, field string }

var providers = map[string]provider{
	"hetzner":      {"https://api.hetzner.cloud/v1", "/servers", "/servers", "server", "hetzner_server"},
	"digitalocean": {"https://api.digitalocean.com/v2", "/account", "/droplets", "droplet", "digitalocean_droplet"},
	"vultr":        {"https://api.vultr.com/v2", "/account", "/instances", "instance", "vultr_instance"},
	"hostinger":    {"https://developers.hostinger.com", "/api/vps/v1/virtual-machines", "/api/vps/v1/virtual-machines", "virtual_machine", "hostinger_virtual_machine"},
}

type RateLimitError struct{ RetryAfter int }

func (*RateLimitError) Error() string { return "Rate limit exceeded. Please try again later." }

func cloudRequest(ctx context.Context, a *app.App, p, token, method, path string, body any) (any, int, error) {
	api, ok := providers[p]
	if !ok {
		return nil, 0, errors.New("Unsupported provider.")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var reader io.Reader
	if body != nil {
		b, e := json.Marshal(body)
		if e != nil {
			return nil, 0, e
		}
		reader = bytes.NewReader(b)
	}
	req, e := http.NewRequestWithContext(ctx, method, api.base+path, reader)
	if e != nil {
		return nil, 0, e
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	resp, e := app.Do(a.HTTP, req)
	if e != nil {
		return nil, 0, errors.New("Failed to contact provider API.")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if p == "digitalocean" || p == "vultr" {
			if resp.StatusCode == 429 {
				seconds, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
				return nil, 429, &RateLimitError{max(0, seconds)}
			}
			var failure struct{ Message, Error string }
			if json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&failure) == nil {
				name, text := "DigitalOcean", failure.Message
				if p == "vultr" {
					name, text = "Vultr", failure.Error
				}
				if text != "" && !strings.Contains(text, token) {
					return nil, resp.StatusCode, fmt.Errorf("%s API error: %s", name, text)
				}
			}
		}
		return nil, resp.StatusCode, fmt.Errorf("provider returned HTTP %d", resp.StatusCode)
	}
	var result any
	d := json.NewDecoder(io.LimitReader(resp.Body, 16<<20))
	d.UseNumber()
	e = d.Decode(&result)
	if errors.Is(e, io.EOF) {
		e = nil
	}
	return store.Normalize(result), resp.StatusCode, e
}
func ValidateCloudToken(ctx context.Context, a *app.App, p, token string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, status, err := cloudRequest(ctx, a, p, token, "GET", providers[p].validate, nil)
	if status == 0 {
		return errors.New("Failed to validate token with provider API.")
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("Invalid %s token. Please check your API token.", p)
	}
	return err
}
func object(v any) map[string]any { m, _ := v.(map[string]any); return m }
func list(v any) []any            { rows, _ := v.([]any); return rows }

var vpsItem = regexp.MustCompile(`-vps-kvm[0-9]+$`)

func CloudList(ctx context.Context, a *app.App, t *store.Row, resource, location string) ([]any, error) {
	p := t.Str("provider")
	key := strings.ReplaceAll(resource, "-", "_")
	path := "/" + resource
	q := url.Values{}
	switch p {
	case "hetzner":
		path = "/" + key
		if resource == "images" {
			q.Set("type", "system")
		}
	case "digitalocean":
		if resource == "ssh-keys" {
			path = "/account/keys"
		} else if resource == "images" {
			q.Set("type", "distribution")
		}
	case "hostinger":
		path = "/api/vps/v1/" + resource
		key = "data"
		if resource == "catalog" {
			path = "/api/billing/v1/catalog"
			q.Set("category", "VPS")
		} else if resource == "ssh-keys" {
			path = "/api/vps/v1/public-keys"
		}
	}
	out := []any{}
	for page := 1; page <= 100; page++ {
		switch p {
		case "vultr":
			q.Set("per_page", "100")
		case "hetzner", "digitalocean":
			q.Set("page", strconv.Itoa(page))
			q.Set("per_page", "50")
		}
		endpoint := path
		if len(q) > 0 {
			endpoint += "?" + q.Encode()
		}
		v, _, e := cloudRequest(ctx, a, p, t.Str("token"), "GET", endpoint, nil)
		if e != nil {
			return nil, e
		}
		m := object(v)
		rows := list(m[key])
		if m == nil {
			rows = list(v)
		}
		for _, item := range rows {
			row := object(item)
			switch p + "/" + resource {
			case "hetzner/images":
				if row["deprecated"] == true || row["type"] != nil && row["type"] != "system" {
					continue
				}
			case "hetzner/server-types":
				if row["deprecated"] == true {
					continue
				}
				available := []any{}
				match := false
				for _, v := range list(row["locations"]) {
					loc := object(v)
					if loc["deprecation"] != nil || loc["available"] == false {
						continue
					}
					available = append(available, loc)
					match = match || location == "" || loc["name"] == location
				}
				if !match {
					continue
				}
				row["locations"] = available
			case "digitalocean/regions", "digitalocean/sizes":
				if row["available"] == false {
					continue
				}
			case "digitalocean/images":
				if row["public"] == false {
					continue
				}
			case "hostinger/catalog":
				if !vpsItem.MatchString(store.String(row["id"])) {
					continue
				}
			}
			out = append(out, item)
		}
		meta := object(m["meta"])
		switch p {
		case "hetzner":
			if store.ToInt(object(meta["pagination"])["next_page"]) <= int64(page) {
				return out, nil
			}
		case "digitalocean":
			if store.String(object(object(m["links"])["pages"])["next"]) == "" {
				return out, nil
			}
		case "vultr":
			u, e := url.Parse(store.String(object(meta["links"])["next"]))
			if e != nil || u.Query().Get("cursor") == "" {
				return out, nil
			}
			q.Set("cursor", u.Query().Get("cursor"))
		default:
			return out, nil
		}
	}
	return nil, errors.New("Provider pagination limit exceeded.")
}
func hetznerIPv6(network string) string {
	if p, err := netip.ParsePrefix(network); err == nil && p.Addr().Is6() {
		return p.Masked().Addr().Next().String()
	}
	if ip, err := netip.ParseAddr(network); err == nil && ip.Is6() {
		return ip.String()
	}
	return ""
}

func cloudIP(p string, v map[string]any, ipv4, ipv6 bool) string {
	var candidates []string
	switch p {
	case "hetzner":
		net := object(v["public_net"])
		for _, key := range []string{"ipv4", "ipv6"} {
			ip := store.String(object(net[key])["ip"])
			if key == "ipv6" {
				ip = hetznerIPv6(ip)
			}
			candidates = append(candidates, ip)
		}
	case "vultr":
		candidates = []string{store.String(v["main_ip"]), store.String(v["v6_main_ip"])}
	case "digitalocean":
		for _, key := range []string{"v4", "v6"} {
			for _, n := range list(object(v["networks"])[key]) {
				if object(n)["type"] == "public" {
					candidates = append(candidates, store.String(object(n)["ip_address"]))
				}
			}
		}
	case "hostinger":
		for _, key := range []string{"ipv4", "ipv6"} {
			for _, n := range list(v[key]) {
				candidates = append(candidates, store.String(object(n)["address"]))
			}
		}
	}
	for _, ip := range candidates {
		if addr, e := netip.ParseAddr(ip); e == nil && !addr.IsUnspecified() && (ipv4 && addr.Is4() || ipv6 && addr.Is6()) {
			return ip
		}
	}
	return "1.2.3.4"
}
func uploadKey(ctx context.Context, a *app.App, t, k *store.Row) (any, error) {
	p := t.Str("provider")
	public := sshkey.Public(k.Str("private_key"))
	keys, e := CloudList(ctx, a, t, "ssh-keys", "")
	if e != nil {
		return nil, e
	}
	for _, key := range keys {
		entry := object(key)
		value := store.String(entry["public_key"])
		if p == "vultr" {
			value = store.String(entry["ssh_key"])
		}
		if value == public || strings.HasPrefix(value, public+" ") || entry["fingerprint"] == sshkey.MD5(k.Str("private_key")) {
			return entry["id"], nil
		}
	}
	path, field := "/ssh_keys", "public_key"
	switch p {
	case "vultr":
		path, field = "/ssh-keys", "ssh_key"
	case "digitalocean":
		path = "/account/keys"
	}
	result, _, err := cloudRequest(ctx, a, p, t.Str("token"), "POST", path, map[string]any{"name": k.Str("name"), field: public})
	if err != nil {
		return nil, err
	}
	id := object(object(result)["ssh_key"])["id"]
	if id == nil {
		return nil, errors.New("Missing SSH key ID.")
	}
	return id, nil
}
func Provision(ctx context.Context, a *app.App, db *store.DB, t, k *store.Row, in map[string]any) (*store.Row, map[string]any, error) {
	p := t.Str("provider")
	api := providers[p]
	name := strings.ToLower(store.String(in["name"]))
	if name == "" {
		name = "server-" + store.NewID()
	}
	ipv4 := in["enable_ipv4"] != false && !store.ToBool(in["disable_public_ipv4"])
	ipv6 := in["enable_ipv6"] != false
	params := map[string]any{}
	if p == "hostinger" {
		setup := map[string]any{"data_center_id": in["data_center_id"], "template_id": in["template_id"], "hostname": name, "enable_backups": store.ToBool(in["enable_backups"]), "public_key": map[string]any{"name": k.Str("name"), "key": sshkey.Public(k.Str("private_key"))}}
		if in["post_install_script_id"] != nil {
			setup["post_install_script_id"] = in["post_install_script_id"]
		}
		params["item_id"] = in["item_id"]
		params["setup"] = setup
	} else {
		id, e := uploadKey(ctx, a, t, k)
		if e != nil {
			return nil, nil, e
		}
		keys := list(in[p+"_ssh_key_ids"])
		if !slices.Contains(keys, id) {
			keys = append(keys, id)
		}
		switch p {
		case "hetzner":
			params = map[string]any{"name": name, "image": in["image"], "location": in["location"], "server_type": in["server_type"], "ssh_keys": keys, "public_net": map[string]any{"enable_ipv4": ipv4, "enable_ipv6": ipv6}}
			if ids := list(in["hetzner_network_ids"]); len(ids) > 0 {
				params["networks"] = ids
			}
			if ids := list(in["hetzner_firewall_ids"]); len(ids) > 0 {
				fw := []any{}
				for _, id := range ids {
					fw = append(fw, map[string]any{"firewall": id})
				}
				params["firewalls"] = fw
			}
		case "digitalocean":
			params = map[string]any{"name": name, "size": in["size"], "region": in["region"], "image": in["image"], "ssh_keys": keys, "ipv6": ipv6, "monitoring": in["monitoring"] != false}
		case "vultr":
			params = map[string]any{"label": name, "hostname": name, "region": in["region"], "plan": in["plan"], "os_id": in["os_id"], "sshkey_id": keys, "enable_ipv6": ipv6, "disable_public_ipv4": !ipv4}
		}
		if in["cloud_init_script"] != nil {
			params["user_data"] = in["cloud_init_script"]
		}
	}
	raw, _, e := cloudRequest(ctx, a, p, t.Str("token"), "POST", api.machines, params)
	if e != nil {
		return nil, nil, e
	}
	machine := object(object(raw)[api.key])
	id := machine["id"]
	if id == nil {
		return nil, nil, errors.New("Missing server ID.")
	}
	ip := cloudIP(p, machine, ipv4, ipv6)
	status := machine["status"]
	if p == "hostinger" {
		status = machine["state"]
	}
	s := db.Create("servers", map[string]any{"name": name, "ip": ip, "user": "root", "port": 22, "team_id": t.Int("team_id"), "private_key_id": k.ID(), "cloud_provider_token_id": t.ID(), api.field + "_id": id, api.field + "_status": status, "proxy": map[string]any{"type": "TRAEFIK", "status": "exited"}})
	if p == "hetzner" && store.ToBool(in["enable_backups"]) {
		cloudRequest(ctx, a, p, t.Str("token"), "POST", "/servers/"+url.PathEscape(store.String(id))+"/actions/enable_backup", nil)
	}
	if p == "hostinger" && len(list(in["public_key_ids"])) > 0 {
		cloudRequest(ctx, a, p, t.Str("token"), "POST", "/api/vps/v1/public-keys/attach/"+url.PathEscape(store.String(id)), map[string]any{"ids": in["public_key_ids"]})
	}
	result := map[string]any{"uuid": s.UUID(), "ip": ip, api.field + "_id": id}
	if p == "hostinger" {
		result["provisioning"] = ip == "1.2.3.4"
	}
	return s, result, nil
}
func cloudStatus(ctx context.Context, a *app.App, s *store.Row) error {
	if s.Null("cloud_provider_token_id") || Transferred(s) {
		return nil
	}
	token := a.DB.One("cloud_provider_tokens", "team_id=? AND id=?", s.Int("team_id"), s.Int("cloud_provider_token_id"))
	if token == nil {
		return nil
	}
	p := token.Str("provider")
	api, ok := providers[p]
	if !ok || s.Null(api.field+"_id") {
		return nil
	}
	v, status, e := cloudRequest(ctx, a, p, token.Str("token"), "GET", api.machines+"/"+url.PathEscape(s.Str(api.field+"_id")), nil)
	if status == 404 {
		a.DB.Update(s, map[string]any{api.field + "_status": "deleted"})
		return nil
	}
	if e != nil {
		return e
	}
	machine := object(object(v)[api.key])
	state := machine["status"]
	if p == "hostinger" {
		machine = object(v)
		state = machine["state"]
	}
	changes := map[string]any{api.field + "_status": state}
	if s.Str("ip") == "1.2.3.4" {
		changes["ip"] = cloudIP(p, machine, true, true)
	}
	a.DB.Update(s, changes)
	return nil
}

// CloudProvider identifies the provider from the machine, even after the token was removed.
func CloudProvider(h *store.Row) string {
	for name, api := range providers {
		if !h.Blank(api.field + "_id") {
			return name
		}
	}
	return ""
}

func AssignCloudToken(ctx context.Context, a *app.App, h, t *store.Row) error {
	p := CloudProvider(h)
	if p == "" || Transferred(h) || h.Int("team_id") != t.Int("team_id") || t.Str("provider") != p {
		return errors.New("This token cannot be used for this server.")
	}
	api := providers[p]
	id := h.Str(api.field + "_id")
	v, _, e := cloudRequest(ctx, a, p, t.Str("token"), "GET", api.machines+"/"+url.PathEscape(id), nil)
	machine := object(object(v)[api.key])
	if p == "hostinger" {
		machine = object(v)
	}
	if e != nil || store.String(machine["id"]) != id {
		return errors.New("The token cannot access this server.")
	}
	a.DB.Update(h, map[string]any{"cloud_provider_token_id": t.ID()})
	return nil
}
