package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/sshkey"
	"github.com/zontaggio/jangada/internal/store"
)

type provider struct{ base, validate, machines, key, field string }

var providers = map[string]provider{
	"hetzner":      {"https://api.hetzner.cloud/v1", "/servers", "/servers", "server", "hetzner_server"},
	"digitalocean": {"https://api.digitalocean.com/v2", "/account", "/droplets", "droplet", "digitalocean_droplet"},
	"vultr":        {"https://api.vultr.com/v2", "/account", "/instances", "instance", "vultr_instance"},
	"hostinger":    {"https://developers.hostinger.com", "/api/vps/v1/virtual-machines", "/api/vps/v1/virtual-machines", "virtual_machine", "hostinger_virtual_machine"},
}

var providerName = map[string]string{"digitalocean": "DigitalOcean", "vultr": "Vultr", "hetzner": "Hetzner", "hostinger": "Hostinger"}

type RateLimitError struct{ RetryAfter int }

func (*RateLimitError) Error() string { return "Rate limit exceeded. Please try again later." }

type HetznerError struct {
	status int
	code   string
	fields []string
}

func (e *HetznerError) Error() string {
	switch {
	case e.code == "resource_limit_exceeded":
		return "Your Hetzner account has reached a resource limit, for example the server limit. Remove unused resources or ask Hetzner for a higher limit."
	case e.code == "resource_unavailable":
		return "The selected server type, image, or location is not available now. Select a different location or server type."
	case e.code == "uniqueness_error":
		return "A resource with the same name already exists in your Hetzner account, for example a server or an SSH key. Use a different name."
	case e.code == "maintenance" || e.status == 423 || e.status >= 500:
		return "Hetzner cannot process the request now. Try again later."
	case e.status == 401:
		return "The Hetzner API token is invalid or expired. Update the cloud provider token in Jangada."
	case e.status == 403:
		return "The Hetzner API token does not have permission for this request. Use a token with read and write access."
	case e.status == 404:
		return "Hetzner could not find a requested resource, for example the location, server type, image, or SSH key."
	case e.status == 409:
		return "Hetzner rejected the request because of a conflict with an existing resource."
	case e.status == 422:
		msg := "Hetzner rejected the request as invalid. Check the selected values and your account limits."
		if len(e.fields) > 0 {
			msg += " Invalid fields: " + strings.Join(e.fields, ", ") + "."
		}
		return msg
	}
	msg := fmt.Sprintf("Hetzner returned HTTP %d", e.status)
	if e.code != "" {
		msg += " (error code: " + e.code + ")"
	}
	return msg + "."
}

func (e *HetznerError) Response(prefix string) map[string]any {
	var code any
	if e.code != "" {
		code = e.code
	}
	return map[string]any{"message": prefix + " " + e.Error(), "provider_status": e.status, "provider_error_code": code}
}

var hetznerCode = regexp.MustCompile("^[a-z_]{1,64}$")
var hetznerField = regexp.MustCompile(`^[a-zA-Z0-9_.\[\]]{1,64}$`)

func cloudRequest(ctx context.Context, a *app.App, p, token, method, path string, body any) (any, int, error) {
	api, ok := providers[p]
	if !ok {
		return nil, 0, errors.New("Unsupported provider.")
	}
	var result any
	var status int
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		var reset string
		result, status, err = cloudAttempt(ctx, a, api.base+path, p, token, method, body, &reset)
		if err == nil || attempt == 3 {
			break
		}
		delay, retry := cloudRetry(p, method, status, reset, attempt)
		if !retry {
			break
		}
		select {
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		case <-time.After(delay):
		}
	}
	return result, status, err
}

func cloudRetry(p, method string, status int, reset string, attempt int) (time.Duration, bool) {
	delay := time.Duration(attempt) * 100 * time.Millisecond
	if status == 429 && p != "hostinger" {
		if (p == "digitalocean" || p == "hetzner") && reset != "" {
			if at, err := strconv.ParseInt(reset, 10, 64); err == nil {
				delay = time.Duration(min(60, max(0, at-store.Now().Unix()))) * time.Second
			}
		}
		return delay, true
	}
	return delay, (status == 0 || status >= 500) && (method == "GET" || method == "DELETE" && p != "hostinger")
}

func cloudAttempt(ctx context.Context, a *app.App, endpoint, p, token, method string, body any, reset *string) (any, int, error) {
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
	req, e := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if e != nil {
		return nil, 0, e
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	resp, e := a.HTTP.Do(req)
	if e != nil {
		return nil, 0, errors.New("Failed to contact provider API.")
	}
	defer resp.Body.Close()
	*reset = resp.Header.Get("RateLimit-Reset")
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if resp.StatusCode == 429 {
			seconds, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
			if resp.Header.Get("Retry-After") == "" && (p == "digitalocean" || p == "hetzner") {
				if at, err := strconv.Atoi(*reset); err == nil {
					seconds = at - int(store.Now().Unix())
				}
			}
			return nil, 429, &RateLimitError{RetryAfter: max(0, seconds)}
		}
		if p == "hetzner" {
			var detail struct {
				Error struct {
					Code    string
					Details struct{ Fields []struct{ Name string } }
				}
			}
			_ = json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&detail)
			err := &HetznerError{status: resp.StatusCode}
			if code := strings.ToLower(detail.Error.Code); hetznerCode.MatchString(code) {
				err.code = code
			}
			for _, f := range detail.Error.Details.Fields {
				if hetznerField.MatchString(f.Name) {
					err.fields = append(err.fields, f.Name)
				}
			}
			return nil, resp.StatusCode, err
		}
		if p == "hostinger" && (resp.StatusCode == 401 || resp.StatusCode == 403) {
			var detail struct{ Message string }
			_ = json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&detail)
			if token != "" {
				detail.Message = strings.ReplaceAll(detail.Message, token, "[redacted]")
			}
			return nil, resp.StatusCode, Denied(detail.Message)
		}
		if p == "vultr" || p == "digitalocean" {
			var detail map[string]string
			_ = json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&detail)
			if msg := detail[map[string]string{"digitalocean": "message", "vultr": "error"}[p]]; msg != "" {
				if token != "" {
					msg = strings.ReplaceAll(msg, token, "[redacted]")
				}
				return nil, resp.StatusCode, fmt.Errorf("%s API error: %s", providerName[p], msg)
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
		if p.Bits() == 128 {
			return p.Addr().String()
		}
		return p.Masked().Addr().Next().String()
	}
	if ip, err := netip.ParseAddr(network); err == nil && ip.Is6() {
		return ip.String()
	}
	return ""
}

func cloudAddresses(p string, v map[string]any) []string {
	var candidates []string
	switch p {
	case "hetzner":
		net := object(v["public_net"])
		for _, key := range []string{"ipv4", "ipv6"} {
			candidates = append(candidates, store.String(object(net[key])["ip"]))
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
	return candidates
}

// Hetzner assigns a whole IPv6 prefix. New servers use its first host,
// but an existing server may have any address in that prefix.
func cloudMatch(p string, v map[string]any, addr netip.Addr) bool {
	for _, candidate := range cloudAddresses(p, v) {
		if ip, err := netip.ParseAddr(candidate); err == nil && ip == addr {
			return true
		}
		if p == "hetzner" && addr.Is6() {
			if network, err := netip.ParsePrefix(candidate); err == nil && network.Contains(addr) {
				return true
			}
		}
	}
	return false
}

func cloudIP(p string, v map[string]any, ipv4, ipv6 bool) string {
	for i, ip := range cloudAddresses(p, v) {
		if p == "hetzner" && i == 1 {
			ip = hetznerIPv6(ip)
		}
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
		if !slices.ContainsFunc(keys, func(v any) bool { return store.String(v) == store.String(id) }) {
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
		if store.String(in["cloud_init_script"]) != "" {
			params["user_data"] = in["cloud_init_script"]
			if p == "vultr" {
				params["user_data"] = base64.StdEncoding.EncodeToString([]byte(store.String(in["cloud_init_script"])))
			}
		}
	}
	var raw any
	var e error
	if p == "hostinger" {
		raw, e = purchase(ctx, a, t, params)
	} else {
		raw, _, e = cloudRequest(ctx, a, p, t.Str("token"), "POST", api.machines, params)
	}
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
	// If the local insert rolls back, release only the machine created by this request.
	var s *store.Row
	var failed any
	func() {
		defer func() { failed = recover() }()
		s = db.Create("servers", map[string]any{"name": name, "ip": ip, "user": "root", "port": 22, "team_id": t.Int("team_id"), "private_key_id": k.ID(), "cloud_provider_token_id": t.ID(), api.field + "_id": id, api.field + "_status": status, "proxy": map[string]any{"type": "TRAEFIK", "status": "exited"}})

	}()
	if failed != nil {
		key := store.String(id)
		if (p == "vultr" || p == "digitalocean") && key != "" && !strings.ContainsAny(key, "./") && !db.Exists("servers", api.field+"_id=?", id) {
			if _, code, err := cloudRequest(context.WithoutCancel(ctx), a, p, t.Str("token"), "DELETE", api.machines+"/"+url.PathEscape(key), nil); err != nil && code != 404 {
				return nil, nil, fmt.Errorf("Could not save or remove the new %s server %s: %w", providerName[p], key, err)
			}
		}
		panic(failed)
	}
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
	if e != nil && status != 404 {
		return e
	}
	machine := object(object(v)[api.key])
	state := machine["status"]
	if p == "hostinger" {
		machine = object(v)
		state = machine["state"]
	}
	if p == "vultr" && machine["power_status"] == "stopped" {
		state = "stopped" // The status of a stopped instance is still "active".
	}
	if status == 404 {
		state = "deleted"
	}
	return a.DB.Tx(func(d *store.DB) error {
		current := d.Find("servers", s.ID())
		if current == nil || Transferred(current) || current.Int("team_id") != token.Int("team_id") || current.Int("cloud_provider_token_id") != token.ID() || current.Str(api.field+"_id") != s.Str(api.field+"_id") {
			return errors.New("The cloud server changed during the status check.")
		}
		changes := map[string]any{api.field + "_status": state}
		if status != 404 && pendingAddress(current.Str("ip")) {
			changes["ip"] = cloudIP(p, machine, true, true)
		}
		d.Update(current, changes)
		*s = *current
		return nil
	})
}

var powerOn = map[string]struct {
	path, state string
	body        any
}{
	"hetzner": {"/actions/poweron", "starting", nil}, "digitalocean": {"/actions", "new", map[string]string{"type": "power_on"}}, "vultr": {"/start", "starting", nil}, "hostinger": {"/start", "starting", nil},
}

// PoweredOff tells whether the provider said last that the machine is off.
func PoweredOff(h *store.Row) bool {
	p := CloudProvider(h)
	state := ""
	if p != "" {
		state = h.Str(providers[p].field + "_status")
	}
	return state == "off" || state == "stopped"
}

// PowerOn starts the machine at its provider.
func PowerOn(ctx context.Context, a *app.App, h *store.Row) error {
	p := CloudProvider(h)
	token := a.DB.One("cloud_provider_tokens", "team_id=? AND id=? AND provider=?", h.Int("team_id"), h.Int("cloud_provider_token_id"), p)
	if Transferred(h) || token == nil {
		return errors.New("This server is not associated with a machine and a token of a cloud provider.")
	}
	field := providers[p].field
	if _, _, err := cloudRequest(ctx, a, p, token.Str("token"), "POST", providers[p].machines+"/"+url.PathEscape(h.Str(field+"_id"))+powerOn[p].path, powerOn[p].body); err != nil {
		return err
	}
	a.DB.Update(h, payload{field + "_status": powerOn[p].state})
	return nil
}

// RefreshCloud asks the provider for the state of the machine, but not on every view of a page.
func RefreshCloud(a *app.App, h *store.Row) {
	if CloudProvider(h) != "" && !h.Null("cloud_provider_token_id") && !Transferred(h) && a.Limits.Once("cloud-status:"+h.UUID(), 30*time.Second) {
		queueCheck(a, h, "server_cloud_provider_status_check")
	}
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
	if Transferred(h) || h.Int("team_id") != t.Int("team_id") || p != "" && t.Str("provider") != p {
		return errors.New("This token cannot be used for this server.")
	}
	if p == "" {
		p = t.Str("provider")
		api, ok := providers[p]
		addr, err := netip.ParseAddr(app.NormalizeHost(h.Str("ip")))
		if !ok || err != nil || pendingAddress(h.Str("ip")) || h.ID() == 0 {
			return errors.New("This server needs a valid IP address.")
		}
		items, err := CloudList(ctx, a, t, path.Base(api.machines), "")
		if err != nil {
			return err
		}
		for _, item := range items {
			m := object(item)
			if !cloudMatch(p, m, addr) || store.String(m["id"]) == "" {
				continue
			}
			a.DB.Update(h, payload{"cloud_provider_token_id": t.ID(), api.field + "_id": m["id"], api.field + "_status": m["status"]})
			return nil
		}
		return errors.New("No server with this IP address was found for the selected token.")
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
