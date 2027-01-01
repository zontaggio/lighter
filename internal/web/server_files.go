package web

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"maps"
	"regexp"
	"strconv"
	"strings"

	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/dns"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/server"
	"github.com/zontaggio/lighter/internal/store"
)

func (s *Server) serverFiles() {
	s.api.UI("POST /server/{uuid}/tunnel", api.Ready, s.changeTunnel)
	s.tab("server", "Proxy", "Proxy certificates", "proxy/certificates", func(x *place) bool { return server.ProxyType(x.Row) == "TRAEFIK" }, s.proxyCertificates)
	s.api.UI("POST /server/{uuid}/certificates", api.Ready, func(c *api.Ctx) (int, any) {
		h := s.placeOf(c, "server").Row
		c.Authorize("manageProxy", h)
		c.Authorize("update", h)
		c.NeedPassword()
		removed, err := server.UpdateACME(c.R.Context(), c.App, h, c.Str("operation"), c.Str("id"))
		if err != nil {
			c.Fail(422, err.Error())
		}
		audit := func(event string, details body) {
			maps.Copy(details, body{"team_id": c.Team, "server_uuid": h.UUID(), "server_name": h.Str("name")})
			c.Audit("ui.proxy."+event, details)
		}
		for _, cert := range removed {
			audit("certificate_deleted", body{"domain": cert.Domain, "resolver": cert.Resolver})
		}
		toast := "TLS certificate deleted. Restart Traefik to remove it from the running proxy."
		switch c.Str("operation") {
		case "restore":
			audit("acme_backup_restored", body{"backup": c.Str("id")})
			toast = "acme.json restored. Restart the proxy to load the restored certificates."
			if c.Bool("restart", true) {
				c.Jobs.Push("restart_proxy", body{"server": h.ID()})
				audit("restarted", body{})
				toast = "acme.json restored. The proxy is restarting to load the restored certificates."
			}
		case "forget":
			audit("acme_backup_deleted", body{"backup": c.Str("id")})
			toast = "acme.json backup deleted."
		case "delete-unused":
			toast = strconv.Itoa(len(removed)) + " unused TLS certificates deleted. Restart Traefik to remove them from the running proxy."
			if len(removed) == 0 {
				toast = "No unused TLS certificates found."
			}
		}
		return 200, map[string]string{"toast": toast}
	})
	s.tab("server", "Proxy", "Dynamic configurations", "proxy/dynamic", serverAdmin, s.dynamicProxy)
	s.tab("server", "Security", "CA certificate", "ca-certificate", serverAdmin, s.serverCA)
	s.api.UI("POST /server/{uuid}/ca", api.Ready, s.saveCA)
	s.api.UI("POST /server/{uuid}/dynamic", api.Ready, s.saveDynamic)
	s.api.UI("DELETE /server/{uuid}/dynamic", api.Ready, s.saveDynamic)
}
func (s *Server) serverCA(x *place) []any {
	ca := app.CA(x.DB, x.Row.ID())
	var out []any
	action := "POST /ui" + x.URL + "/ca"
	if ca != nil {
		out = append(out, Form{Action: action, Fields: []any{Field{Name: "certificate", Label: "CA certificate", Type: "code", Value: ca.Str("ssl_certificate")}}, Submit: "Save"})
	}
	return append(out, Button{Action: action, Label: "Regenerate certificate", Body: map[string]any{"regenerate": true}, Confirm: &Confirm{Title: "Replace the certificate authority?", Text: "Database certificates will be reissued. Clients must trust the new CA.", Password: true}})
}

// Docker creates an empty directory when the file is missing. Keep the
// inode of an existing certificate so bind mounts see the replacement.
func writeCA(path string) string {
	return "sh -ec " + remote.Quote(`file=$1
test ! -L "$file"
if test -d "$file"; then rmdir "$file"; fi
cat > "$file"
chmod 644 "$file"`) + " sh " + remote.Quote(path)
}

func (s *Server) saveCA(c *api.Ctx) (int, any) {
	h := s.placeOf(c, "server").Row
	c.Authorize("update", h)
	if !app.Functional(c.DB, h) || server.Transferred(h) {
		c.Fail(422, "Validate this server first.")
	}
	regenerate := c.Bool("regenerate", false)
	ca := app.CA(c.DB, h.ID())
	event := "updated"
	if regenerate {
		var e error
		ca, e = app.CreateCA(c.DB, h.ID())
		if e != nil {
			panic(e)
		}
		event = "regenerated"
	} else {
		if ca == nil {
			c.Fail(404, "CA certificate not found.")
		}
		cert := c.Str("certificate")
		pair, e := tls.X509KeyPair([]byte(cert), []byte(ca.Str("ssl_private_key")))
		if e != nil {
			c.Fail(422, "The certificate must match the private key of this server.")
		}
		leaf, e := x509.ParseCertificate(pair.Certificate[0])
		if e != nil || !leaf.IsCA {
			c.Fail(422, "Invalid CA certificate.")
		}
		cert = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}))
		c.DB.Update(ca, map[string]any{"ssl_certificate": cert, "valid_until": leaf.NotAfter})
	}
	c.Audit("ui.server.ca_certificate."+event, map[string]any{"server_uuid": h.UUID(), "team_id": c.Team})
	path := c.BasePath + "/ssl"
	if _, e := remote.Run(c.R.Context(), c.Remote, h, "mkdir -p "+remote.Quote(path), "chmod 700 "+remote.Quote(path)); e != nil {
		c.Fail(422, "Could not prepare the certificate directory.")
	}
	command := writeCA(path + "/coolify-ca.crt")
	if user := h.Str("user"); user != "" && user != "root" {
		command = "sudo " + command
	}
	if e := remote.Input(c.R.Context(), c.Remote, h, command, ca.Str("ssl_certificate")); e != nil {
		c.Fail(422, "Could not upload the CA certificate.")
	}
	if regenerate {
		c.Jobs.Push("regenerate_ssl_cert", map[string]any{"server": h.ID(), "force_regeneration": true})
	}
	return 200, map[string]string{"toast": "CA certificate saved."}
}

var dynamicName = regexp.MustCompile(`^[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,254}$`)

func validDynamicName(name string) bool {
	return dynamicName.MatchString(name) && !strings.Contains(name, "..") && name != "lighter.yaml" && name != "jangada.yaml" && name != "coolify.yaml" && name != "coolify.yml" && name != "Caddyfile"
}

func dynamicDir(a *app.App, h *store.Row) string {
	return strings.TrimRight(server.ProxyPath(a, h), "/") + "/dynamic"
}
func (s *Server) dynamicProxy(x *place) []any {
	if !app.Functional(x.DB, x.Row) || server.Transferred(x.Row) {
		return []any{Text("Validate this server first.")}
	}
	path := dynamicDir(x.App, x.Row)
	action := "/ui" + x.URL + "/dynamic"
	names := remote.Try(x.R.Context(), x.Remote, x.Row, "ls -1 "+remote.Quote(path)+" | head -n 100")
	var out []any
	total := 0
	for name := range strings.SplitSeq(names, "\n") {
		if !validDynamicName(name) {
			continue
		}
		if !x.can("update") {
			out = append(out, Text(name))
			continue
		}
		file := remote.Quote(path + "/" + name)
		content, e := remote.RunRaw(x.R.Context(), x.Remote, x.Row, "test ! -L "+file+" && test -f "+file+" && head -c 1048577 "+file)
		if e != nil || len(content) > 1<<20 || total+len(content) > 5<<20 {
			out = append(out, Alert{Kind: "warn", Text: "Cannot preview " + name})
			continue
		}
		total += len(content)
		body := map[string]any{"name": name}
		out = append(out, Fold{Label: name, Fields: []any{Form{Action: "POST " + action, Extra: map[string]any{"name": name, "edit": true}, Fields: []any{Field{Name: "content", Label: "Configuration", Value: content, Type: "code"}}, Submit: "Save"}, Button{Label: "Delete", Action: "DELETE " + action, Body: body, Confirm: &Confirm{Title: "Delete " + name + "?"}}}})
	}
	if x.can("update") {
		out = append(out, Form{Title: "New configuration", Action: "POST " + action, Fields: []any{Field{Name: "name", Label: "File name", Placeholder: "routes.yaml", Required: true}, Field{Name: "content", Label: "Configuration", Type: "code", Required: true}}, Submit: "Save"})
	}
	return out
}
func (s *Server) saveDynamic(c *api.Ctx) (int, any) {
	h := s.placeOf(c, "server").Row
	c.Authorize("update", h)
	if !app.Functional(c.DB, h) || server.Transferred(h) {
		c.Fail(422, "Validate this server first.")
	}
	name := c.Str("name")
	if !validDynamicName(name) {
		c.Fail(422, "Invalid configuration file name.")
	}
	dir := dynamicDir(c.App, h)
	content := c.Str("content")
	op := "create"
	if c.R.Method == "DELETE" {
		op = "delete"
	} else {
		if len(content) == 0 || len(content) > 1<<20 {
			c.Fail(422, "Configuration must contain between 1 byte and 1 MiB.")
		}
		if c.Bool("edit", false) {
			op = "edit"
		}
	}
	reload := server.ProxyType(h) == "CADDY" && h.Map("proxy")["status"] == "running"
	cmd := "sh -c " + remote.Quote(dynamicWrite) + " sh " + remote.Quote(dir) + " " + remote.Quote(name) + " " + op
	if reload {
		cmd += " reload"
	}
	if h.Str("user") != "" && h.Str("user") != "root" {
		cmd = "sudo " + cmd
	}
	if err := remote.Input(c.R.Context(), c.Remote, h, cmd, content); err != nil {
		if reload {
			c.Fail(422, "Could not save or reload the Caddy configuration. Put global options in the base Caddyfile.")
		}
		c.Fail(422, "Could not update dynamic configuration.")
	}
	return 200, map[string]string{"toast": "Configuration updated."}
}

func (s *Server) proxyCertificates(x *place) []any {
	certs, backups, err := server.ProxyCertificates(x.R.Context(), x.App, x.Row)
	var out []any
	if err != nil {
		out = append(out, Alert{Kind: "warn", Text: err.Error()})
	}
	admin := serverAdmin(x)
	if store.ToBool(x.Row.Map("proxy")["certificates_restart_required"]) {
		out = append(out, Alert{Kind: "warn", Text: "Restart the proxy to apply certificate changes."})
		if admin {
			out = append(out, Button{Label: "Restart proxy", Action: "POST " + x.API + "/proxy/restart"})
		}
	}
	out = append(out, Text("Traefik renews every certificate of its acme.json file, also when no route uses its domain any more. Deleting a certificate does not revoke it."))
	button := func(label, operation, id string) Button {
		return Button{Label: label, Action: "POST /ui" + x.URL + "/certificates", Body: map[string]any{"operation": operation, "id": id}, Confirm: &Confirm{Title: label + "?", Password: true}}
	}
	table := Table{Head: []string{"Domain", "Other names", "Resolver", "Expires", "Actions"}, Empty: "No certificates."}
	var unused []string
	for _, cert := range certs {
		domain := []any{cert.Domain}
		if cert.Unused {
			unused = append(unused, cert.Domain)
			domain = append(domain, Badge{"Not used", "warn"})
		}
		cells := []any{domain, strings.Join(cert.SANs, ", "), cert.Resolver, cert.Expires}
		if admin {
			cells = append(cells, button("Delete certificate", "delete", cert.ID))
		}
		table.Rows = append(table.Rows, Row{Cells: cells})
	}
	if !admin {
		table.Head = table.Head[:4]
		return append(out, table)
	}
	if len(unused) > 0 {
		all := button("Delete unused ("+strconv.Itoa(len(unused))+")", "delete-unused", "")
		all.Confirm.Title = "Delete unused certificates?"
		all.Confirm.Text = "No route and no resource of this server uses " + strings.Join(unused, ", ") + ". The current acme.json stays as a backup, and the proxy uses the certificates until it restarts."
		out = append(out, all)
	}
	saved := Table{Head: []string{"ACME backup", "Created", "Bytes", "Actions"}, Empty: "No backups."}
	for _, b := range backups {
		restore := button("Restore backup", "restore", b.Name)
		restore.Confirm.Checks = []Field{{Name: "restart", Label: "Restart the proxy after restoring", Type: "check", Value: true}}
		saved.Rows = append(saved.Rows, Row{Cells: []any{b.Name, b.Created, b.Size, []any{restore, button("Delete backup", "forget", b.Name)}}})
	}
	return append(out, table, saved)
}

func tunnelControls(x *place) []any {
	action := "POST /ui" + x.URL + "/tunnel"
	tokens := Field{Name: "integration_token_uuid", Type: "select", Label: "Cloudflare token", Required: true}
	for _, token := range x.DB.All("integration_tokens", "team_id=? AND provider='cloudflare' ORDER BY name", x.Team) {
		if contains(token.List("capabilities"), "tunnel") {
			tokens.Options = append(tokens.Options, Option{Value: token.UUID(), Label: token.Str("name")})
		}
	}
	host := Field{Name: "hostname", Label: "SSH hostname", Required: true}
	out := []any{Button{Label: "Update cloudflared", Action: action, Body: body{"operation": "update"}, Confirm: &Confirm{Title: "Pull the latest connector and restart it?"}}}
	if st := app.SettingsOf(x.DB, x.Row); st.Bool("is_cloudflare_tunnel") || !st.Blank("cloudflare_tunnel_id") {
		return append(out, Button{Label: "Disable tunnel", Action: action, Body: body{"operation": "disable"}, Confirm: &Confirm{Title: "Disable the SSH tunnel?", Text: "This removes the connector and managed tunnel, then restores the previous SSH address."}})
	}
	if len(tokens.Options) > 0 {
		if len(tokens.Options) == 1 {
			tokens.Value = tokens.Options[0].Value
		}
		out = append(out, Form{Title: "Set up with Cloudflare", Action: action, Fields: []any{tokens, host}, All: true, Submit: "Create tunnel"})
	}
	if v, ok := x.ServerProgress.Load("tunnel-conflict:" + x.Row.UUID()); ok {
		data := v.(body)
		out = append(out, Button{Label: "Replace conflicting DNS record", Action: action, Body: data, Confirm: &Confirm{Title: "Replace the DNS record for " + store.String(data["hostname"]) + "?", Text: "Currently points to " + store.String(data["current"]) + ". This will route the hostname to the SSH tunnel."}})
	}
	return append(out, Form{Title: "Install an existing tunnel", Action: action, Fields: []any{host, Field{Name: "tunnel_token", Type: "password", Required: true}}, Submit: "Install connector"})
}

func (s *Server) changeTunnel(c *api.Ctx) (int, any) {
	h := s.placeOf(c, "server").Row
	c.Authorize("update", h)
	if c.Str("operation") == "disable" {
		warning, err := server.DisableTunnel(c.R.Context(), c.App, h)
		if err != nil {
			c.Fail(422, err.Error())
		}
		c.Audit("ui.server.cloudflare_tunnel.disabled", body{"team_id": c.Team, "server_uuid": h.UUID()})
		return 200, body{"toast": "Tunnel disabled. " + warning}
	}
	if c.Str("operation") == "update" {
		if err := server.UpdateTunnel(c.R.Context(), c.App, h); err != nil {
			c.Fail(422, err.Error())
		}
		return 200, body{"toast": "Cloudflared update started."}
	}
	req := dns.Request{Host: c.Str("hostname"), Token: c.Str("integration_token_uuid"), RecordID: c.Str("record_id"), Current: c.Str("current")}
	key := "tunnel-conflict:" + h.UUID()
	if err := server.InstallTunnel(c.R.Context(), c.App, h, req, c.Str("tunnel_token")); err != nil {
		if p, ok := err.(*app.Problem); ok {
			if conflict, ok := p.Body["conflict"].(map[string]any); ok {
				c.ServerProgress.Store(key, body{"hostname": req.Host, "integration_token_uuid": req.Token, "record_id": conflict["record_id"], "current": conflict["current"]})
				return 200, body{"toast": "This hostname already has a DNS record. Review it before replacing it."}
			}
		}
		c.Fail(422, err.Error())
	}
	c.ServerProgress.Delete(key)
	c.Audit("ui.server.cloudflare_tunnel.configuration_started", body{"team_id": c.Team, "server_uuid": h.UUID()})
	return 200, body{"toast": "Cloudflare tunnel connected."}
}

// Keep backups outside the glob imported by Caddy. A hard link creates the
// new name only if it is still free when the upload is complete.
const dynamicWrite = `set -eu
mkdir -p "$1"
file="$1/$2"
test ! -L "$file"
tmp=$(mktemp -d "$1/.save.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
if [ "$3" != create ]; then
  test -f "$file"
  cp -p "$file" "$tmp/previous"
fi
if [ "$3" = delete ]; then
  rm "$file"
else
  cat > "$tmp/content"
  if [ "$3" = create ]; then ln "$tmp/content" "$file"; else mv "$tmp/content" "$file"; fi
fi
if [ "${4:-}" = reload ] && ! docker exec coolify-proxy caddy reload --config /config/caddy/Caddyfile.autosave; then
  if [ "$3" = create ]; then rm -f "$file"; else mv "$tmp/previous" "$file"; fi
  exit 1
fi`
