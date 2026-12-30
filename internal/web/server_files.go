package web

import (
	"crypto/tls"
	"crypto/x509"
	"regexp"
	"strings"

	"jangada/internal/api"
	"jangada/internal/app"
	"jangada/internal/remote"
	"jangada/internal/server"
	"jangada/internal/store"
)

func (s *Server) serverFiles() {
	s.tab("server", "Proxy", "Proxy certificates", "proxy/certificates", func(x *place) bool { return serverAdmin(x) && server.ProxyType(x.Row) == "TRAEFIK" }, s.proxyCertificates)
	s.api.UI("POST /server/{uuid}/certificates", api.Ready, func(c *api.Ctx) (int, any) {
		h := s.placeOf(c, "server").Row
		c.Authorize("manageProxy", h)
		c.Authorize("update", h)
		c.NeedPassword()
		if err := server.UpdateACME(c.R.Context(), c.App, h, c.Str("operation"), c.Str("id")); err != nil {
			c.Fail(422, err.Error())
		}
		c.Audit("ui.server.proxy_certificates.updated", map[string]any{"team_id": c.Team, "server_uuid": h.UUID(), "action": c.Str("operation")})
		return 200, map[string]string{"toast": "Certificate store updated."}
	})
	s.tab("server", "Proxy", "Dynamic configurations", "proxy/dynamic", nil, s.dynamicProxy)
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
		c.DB.Update(ca, map[string]any{"ssl_certificate": cert, "valid_until": leaf.NotAfter})
	}
	c.Audit("ui.server.ca_certificate."+event, map[string]any{"server_uuid": h.UUID(), "team_id": c.Team})
	path := c.BasePath + "/ssl"
	if _, e := remote.Run(c.R.Context(), c.Remote, h, "mkdir -p "+remote.Quote(path), "chmod 700 "+remote.Quote(path)); e != nil {
		c.Fail(422, "Could not prepare the certificate directory.")
	}
	if e := remote.Write(c.R.Context(), c.Remote, h, path+"/coolify-ca.crt", ca.Str("ssl_certificate")); e != nil {
		c.Fail(422, "Could not upload the CA certificate.")
	}
	if regenerate {
		c.Jobs.Push("regenerate_ssl_cert", map[string]any{"server": h.ID(), "force_regeneration": true})
	}
	return 200, map[string]string{"toast": "CA certificate saved."}
}

var dynamicName = regexp.MustCompile(`^[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,240}\.(yml|yaml|toml|caddy|conf)$`)

func validDynamicName(name string) bool {
	return dynamicName.MatchString(name) && !strings.Contains(name, "..")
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
			out = append(out, Alert{"warn", "Cannot preview " + name})
			continue
		}
		total += len(content)
		body := map[string]any{"name": name}
		out = append(out, Fold{Label: name, Fields: []any{Form{Action: "POST " + action, Extra: body, Fields: []any{Field{Name: "content", Label: "Configuration", Value: content, Type: "code"}}, Submit: "Save"}, Button{Label: "Delete", Action: "DELETE " + action, Body: body, Confirm: &Confirm{Title: "Delete " + name + "?"}}}})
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
	path := remote.Quote(dir + "/" + name)
	var err error
	if c.R.Method == "DELETE" {
		_, err = remote.Run(c.R.Context(), c.Remote, h, "rm -f "+path)
	} else {
		content := c.Str("content")
		if len(content) == 0 || len(content) > 1<<20 {
			c.Fail(422, "Configuration must contain between 1 byte and 1 MiB.")
		}
		cmd := "mkdir -p " + remote.Quote(dir) + " && test ! -L " + path + " && cat > " + path
		err = remote.Input(c.R.Context(), c.Remote, h, cmd, content)
	}
	if err != nil {
		c.Fail(422, "Could not update dynamic configuration.")
	}
	return 200, map[string]string{"toast": "Configuration updated."}
}

func (s *Server) proxyCertificates(x *place) []any {
	certs, backups, err := server.ProxyCertificates(x.R.Context(), x.App, x.Row)
	var out []any
	if err != nil {
		out = append(out, Alert{"warn", err.Error()})
	}
	if store.ToBool(x.Row.Map("proxy")["certificates_restart_required"]) {
		out = append(out, Alert{"warn", "Restart the proxy to apply certificate changes."}, Button{Label: "Restart proxy", Action: "POST " + x.API + "/proxy/restart"})
	}
	button := func(label, operation, id string) Button {
		return Button{Label: label, Action: "POST /ui" + x.URL + "/certificates", Body: map[string]any{"operation": operation, "id": id}, Confirm: &Confirm{Title: label + "?", Password: true}}
	}
	table := Table{Head: []string{"Domain", "Other names", "Resolver", "Expires", "Actions"}, Empty: "No certificates."}
	for _, cert := range certs {
		table.Rows = append(table.Rows, Row{Cells: []any{cert.Domain, strings.Join(cert.SANs, ", "), cert.Resolver, cert.Expires, button("Delete certificate", "delete", cert.ID)}})
	}
	saved := Table{Head: []string{"ACME backup", "Actions"}, Empty: "No backups."}
	for _, name := range backups {
		saved.Rows = append(saved.Rows, Row{Cells: []any{name, []any{button("Restore backup", "restore", name), button("Delete backup", "forget", name)}}})
	}
	return append(out, table, saved)
}
