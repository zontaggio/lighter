package api

import (
	"encoding/base64"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/server"
	"github.com/zontaggio/lighter/internal/valid"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

func (s *Server) proxyRoutes() {
	s.on("GET /servers/{uuid}/proxy", "read", proxySettings)
	s.on("PATCH /servers/{uuid}/proxy", "write", proxySettings)
	s.on("PUT /servers/{uuid}/proxy/configuration", "write", proxySettings)
	s.on("POST /servers/{uuid}/proxy/restart", "deploy", proxySettings)
}
func proxySettings(c *Ctx) (int, any) {
	switch c.R.Method {
	case "PATCH":
		c.NeedJSON()
		c.Check([]string{"redirect_enabled", "redirect_url", "proxy_error_page", "generate_exact_labels", "traefik_certificate_resolver", "proxy_type"}, valid.Rules{"redirect_enabled": {"boolean"}, "redirect_url": {"nullable", "string", "url"}, "proxy_error_page": {"nullable", "string"}, "generate_exact_labels": {"boolean"}, "traefik_certificate_resolver": {"nullable", "string", "max:255", regexp.MustCompile("^[A-Za-z0-9_-]+$")}, "proxy_type": {"nullable", "string"}})
	case "PUT":
		requireServerDeploy(c, "Lighter applies the proxy configuration on the server, so it needs a token with the deploy permission.")
		c.NeedJSON()
		c.Check([]string{"configuration"}, valid.Rules{"configuration": {"required", "string"}}, valid.Messages{"configuration.required": "This field is required."})
	}
	host := c.Server(c.Param("uuid"))
	st := app.SettingsOf(c.DB, host)
	switch c.R.Method {
	case "GET":
		c.Authorize("view", host)
	case "POST":
		c.Authorize("manageProxy", host)
		if !app.Functional(c.DB, host) {
			c.Fail(400, "Server is not functional.")
		}
		c.Jobs.Push("restart_proxy", map[string]any{"server": host.ID()})
		return 200, msg("Proxy restart queued.")
	case "PUT":
		c.Authorize("update", host)
		config := c.Str("configuration")
		if b, e := base64.StdEncoding.DecodeString(config); e == nil {
			if !utf8.Valid(b) {
				panic(app.Invalid("configuration", "The configuration should be valid base64-encoded UTF-8 text."))
			}
			config = string(b)
		}
		if !app.Functional(c.DB, host) {
			c.Fail(400, "Server is not functional.")
		}
		if e := server.SaveProxy(c.R.Context(), c.App, host, config); e != nil {
			panic(e)
		}
	case "PATCH":
		c.Authorize("update", host)
		proxy := c.Only("redirect_enabled", "redirect_url")
		kind := strings.ToUpper(c.Str("proxy_type"))
		change := kind != "" && kind != server.ProxyType(host)
		if change {
			if !slices.Contains([]string{"TRAEFIK", "CADDY", "NGINX", "NONE"}, kind) {
				panic(app.Invalid("proxy_type", "Invalid proxy type."))
			}
			requireServerDeploy(c, "Changing the proxy type starts the new proxy on the server, so it needs a token with the deploy permission.")
			proxy["type"] = kind
			proxy["status"] = "exited"
			proxy["last_saved_proxy_configuration"] = nil
		}
		resolverChanged := c.Has("traefik_certificate_resolver") && c.Str("traefik_certificate_resolver") != st.Str("traefik_certificate_resolver")
		apply := c.Has("redirect_enabled") || c.Has("redirect_url") || c.Has("proxy_error_page") || resolverChanged
		if apply {
			requireServerDeploy(c, "Lighter applies the redirect, the error page, and the certificate resolver on the server at once, so they need a token with the deploy permission.")
		}
		if c.Has("proxy_error_page") {
			if len(c.Str("proxy_error_page")) > 1<<20 {
				panic(app.Invalid("proxy_error_page", "The custom error page may not be greater than 1 MB."))
			}
			c.DB.Update(host, c.Only("proxy_error_page"))
		}
		if len(proxy) > 0 {
			server.SetProxy(c.DB, host, proxy)
		}
		if c.Has("generate_exact_labels") || c.Has("traefik_certificate_resolver") {
			c.DB.Update(st, c.Only("generate_exact_labels", "traefik_certificate_resolver"))
		}
		if !change && app.Functional(c.DB, host) && apply {
			if e := server.SetupRedirect(c.R.Context(), c.App, host); e != nil {
				panic(e)
			}
		}
		if change && app.Functional(c.DB, host) {
			c.Jobs.Push("restart_proxy", map[string]any{"server": host.ID()})
			if st.Bool("is_sentinel_enabled") && st.Bool("is_traffic_analytics_enabled") {
				c.Jobs.PushOnce("start_sentinel:"+host.UUID(), "start_sentinel", map[string]any{"server": host.ID()})
			}
		}
	}
	p := host.Map("proxy")
	if host.Null("proxy") {
		p = map[string]any{"redirect_enabled": true}
	}
	resolver := st.Str("traefik_certificate_resolver")
	if resolver == "" && c.Session == nil {
		resolver = "letsencrypt"
	}
	result := map[string]any{"proxy_type": p["type"], "status": p["status"], "redirect_enabled": p["redirect_enabled"], "redirect_url": p["redirect_url"], "proxy_error_page": host.Get("proxy_error_page"), "generate_exact_labels": st.Bool("generate_exact_labels"), "traefik_certificate_resolver": resolver}
	if c.ServerSensitive {
		result["configuration"] = p["last_saved_proxy_configuration"]
	}
	if c.R.Method == "PUT" {
		result["message"] = "Proxy configuration saved."
	}
	return 200, result
}
