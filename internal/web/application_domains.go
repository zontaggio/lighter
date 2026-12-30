package web

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/jangada/internal/api"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/compose"
	"github.com/zontaggio/jangada/internal/dns"
	"github.com/zontaggio/jangada/internal/doc"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

func domainWarning(value string) string {
	for _, domain := range strings.Split(value, ",") {
		if strings.Contains(domain, "https") && strings.Contains(domain, "sslip") {
			return "Your configuration is saved, but sslip domain with https is NOT recommended, because Let's Encrypt servers with this public domain are rate limited (SSL certificate validation will fail). Use your own domain instead."
		}
	}
	return ""
}

func domainFields(x *place, r *store.Row, path string) []any {
	write := x.can("update")
	f := Form{Action: "PATCH " + path, Title: "Domains", Done: "Domains updated.", Note: "Separate URLs with commas. Include a port to override the application port, for example https://example.org:8080.", Locked: !write}
	var generate []any
	add := func(name, label, value string, known []string) string {
		list, warning := valid.DomainList(value), domainWarning(value)
		for i, d := range list {
			if port := r.Map("domain_port_overrides")[d]; port != nil {
				u := valid.SplitURL(d)
				u.Port = text(port)
				list[i] = u.String()
				if len(known) > 0 && !slices.Contains(known, u.Port) {
					warning = strings.TrimSpace(warning + " Port " + u.Port + " of " + d + " is not listed in the exposed ports (" + strings.Join(known, ", ") + "). The proxy cannot reach the application if it does not listen on this port.")
				}
			}
		}
		value = strings.Join(list, ",")
		f.Fields = append(f.Fields, Field{Name: name, Label: label, Value: value, Help: warning})
		return value
	}
	if x.Row.Str("build_pack") == "dockercompose" {
		stack, err := doc.ParseMap(x.Row.Str("docker_compose_raw"))
		if err != nil || stack.Map("services").Len() == 0 {
			return []any{Text("Load the Compose file first.")}
		}
		var entries map[string]body
		json.Unmarshal([]byte(r.Str("docker_compose_domains")), &entries)
		var values []any
		for _, name := range stack.Map("services").Keys() {
			if compose.IsDatabase(stack.Map("services").Map(name).Str("image")) {
				continue
			}
			prefix := fmt.Sprintf("docker_compose_domains[%d].", len(values))
			f.Fields = append(f.Fields, Field{Name: prefix + "name", Type: "hidden", Value: name})
			v := add(prefix+"domain", name, app.ComposeDomain(entries[name]), strings.Fields(compose.ServicePort(stack.Map("services").Map(name), "")))
			redirect := cmp.Or(text(entries[name]["redirect"]), "both")
			field := appSelect(prefix+"redirect", name+" redirect", redirect, "both www non-www")
			field.Disabled = !write
			f.Fields = append(f.Fields, field)
			values = append(values, body{"name": name, "domain": v, "redirect": redirect})
		}
		if write {
			for i, item := range values {
				copy := append([]any{}, values...)
				m := item.(body)
				copy[i] = body{"name": m["name"], "domain": generated(x, text(m["domain"])), "redirect": m["redirect"]}
				generate = append(generate, Button{Label: "Generate Domain for " + text(m["name"]), Action: f.Action, Body: body{"docker_compose_domains": copy}})
			}
		}
	} else {
		current := add("domains", "Domains", r.Str("fqdn"), strings.FieldsFunc(x.Row.Str("ports_exposes"), func(c rune) bool { return c == ',' || c == ' ' }))
		if write {
			generate = append(generate, Button{Label: "Generate Domain", Action: f.Action, Body: body{"domains": generated(x, current)}})
		}
		if r == x.Row {
			f.Fields = append(f.Fields, appForm(x, "", "redirect").Fields...)
		}
	}
	if write {
		f.Fields = append(f.Fields, Field{Name: "force_domain_override", Label: "Override domain conflicts", Type: "check", Help: "Sharing a domain with another resource can route traffic to the wrong container."})
		return append([]any{f}, generate...)
	}
	return []any{f}
}
func generated(x *place, current string) string {
	server := app.ServerOf(x.DB, x.Row)
	if server == nil {
		return current
	}
	return strings.TrimLeft(current+","+api.GeneratedDomain(x.Ctx, server, store.NewID()), ",")
}

func appDomains(x *place) []any {
	out := domainFields(x, x.Row, x.API)
	f := appForm(x, "Proxy", "is_force_https_enabled is_gzip_enabled is_stripprefix_enabled is_permanent_redirect_enabled traefik_certificate_resolver")
	auth := appForm(x, "HTTP Basic Authentication", "is_http_basic_auth_enabled http_basic_auth_username http_basic_auth_password")
	hashing := appForm(x, "Password hashing", "http_basic_auth_hash_algorithm http_basic_auth_bcrypt_cost http_basic_auth_argon2id_memory_cost http_basic_auth_argon2id_time_cost")
	blocked := Field{Name: "noindex_domains", Label: "Prevent search engine indexing", Type: "many", Value: x.Row.List("noindex_domains"), Disabled: !x.can("update")}
	t := Table{Head: []string{"Domain", "DNS", "Message"}, Empty: "No domains configured."}
	for _, d := range app.Domains(x.Row) {
		state, _ := x.Row.Map("domain_dns_statuses")[d].(body)
		t.Rows = append(t.Rows, Row{Cells: []any{d, cmp.Or(text(state["status"]), "Unchecked"), state["message"]}})
		blocked.Options = append(blocked.Options, Option{Value: d, Label: d})
	}
	if x.can("update") {
		out = append(out, Button{Label: "Check DNS", Action: "POST /ui" + x.API + "/dns"})
	}
	if len(blocked.Options) > 0 {
		f.Fields = append(f.Fields, blocked)
	}
	hashing.Auto, hashing.All, hashing.Then = true, true, "-"
	hashing.Note = "Argon2id requires Caddy 2.11 or newer. Other proxies use bcrypt."
	return append(out, t, f, auth, hashing)
}

func checkAppDNS(c *api.Ctx) (int, any) {
	r := c.Application(c.Param("uuid"))
	c.Authorize("update", r)
	server := app.ServerOf(c.DB, r)
	entries := map[string]string{}
	for _, d := range app.Domains(r) {
		entries[d] = d
	}
	expected := ""
	if server != nil {
		expected = server.Str("ip")
		if expected == "host.docker.internal" {
			expected = c.Settings().Str("public_ipv4")
		}
	}
	status := dns.CheckDomainDNS(c.R.Context(), c.App, entries, server, expected, c.DB.Exists("additional_destinations", "application_id=?", r.ID()), 5*time.Second)
	c.DB.Update(r, body{"domain_dns_statuses": status})
	return 200, body{}
}

func previewApp(x *place) []any {
	out := []any{appForm(x, "Preview Deployments", "is_preview_deployments_enabled is_pr_deployments_public_enabled preview_url_template")}
	if x.can("update") {
		out = append(out, Button{Label: "Reset to default", Action: "PATCH " + x.API, Body: body{"preview_url_template": "{{pr_id}}.{{domain}}"}})
	}
	path := x.API + "/previews"
	if x.can("deploy") && x.can("update") {
		f := Form{Action: "POST " + path, Title: "New Preview", Submit: "Create Preview", Fields: []any{Field{Name: "pull_request_id", Label: "Pull Request ID", Type: "number", Required: true}, Field{Name: "pull_request_html_url", Label: "Pull Request URL"}, Field{Name: "instant_deploy", Label: "Deploy immediately", Type: "check", Value: true}}}
		if x.Row.Str("build_pack") == "dockerimage" {
			f.Fields = append(f.Fields, Field{Name: "docker_tag", Label: "Docker Tag", Required: true})
		} else {
			provider := "github"
			if src := app.Morph(x.DB, x.Row, "source"); src != nil {
				provider = strings.TrimSuffix(src.T.Name, "_apps")
			}
			f.Fields = append(f.Fields, appSelect("git_type", "Git provider", provider, "github gitlab gitea bitbucket"), Field{Name: "commit", Label: "Commit SHA"})
		}
		out = append(out, f)
	}
	for _, p := range x.DB.All("application_previews", "application_id=? ORDER BY pull_request_id DESC", x.Row.ID()) {
		id := p.Str("pull_request_id")
		section := Section{Title: "Preview #" + id, Note: statusBadge(p.Str("status")), Body: domainFields(x, p, path+"/"+id)}
		if url := p.Str("pull_request_html_url"); url != "" {
			section.Body = append(section.Body, Link{Label: "Pull request", URL: url})
		}
		if x.can("deploy") {
			section.Body = append(section.Body, Button{Label: "Deploy", Action: "POST " + path, Body: body{"pull_request_id": p.Int("pull_request_id")}, Then: x.URL + "/deployment"})
		}
		if x.can("delete") {
			section.Body = append(section.Body, Button{Label: "Delete Preview", Kind: "danger", Action: "DELETE " + path + "/" + id, Confirm: &Confirm{Title: "Delete preview #" + id + "?"}})
		}
		out = append(out, section)
	}
	return out
}
