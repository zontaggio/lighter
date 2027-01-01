package web

import (
	"fmt"
	"html/template"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/dns"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

func domainKeys(r *store.Row, host string) []string {
	var keys []string
	for _, raw := range app.Domains(r) {
		if dns.Normalize(valid.SplitURL(raw).Host) == host {
			keys = append(keys, raw)
		}
	}
	if len(keys) == 0 {
		return []string{host}
	}
	return keys
}

func dnsTab(x *place) []any {
	users := dns.Users(x.DB, x.Row)
	out := []any{}
	hosts := slices.Sorted(maps.Keys(users))
	if len(hosts) > 0 && x.can("update") {
		var zone strings.Builder
		for _, ip := range dns.Addresses(x.R.Context(), x.App, app.ServerOf(x.DB, x.Row)) {
			kind := "A"
			if strings.Contains(ip, ":") {
				kind = "AAAA"
			}
			for _, host := range hosts {
				fmt.Fprintf(&zone, "%s.  IN %-4s  %s\n", host, kind, ip)
			}
		}
		if zone.Len() > 0 {
			out = append(out, Section{Title: "DNS records to add", Body: []any{HTML(`<textarea readonly aria-label="DNS zone records">` + template.HTMLEscapeString(zone.String()) + `</textarea><button type="button" data-copy>Copy all</button>`)}})
		}
	}
	for _, host := range hosts {
		s := Section{Title: host}
		for _, owner := range users[host] {
			for _, key := range domainKeys(owner, host) {
				if state, ok := owner.Map("domain_dns_statuses")[key].(body); ok {
					s.Body = append(s.Body, Text(text(state["status"])+" "+text(state["message"])))
				}
			}
		}
		if x.can("update") {
			s.Body = append(s.Body, Button{Label: "Check DNS", Action: "POST /ui/dns/" + x.Kind + "/" + x.Row.UUID() + "/check", Body: body{"hostname": host}})
		}
		for _, z := range dns.Zones(x.DB, x.Team, host) {
			if x.can("update") {
				s.Body = append(s.Body, Form{Title: z.Token.Str("name"), Action: "POST " + x.API + "/dns", Extra: body{"hostname": host, "integration_token_uuid": z.Token.UUID()}, Fields: []any{Field{Name: "address", Label: "Server IP", Placeholder: "Default public address"}}, Submit: "Configure DNS"})
			}
		}
		if len(s.Body) == 0 {
			s.Note = "No available DNS provider."
		}
		out = append(out, s)
	}
	t := Table{Head: []string{"Hostname", "Type", "Address", "Ownership", ""}, Empty: "No managed records."}
	for _, r := range x.DB.All("managed_dns_records", "team_id = ? ORDER BY name", x.Team) {
		if !dns.Referenced(x.DB, x.Row, r) {
			continue
		}
		host := r.Str("name")
		var actions []any
		owner := "External"
		if r.Bool("owned") {
			owner = "Managed"
		}
		if x.can("update") {
			if x.Actor.CanTeam(access.Write, x.Team) {
				actions = append(actions, Button{Label: "Recover ownership", Action: "POST /ui/dns/" + x.Kind + "/" + x.Row.UUID() + "/" + r.UUID() + "/adopt"})
			}
			if len(users[host]) == 0 {
				path := "DELETE " + x.API + "/dns/" + url.PathEscape(host)
				actions = append(actions, Button{Label: "Release", Action: path + "?delete_record=false"}, removeButton("Release and delete", path))
			} else {
				actions = append(actions, Text("Remove the domain before releasing its record."))
			}
		}
		t.Rows = append(t.Rows, Row{Cells: []any{host, r.Str("type"), r.Str("content"), owner, actions}})
	}
	return append(out, t)
}

func adoptDNS(c *api.Ctx) (int, any) {
	r := commonResource(c, c.Param("kind"))
	c.Authorize("update", r)
	if !c.Actor.CanTeam(access.Write, c.Team) {
		c.Fail(403, "Team write access required.")
	}
	record := c.DB.One("managed_dns_records", "team_id = ? AND uuid = ?", c.Team, c.Param("record"))
	if record == nil || !dns.Referenced(c.DB, r, record) {
		c.Fail(404, "DNS record not found.")
	}
	if err := dns.AdoptRecord(c.R.Context(), c.App, record, ""); err != nil {
		panic(err)
	}
	c.Audit("ui.dns.ownership_adopted", body{"record_uuid": record.UUID()})
	return 200, body{"toast": "DNS ownership recovered."}
}

func checkDNS(c *api.Ctx) (int, any) {
	r := commonResource(c, c.Param("kind"))
	c.Authorize("update", r)
	host := dns.Normalize(c.Str("hostname"))
	if r.T.Name != "applications" && r.T.Name != "services" {
		c.Fail(404, "Domain not found.")
	}
	users := dns.Users(c.DB, r)[host]
	if len(users) == 0 {
		c.Fail(404, "Domain not found.")
	}
	server := app.ServerOf(c.DB, r)
	expected := ""
	if ips := dns.Addresses(c.R.Context(), c.App, server); len(ips) > 0 {
		expected = ips[0]
	}
	multiple := r.T.Name == "applications" && c.DB.Exists("additional_destinations", "application_id = ?", r.ID())
	for _, owner := range users {
		for _, key := range domainKeys(owner, host) {
			dns.QueueCheck(c.App, c.DB, owner, server, key, "https://"+host, expected, multiple)
		}
	}
	return 200, body{"toast": "DNS check queued."}
}
