package api

import (
	"maps"
	"slices"
	"strings"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/dns"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

func dnsZones(c *Ctx) (int, any) {
	c.Authorize("view", c.DB.New("integration_tokens", map[string]any{"team_id": c.Team}))
	out := []any{}
	for _, z := range dns.Zones(c.DB, c.Team, "") {
		out = append(out, map[string]any{"zone": z.Zone.Str("name"), "account_name": z.Zone.Get("account_name"), "integration_token_uuid": z.Token.UUID(), "integration_token_name": z.Token.Str("name"), "managed_records_count": c.DB.Count("managed_dns_records", "dns_provider_zone_id = ?", z.Zone.ID())})
	}
	return 200, out
}
func resourceDNS(c *Ctx, r *store.Row) (int, any) {
	ctx := app.WithOrigin(c.R.Context(), c.DB)
	if c.R.Method == "GET" {
		c.Authorize("view", r)
		return 200, dns.Status(ctx, c.App, r, c.Team)
	}
	c.Authorize("update", r)
	if c.R.Method == "DELETE" {
		result, err := dns.Release(ctx, c.App, r, c.Team, c.Param("hostname"), c.Bool("delete_record", true))
		if err != nil {
			panic(err)
		}
		return 200, map[string]any{"result": result, "message": dns.Messages[result]}
	}
	c.NeedJSON()
	rules := valid.Rules{"hostname": {"required|string|max:255"}, "integration_token_uuid": {"nullable|string"}, "address": {"nullable|string"}}
	status := 201
	if strings.HasSuffix(c.R.URL.Path, "/replace") {
		rules["record_id"] = []any{"required|string"}
		rules["current"] = []any{"required|string"}
		status = 200
	}
	c.Check(slices.Collect(maps.Keys(rules)), rules, commonRequired)
	record, err := dns.Change(ctx, c.App, r, c.Team, dns.Request{Host: c.Str("hostname"), Token: c.Str("integration_token_uuid"), Address: c.Str("address"), RecordID: c.Str("record_id"), Current: c.Str("current"), Restricted: !c.Actor.CanTeam(access.Write, c.Team)})
	if err != nil {
		panic(err)
	}
	return status, map[string]any{"record": dns.Record(c.DB, record)}
}
