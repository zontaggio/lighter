package web

import (
	"jangada/internal/api"
	"jangada/internal/app"
	"jangada/internal/server"
	"jangada/internal/valid"
	"slices"
	"strings"
)

func (s *Server) trafficPage(x *place) []any {
	st := app.SettingsOf(x.DB, x.Row)
	fields := hostFields(st, "?is_traffic_analytics_enabled #traffic_topn #traffic_sample_threshold #traffic_retention_1h_days #traffic_retention_1d_days ?is_geoip_enabled #geoip_refresh_days !geoip_maxmind_license_key")
	fields = append(fields, Field{Name: "traffic_ip_mode", Type: "select", Label: "IP storage", Value: st.Str("traffic_ip_mode"), Options: []Option{{Label: "Full", Value: "full"}, {Label: "Anonymized", Value: "anonymized"}, {Label: "Off", Value: "off"}}})
	out := []any{Form{Title: "Traffic analytics", Fields: fields, Action: "PATCH /ui" + x.URL + "/traffic", Submit: "Save", Note: "Turning analytics on or off updates the proxy configuration and restarts a running proxy."}}
	if !st.Bool("is_traffic_analytics_enabled") || server.Transferred(x.Row) || !app.Functional(x.DB, x.Row) {
		return out
	}
	span := x.R.URL.Query().Get("span")
	if !slices.Contains([]string{"1h", "24h", "7d", "30d"}, span) {
		span = "24h"
	}
	out = append(out, Query{Fields: []any{Field{Name: "span", Label: "Period", Type: "select", Value: span, Options: []Option{{Value: "1h", Label: "Hour"}, {Value: "24h", Label: "Day"}, {Value: "7d", Label: "Week"}, {Value: "30d", Label: "Month"}}}}})
	client := server.SentinelClient{App: x.App, Server: x.Row}
	data, err := client.Traffic(x.R.Context(), "", "", "dashboard", span, 20)
	if err != nil {
		return append(out, Alert{"warn", "Traffic data is unavailable."})
	}
	dashboard, _ := data.(map[string]any)
	for _, key := range strings.Fields("overview apps paths breakdowns series") {
		if value := dashboard[key]; value != nil {
			out = append(out, trafficSection(key, value))
		}
	}
	return out
}

func trafficSection(key string, value any) Fold {
	fold := Fold{Label: app.Headline(key)}
	switch rows := value.(type) {
	case map[string]any:
		var keys []string
		for k := range rows {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		var facts Facts
		for _, k := range keys {
			switch v := rows[k].(type) {
			case []any, map[string]any:
				fold.Fields = append(fold.Fields, trafficSection(k, v))
			default:
				facts = append(facts, Fact{app.Headline(k), v})
			}
		}
		if len(facts) > 0 {
			fold.Fields = append(fold.Fields, facts)
		}
	case []any:
		table := Table{Empty: "No requests."}
		var names []string
		for _, r := range rows {
			m, _ := r.(map[string]any)
			for k := range m {
				if !slices.Contains(names, k) {
					names = append(names, k)
				}
			}
		}
		slices.Sort(names)
		for _, k := range names {
			table.Head = append(table.Head, app.Headline(k))
		}
		for _, r := range rows {
			m, _ := r.(map[string]any)
			var row Row
			for _, k := range names {
				row.Cells = append(row.Cells, m[k])
			}
			table.Rows = append(table.Rows, row)
		}
		fold.Fields = append(fold.Fields, table)
	}
	return fold
}
func (s *Server) changeTraffic(c *api.Ctx) (int, any) {
	h := s.placeOf(c, "server").Row
	c.Authorize("update", h)
	c.Authorize("manageProxy", h)
	names := strings.Fields("is_traffic_analytics_enabled traffic_topn traffic_sample_threshold traffic_retention_1h_days traffic_retention_1d_days is_geoip_enabled geoip_refresh_days geoip_maxmind_license_key traffic_ip_mode")
	c.Check(names, valid.Rules{"is_traffic_analytics_enabled": {"boolean"}, "traffic_topn": {"integer", "between:1,1000"}, "traffic_sample_threshold": {"integer", "min:0"}, "traffic_retention_1h_days": {"integer", "between:1,365"}, "traffic_retention_1d_days": {"integer", "between:1,3650"}, "geoip_refresh_days": {"integer", "min:1"}, "is_geoip_enabled": {"boolean"}, "geoip_maxmind_license_key": {"nullable", "string", "max:255"}, "traffic_ip_mode": {"in:full,anonymized,off"}})
	values := c.Only(names...)
	if c.Str("geoip_maxmind_license_key") == "" {
		delete(values, "geoip_maxmind_license_key")
	}
	if strings.ContainsAny(c.Str("geoip_maxmind_license_key"), "\r\n\x00") {
		c.Fail(422, "Invalid license key.")
	}
	if err := server.ConfigureTraffic(c.R.Context(), c.App, h, values); err != nil {
		c.Fail(422, err.Error())
	}
	return 200, map[string]string{"toast": "Traffic settings saved."}
}
