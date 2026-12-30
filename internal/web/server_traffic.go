package web

import (
	"strings"

	"github.com/zontaggio/jangada/internal/api"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/server"
	"github.com/zontaggio/jangada/internal/valid"
)

func trafficSettings(x *place) Form {
	st := app.SettingsOf(x.DB, x.Row)
	fields := hostFields(st, "?is_traffic_analytics_enabled #traffic_topn #traffic_sample_threshold #traffic_retention_1h_days #traffic_retention_1d_days ?is_geoip_enabled #geoip_refresh_days !geoip_maxmind_license_key")
	fields = append(fields, Field{Name: "traffic_ip_mode", Type: "select", Value: st.Str("traffic_ip_mode"), Options: []Option{{Label: "Full", Value: "full"}, {Label: "Anonymized", Value: "anonymized"}, {Label: "Off", Value: "off"}}})
	return Form{Title: "Settings", Fields: fields, Action: "PATCH /ui" + x.URL + "/traffic", Note: "Turning analytics on or off updates the proxy configuration and restarts a running proxy."}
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
