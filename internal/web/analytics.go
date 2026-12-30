package web

import (
	"cmp"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"jangada/internal/api"
	"jangada/internal/app"
	"jangada/internal/server"
	"jangada/internal/store"
)

func (s *Server) analyticsPages() {
	s.page("/analytics", func(c *api.Ctx) *Page {
		wholeTeam(c)
		return &Page{Title: "Analytics", Refresh: 60, Body: traffic(c, nil, false)}
	})
	s.tab("application service server", "", "Analytics", "analytics", nil, func(x *place) []any {
		out := traffic(x.Ctx, x.Row, false)
		if x.Kind == "server" && serverAdmin(x) {
			out = append(out, trafficSettings(x))
		}
		return out
	})
}

type trafficTotals struct {
	requests, in, out, visitors, errors int64
	latency                             float64
}

func (t *trafficTotals) add(m body) {
	t.requests += store.ToInt(m["requests"])
	t.in += store.ToInt(m["bytes_in"])
	t.out += store.ToInt(cmp.Or(m["bytes_out"], m["bytesOut"]))
	t.visitors += store.ToInt(m["unique_visitors"])
	status, _ := m["status"].(body)
	if status == nil {
		status = m
	}
	t.errors += store.ToInt(status["s4xx"]) + store.ToInt(status["s5xx"])
	latency, _ := m["latency"].(body)
	p95, _ := strconv.ParseFloat(store.String(latency["p95"]), 64)
	t.latency = max(t.latency, p95)
}
func (t trafficTotals) facts() Facts {
	rate := float64(t.errors) * 100 / float64(max(t.requests, 1))
	return Facts{{"Requests", fmt.Sprint(t.requests)}, {"Visitors", fmt.Sprint(t.visitors)}, {"Bandwidth", fmt.Sprint(t.in+t.out) + " bytes"}, {"Error rate", fmt.Sprintf("%.2f%%", rate)}, {"P95 latency", fmt.Sprintf("%.2f ms", t.latency)}}
}

func traffic(c *api.Ctx, scope *store.Row, compact bool) []any {
	q := c.R.URL.Query()
	span := q.Get("range")
	if !slices.Contains([]string{"24h", "7d", "30d"}, span) {
		span = "24h"
	}
	fields := []any{Field{Name: "range", Label: "Period", Type: "select", Value: span, Options: []Option{{Value: "24h", Label: "Last 24 hours"}, {Value: "7d", Label: "Last 7 days"}, {Value: "30d", Label: "Last 30 days"}}}}
	var servers []*store.Row
	key := ""
	if scope == nil {
		servers = c.DB.All("servers", "team_id=? AND id IN (SELECT server_id FROM server_settings WHERE is_traffic_analytics_enabled=1) ORDER BY name", c.Team)
		if !compact {
			choose := Field{Name: "server", Label: "Server", Value: q.Get("server"), Type: "select", Options: []Option{{Label: "All servers"}}}
			for _, r := range servers {
				choose.Options = append(choose.Options, Option{Value: r.UUID(), Label: r.Str("name")})
			}
			fields = append(fields, choose)
			if id := q.Get("server"); id != "" {
				servers = slices.DeleteFunc(servers, func(r *store.Row) bool { return r.UUID() != id })
			}
		}
	} else {
		r := scope
		if scope.T.Name != "servers" {
			r = app.ServerOf(c.DB, scope)
			key = scope.UUID()
		}
		if r != nil && r.Int("team_id") == c.Team && app.SettingsOf(c.DB, r).Bool("is_traffic_analytics_enabled") {
			servers = []*store.Row{r}
		}
	}
	if len(servers) == 0 {
		if compact {
			return nil
		}
		return []any{Query{Fields: fields}, Text("No traffic data. If traffic analytics is disabled, enable it on the server to start collecting requests.")}
	}
	parts := []any{Query{Fields: fields}}
	var total trafficTotals
	series := map[int64]*trafficTotals{}
	groups := map[string]map[string]*trafficTotals{}
	loaded := 0
	for _, r := range servers {
		client := server.SentinelClient{App: c.App, Server: r}
		raw, err := client.Traffic(c.R.Context(), "resource", key, "dashboard", span, 50)
		bundle, _ := raw.(body)
		overview, _ := bundle["overview"].(body)
		if err != nil || overview == nil {
			parts = append(parts, Alert{"warn", "Traffic unavailable for " + r.Str("name") + "."})
			continue
		}
		loaded++
		total.add(overview)
		points, _ := bundle["series"].([]any)
		for _, pt := range points {
			m, _ := pt.(body)
			at := store.ToInt(m["bucket"])
			if series[at] == nil {
				series[at] = &trafficTotals{}
			}
			series[at].add(m)
		}
		if compact {
			continue
		}
		breakdown, _ := bundle["breakdowns"].(body)
		settings := app.SettingsOf(c.DB, r)
		for _, dim := range strings.Fields("paths status country city referer browser os device protocol cache agent ip useragent") {
			if dim == "ip" && settings.Str("traffic_ip_mode") != "full" {
				continue
			}
			rows, _ := breakdown[dim].([]any)
			if dim == "paths" {
				rows, _ = bundle["paths"].([]any)
			}
			for _, row := range rows {
				m, _ := row.(body)
				label := store.String(m["value"])
				if dim == "paths" {
					label = store.String(m["path"])
				}
				label = trafficLabel(dim, label)
				if label == "" {
					continue
				}
				group := dim
				if dim == "useragent" && containerAgent.MatchString(strings.TrimSpace(label)) {
					group = "container tools"
				}
				if groups[group] == nil {
					groups[group] = map[string]*trafficTotals{}
				}
				if groups[group][label] == nil {
					groups[group][label] = &trafficTotals{}
				}
				groups[group][label].add(m)
			}
		}
	}
	if loaded == 0 {
		return parts
	}
	parts = append(parts, total.facts())
	if loaded > 1 {
		parts = append(parts, Text("Visitor totals can count a visitor on multiple servers. Latency shows the highest server percentile."))
	}
	if compact {
		return append(parts, Link{Label: "View analytics", URL: "/analytics?range=" + span})
	}
	if len(series) > 0 {
		table := Table{Head: []string{"Time (UTC)", "Requests", "Errors", "Bandwidth (bytes)"}}
		for _, at := range slices.Sorted(maps.Keys(series)) {
			t := series[at]
			table.Rows = append(table.Rows, Row{Cells: []any{time.UnixMilli(at).UTC().Format("Jan 2 15:04"), fmt.Sprint(t.requests), fmt.Sprint(t.errors), fmt.Sprint(t.in + t.out)}})
		}
		parts = append(parts, Fold{Label: "Traffic over time", Fields: []any{table}})
	}
	for _, dim := range slices.Sorted(maps.Keys(groups)) {
		group := groups[dim]
		labels := slices.Sorted(maps.Keys(group))
		slices.SortStableFunc(labels, func(x, y string) int { return cmp.Compare(group[y].requests, group[x].requests) })
		table := Table{Head: []string{settingLabel(dim), "Requests", "Bytes sent"}, Search: "Search " + dim}
		for _, label := range labels {
			t := group[label]
			table.Rows = append(table.Rows, Row{Cells: []any{trafficCell(dim, label), fmt.Sprint(t.requests), fmt.Sprint(t.out)}})
		}
		parts = append(parts, Fold{Label: settingLabel(dim), Fields: []any{table}})
	}
	return parts
}

var containerAgent = regexp.MustCompile(`(?i)^(docker|docker-client|buildkit|containerd|podman|skopeo|cri-o)/`)
var countryCode = regexp.MustCompile(`^[a-zA-Z]{2}$`)

func trafficLabel(dim, label string) string {
	if label == "__other__" {
		return "Other"
	}
	switch dim {
	case "device":
		switch strings.ToLower(strings.TrimSpace(label)) {
		case "":
			return "Unknown"
		case "pc":
			return "Desktop"
		case "smartphone", "mobilephone":
			return "Mobile"
		case "crawler":
			return "Bot"
		default:
			return app.Headline(strings.ToLower(strings.TrimSpace(label)))
		}
	case "status":
		if label == "0" {
			return "No response status (0)"
		}
		if label == "" {
			return "Unknown"
		}
	case "referer":
		if !strings.Contains(label, "://") {
			label = "//" + strings.TrimPrefix(label, "//")
		}
		u, err := url.Parse(label)
		if err != nil {
			return ""
		}
		return strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
	}
	return label
}

// flag is an emoji: a picture from another site would tell that site who looks at which traffic.
func flag(code string) string {
	code = strings.ToUpper(strings.TrimSpace(code))
	if !countryCode.MatchString(code) {
		return ""
	}
	return string([]rune{0x1F1E6 + rune(code[0]-'A'), 0x1F1E6 + rune(code[1]-'A')})
}

func trafficCell(dim, label string) any {
	if f := flag(label); dim == "country" && f != "" {
		return f + " " + label
	}
	return label
}
