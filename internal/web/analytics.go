package web

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/text/language"
	"golang.org/x/text/language/display"

	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/server"
	"github.com/zontaggio/lighter/internal/store"
)

func (s *Server) analyticsPages() {
	s.page("/analytics", func(c *api.Ctx) *Page {
		wholeTeam(c)
		out := traffic(c, nil, false)
		if c.Actor.Admin(c.Team) {
			if host := c.DB.One("servers", "team_id=? AND id IN (SELECT server_id FROM server_settings WHERE NOT is_traffic_analytics_enabled AND NOT is_swarm_manager AND NOT is_swarm_worker AND NOT is_build_server) ORDER BY id", c.Team); host != nil {
				out = append(out, TrafficSetup{host.UUID(), host.Str("name")})
			}
		}
		return &Page{Title: "Analytics", Refresh: 60, Body: out}
	})
	s.tab("application service server", "", "Analytics", "analytics", nil, func(x *place) []any {
		out := traffic(x.Ctx, x.Row, false)
		if x.Kind == "server" && serverAdmin(x) {
			out = append(out, trafficSettings(x))
		}
		return out
	})
}

type TrafficLoading struct{}

type trafficTotals struct {
	requests, in, out, visitors, errors int64
	latency                             float64
	point                               string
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
	if latency == nil {
		latency = m
	}
	if t.point == "" && m["lat"] != nil && m["lon"] != nil {
		lat, e := strconv.ParseFloat(store.String(m["lat"]), 64)
		lon, f := strconv.ParseFloat(store.String(m["lon"]), 64)
		if e == nil && f == nil && math.Abs(lat) <= 90 && math.Abs(lon) <= 180 {
			t.point = fmt.Sprintf("%g, %g", lat, lon)
		}
	}
	p95, _ := strconv.ParseFloat(store.String(latency["p95"]), 64)
	t.latency = max(t.latency, p95)
}
func formatBytes(n int64, precision int) string {
	units := []string{"B", "KB", "MB", "GB", "TB", "PB"}
	v := float64(max(n, 0))
	for v >= 1024 && len(units) > 1 {
		v /= 1024
		units = units[1:]
	}
	scale := math.Pow10(precision)
	return strconv.FormatFloat(math.Round(v*scale)/scale, 'f', -1, 64) + " " + units[0]
}

func formatLatency(ms float64) string {
	unit, scale := "ms", 1.0
	if ms >= 60000 {
		unit, scale = "min", 60000
	} else if ms >= 1000 {
		unit, scale = "s", 1000
	}
	return fmt.Sprintf("%.1f %s", math.Round(ms*10/scale)/10, unit)
}

func (t trafficTotals) facts() Facts {
	rate := float64(t.errors) * 100 / float64(max(t.requests, 1))
	return Facts{{"Requests", fmt.Sprint(t.requests)}, {"Visitors", fmt.Sprint(t.visitors)}, {"Bandwidth", formatBytes(t.in+t.out, 2)}, {"Error rate", fmt.Sprintf("%.2f%%", rate)}, {"P95 latency", formatLatency(t.latency)}}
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
	resources := map[string]*store.Row{}
	if scope == nil && !compact {
		selector := Field{Name: "resource", Label: "Resource", Type: "select", Value: q.Get("resource"), Options: []Option{{Label: "All resources"}}}
		for _, item := range api.Resources(c) {
			if item.T.Name != "applications" && item.T.Name != "services" {
				continue
			}
			resources[item.UUID()] = item
			selector.Options = append(selector.Options, Option{Value: item.UUID(), Label: item.Str("name")})
		}
		fields = append(fields, selector)
		if id := q.Get("resource"); id != "" {
			scope = resources[id]
			if scope == nil {
				c.Fail(404, "Resource not found.")
			}
		}
	} else if scope != nil && scope.T.Name != "servers" {
		resources[scope.UUID()] = scope
	}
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
		message := "No traffic data. Enable traffic analytics on a server to see request analytics here."
		if scope != nil {
			message = "Collection is disabled. Enable Sentinel traffic analytics for this server to start collecting request analytics."
		}
		return []any{Query{Fields: fields}, Alert{Kind: "", Text: "Traffic analytics is not enabled"}, Text(message)}
	}
	if !compact && scope != nil && scope.T.Name == "services" && c.R.Header.Get("Sec-Fetch-Mode") == "navigate" {
		return []any{TrafficLoading{}}
	}
	parts := []any{Query{Fields: fields}}
	var total trafficTotals
	series := map[int64]*trafficTotals{}
	groups := map[string]map[string]*trafficTotals{}
	leaders := map[string]*trafficTotals{}
	loaded := 0
	for _, r := range servers {
		client := server.SentinelClient{App: c.App, Server: r}
		bundles, err := client.TrafficDashboards(c.R.Context(), key, span)
		if err != nil || len(bundles) == 0 {
			parts = append(parts, Alert{Kind: "warn", Text: "Traffic unavailable for " + r.Str("name") + "."})
			continue
		}
		for _, bundle := range bundles {
			overview, ok := bundle["overview"].(body)
			if !ok {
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
			if key == "" && len(resources) > 0 {
				apps, _ := bundle["apps"].([]any)
				for _, item := range apps {
					entry, _ := item.(body)
					id, _, _ := strings.Cut(store.String(entry["uuid"]), "-")
					if resources[id] == nil {
						continue
					}
					overview, _ := entry["overview"].(body)
					if leaders[id] == nil {
						leaders[id] = &trafficTotals{}
					}
					leaders[id].add(overview)
				}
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
						if name := store.String(m["app"]); label != "" && label != "__other__" && name != "" {
							id, suffix, _ := strings.Cut(name, "-")
							if item := resources[id]; item != nil {
								if domain := trafficDomain(c.DB, item, suffix); domain != "" {
									label = domain + label
								}
							}
						}
					}
					if dim == "city" {
						if store.ToInt(m["requests"]) <= 0 {
							continue
						}
						if !cityKey.MatchString(label) {
							label = "__other__"
						}
					} else {
						label = trafficLabel(dim, label)
					}
					if label == "" {
						continue
					}
					group := dim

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
	}
	if loaded == 0 {
		if compact {
			return nil
		}
		return parts
	}
	parts = append(parts, total.facts())
	if loaded > 1 {
		parts = append(parts, Text("Visitor totals can count a visitor across multiple traffic sources. Latency shows the highest server percentile."))
	}
	if compact {
		return append(parts, Link{Label: "View analytics", URL: "/analytics?range=" + span})
	}
	if len(leaders) > 0 {
		ids := slices.Sorted(maps.Keys(leaders))
		slices.SortStableFunc(ids, func(a, b string) int { return cmp.Compare(leaders[b].requests, leaders[a].requests) })
		table := Table{Head: []string{"Resource", "Requests", "Bytes sent"}}
		for _, id := range ids {
			item := resources[id]
			e := c.DB.Find("environments", item.Int("environment_id"))
			if e == nil {
				continue
			}
			p := c.DB.Find("projects", e.Int("project_id"))
			if p == nil || p.Int("team_id") != c.Team {
				continue
			}
			link := Link{Label: item.Str("name"), URL: resourceURL(p, e, item) + "/analytics?range=" + span}
			table.Rows = append(table.Rows, Row{Cells: []any{link, text(leaders[id].requests), text(leaders[id].out)}})
		}
		parts = append(parts, table)
	}
	if len(series) > 0 {
		table := Table{Head: []string{"Time (UTC)", "Requests", "Errors", "Bandwidth (bytes)"}}
		for _, at := range slices.Sorted(maps.Keys(series)) {
			t := series[at]
			table.Rows = append(table.Rows, Row{Cells: []any{time.UnixMilli(at).UTC().Format("Jan 2 15:04"), compactNumber(t.requests), fmt.Sprint(t.errors), fmt.Sprint(t.in + t.out)}})
		}
		parts = append(parts, Fold{Label: "Traffic over time", Fields: []any{table}})
	}
	var places TrafficLocations
	for _, dim := range slices.Sorted(maps.Keys(groups)) {
		group := groups[dim]
		labels := slices.Sorted(maps.Keys(group))
		slices.SortStableFunc(labels, func(x, y string) int {
			if x != y {
				if x == "__other__" {
					return 1
				}
				if y == "__other__" {
					return -1
				}
			}
			return cmp.Compare(group[y].requests, group[x].requests)
		})
		table := TrafficBreakdown{Dimension: dim, Label: settingLabel(dim)}
		realCity := false
		for _, label := range labels {
			t := group[label]
			var name any = label
			if dim == "city" || dim == "country" {
				loc := trafficLocation(dim, label, t.point)
				if loc.Name != "Unknown" && loc.Name != "Other" {
					realCity = true
				}
				name = loc
			}
			tool := dim == "useragent" && containerAgent.MatchString(strings.TrimSpace(label))
			if tool {
				table.Tooling++
			}
			table.Rows = append(table.Rows, trafficRow{[]any{name, compactNumber(t.requests), fmt.Sprint(t.out)}, tool})
		}
		switch dim {
		case "city":
			if realCity {
				places.Cities = table
			}
		case "country":
			places.Countries = table
		default:
			parts = append(parts, Fold{Label: table.Label, Fields: []any{table}})
		}
	}
	if len(places.Cities.Rows)+len(places.Countries.Rows) > 0 {
		parts = append(parts, Fold{Label: "Locations", Fields: []any{places}})
	}
	return parts
}

type TrafficSetup struct{ UUID, Name string }
type TrafficBreakdown struct {
	Dimension, Label string
	Tooling          int
	Rows             []trafficRow
}
type trafficRow struct {
	Cells []any
	Tool  bool
}
type TrafficLocations struct{ Countries, Cities TrafficBreakdown }
type TrafficLocation struct{ Name, Region, Country, Point, Flag string }

var containerAgent = regexp.MustCompile(`(?i)^(docker|docker-client|buildkit|containerd|podman|skopeo|cri-o)/`)
var cityKey = regexp.MustCompile(`^[A-Za-z]{2}\|[^|]*\|`)
var regionCode = regexp.MustCompile(`^[A-Z]{2,3}$`)

func trafficLocation(dim, value, point string) TrafficLocation {
	if value == "__other__" {
		return TrafficLocation{Name: "Other"}
	}
	if dim == "country" {
		if value == "Unknown" {
			return TrafficLocation{Name: "🌐 Unknown"}
		}
		if len(value) != 2 {
			return TrafficLocation{Name: value}
		}
		return TrafficLocation{Country: strings.ToUpper(value), Flag: flag(value)}
	}
	fields := strings.SplitN(value, "|", 3)
	location := TrafficLocation{Country: strings.ToUpper(fields[0]), Name: strings.TrimSpace(fields[2])}
	if location.Name == "" {
		location.Name = "Unknown"
		return location
	}
	if region := strings.TrimSpace(fields[1]); regionCode.MatchString(region) {
		location.Region = region + ", "
	}
	location.Point = point
	return location
}

var countryCode = regexp.MustCompile(`^[a-zA-Z]{2}$`)

func trafficLabel(dim, label string) string {
	if label == "__other__" {
		return "Other"
	}
	switch dim {
	case "country":
		if code := countryCodes[label]; label != "" && code != "" {
			return code
		}
		code := strings.ToUpper(strings.TrimSpace(label))
		if countryName(code) == "Unknown" {
			return "Unknown"
		}
		return code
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
		return "🌐"
	}
	return string([]rune{0x1F1E6 + rune(code[0]-'A'), 0x1F1E6 + rune(code[1]-'A')})
}

// Sentinel keys append a preview number and/or Compose service name to a UUID.
func trafficDomain(db *store.DB, r *store.Row, suffix string) string {
	if r.T.Name == "services" {
		r = db.One("service_applications", "service_id=? AND name=?", r.ID(), suffix)
	} else {
		pr, name, _ := strings.Cut(strings.TrimPrefix(suffix, "pr-"), "-")
		if n, err := strconv.Atoi(pr); err == nil && n > 0 {
			r = db.One("application_previews", "application_id=? AND pull_request_id=?", r.ID(), n)
			suffix = name
		}
	}
	if r == nil {
		return ""
	}
	raw := r.Str("fqdn")
	if suffix != "" && r.Has("docker_compose_domains") {
		var domains map[string]struct{ Domain string }
		if json.Unmarshal([]byte(r.Str("docker_compose_domains")), &domains) == nil && domains[suffix].Domain != "" {
			raw = domains[suffix].Domain
		}
	}
	first, _, _ := strings.Cut(raw, ",")
	u, err := url.Parse(strings.TrimSpace(first))
	if err != nil {
		return ""
	}
	return u.Hostname()
}

var countryCodes = func() map[string]string {
	codes := map[string]string{}
	for _, r := range language.Supported.Regions() {
		if r.IsCountry() {
			codes[display.English.Regions().Name(r)] = r.String()
		}
	}
	return codes
}()

func countryName(code string) string {
	r, err := language.ParseRegion(code)
	if err != nil || !countryCode.MatchString(code) || !r.IsCountry() {
		return "Unknown"
	}
	return display.English.Regions().Name(r)
}

func (l TrafficLocation) CountryName() string { return countryName(l.Country) }

func compactNumber(n int64) string {
	for i, d := range []int64{1e9, 1e6, 1e3} {
		if n >= d {
			v := strconv.FormatFloat(float64(n)/float64(d), 'f', 2, 64)
			return strings.TrimRight(strings.TrimRight(v, "0"), ".") + "BMK"[i:i+1]
		}
	}
	return strconv.FormatInt(n, 10)
}
