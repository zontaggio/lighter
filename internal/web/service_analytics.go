package web

import (
	"fmt"
	"strings"
	"time"

	"jangada/internal/app"
	"jangada/internal/server"
	"jangada/internal/store"
)

func serviceAnalytics(x *place) []any {
	host := app.ServerOf(x.DB, x.Row)
	if host == nil || !app.SettingsOf(x.DB, host).Bool("is_traffic_analytics_enabled") {
		return []any{Text("Traffic analytics is disabled on this server.")}
	}
	span := x.R.URL.Query().Get("range")
	if span != "7d" && span != "30d" {
		span = "24h"
	}
	out := []any{Query{Fields: []any{appSelect("range", "Time range", span, "24h 7d 30d")}}}
	client := server.SentinelClient{App: x.App, Server: host}
	response, err := client.Traffic(x.R.Context(), "resource", x.Row.UUID(), "dashboard", span, 50)
	data, _ := response.(body)
	totals, _ := data["overview"].(body)
	if err != nil || totals["requests"] == nil {
		return append(out, Alert{"warn", "The server did not return traffic analytics for this service."})
	}
	codes, _ := totals["status"].(body)
	latency, _ := totals["latency"].(body)
	requests := store.ToInt(totals["requests"])
	errors := store.ToInt(codes["s4xx"]) + store.ToInt(codes["s5xx"])
	out = append(out, Facts{{"Requests", requests}, {"Unique visitors", totals["unique_visitors"]}, {"Error rate", fmt.Sprintf("%.2f%%", 100*float64(errors)/float64(max(requests, 1)))}, {"Bytes transferred", store.ToInt(totals["bytes_in"]) + store.ToInt(totals["bytes_out"])}, {"Latency p50", latency["p50"]}, {"Latency p95", latency["p95"]}, {"Latency p99", latency["p99"]}})
	table := func(title string, rows any, columns string) {
		entries, _ := rows.([]any)
		if len(entries) == 0 {
			return
		}
		keys := strings.Fields(columns)
		t := Table{}
		for _, k := range keys {
			t.Head = append(t.Head, app.Headline(k))
		}
		for _, entry := range entries {
			row, _ := entry.(body)
			var cells []any
			for _, k := range keys {
				value := row[k]
				if k == "bucket" {
					value = moment(time.Unix(store.ToInt(value), 0))
				}
				cells = append(cells, value)
			}
			t.Rows = append(t.Rows, Row{Cells: cells})
		}
		out = append(out, Section{Title: title, Body: []any{t}})
	}
	table("Requests over time", data["series"], "bucket requests s2xx s3xx s4xx s5xx")
	table("Top paths", data["paths"], "app path requests bytes_out s4xx s5xx p95")
	breakdowns, _ := data["breakdowns"].(body)
	mode := app.SettingsOf(x.DB, host).Str("traffic_ip_mode")
	for _, k := range strings.Fields("country city referer browser os device protocol cache status agent ip useragent") {
		if mode == "off" && (k == "ip" || k == "city") {
			continue
		}
		title := app.Headline(k)
		if k == "ip" && mode == "anonymized" {
			title = "Top networks"
		}
		table(title, breakdowns[k], "value requests bytes_out")
	}
	return out
}
