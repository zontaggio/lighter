package server

import (
	"context"
	"errors"
	"maps"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"jangada/internal/app"
	"jangada/internal/store"
)

type SentinelClient struct {
	App    *app.App
	Server *store.Row
}

func metricRange(span string) (time.Duration, int64) {
	switch span {
	case "7d":
		return 7 * 24 * time.Hour, 1800000
	case "30d":
		return 30 * 24 * time.Hour, 7200000
	default:
		return 24 * time.Hour, 300000
	}
}
func rootMount(rows []any) string {
	seen := map[string]bool{}
	for _, r := range rows {
		if v, ok := object(r)["mount"].(string); ok {
			seen[v] = true
		}
	}
	for _, name := range []string{"/", "/app/db", "/data/coolify", "/data"} {
		if seen[name] {
			return name
		}
	}
	if len(seen) == 1 {
		for name := range seen {
			return name
		}
	}
	return ""
}
func (c SentinelClient) Summary(ctx context.Context) (map[string]any, error) {
	v, e := SentinelQuery(ctx, c.App, c.Server, "/summary", nil)
	if e != nil {
		return nil, e
	}
	m := object(v)
	if m == nil {
		return nil, errors.New("invalid metrics summary")
	}
	var disk map[string]any
	rows := list(m["disk"])
	root := rootMount(rows)
	for _, row := range rows {
		if store.String(object(row)["mount"]) == root {
			disk = object(row)
			break
		}
	}
	memory, network := object(m["memory"]), object(m["network"])
	return map[string]any{"online": true, "cpu": object(m["cpu"])["percent"], "memUsed": memory["used"], "memTotal": memory["total"], "diskUsed": disk["used"], "diskTotal": disk["total"], "diskPercent": disk["usedPercent"], "load1": object(m["load"])["load1"], "netRx": network["rxBytesPerSec"], "netTx": network["txBytesPerSec"]}, nil
}
func number(v any) float64 { n, _ := strconv.ParseFloat(store.String(v), 64); return n }
func (c SentinelClient) Containers(ctx context.Context) ([]map[string]any, error) {
	v, e := SentinelQuery(ctx, c.App, c.Server, "/containers/current", nil)
	if e != nil {
		return nil, e
	}
	out := []map[string]any{}
	for _, row := range list(v) {
		m := object(row)
		if object(m["status"])["state"] != "running" {
			continue
		}
		mem := object(m["memory"])
		var disk, net any
		if d := object(m["disk"]); d != nil {
			disk = store.ToInt(d["writableLayer"]) + store.ToInt(d["volumesTotal"])
		}
		if n := object(m["network"]); n != nil {
			net = number(n["rxBytesPerSec"]) + number(n["txBytesPerSec"])
		}
		out = append(out, map[string]any{"id": m["id"], "cpu": object(m["cpu"])["percent"], "memUsed": mem["used"], "memPercent": mem["usedPercent"], "diskBytes": disk, "net": net})
	}
	return out, nil
}
func metricSeries(rows []any, field string, bucket int64, rootOnly bool) [][2]float64 {
	root := ""
	if rootOnly {
		root = rootMount(rows)
	}
	sums := map[int64]float64{}
	counts := map[int64]int{}
	for _, row := range rows {
		r := object(row)
		if rootOnly && store.String(r["mount"]) != root {
			continue
		}
		at := store.ToInt(r["time"]) / bucket * bucket
		sums[at] += number(r[field])
		counts[at]++
	}
	out := make([][2]float64, 0, len(sums))
	for _, at := range slices.Sorted(maps.Keys(sums)) {
		out = append(out, [2]float64{float64(at), math.Round(100*sums[at]/float64(counts[at])) / 100})
	}
	return out
}
func (c SentinelClient) History(ctx context.Context, metric, span string) (map[string][][2]float64, error) {
	fields := map[string]string{"cpu": "percent", "memory": "used", "load": "load1", "disk": "usedPercent"}
	if fields[metric] == "" && metric != "network" {
		metric = "cpu"
	}
	duration, bucket := metricRange(span)
	from := store.Now().UTC().Truncate(time.Minute).Add(-duration).Format(time.RFC3339)
	v, e := SentinelQuery(ctx, c.App, c.Server, "/"+metric+"/history", url.Values{"from": {from}, "bucket_ms": {strconv.FormatInt(bucket, 10)}})
	if e != nil {
		return nil, e
	}
	if metric == "network" {
		return map[string][][2]float64{"rx": metricSeries(list(v), "rxBytesPerSec", bucket, false), "tx": metricSeries(list(v), "txBytesPerSec", bucket, false)}, nil
	}
	return map[string][][2]float64{metric: metricSeries(list(v), fields[metric], bucket, metric == "disk")}, nil
}

var trafficKey = regexp.MustCompile(`^[A-Za-z0-9._:-]+$`)

func (c SentinelClient) Traffic(ctx context.Context, scope, key, report, span string, limit int) (any, error) {
	if !c.App.DB.Exists("server_settings", "server_id=? AND is_reachable=1", c.Server.ID()) {
		return nil, errors.New("Server is unreachable.")
	}
	path := "/traffic/"
	if key != "" {
		if !trafficKey.MatchString(key) || key == "." || strings.Contains(key, "..") || scope != "app" && scope != "resource" {
			return nil, errors.New("Invalid traffic analytics app key.")
		}
		path = "/" + scope + "/" + key + path
	}
	if span != "7d" && span != "30d" {
		span = "24h"
	}
	if limit <= 0 {
		limit = 50
	}
	duration, _ := metricRange(span)
	to := store.Now().UTC().Add(time.Minute - time.Nanosecond).Truncate(time.Minute)
	q := url.Values{"from": {to.Add(-duration).Format(time.RFC3339)}, "to": {to.Format(time.RFC3339)}}
	switch report {
	case "overview":
	case "apps", "attribution":
		if key != "" {
			return nil, errors.New("Expected server scope.")
		}
		q = nil
	case "series":
		q = url.Values{"range": {span}}
	case "dashboard":
		q.Set("range", span)
		q.Set("paths_limit", strconv.Itoa(limit))
		q.Set("breakdown_limit", strconv.Itoa(limit))
		if key == "" {
			q.Set("apps_limit", strconv.Itoa(limit))
		}
	case "paths":
		q.Set("limit", strconv.Itoa(limit))
	default:
		dim, ok := strings.CutPrefix(report, "breakdown/")
		if !ok || !slices.Contains(strings.Fields("status method country city referer browser os device protocol scheme tls cache bot agent ip useragent"), dim) {
			return nil, errors.New("Invalid traffic analytics dimension.")
		}
		q.Set("limit", strconv.Itoa(limit))
	}
	return SentinelQuery(ctx, c.App, c.Server, path+report, q)
}

// Report presents the current measurements and time window used by get_server_metrics.
// A failed measurement leaves the other series available.
func (c SentinelClient) Report(ctx context.Context, minutes int) map[string]any {
	span := "24h"
	if minutes > 10080 {
		span = "30d"
	} else if minutes > 1440 {
		span = "7d"
	}
	_, bucket := metricRange(span)
	since := store.Now().Add(-time.Duration(minutes) * time.Minute).UnixMilli()
	c.Prefetch(ctx, span)
	summary, _ := c.Summary(ctx)
	var current map[string]any
	if summary != nil {
		current = map[string]any{"cpu_percent": summary["cpu"], "memory_used_bytes": summary["memUsed"], "memory_total_bytes": summary["memTotal"], "disk_used_bytes": summary["diskUsed"], "disk_total_bytes": summary["diskTotal"], "disk_used_percent": summary["diskPercent"], "load1": summary["load1"], "network_rx_bytes_per_sec": summary["netRx"], "network_tx_bytes_per_sec": summary["netTx"]}
	}
	names := map[string]string{"cpu": "cpu_percent", "memory": "memory_used_bytes", "disk": "disk_used_percent", "load": "load1", "rx": "network_rx_bytes_per_sec", "tx": "network_tx_bytes_per_sec"}
	series := map[string][][2]float64{}
	for _, name := range names {
		series[name] = [][2]float64{}
	}
	for _, metric := range []string{"cpu", "memory", "disk", "load", "network"} {
		data, _ := c.History(ctx, metric, span)
		for key, points := range data {
			for _, point := range points {
				if int64(point[0]) >= since {
					series[names[key]] = append(series[names[key]], point)
				}
			}
		}
	}
	return map[string]any{"server_uuid": c.Server.UUID(), "server_name": c.Server.Str("name"), "online": summary != nil, "minutes": minutes, "bucket_seconds": bucket / 1000, "current": current, "series": series, "series_format": "[timestamp_ms, value] pairs, averaged per bucket"}
}

func (c SentinelClient) Usage(ctx context.Context) map[string]any {
	out := map[string]any{"cpu": nil, "memory": nil, "disk": nil}
	if !app.SettingsOf(c.App.DB, c.Server).Bool("is_metrics_enabled") {
		return out
	}
	now := store.Now()
	q := url.Values{"from": {now.UTC().Truncate(30 * time.Second).Add(-10 * time.Minute).Format(time.RFC3339)}}
	var paths []string
	for _, metric := range []string{"cpu", "memory", "disk"} {
		paths = append(paths, "/"+metric+"/history?"+q.Encode())
	}
	_, _ = c.fetch(ctx, paths)
	for _, metric := range []string{"cpu", "memory", "disk"} {
		val, e := SentinelQuery(ctx, c.App, c.Server, "/"+metric+"/history", q)
		if e != nil {
			continue
		}
		rows := list(val)
		mount := rootMount(rows)
		field := "usedPercent"
		if metric == "cpu" {
			field = "percent"
		}
		age := time.Minute
		if metric == "disk" {
			age *= 10
		}
		newest := now.Add(-age).UnixMilli()
		for _, row := range rows {
			r := object(row)
			at := store.ToInt(r["time"])
			if at < newest || metric == "disk" && store.String(r["mount"]) != mount {
				continue
			}
			if n, err := strconv.ParseFloat(store.String(r[field]), 64); err == nil && !math.IsNaN(n) && !math.IsInf(n, 0) {
				out[metric] = math.Round(n*10) / 10
				newest = at
			}
		}
	}
	return out
}
