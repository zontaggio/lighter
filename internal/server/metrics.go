package server

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/store"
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
	endpoint, err := trafficEndpoint(scope, key, report, span, limit)
	if err != nil {
		return nil, err
	}
	return SentinelQuery(ctx, c.App, c.Server, endpoint, nil)
}

func trafficEndpoint(scope, key, report, span string, limit int) (string, error) {
	path := "/traffic/"
	if key != "" {
		if !trafficKey.MatchString(key) || key == "." || strings.Contains(key, "..") || scope != "app" && scope != "resource" {
			return "", errors.New("Invalid traffic analytics app key.")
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
			return "", errors.New("Expected server scope.")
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
			return "", errors.New("Invalid traffic analytics dimension.")
		}
		q.Set("limit", strconv.Itoa(limit))
	}
	if len(q) == 0 {
		return path + report, nil
	}
	return path + report + "?" + q.Encode(), nil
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

// Charts asks Sentinel for all the series of a single page in one SSH call.
// Older versions ignore bucket_ms, so bound the plotted series locally too.
func (c SentinelClient) Charts(ctx context.Context, uuid string, minutes int) (map[string][][2]float64, error) {
	if !app.SettingsOf(c.App.DB, c.Server).Bool("is_metrics_enabled") {
		return nil, errors.New("metrics disabled")
	}
	prefix := ""
	fields := map[string]string{"cpu": "percent", "memory": "usedPercent", "disk": "usedPercent", "network": "", "load": "load1"}
	if uuid != "" {
		if !trafficKey.MatchString(uuid) || strings.Contains(uuid, "..") || uuid == "." {
			return nil, errors.New("invalid container")
		}
		prefix = "/container/" + uuid
		fields = map[string]string{"cpu": "percent", "memory": "used"}
	}
	q := url.Values{"from": {store.Now().UTC().Truncate(time.Minute).Add(-time.Duration(minutes) * time.Minute).Format(time.RFC3339)}}
	if minutes > 60 {
		q.Set("bucket_ms", strconv.Itoa((minutes+999)/1000*60000))
	}
	endpoints := map[string]string{}
	for key := range fields {
		endpoints[key] = prefix + "/" + key + "/history?" + q.Encode()
	}
	replies, err := c.fetch(ctx, slices.Sorted(maps.Values(endpoints)))
	if err != nil {
		return nil, err
	}
	series := map[string][][2]float64{}
	for key, path := range endpoints {
		var rows []any
		if json.Unmarshal([]byte(replies[path]), &rows) != nil || rows == nil {
			continue
		}
		points := func(field string) [][2]float64 {
			bucket := int64(1)
			if minutes > 1440 {
				bucket = 60000
			}
			data := metricSeries(rows, field, bucket, key == "disk")
			if minutes > 60 {
				data = downsample(data, 1000)
			}
			if key == "memory" && uuid != "" {
				for i, p := range data {
					data[i][1] = math.Round(p[1]*100/(1<<20)) / 100
				}
			}
			return data
		}
		if key == "network" {
			series["rx"], series["tx"] = points("rxBytesPerSec"), points("txBytesPerSec")
		} else {
			series[key] = points(fields[key])
		}
	}
	return series, nil
}

// Largest triangle three buckets retains the first and last samples and
// selects the point with the largest area against the next bucket's mean.
func downsample(data [][2]float64, n int) [][2]float64 {
	if n <= 2 || len(data) <= n {
		return data
	}
	result := make([][2]float64, 1, n)
	result[0] = data[0]
	start := func(i int) int { return min(len(data), 1+i*(len(data)-2)/(n-2)) }
	for i := range n - 2 {
		lo, mid, hi := start(i), start(i+1), start(i+2)
		a := result[i]
		var x, y float64
		for _, p := range data[mid:hi] {
			x += p[0]
			y += p[1]
		}
		x = x/float64(hi-mid) - a[0]
		y = y/float64(hi-mid) - a[1]
		best, area := data[lo], -1.0
		for _, p := range data[lo:mid] {
			if size := math.Abs(x*(p[1]-a[1]) - y*(p[0]-a[0])); size > area {
				best, area = p, size
			}
		}
		result = append(result, best)
	}
	return append(result, data[len(data)-1])
}

func (c SentinelClient) TrafficDashboards(ctx context.Context, key, span string) ([]map[string]any, error) {
	raw, err := c.Traffic(ctx, "resource", key, "dashboard", span, 50)
	bundle, _ := raw.(map[string]any)
	if bundle["overview"] != nil {
		return []map[string]any{bundle}, nil
	}
	if key == "" || ctx.Err() != nil {
		return nil, err
	}
	raw, _ = c.Traffic(ctx, "", "", "apps", span, 50)
	keys, _ := raw.([]any)
	seen := map[string]bool{}
	for _, v := range keys {
		name, ok := v.(string)
		if ok && (name == key || strings.HasPrefix(name, key+"-")) && trafficKey.MatchString(name) && !strings.Contains(name, "..") {
			seen[name] = true
		}
	}
	if len(seen) == 0 {
		seen[key] = true
	}
	var result []map[string]any
	names := slices.Sorted(maps.Keys(seen))
	for batch := range slices.Chunk(names, 32) {
		var paths []string
		for _, name := range batch {
			endpoint, e := trafficEndpoint("app", name, "dashboard", span, 50)
			if e != nil {
				return nil, e
			}
			paths = append(paths, endpoint)
		}
		responses, e := c.fetch(ctx, paths)
		if e != nil {
			return nil, e
		}
		for _, endpoint := range paths {
			var v map[string]any
			if json.Unmarshal([]byte(responses[endpoint]), &v) == nil && v["overview"] != nil {
				result = append(result, v)
			}
		}
	}
	if len(result) > 0 {
		return result, nil
	}
	return nil, err
}
