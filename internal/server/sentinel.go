package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

func pushServerUpdate(a *app.App, j app.Job, s *store.Row) error {
	if !app.Functional(a.DB, s) || Transferred(s) {
		return nil
	}
	if j.Args["percentage"] != nil {
		storageCheck(a, s, j.Int("percentage"))
	}
	var containers []Container
	proxy := false
	entries, _ := j.Args["containers"].([]any)
	for _, entry := range entries {
		item, _ := entry.(map[string]any)
		labels, _ := item["labels"].(map[string]any)
		if _, managed := labels["coolify.managed"]; !managed && !strings.HasSuffix(store.String(item["name"]), "-proxy") {
			continue
		}
		c := Container{Name: store.String(item["name"]), RestartCount: store.ToInt(item["restart_count"])}
		c.Config.Labels = map[string]string{}
		for k, v := range labels {
			c.Config.Labels[k] = store.String(v)
		}
		c.State.Status = store.String(item["state"])
		c.State.Health.Status = store.String(item["health_status"])
		if c.Name == "coolify-proxy" {
			SetProxy(a.DB, s, map[string]any{"status": c.State.Status})
			proxy = c.State.Status == "running"
		}
		containers = append(containers, c)
	}
	if j.Bool("complete") && !proxy && !proxyDisabled(s, app.SettingsOf(a.DB, s)) && !proxyChanging(a, s) {
		queueCheck(a, s, "start_missing_proxy")
	}
	return applyContainers(j.Context, a, s, containers, j.Bool("complete"))
}

var sentinelRelease = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+$`)

func sentinelVersion(a *app.App) string {
	raw, _ := os.ReadFile(filepath.Join(a.DataDir, "versions.json"))
	var channels map[string]struct{ Sentinel struct{ Version string } }
	if json.Unmarshal(raw, &channels) == nil {
		for _, channel := range []string{a.Settings().Str("update_channel"), "stable"} {
			if v := channels[channel].Sentinel.Version; sentinelRelease.MatchString(v) {
				return v
			}
		}
	}
	return "1.1.5"
}

func ReportSentinelVersion(a *app.App, s *store.Row, v string) {
	if strings.HasPrefix(v, "v") || !sentinelRelease.MatchString(v) {
		return
	}
	a.ServerProgress.Store("sentinel-reported:"+s.UUID(), store.Now().Add(2*time.Hour))
	if newerVersion(sentinelVersion(a), v) && a.Limits.Once("sentinel-update:"+s.UUID(), time.Hour) {
		queueCheck(a, s, "check_and_start_sentinel")
	}
}

func SentinelEnabled(s, st *store.Row) bool {
	return !app.BuildOnly(st) && !swarm(st) && !st.Bool("force_disabled") && !Transferred(s)
}

type pushProblem struct {
	message string
	until   time.Time
}

func SetSentinelProblem(a *app.App, h *store.Row, message string) {
	key := "sentinel-problem:" + h.UUID()
	if message == "" {
		a.ServerProgress.Delete(key)
		return
	}
	if chars := []rune(message); len(chars) > 500 {
		message = string(chars[:500]) + "..."
	}
	a.ServerProgress.Store(key, pushProblem{message, store.Now().Add(24 * time.Hour)})
}

func SentinelProblem(a *app.App, h *store.Row) string {
	key := "sentinel-problem:" + h.UUID()
	if value, ok := a.ServerProgress.Load(key); ok {
		problem := value.(pushProblem)
		if store.Now().Before(problem.until) {
			return problem.message
		}
		a.ServerProgress.CompareAndDelete(key, value)
	}
	return ""
}

func checkSentinel(ctx context.Context, a *app.App, s *store.Row) error {
	st := app.SettingsOf(a.DB, s)
	if !app.Functional(a.DB, s) || !SentinelEnabled(s, st) {
		return nil
	}
	latest := sentinelVersion(a)
	status, err := remote.Run(ctx, a.Remote, s, "docker ps -a --filter 'name=^coolify-sentinel$' --format '{{.State}} {{.Status}}'")
	if err != nil {
		return err
	}
	if strings.Contains(status, "unhealthy") {
		SetSentinelProblem(a, s, "The Sentinel container was unhealthy. Lighter restarted it.")
	} else if strings.HasPrefix(status, "running") {
		output := remote.Try(ctx, a.Remote, s, `docker exec coolify-sentinel sh -c 'curl -s --max-time 5 http://127.0.0.1:8888/api/version; echo; printf "Authorization: Bearer %s\n" "$TOKEN" | curl -sf --max-time 5 -H @- http://127.0.0.1:8888/api/push-status || true'`)
		current, diagnostic, _ := strings.Cut(strings.TrimSpace(output), "\n")
		var push struct {
			Failures int    `json:"consecutive_failures"`
			Error    string `json:"last_error"`
		}
		if json.Unmarshal([]byte(diagnostic), &push) == nil && push.Failures > 0 && strings.TrimSpace(push.Error) != "" {
			SetSentinelProblem(a, s, "Sentinel cannot push to Lighter: "+push.Error)
		}
		last := s.Time("sentinel_waiting_since")
		if last.IsZero() {
			last = s.Time("sentinel_updated_at")
		}
		stalled := last.IsZero() || store.Now().Sub(last) > time.Duration(max(600, 3*st.Int("sentinel_push_interval_seconds")))*time.Second
		if !(sentinelRelease.MatchString(current) && newerVersion(latest, current)) && !(stalled && a.Limits.Once("sentinel-stall:"+s.UUID(), time.Hour)) {
			return nil
		}
	}
	return StartSentinel(ctx, a, s, latest)
}

func lockSentinel(a *app.App, h *store.Row) func() {
	v, _ := a.ServerProgress.LoadOrStore("sentinel-lock:"+h.UUID(), new(sync.Mutex))
	lock := v.(*sync.Mutex)
	lock.Lock()
	return lock.Unlock
}

// SentinelEndpoint uses the configured external origin when the instance has
// no domain or public address. A request Host header cannot redirect reports.
func SentinelEndpoint(a *app.App) string {
	if v := app.SentinelURL(a.Settings()); v != nil {
		return store.String(v)
	}
	u, err := url.Parse(a.URL)
	if err != nil || u.User != nil || u.Scheme != "https" && u.Scheme != "http" {
		return ""
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasPrefix(host, "127.") {
		return ""
	}
	if ip, err := netip.ParseAddr(host); err == nil && (ip.Unmap().IsLoopback() || ip.Unmap().IsUnspecified()) {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func StopSentinel(ctx context.Context, a *app.App, s *store.Row) {
	defer lockSentinel(a, s)()
	remote.Try(ctx, a.Remote, s, "docker rm -f coolify-sentinel")
	a.DB.Update(s, map[string]any{"sentinel_updated_at": store.Now().Add(-6000 * time.Minute)})
}

var SentinelTokenPattern = regexp.MustCompile(`^[a-zA-Z0-9._+=/-]+$`)

func StartSentinel(ctx context.Context, a *app.App, s *store.Row, version string) error {
	defer lockSentinel(a, s)()
	s = a.DB.Find("servers", s.ID())
	if s == nil {
		return nil
	}
	st := app.SettingsOf(a.DB, s)
	if !SentinelEnabled(s, st) || !app.Functional(a.DB, s) {
		return nil
	}
	if version == "" {
		version = sentinelVersion(a)
	}
	endpoint := st.Str("sentinel_custom_url")
	if u, err := url.Parse(endpoint); s.ID() == 0 && (endpoint == "" || err == nil && u.Hostname() == "host.docker.internal") {
		endpoint = "http://coolify:8080"
	}
	if endpoint == "" {
		endpoint = SentinelEndpoint(a)
	}
	if endpoint == "" {
		return errors.New("Set an instance FQDN, public IP, or reachable Lighter URL before enabling Sentinel.")
	}
	if !SentinelTokenPattern.MatchString(st.Str("sentinel_token")) {
		a.DB.Update(st, payload{"sentinel_token": app.NewSentinelToken(a.DB, s)})
	}
	env := []string{"TOKEN=" + st.Str("sentinel_token"), fmt.Sprint("DEBUG=", st.Bool("is_sentinel_debug_enabled")), "PUSH_ENDPOINT=" + endpoint, "PUSH_INTERVAL_SECONDS=" + st.Str("sentinel_push_interval_seconds"), fmt.Sprint("COLLECTOR_ENABLED=", st.Bool("is_metrics_enabled")), "COLLECTOR_REFRESH_RATE_SECONDS=" + st.Str("sentinel_metrics_refresh_rate_seconds"), "COLLECTOR_RETENTION_PERIOD_DAYS=" + st.Str("sentinel_metrics_history_days")}
	dir := a.BasePath + "/sentinel"
	file := remote.Quote(dir + ".env")
	prep := []string{"mkdir -p " + remote.Quote(dir)}
	mount, network := "", ""
	if s.ID() == 0 {
		network = " --network coolify"
	}
	if st.Bool("is_traffic_analytics_enabled") && (ProxyType(s) == "TRAEFIK" || ProxyType(s) == "CADDY") {
		path := strings.TrimSuffix(ProxyPath(a, s), "/")
		prep = append(prep, "mkdir -p "+remote.Quote(path), "touch "+remote.Quote(path+"/access.log"))
		mount = " -v " + remote.Quote(path+":"+path+":ro")
		env = append(env, "TRAFFIC_ENABLED=true", "TRAFFIC_PROXY_TYPE=auto", "TRAFFIC_ACCESS_LOG_PATH="+path+"/access.log", fmt.Sprint("GEOIP_ENABLED=", st.Bool("is_geoip_enabled")))
		for _, k := range []string{"traffic_topn", "traffic_sample_threshold", "traffic_retention_1h_days", "traffic_retention_1d_days", "geoip_refresh_days", "traffic_ip_mode"} {
			env = append(env, strings.ToUpper(k)+"="+st.Str(k))
		}
		if st.Bool("is_geoip_enabled") && !st.Blank("geoip_maxmind_license_key") {
			env = append(env, "GEOIP_MAXMIND_LICENSE_KEY="+st.Str("geoip_maxmind_license_key"))
		}
	}
	for _, v := range env {
		if strings.ContainsAny(v, "\n\r\x00") {
			return errors.New("Invalid Sentinel environment value.")
		}
	}
	registry := a.RegistryURL
	if registry == "" {
		registry = "docker.io"
	}
	cmd := "docker run -d" + network + " --env-file " + file + " --name coolify-sentinel --restart unless-stopped -v /var/run/docker.sock:/var/run/docker.sock -v " + remote.Quote(dir+":/app/db") + mount + ` --userns host --pid host --health-cmd "curl --fail http://127.0.0.1:8888/api/health || exit 1" --health-start-period 120s --health-interval 10s --health-retries 3 --add-host=host.docker.internal:host-gateway --label coolify.managed=true ` + remote.Quote(registry+"/coollabsio/sentinel:"+version)
	script := "set -e\numask 077\ntrap " + remote.Quote("rm -f "+file) + " EXIT\nrm -f " + file + "\necho " + remote.Quote(base64.StdEncoding.EncodeToString([]byte(strings.Join(env, "\n")+"\n"))) + " | base64 -d > " + file + "\n" + cmd
	a.DB.Update(s, map[string]any{"sentinel_updated_at": store.Now().Add(-6000 * time.Minute), "sentinel_waiting_since": store.Now()})
	commands := append(prep, "docker rm -f coolify-sentinel || true", "sh -c "+remote.Quote(script), "chown -R 9999:root "+remote.Quote(dir), "chmod -R 700 "+remote.Quote(dir))
	_, e := remote.Run(ctx, a.Remote, s, commands...)
	if e == nil {
		a.DB.Update(st, map[string]any{"is_sentinel_enabled": true})
	}
	return e
}

// SentinelQuery reads a metrics or traffic endpoint inside the agent container.
type sentinelCache struct {
	mu        sync.Mutex
	until     time.Time
	responses map[string]string
	offline   time.Time
}

func (c SentinelClient) cache(traffic bool) *sentinelCache {
	key := c.Server.UUID()
	if traffic {
		key += ":traffic"
	}
	value, _ := c.App.SentinelCache.LoadOrStore(key, &sentinelCache{})
	return value.(*sentinelCache)
}

// Fetch the page in a single SSH round trip. Each curl reads its header from
// standard input. JSON cannot contain an unescaped record separator.
func (c SentinelClient) fetch(ctx context.Context, urls []string) (map[string]string, error) {
	if !app.Functional(c.App.DB, c.Server) || Transferred(c.Server) {
		return nil, errors.New("Sentinel is unavailable on this server.")
	}
	traffic := len(urls) > 0 && strings.Contains(urls[0], "/traffic/")
	ttl := 10 * time.Second
	if traffic {
		ttl = time.Minute
	}
	cache := c.cache(traffic)
	cache.mu.Lock()
	defer cache.mu.Unlock()
	now := store.Now()
	if now.Before(cache.offline) {
		return nil, errors.New("Sentinel is temporarily unavailable")
	}
	if !now.Before(cache.until) || len(cache.responses) > 40 {
		cache.responses = map[string]string{}
		cache.until = now.Add(ttl)
	}
	out := map[string]string{}
	var missing []string
	for _, endpoint := range urls {
		if raw, ok := cache.responses[endpoint]; ok {
			out[endpoint] = raw
		} else {
			missing = append(missing, endpoint)
		}
	}
	if len(missing) == 0 {
		return out, nil
	}
	token := app.SettingsOf(c.App.DB, c.Server).Str("sentinel_token")
	if strings.ContainsAny(token, "\r\n") {
		return nil, errors.New("invalid sentinel token")
	}
	var commands []string
	for _, endpoint := range missing {
		commands = append(commands, "curl -sS --connect-timeout 2 --max-time 3 -H @- "+remote.Quote("http://localhost:8888/api"+endpoint)+" <<'COOLIFY_SENTINEL_AUTH'\nAuthorization: Bearer "+token+"\nCOOLIFY_SENTINEL_AUTH")
	}
	cmd := "docker exec -i coolify-sentinel " + commands[0]
	if len(commands) > 1 {
		cmd = "docker exec -i coolify-sentinel sh -s <<'COOLIFY_SENTINEL_SCRIPT'\n" + strings.Join(commands, "\nprintf '\\036'\n") + "\nexit 0\nCOOLIFY_SENTINEL_SCRIPT"
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	raw, err := remote.Run(ctx, c.App.Remote, c.Server, cmd)
	if err != nil {
		if ctx.Err() == nil {
			cache.offline = now.Add(time.Minute)
		}
		return nil, fmt.Errorf("Could not fetch Sentinel metrics: %w", err)
	}
	parts := strings.Split(raw, "\x1e")
	if len(parts) != len(missing) {
		if len(missing) > 1 {
			for _, endpoint := range missing {
				cache.responses[endpoint] = ""
			}
		}
		return nil, errors.New("incomplete Sentinel response")
	}
	for i, endpoint := range missing {
		if traffic && strings.TrimSpace(parts[i]) == "404 page not found" {
			parts[i] = "{}"
		}
		if traffic && (strings.TrimSpace(parts[i]) == "null" || !json.Valid([]byte(parts[i]))) {
			return nil, errors.New("Traffic analytics returned an invalid response.")
		}
		if json.Valid([]byte(parts[i])) {
			out[endpoint] = parts[i]
			cache.responses[endpoint] = parts[i]
		} else if len(missing) > 1 {
			cache.responses[endpoint] = ""
		}
	}
	return out, nil
}

func SentinelQuery(ctx context.Context, a *app.App, s *store.Row, path string, query url.Values) (any, error) {
	if !strings.HasPrefix(path, "/") || strings.Contains(path, "..") || strings.ContainsAny(path, "\r\n") {
		return nil, errors.New("invalid sentinel request")
	}
	if len(query) > 0 {
		path += "?" + query.Encode()
	}
	responses, err := (SentinelClient{a, s}).fetch(ctx, []string{path})
	if err != nil {
		return nil, err
	}
	var v any
	err = json.Unmarshal([]byte(responses[path]), &v)
	return v, err
}

func (c SentinelClient) Prefetch(ctx context.Context, span string) {
	duration, bucket := metricRange(span)
	from := store.Now().UTC().Truncate(time.Minute).Add(-duration).Format(time.RFC3339)
	q := url.Values{"from": {from}, "bucket_ms": {fmt.Sprint(bucket)}}
	paths := []string{"/summary"}
	for _, metric := range []string{"cpu", "memory", "disk", "network", "load"} {
		paths = append(paths, "/"+metric+"/history?"+q.Encode())
	}
	_, _ = c.fetch(ctx, paths)
}
