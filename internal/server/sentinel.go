package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"jangada/internal/app"
	"jangada/internal/remote"
	"jangada/internal/store"
	"net/url"
	"strings"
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
	entries, _ := j.Args["containers"].([]any)
	for _, entry := range entries {
		item, _ := entry.(map[string]any)
		labels, _ := item["labels"].(map[string]any)
		if _, managed := labels["coolify.managed"]; !managed {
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
		}
		containers = append(containers, c)
	}
	return applyContainers(j.Context, a, s, containers, j.Bool("complete"))
}
func StopSentinel(ctx context.Context, a *app.App, s *store.Row) {
	remote.Try(ctx, a.Remote, s, "docker rm -f coolify-sentinel")
	a.DB.Update(s, map[string]any{"sentinel_updated_at": store.Now().Add(-6000 * time.Minute)})
}
func StartSentinel(ctx context.Context, a *app.App, s *store.Row, version string) error {
	st := app.SettingsOf(a.DB, s)
	if swarm(st) || buildOnly(st) || !app.Functional(a.DB, s) || Transferred(s) {
		return nil
	}
	if version == "" {
		version = "1.1.5"
	}
	endpoint := st.Str("sentinel_custom_url")
	if s.ID() == 0 && (endpoint == "" || strings.Contains(endpoint, "host.docker.internal")) {
		endpoint = "http://coolify:8080"
	}
	if endpoint == "" {
		endpoint = store.String(app.SentinelURL(a.Settings()))
	}
	if endpoint == "" {
		return errors.New("Set an instance FQDN, public IP, or reachable Coolify URL before enabling Sentinel.")
	}
	env := []string{"TOKEN=" + st.Str("sentinel_token"), fmt.Sprint("DEBUG=", st.Bool("is_sentinel_debug_enabled")), "PUSH_ENDPOINT=" + endpoint, "PUSH_INTERVAL_SECONDS=" + st.Str("sentinel_push_interval_seconds"), fmt.Sprint("COLLECTOR_ENABLED=", st.Bool("is_metrics_enabled")), "COLLECTOR_REFRESH_RATE_SECONDS=" + st.Str("sentinel_metrics_refresh_rate_seconds"), "COLLECTOR_RETENTION_PERIOD_DAYS=" + st.Str("sentinel_metrics_history_days")}
	dir := a.BasePath + "/sentinel"
	file := remote.Quote(dir + ".env")
	mount, network := "", ""
	if s.ID() == 0 {
		network = " --network coolify"
	}
	if st.Bool("is_traffic_analytics_enabled") && (ProxyType(s) == "TRAEFIK" || ProxyType(s) == "CADDY") {
		path := strings.TrimSuffix(ProxyPath(a, s), "/")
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
	_, e := remote.Run(ctx, a.Remote, s, "docker rm -f coolify-sentinel || true", "mkdir -p "+remote.Quote(dir), "sh -c "+remote.Quote(script), "chown -R 9999:root "+remote.Quote(dir), "chmod -R 700 "+remote.Quote(dir))
	if e == nil {
		a.DB.Update(st, map[string]any{"is_sentinel_enabled": true})
	}
	return e
}

// SentinelQuery reads a metrics or traffic endpoint inside the agent container.
func SentinelQuery(ctx context.Context, a *app.App, s *store.Row, path string, query url.Values) (any, error) {
	token := app.SettingsOf(a.DB, s).Str("sentinel_token")
	if strings.ContainsAny(token, "\r\n") || !strings.HasPrefix(path, "/") || strings.Contains(path, "..") {
		return nil, errors.New("invalid sentinel request")
	}
	endpoint := "http://localhost:8888/api" + path
	if len(query) > 0 {
		endpoint += "?" + query.Encode()
	}
	cmd := "docker exec -i coolify-sentinel curl -sS --connect-timeout 2 --max-time 3 -H @- " + remote.Quote(endpoint)
	out, e := remote.Run(ctx, a.Remote, s, cmd+" <<'COOLIFY_SENTINEL_AUTH'\nAuthorization: Bearer "+token+"\nCOOLIFY_SENTINEL_AUTH")
	if e != nil {
		return nil, e
	}
	var value any
	e = json.Unmarshal([]byte(out), &value)
	return value, e
}
