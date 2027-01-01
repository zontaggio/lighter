package service

import (
	"cmp"
	"slices"
	"strings"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/env"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

func Parts(db *store.DB, r *store.Row) []*store.Row {
	return append(db.All("service_applications", "service_id = ? ORDER BY id", r.ID()), db.All("service_databases", "service_id = ? ORDER BY id", r.ID())...)
}

func Status(parts []*store.Row) string {
	var normal, excluded []string
	for _, part := range parts {
		if part.Bool("is_removed_from_compose") {
			continue
		}
		state, _, skip := strings.Cut(part.Str("status"), ":excluded")
		if skip || part.Bool("exclude_from_status") {
			excluded = append(excluded, state)
		} else {
			normal = append(normal, state)
		}
	}
	if len(normal) > 0 {
		return aggregate(normal)
	}
	if len(excluded) == 0 {
		return "unknown:unknown:excluded"
	}
	state := aggregate(excluded)
	if strings.Contains(state, ":") {
		return state + ":excluded"
	}
	return state
}

func aggregate(states []string) string {
	seen := map[string]bool{}
	for _, value := range states {
		state, health, _ := strings.Cut(value, ":")
		seen[state] = true
		seen[value] = true
		if state == "running" {
			seen["health:"+health] = true
		}
	}
	starting := seen["created"] || seen["starting"]
	switch {
	case seen["degraded"] || seen["restarting"] || seen["running"] && seen["exited"]:
		return "degraded:unhealthy"
	case seen["running"] && starting:
		return "starting:unknown"
	case seen["running"]:
		for _, h := range []string{"unhealthy", "starting", "unknown"} {
			if seen["health:"+h] {
				return "running:" + h
			}
		}
		return "running:healthy"
	case seen["dead"] || seen["removing"]:
		return "degraded:unhealthy"
	case seen["paused"]:
		return "paused:unknown"
	case starting:
		return "starting:unknown"
	}
	return "exited"
}

func URL(part *store.Row) any {
	urls := valid.DomainList(part.Str("fqdn"))
	if len(urls) == 0 {
		return nil
	}
	for i, d := range urls {
		if port := part.Map("domain_port_overrides")[valid.WithoutPort(d)]; port != nil {
			u := valid.SplitURL(d)
			u.Port = store.String(port)
			urls[i] = u.String()
		}
	}
	return strings.Join(urls, ",")
}

func Dotenv(db *store.DB, r *store.Row) (string, error) {
	m, err := doc.ParseMap(r.Str("docker_compose"))
	if err != nil {
		return "", err
	}
	var lines []string
	for _, n := range m.Map("services").Keys() {
		lines = append(lines, "SERVICE_NAME_"+strings.ToUpper(strings.NewReplacer("-", "_", ".", "_").Replace(n))+"="+n)
	}
	vars := db.All("environment_variables", "resourceable_type = ? AND resourceable_id = ? AND is_preview = 0 ORDER BY id", app.Class("services"), r.ID())
	if !slices.ContainsFunc(vars, func(v *store.Row) bool { return v.Str("key") == "COOLIFY_RESOURCE_UUID" }) {
		lines = append(lines, "COOLIFY_RESOURCE_UUID="+r.UUID())
	}
	order := func(v *store.Row) int {
		if strings.HasPrefix(v.Str("key"), "SERVICE_") {
			return 1
		}
		if strings.HasPrefix(v.Str("value"), "$SERVICE_") || strings.HasPrefix(v.Str("value"), "${SERVICE_") {
			return 2
		}
		return 3
	}
	slices.SortStableFunc(vars, func(a, b *store.Row) int { return cmp.Compare(order(a), order(b)) })
	e := env.New(db, r)
	for _, v := range vars {
		value, ok, err := e.ForDotenv(v)
		if err != nil {
			return "", err
		}
		if !ok && !v.Bool("preserve_compose_null") {
			continue
		}
		lines = append(lines, v.Str("key")+"="+value)
	}
	return strings.Join(lines, "\n"), nil
}

// DatabaseType returns the engine name used by the proxy, backup and restore workers.
func DatabaseType(part *store.Row) string {
	if !part.Blank("custom_type") {
		return part.Str("custom_type")
	}
	image, _, _ := strings.Cut(strings.ToLower(part.Str("image")), "@")
	if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") {
		image = image[:i]
	}
	for _, name := range []string{"postgres", "postgis", "timescale", "pgvector"} {
		if strings.Contains(image, name) {
			return "postgresql"
		}
	}
	switch name := image[strings.LastIndex(image, "/")+1:]; name {
	case "mysql-server":
		return "mysql"
	case "mongo":
		return "mongodb"
	case "clickhouse-server":
		return "clickhouse"
	default:
		return name
	}
}

// CurrentStatus includes the remote start in progress, before Docker reports new containers.
func CurrentStatus(a *app.App, r *store.Row, parts []*store.Row) string {
	if a.Limits.Left("start-service:"+r.UUID()) > 0 {
		return "starting:unhealthy"
	}
	return Status(parts)
}

// HasProxyBasicAuth checks the user's middleware labels, before generated labels are added.
func HasProxyBasicAuth(r, part *store.Row) bool {
	raw, err := doc.ParseMap(r.Str("docker_compose_raw"))
	if err != nil {
		return false
	}
	svc := raw.Map("services").Map(part.Str("name"))
	matches := func(label string) bool {
		label = strings.ToLower(label)
		return strings.Contains(label, "basicauth") || strings.Contains(label, "basic_auth")
	}
	for _, k := range svc.Map("labels").Keys() {
		if matches(k) {
			return true
		}
	}
	for _, v := range svc.List("labels") {
		if matches(doc.Text(v)) {
			return true
		}
	}
	return false
}
