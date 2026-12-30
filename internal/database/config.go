package database

import (
	"fmt"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/env"
	"github.com/zontaggio/jangada/internal/store"
)

type healthSettings struct {
	enabled                           bool
	interval, timeout, retries, start int64
}

func healthCheck(r *store.Row) healthSettings {
	value := func(name string, fallback int64) int64 {
		if r.Null(name) {
			return fallback
		}
		return r.Int(name)
	}
	return healthSettings{r.Null("health_check_enabled") || r.Bool("health_check_enabled"), value("health_check_interval", 15), value("health_check_timeout", 5), value("health_check_retries", 5), value("health_check_start_period", 5)}
}

func configuration(r *store.Row) string {
	settings := r.Str("image")
	if r.Has("ports_mappings") {
		settings += r.Str("ports_mappings")
	}
	for _, field := range []string{"postgres_initdb_args", "postgres_host_auth_method", "mysql_conf", "mariadb_conf", "mongo_conf", "redis_conf", "keydb_conf", "sqlite_databases"} {
		if r.Has(field) {
			settings += r.Str(field)
		}
	}
	check := healthCheck(r)
	enabled := 0
	if check.enabled {
		enabled = 1
	}
	return settings + fmt.Sprintf("%d|%d|%d|%d|%d", enabled, check.interval, check.timeout, check.retries, check.start)
}
func ConfigurationChanged(a *app.App, r *store.Row, save bool) bool {
	return env.ConfigurationChanged(a, r, configuration(r), save)
}
