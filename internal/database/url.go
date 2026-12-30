package database

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"jangada/internal/app"
	"jangada/internal/env"
	"jangada/internal/store"
)

var redisLegacy = regexp.MustCompile(`^[0-5](?:\.|-|$)`)

// URLVariables is scoped to one database table. Different engines may have the same IDs.
type URLVariables map[int64][]*store.Row

func LoadURLVariables(d *store.DB, rows []*store.Row) URLVariables {
	vars := URLVariables{}
	if len(rows) == 0 {
		return vars
	}
	switch Type(rows[0]) {
	case "redis", "keydb", "dragonfly":
	default:
		return vars
	}
	ids := make([]int64, len(rows))
	for i, r := range rows {
		ids[i] = r.ID()
	}
	encoded, _ := json.Marshal(ids)
	for _, v := range d.All("environment_variables", "resourceable_type=? AND resourceable_id IN (SELECT value FROM json_each(?)) AND is_runtime=1 AND is_preview=0 AND key IN ('REDIS_USERNAME','REDIS_PASSWORD')", app.Class(rows[0].T.Name), string(encoded)) {
		id := v.Int("resourceable_id")
		vars[id] = append(vars[id], v)
	}
	return vars
}

func URLs(d *store.DB, r, server *store.Row) (any, any) {
	return LoadURLVariables(d, []*store.Row{r}).URLs(d, r, server)
}

func (vars URLVariables) URLs(d *store.DB, r, server *store.Row) (any, any) {
	k := Type(r)
	port := ports[k]
	if port == 0 {
		return nil, nil
	}
	ssl := r.Has("enable_ssl") && r.Bool("enable_ssl")
	mode := ""
	if ssl {
		mode = r.Str("ssl_mode")
	}
	user, pass, name, scheme := "", "", "", k
	const ca = "/etc/ssl/certs/coolify-ca.crt"
	switch k {
	case "postgresql":
		user, pass, name, scheme = r.Str("postgres_user"), r.Str("postgres_password"), r.Str("postgres_db"), "postgres"
		if ssl {
			name += "?sslmode=" + mode
			if mode == "verify-ca" || mode == "verify-full" {
				name += "&sslrootcert=" + ca
			}
		}
	case "mysql", "mariadb":
		user, pass, name, scheme = r.Str(k+"_user"), r.Str(k+"_password"), r.Str(k+"_database"), "mysql"
		if ssl && k == "mysql" {
			name += "?ssl-mode=" + mode
			if mode == "VERIFY_CA" || mode == "VERIFY_IDENTITY" {
				name += "&ssl-ca=" + ca
			}
		}
	case "mongodb":
		user, pass, name = r.Str("mongo_initdb_root_username"), r.Str("mongo_initdb_root_password"), "?directConnection=true"
		if ssl {
			name += "&tls=true&tlsCAFile=/etc/mongo/certs/ca.pem"
			if mode == "verify-full" {
				name += "&tlsCertificateKeyFile=/etc/mongo/certs/server.pem"
			}
		}
	case "clickhouse":
		user, pass, name = r.Str("clickhouse_admin_user"), r.Str("clickhouse_admin_password"), r.Str("clickhouse_db")
		if name == "" {
			name = "default"
		}
	default:
		scheme, name = "redis", "0"
		if k != "redis" {
			pass = r.Str(k + "_password")
		} else {
			user = "default"
		}
		e := env.New(d, r)
		for _, v := range vars[r.ID()] {
			if v.Str("key") == "REDIS_PASSWORD" && r.Bool("legacy_password_quoting") && !e.Remote(v) {
				if k == "redis" {
					if v.Bool("is_shown_once") {
						return nil, nil
					}
					pass = v.Str("value")
				}
				continue
			}
			if e.Locked(v) {
				return nil, nil
			}
			by, _ := d.By.(*app.By)
			for _, ref := range env.Refs(v.Str("value")) {
				if shared := e.Shared(ref); shared != nil && by != nil && by.Actor != nil && !by.Actor.Allow("viewSensitive", shared) {
					return nil, nil
				}
			}
			value, _ := e.Local(v)
			if e.Remote(v) {
				value = v.Str("value")
			}
			if v.Str("key") == "REDIS_PASSWORD" && value != "" {
				pass = value
			} else if k == "redis" && v.Str("key") == "REDIS_USERNAME" {
				user = value
			}
		}
		if ssl {
			port = 6380
			scheme = "rediss"
			if mode == "verify-ca" {
				name += "?cacert=" + ca
			}
		}
	}
	escape := func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }
	credentials := escape(user) + ":"
	if _, tag, _ := strings.Cut(r.Str("image"), ":"); k == "redis" && (tag == "" || redisLegacy.MatchString(tag)) {
		credentials = ""
	}
	makeURL := func(host string, p int64) string {
		return fmt.Sprintf("%s://%s%s@%s:%d/%s", scheme, credentials, escape(pass), host, p, name)
	}
	var external any
	if server != nil && r.Bool("is_public") && r.Int("public_port") > 0 {
		host := app.URLHost(server.Str("ip"))
		external = makeURL(host, r.Int("public_port"))
	}
	return makeURL(r.UUID(), int64(port)), external
}
