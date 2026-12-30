// Package database runs standalone databases on managed Docker hosts.
package database

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"jangada/internal/app"
	"jangada/internal/doc"
	"jangada/internal/dockeropts"
	"jangada/internal/env"
	"jangada/internal/remote"
	"jangada/internal/store"
)

func Type(r *store.Row) string { return strings.TrimPrefix(app.Snake(r.T.Name), "standalone_") }

var ports = map[string]int{"postgresql": 5432, "mysql": 3306, "mariadb": 3306, "mongodb": 27017, "redis": 6379, "keydb": 6379, "dragonfly": 6379, "clickhouse": 9000}
var safeID = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_-]*$")
var separators = regexp.MustCompile("[^a-z0-9]+")

func slug(s string) string {
	return strings.Trim(separators.ReplaceAllString(strings.ToLower(s), "-"), "-")
}

type start struct {
	*app.App
	ctx                                    context.Context
	db, server                             *store.Row
	id, dir, kind, network, cert           string
	ssl, remotePassword                    bool
	lines, after, variables, command, test []string
	volumes                                []any
	names, service                         *doc.Map
	values                                 map[string]string
}

func (s *start) add(lines ...string) { s.lines = append(s.lines, lines...) }
func write(path, data string) string {
	return "echo '" + base64.StdEncoding.EncodeToString([]byte(data)) + "' | base64 -d | tee " + path + " > /dev/null"
}
func (s *start) bind(path, target string) {
	s.volumes = append(s.volumes, doc.New("type", "bind", "source", path, "target", target, "read_only", true))
}
func network(name string) *doc.Map {
	return doc.New(name, doc.New("external", true, "name", name, "attachable", true))
}
func (s *start) variable(key, value string) string {
	if v, ok := s.values[key]; ok {
		return v
	}
	s.variables = append(s.variables, key+"="+value)
	s.values[key] = value
	return value
}
func (s *start) config(file, target, value string, chmod bool) {
	path := s.dir + "/" + file
	s.add(write(path, value))
	if chmod {
		s.add("chmod 644 " + path)
	} else {
		s.after = append(s.after, "chown 999:999 "+path)
	}
	s.bind(path, target)
}
func Start(ctx context.Context, a *app.App, r *store.Row) error {
	return startDatabase(ctx, a, r, nil)
}
func ConfigurationChanged(a *app.App, r *store.Row, save bool) bool {
	var config strings.Builder
	for _, k := range strings.Fields("image ports_mappings keydb_conf mariadb_conf mongo_conf mysql_conf postgres_initdb_args postgres_host_auth_method redis_conf sqlite_databases") {
		if r.Has(k) {
			config.WriteString(r.Str(k))
		}
	}
	if r.Bool("health_check_enabled") {
		config.WriteString("1")
	} else {
		config.WriteString("0")
	}
	for _, k := range strings.Fields("interval timeout retries start_period") {
		config.WriteString("|" + r.Str("health_check_"+k))
	}
	return env.ConfigurationChanged(a, r, config.String(), save)
}

func startDatabase(ctx context.Context, a *app.App, r *store.Row, output *startOutput) error {
	dest := app.Morph(a.DB, r, "destination")
	server := app.ServerOf(a.DB, r)
	if server == nil || dest == nil || !app.Functional(a.DB, server) {
		return errors.New("Server is not functional")
	}
	id := r.UUID()
	if !safeID.MatchString(id) {
		return errors.New("Invalid database UUID.")
	}
	s := &start{App: a, ctx: ctx, db: r, server: server, id: id, dir: a.BasePath + "/databases/" + id, kind: Type(r), network: dest.Str("network"), ssl: r.Has("enable_ssl") && r.Bool("enable_ssl"), names: doc.New(), service: doc.New("image", r.Str("image")), values: map[string]string{}}
	e := env.New(a.DB, r)
	if s.kind == "redis" {
		a.DB.Exec(`DELETE FROM environment_variables WHERE id IN (SELECT id FROM environment_variables WHERE resourceable_type=? AND resourceable_id=? AND key='REDIS_USERNAME' AND is_preview=0 ORDER BY updated_at DESC,id DESC LIMIT -1 OFFSET 1)`, app.Class(r.T.Name), r.ID())
	}
	vars := a.DB.All("environment_variables", "resourceable_type = ? AND resourceable_id = ? AND is_runtime = 1 ORDER BY id", app.Class(r.T.Name), r.ID())
	for _, v := range vars {
		raw, _, err := e.Value(v)
		if err != nil {
			return err
		}
		key := v.Str("key")
		s.variable(key, e.Compose(v, raw))
		s.values[key] = e.Command(v, raw)
		if key == "REDIS_PASSWORD" && r.Has("legacy_password_quoting") {
			s.remotePassword = e.Remote(v)
			if r.Bool("legacy_password_quoting") && !s.remotePassword {
				if s.kind == "redis" {
					s.values[key] = v.Str("value")
				} else {
					s.values[key] = r.Str(s.kind + "_password")
				}
			}
		}
	}
	if s.kind == "clickhouse" && anonymous(ctx, a, r, server) {
		return errors.New("ClickHouse is using an anonymous data volume.")
	}
	if err := s.prepare(); err != nil {
		return err
	}
	s.engine()
	if s.ssl && s.kind != "postgresql" {
		target := s.cert + "/coolify-ca.crt"
		if s.kind == "mongodb" {
			target = s.cert + "/ca.pem"
		}
		s.bind(s.BasePath+"/ssl/coolify-ca.crt", target)
	}

	compose := s.compose()
	path := s.dir + "/docker-compose.yml"
	cmd := "docker compose -f " + path
	pull := cmd + " pull"
	if server.Str("user") != "root" {
		pull = `DOCKER_CONTEXT=default DOCKER_CONFIG="$(find "$HOME/.docker/config.json" -maxdepth 0 -exec dirname {} \; 2>/dev/null)" ` + pull
	}
	readme := "Resource name: " + r.Str("name") + "\nLatest Deployment Date: " + store.Now().Format("2006-01-02 15:04:05")
	s.add(write(path, doc.Dump(compose, 10, 4)), "echo "+remote.Quote(readme)+" | tee "+s.dir+"/README.md > /dev/null", "echo "+remote.Quote("Pulling "+r.Str("image")+" image."), pull)
	s.add(s.after...)
	s.add("docker stop --time=30 "+id+" 2>/dev/null || true", "docker rm -f "+id+" 2>/dev/null || true", cmd+" up -d", "echo 'Database started.'")
	runner := a.Remote
	known, locked := e.LogSecrets(vars, true)
	if output != nil {
		output.known, output.locked = known, locked
		runner = output
	}
	if _, err := remote.Run(ctx, runner, server, s.lines...); err != nil {
		var exit *remote.Error
		if errors.As(err, &exit) {
			return &remote.Error{Message: env.RedactText(exit.Message, known, locked), Code: exit.Code}
		}
		return errors.New(env.RedactText(err.Error(), known, locked))
	}
	ConfigurationChanged(a, r, true)
	state := remote.Try(ctx, a.Remote, server, "docker container inspect "+remote.Quote(id)+" --format '{{json .}}'")
	var info struct {
		State struct {
			Status string
			Health struct{ Status string }
		}
	}
	if json.Unmarshal([]byte(state), &info) == nil && info.State.Status != "" {
		status := info.State.Status
		if info.State.Health.Status != "" {
			status += ":" + info.State.Health.Status
		}
		a.DB.Update(r, map[string]any{"status": status, "started_at": store.Now()})
	}
	if r.Has("is_public") && r.Bool("is_public") {
		return Proxy(ctx, a, r)
	}
	return nil
}

func (s *start) prepare() error {
	s.add("echo 'Starting database.'")
	simple := s.kind == "clickhouse" || s.kind == "sqlite"
	if !simple {
		s.add("echo 'Creating directories.'")
	}
	if s.server.Str("user") == "root" {
		s.add("mkdir -p " + s.BasePath + " && chmod 700 " + s.BasePath + " || true")
	}
	s.add("mkdir -p " + s.dir)
	if s.kind == "postgresql" {
		s.add("mkdir -p " + s.dir + "/docker-entrypoint-initdb.d/")
	}
	if !simple {
		s.add("echo 'Directories created successfully.'")
		if !s.ssl {
			s.add("rm -rf " + s.dir + "/ssl")
		}
	}
	for _, v := range s.DB.All("local_persistent_volumes", "resource_type = ? AND resource_id = ? ORDER BY id", app.Class(s.db.T.Name), s.db.ID()) {
		name := v.Str("host_path")
		if name == "" {
			name = v.Str("name")
			s.names.Set(name, doc.New("name", name, "external", false))
		}
		s.volumes = append(s.volumes, name+":"+v.Str("mount_path"))
	}
	return s.files()
}

func (s *start) compose() *doc.Map {
	r, id, n := s.db, s.id, s.network
	environment := s.DB.Find("environments", r.Get("environment_id"))
	project := s.DB.Find("projects", environment.Get("project_id"))
	if r.Bool("include_coolify_default_variables") {
		s.variable("COOLIFY_RESOURCE_UUID", id)
		s.variable("COOLIFY_CONTAINER_NAME", id)
		s.variable("COOLIFY_APP_NAME", r.Str("name"))
		s.variable("COOLIFY_PROJECT_NAME", project.Str("name"))
		s.variable("COOLIFY_ENVIRONMENT_NAME", environment.Str("name"))
		s.variable("COOLIFY_SERVER_IP", s.server.Str("ip"))
	}
	v := s.service.Set("container_name", id).Set("environment", s.variables).Set("restart", "unless-stopped").Set("networks", []string{n})
	if s.kind == "clickhouse" {
		v.Set("ulimits", doc.New("nofile", doc.New("soft", 262144, "hard", 262144)))
	}
	v.Set("labels", []string{"coolify.managed=true", "coolify.type=database", "coolify.databaseUuid=" + id, "coolify.resourceName=" + slug(r.Str("name")), "coolify.serviceName=" + slug(r.Str("name")), "coolify.projectName=" + slug(project.Str("name")), "coolify.environmentName=" + slug(environment.Str("name")), "coolify.database.subType=standalone-" + s.kind})
	if r.Bool("health_check_enabled") {
		v.Set("healthcheck", doc.New("test", s.test, "interval", r.Str("health_check_interval")+"s", "timeout", r.Str("health_check_timeout")+"s", "retries", r.Int("health_check_retries"), "start_period", r.Str("health_check_start_period")+"s"))
	}
	cpu, _ := strconv.ParseFloat(r.Str("limits_cpus"), 64)
	v.Set("mem_limit", r.Str("limits_memory")).Set("memswap_limit", r.Str("limits_memory_swap")).Set("mem_swappiness", r.Int("limits_memory_swappiness")).Set("mem_reservation", r.Str("limits_memory_reservation")).Set("cpus", cpu).Set("cpu_shares", r.Int("limits_cpu_shares"))
	if !r.Null("limits_cpuset") {
		v.Set("cpuset", r.Str("limits_cpuset"))
	}
	if r.Bool("is_log_drain_enabled") {
		if logging := logDrain(app.SettingsOf(s.DB, s.server)); logging != nil {
			v.Set("logging", logging)
		}
	}
	if r.Has("ports_mappings") && !r.Blank("ports_mappings") {
		v.Set("ports", strings.Split(r.Str("ports_mappings"), ","))
	}
	if len(s.volumes) > 0 {
		v.Set("volumes", s.volumes)
	}
	if r.Has("custom_docker_run_options") && !r.Blank("custom_docker_run_options") {
		applyRunOptions(v, dockeropts.Parse(r.Str("custom_docker_run_options")), n)
	}
	if len(s.command) > 0 {
		v.Set("command", s.command)
	}
	m := doc.New("services", doc.New(id, v), "networks", network(n))
	if s.names.Len() > 0 {
		m.Set("volumes", s.names)
	}
	return m
}

func (s *start) engine() {
	r, cert := s.db, s.cert
	field := func(k string) string { return s.variable(strings.ToUpper(k), r.Str(k)) }
	switch s.kind {
	case "postgresql":
		user := field("postgres_user")
		s.variable("PGUSER", user)
		s.variable("PGPASSWORD", field("postgres_password"))
		name := field("postgres_db")
		for _, k := range []string{"postgres_initdb_args", "postgres_host_auth_method"} {
			if !r.Blank(k) {
				field(k)
			}
		}
		s.test = []string{"CMD", "psql"}
		if supabase.MatchString(r.Str("image")) {
			s.test = append(s.test, "-h", "127.0.0.1")
		}
		if port := healthPort(r.Str("postgres_conf")); port != "" {
			s.test = append(s.test, "-p", port)
		}
		s.test = append(s.test, "-U", user, "-d", name, "-c", "SELECT 1")
		s.add("find " + s.dir + "/docker-entrypoint-initdb.d -mindepth 1 -maxdepth 1 -exec rm -rf {} + 2>/dev/null || true")
		for _, item := range r.List("init_scripts") {
			script, _ := item.(map[string]any)
			name := filepath.Base(store.String(script["filename"]))
			if name == "." || name == ".." || name == "/" {
				continue
			}
			path := s.dir + "/docker-entrypoint-initdb.d/" + name
			s.add(write(remote.Quote(path), store.String(script["content"])), "chmod 644 "+remote.Quote(path))
			s.bind(path, "/docker-entrypoint-initdb.d/"+name)
		}
		if r.Blank("postgres_conf") {
			s.add("rm -f " + s.dir + "/custom-postgres.conf")
		} else {
			if !strings.Contains(r.Str("postgres_conf"), "listen_addresses") {
				s.DB.Update(r, map[string]any{"postgres_conf": r.Str("postgres_conf") + "\nlisten_addresses = '*'"})
			}
			s.config("custom-postgres.conf", "/etc/postgresql/postgresql.conf", r.Str("postgres_conf"), true)
			s.command = []string{"postgres", "-c", "config_file=/etc/postgresql/postgresql.conf"}
		}
		if s.ssl {
			if len(s.command) == 0 {
				s.command = []string{"postgres"}
				if supabase.MatchString(r.Str("image")) {
					s.command = append(s.command, "-D", "/etc/postgresql")
				}
			}
			s.command = append(s.command, "-c", "ssl=on", "-c", "ssl_cert_file="+cert+"/server.crt", "-c", "ssl_key_file="+cert+"/server.key")
		}
	case "mysql", "mariadb":
		k := s.kind
		pass := field(k + "_root_password")
		field(k + "_database")
		field(k + "_user")
		field(k + "_password")
		s.test = []string{"CMD", "mysqladmin", "ping", "-h", "localhost", "-u", "root", "-p" + pass}
		if k == "mariadb" {
			s.test = []string{"CMD", "healthcheck.sh", "--connect", "--innodb_initialized"}
		}
		if !r.Blank(k + "_conf") {
			s.config("custom-config.cnf", "/etc/mysql/conf.d/custom-config.cnf", r.Str(k+"_conf"), true)
		}
		if s.ssl {
			s.command = []string{k + "d", "--ssl-cert=" + cert + "/server.crt", "--ssl-key=" + cert + "/server.key", "--ssl-ca=" + cert + "/coolify-ca.crt", "--require-secure-transport=1"}
		}
	case "mongodb":
		user := field("mongo_initdb_root_username")
		pass := field("mongo_initdb_root_password")
		name := field("mongo_initdb_database")
		cmd := []string{"mongod"}
		if !r.Blank("mongo_conf") {
			s.config("mongod.conf", "/etc/mongo/mongod.conf", r.Str("mongo_conf"), true)
			cmd = append(cmd, "--config", "/etc/mongo/mongod.conf")
		}
		if s.ssl {
			mode := r.Str("ssl_mode")
			if mode == "prefer" || mode == "allow" {
				cmd = append(cmd, "--tlsMode="+mode+"TLS")
			} else {
				cmd = append(cmd, "--tlsMode=requireTLS")
			}
			if mode != "verify-full" {
				cmd = append(cmd, "--tlsAllowConnectionsWithoutCertificates")
			}
			cmd = append(cmd, "--tlsAllowInvalidHostnames", "--tlsCAFile", cert+"/ca.pem", "--tlsCertificateKeyFile", cert+"/server.pem")
		}
		if len(cmd) == 1 {
			s.service.Set("command", "mongod")
		} else {
			s.service.Set("command", cmd)
		}
		check := func(bin, flag string) string {
			text := remote.Quote(bin) + " '--quiet' '--host' " + remote.Quote(s.id)
			if port := healthPort(r.Str("mongo_conf")); port != "" {
				text += " '--port' " + remote.Quote(port)
			}
			if s.ssl {
				text += " '--" + flag + "' '--" + flag + "CAFile' '/etc/mongo/certs/ca.pem'"
				if r.Str("ssl_mode") == "verify-full" {
					key := "--tlsCertificateKeyFile"
					if bin == "mongo" {
						key = "--sslPEMKeyFile"
					}
					text += " " + remote.Quote(key) + " '/etc/mongo/certs/server.pem'"
				}
			}
			return text + " '--eval' 'quit(db.adminCommand({ ping: 1 }).ok === 1 ? 0 : 1)'"
		}
		s.test = []string{"CMD-SHELL", "if command -v mongosh >/dev/null 2>&1; then " + check("mongosh", "tls") + "; else " + check("mongo", "ssl") + "; fi"}
		if name != "" && name != "admin" {
			dir := s.dir + "/docker-entrypoint-initdb.d"
			path := dir + "/01-default-database.js"
			js := fmt.Sprintf(`db = db.getSiblingDB(%q);db.createCollection('init_collection');db.createUser({user: %q, pwd: %q, roles: [{role:"readWrite",db:%q}]});`, name, user, pass, name)
			s.add("mkdir -p "+dir, write(path, js), "chmod 755 "+dir, "chmod 644 "+path)
			s.bind(dir, "/docker-entrypoint-initdb.d")
		}
	case "clickhouse":
		user := s.variable("CLICKHOUSE_USER", r.Str("clickhouse_admin_user"))
		pass := s.variable("CLICKHOUSE_PASSWORD", r.Str("clickhouse_admin_password"))
		field("clickhouse_db")
		s.test = []string{"CMD", "clickhouse-client", "--user", user, "--password", pass, "--query", "SELECT 1"}
	case "sqlite":
		field("sqlite_databases")
		s.test = []string{"CMD", "healthcheck.sh"}
	default:
		s.redis()
	}
}

var requirePass = regexp.MustCompile(`(?im)^\s*requirepass\s+\S`)
var oldRedis = regexp.MustCompile(`(^|/)redis:([0-5]|6\.[01])\b`)
var supabase = regexp.MustCompile(`(^|/)supabase/postgres(:|@|$)`)
var configPort = regexp.MustCompile(`(?im)^\s*port\s*[=:\s]\s*["']?(\d+)`)

func healthPort(conf string) string {
	ports := configPort.FindAllStringSubmatch(conf, -1)
	if len(ports) == 0 {
		return ""
	}
	return ports[len(ports)-1][1]
}

func (s *start) redis() {
	r, k, c := s.db, s.kind, s.cert
	pass := s.values["REDIS_PASSWORD"]
	if k != "redis" {
		pass = s.variable("REDIS_PASSWORD", r.Str(k+"_password"))
	}
	argument := remote.Quote(pass)
	// Compose parsed old, unquoted passwords as command arguments. Changing the quoting
	// can change either the stored password or the options of an existing database.
	if r.Bool("legacy_password_quoting") && !s.remotePassword && strings.ContainsAny(pass, "\\'\";&|<> \t\r\n") {
		argument = pass
	}
	cmd := k + "-server"
	s.test = []string{"CMD", k + "-cli"}
	if k == "dragonfly" {
		cmd = "dragonfly --requirepass " + argument
		s.test = []string{"CMD", "redis-cli", "-a", pass}
		if s.ssl {
			cmd += " --tls --tls_cert_file " + c + "/server.crt --tls_key_file " + c + "/server.key --tls_ca_cert_file " + c + "/coolify-ca.crt"
			s.test = append(s.test, "--tls", "--cacert", c+"/coolify-ca.crt", "--cert", c+"/server.crt", "--key", c+"/server.key")
		}
	} else {
		conf := r.Str(k + "_conf")
		if conf != "" {
			target := "/etc/keydb/keydb.conf"
			if k == "redis" {
				target = "/usr/local/etc/redis/redis.conf"
			}
			s.config(k+".conf", target, conf, false)
			cmd += " " + target
			if port := healthPort(conf); port != "" {
				s.test = append(s.test, "-p", port)
			}
		}
		if !requirePass.MatchString(conf) {
			cmd += " --requirepass " + argument
			if k == "redis" {
				s.test = append(s.test, "-a", pass, "--no-auth-warning")
				if !oldRedis.MatchString(r.Str("image")) {
					s.test = append(s.test, "-e")
				}
			} else {
				s.test = append(s.test, "--pass", pass)
			}
		}
		if conf == "" {
			cmd += " --appendonly yes"
		}
		if s.ssl {
			cmd += " --tls-port 6380 --tls-cert-file " + c + "/server.crt --tls-key-file " + c + "/server.key --tls-ca-cert-file " + c + "/coolify-ca.crt --tls-auth-clients optional"
		}
	}
	s.test = append(s.test, "ping")
	s.service.Set("command", cmd)
}

func applyRunOptions(v, opts *doc.Map, network string) {
	addresses := doc.New()
	for _, k := range opts.Keys() {
		switch k {
		case "ip":
			addresses.Set("ipv4_address", opts.Str(k))
		case "ip6":
			addresses.Set("ipv6_address", opts.Str(k))
		case "ulimits":
			if v.Map(k) == nil {
				v.Set(k, doc.New())
			}
			for _, name := range opts.Map(k).Keys() {
				v.Map(k).Set(name, opts.Map(k).Get(name))
			}
		default:
			v.Set(k, opts.Get(k))
		}
	}
	if addresses.Len() > 0 {
		v.Set("networks", doc.New(network, addresses))
	}
}

func logDrain(s *store.Row) *doc.Map {
	if s.Bool("is_logdrain_newrelic_enabled") || s.Bool("is_logdrain_axiom_enabled") || s.Bool("is_logdrain_custom_enabled") {
		return doc.New("driver", "fluentd", "options", doc.New("fluentd-address", "tcp://127.0.0.1:24224", "fluentd-async", "true", "fluentd-sub-second-precision", "true", "env", "COOLIFY_APP_NAME,COOLIFY_PROJECT_NAME,COOLIFY_SERVER_IP,COOLIFY_ENVIRONMENT_NAME", "labels", "coolify.projectName,coolify.environmentName,coolify.resourceName,coolify.serviceName"))
	}
	if !s.Bool("is_logdrain_cloudwatch_enabled") {
		return nil
	}
	opts := doc.New()
	for _, k := range []string{"region", "group"} {
		if value := s.Str("logdrain_cloudwatch_" + k); value != "" {
			opts.Set("awslogs-"+k, value)
		}
	}
	return doc.New("driver", "awslogs", "options", opts.Set("awslogs-create-group", "true").Set("mode", "non-blocking").Set("tag", s.Str("logdrain_cloudwatch_stream_prefix")+"{{.Name}}"))
}
