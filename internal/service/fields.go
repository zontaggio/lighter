package service

import (
	"slices"
	"strings"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/doc"
	"github.com/zontaggio/jangada/internal/env"
	"github.com/zontaggio/jangada/internal/store"
)

type fieldSpec struct {
	label, keys, value, rules, customHelper string
	isPassword, readonly                    bool
}

var groups = []struct {
	images, title string
	fields        []fieldSpec
}{
	{"drizzle-team/gateway", "Drizzle", []fieldSpec{
		{label: "Master Password", keys: "SERVICE_PASSWORD_DRIZZLE", rules: "required", isPassword: true},
	}},
	{"castopod", "Castopod", []fieldSpec{
		{label: "Disable HTTPS", keys: "CP_DISABLE_HTTPS", rules: "required", customHelper: "If you want to use https, set this to 0. Variable name: CP_DISABLE_HTTPS"},
	}},
	{"label-studio", "Label Studio", []fieldSpec{
		{label: "Username", keys: "LABEL_STUDIO_USERNAME", rules: "required"},
		{label: "Password", keys: "SERVICE_PASSWORD_LABELSTUDIO", rules: "required", isPassword: true},
	}},
	{"litellm", "Litellm", []fieldSpec{
		{label: "Username", keys: "SERVICE_USER_UI", rules: "required"},
		{label: "Password", keys: "SERVICE_PASSWORD_UI", rules: "required", isPassword: true},
	}},
	{"langfuse", "Langfuse", []fieldSpec{
		{label: "Admin Email", keys: "LANGFUSE_INIT_USER_EMAIL", rules: "required|email"},
		{label: "Admin Password", keys: "SERVICE_PASSWORD_LANGFUSE", rules: "required", isPassword: true},
	}},
	{"invoiceninja", "Invoice Ninja", []fieldSpec{
		{label: "Email", keys: "IN_USER_EMAIL", rules: "required|email"},
		{label: "Password", keys: "SERVICE_PASSWORD_INVOICENINJAUSER", rules: "required", isPassword: true},
	}},
	{"argilla", "Argilla", []fieldSpec{
		{label: "API Key", keys: "SERVICE_PASSWORD_APIKEY", rules: "required", isPassword: true},
		{label: "API Key", keys: "SERVICE_PASSWORD_APIKEY", rules: "required", isPassword: true},
		{label: "Username", keys: "ARGILLA_USERNAME", rules: "required"},
		{label: "Password", keys: "SERVICE_PASSWORD_ARGILLA", rules: "required", isPassword: true},
	}},
	{"rabbitmq", "RabbitMQ", []fieldSpec{
		{label: "Host Port Binding", keys: "PORT", rules: "required"},
		{label: "Username", keys: "SERVICE_USER_RABBITMQ", rules: "required"},
		{label: "Password", keys: "SERVICE_PASSWORD_RABBITMQ", rules: "required", isPassword: true},
	}},
	{"registry", "Docker Registry", []fieldSpec{
		{label: "Registry User", keys: "SERVICE_USER_REGISTRY", rules: "required"},
		{label: "Registry Password", keys: "SERVICE_PASSWORD_REGISTRY", rules: "required", isPassword: true},
	}},
	{"tolgee", "Tolgee", []fieldSpec{
		{label: "Admin User", keys: "TOLGEE_AUTHENTICATION_INITIAL_USERNAME", value: "admin", rules: "required", readonly: true},
		{label: "Admin Password", keys: "SERVICE_PASSWORD_TOLGEE", rules: "required", isPassword: true},
	}},
	{"logto", "Logto", []fieldSpec{
		{label: "Endpoint", keys: "LOGTO_ENDPOINT", rules: "required|url"},
		{label: "Admin Endpoint", keys: "LOGTO_ADMIN_ENDPOINT", rules: "required|url"},
	}},
	{"unleash-server", "Unleash", []fieldSpec{
		{label: "Admin User", keys: "SERVICE_USER_UNLEASH", value: "admin", rules: "required", readonly: true},
		{label: "Admin Password", keys: "SERVICE_PASSWORD_UNLEASH", rules: "required", isPassword: true},
	}},
	{"grafana/grafana", "Grafana", []fieldSpec{
		{label: "Admin User", keys: "GF_SECURITY_ADMIN_USER", value: "admin", rules: "required", readonly: true},
		{label: "Admin Password", keys: "SERVICE_PASSWORD_GRAFANA", rules: "required", isPassword: true},
	}},
	{"elasticsearch", "Elasticsearch", []fieldSpec{
		{label: "Password (default user: elastic)", keys: "SERVICE_PASSWORD_ELASTICSEARCH", rules: "required", isPassword: true},
	}},
	{"opensearch", "OpenSearch", []fieldSpec{
		{label: "Password (default user: admin)", keys: "SERVICE_PASSWORD_OPENSEARCH", rules: "required", isPassword: true},
	}},
	{"directus", "Directus", []fieldSpec{
		{label: "Admin Email", keys: "ADMIN_EMAIL", rules: "required|email"},
		{label: "Admin Password", keys: "SERVICE_PASSWORD_ADMIN", rules: "required", isPassword: true},
	}},
	{"kong", "Supabase", []fieldSpec{
		{label: "Dashboard User", keys: "SERVICE_USER_ADMIN", rules: "required"},
		{label: "Dashboard Password", keys: "SERVICE_PASSWORD_ADMIN", rules: "required", isPassword: true},
	}},
	{"minio|pgsty/silo", "MinIO", []fieldSpec{
		{label: "Console URL", keys: "MINIO_BROWSER_REDIRECT_URL", rules: "required|url"},
		{label: "S3 API URL", keys: "MINIO_SERVER_URL", rules: "required|url"},
		{label: "Admin User", keys: "MINIO_ROOT_USER", rules: "required"},
		{label: "Admin Password", keys: "MINIO_ROOT_PASSWORD", rules: "required", isPassword: true},
	}},
	{"garage", "Garage", []fieldSpec{
		{label: "S3 API URL", keys: "GARAGE_S3_API_URL", rules: "required|url"},
		{label: "Web URL", keys: "GARAGE_WEB_URL", rules: "required|url"},
		{label: "Admin URL", keys: "GARAGE_ADMIN_URL", rules: "required|url"},
		{label: "Admin Token", keys: "SERVICE_PASSWORD_GARAGE", rules: "required", isPassword: true},
		{label: "RPC Secret", keys: "SERVICE_HEX_64_RPCSECRET", rules: "required", isPassword: true},
		{label: "Metrics Token", keys: "SERVICE_PASSWORD_GARAGEMETRICS", rules: "required", isPassword: true},
	}},
	{"weblate", "Weblate", []fieldSpec{
		{label: "Admin Email", keys: "WEBLATE_ADMIN_EMAIL", rules: "required|email"},
		{label: "Admin Password", keys: "SERVICE_PASSWORD_WEBLATE", rules: "required", isPassword: true},
	}},
	{"meilisearch", "Meilisearch", []fieldSpec{
		{label: "API Key", keys: "SERVICE_PASSWORD_MEILISEARCH", isPassword: true},
	}},
	{"linkding", "Linkding", []fieldSpec{
		{label: "Superuser Name", keys: "SERVICE_USER_LINKDING"},
		{label: "Superuser Password", keys: "SERVICE_PASSWORD_LINKDING", isPassword: true},
	}},
	{"ghost", "Ghost", []fieldSpec{
		{label: "Mail Password", keys: "MAIL_OPTIONS_AUTH_PASS", isPassword: true},
		{label: "Mail User", keys: "MAIL_OPTIONS_AUTH_USER"},
		{label: "Mail Secure", keys: "MAIL_OPTIONS_SECURE"},
		{label: "Mail Port", keys: "MAIL_OPTIONS_PORT"},
		{label: "Mail Service", keys: "MAIL_OPTIONS_SERVICE"},
		{label: "Mail Host", keys: "MAIL_OPTIONS_HOST"},
	}},
	{"vaultwarden", "Vaultwarden", []fieldSpec{
		{label: "Database URL", keys: "DATABASE_URL"},
		{label: "Admin Password", keys: "SERVICE_PASSWORD_64_ADMIN", isPassword: true},
		{label: "Signup Allowed", keys: "SIGNUP_ALLOWED", rules: "required|string|in:true,false"},
		{label: "Push Enabled", keys: "PUSH_ENABLED", rules: "required|string|in:true,false"},
		{label: "Push Installation ID", keys: "PUSH_SERVICE_ID"},
		{label: "Push Installation Key", keys: "PUSH_SERVICE_KEY", isPassword: true},
	}},
	{"gitlab/gitlab", "GitLab", []fieldSpec{
		{label: "Root Password", keys: "SERVICE_PASSWORD_GITLAB", rules: "required", isPassword: true},
		{label: "Root User", keys: "GITLAB_ROOT_USER", value: "root", rules: "required", isPassword: true},
	}},
	{"code-server", "Code Server", []fieldSpec{
		{label: "Password", keys: "SERVICE_PASSWORD_64_PASSWORDCODESERVER", rules: "required", isPassword: true},
		{label: "Sudo Password", keys: "SERVICE_PASSWORD_SUDOCODESERVER", rules: "required", isPassword: true},
	}},
	{"elestio/strapi", "Strapi", []fieldSpec{
		{label: "License", keys: "STRAPI_LICENSE"},
		{label: "Node Environment", keys: "NODE_ENV"},
	}},
	{"marckohlbrugge/sessy", "Sessy", []fieldSpec{
		{label: "HTTP Auth Username", keys: "SERVICE_USER_SESSY", rules: "required"},
		{label: "HTTP Auth Password", keys: "SERVICE_PASSWORD_SESSY", rules: "required", isPassword: true},
	}},
	{"coollabsio/openclaw", "Openclaw", []fieldSpec{
		{label: "Username", keys: "SERVICE_USER_OPENCLAW", readonly: true},
		{label: "Password", keys: "SERVICE_PASSWORD_OPENCLAW", isPassword: true},
		{label: "Gateway Token", keys: "SERVICE_PASSWORD_64_GATEWAYTOKEN", isPassword: true},
	}},
	{"coollabsio/jean-server", "", []fieldSpec{
		{label: "Token", keys: "SERVICE_PASSWORD_64_JEAN", rules: "required", customHelper: "Token required to access Jean Server. Variable name: SERVICE_PASSWORD_64_JEAN", isPassword: true},
		{label: "Allowed Origins", keys: "JEAN_ALLOWED_ORIGINS", rules: "nullable|string", customHelper: "Comma-separated additional browser origins. Same-origin access is always allowed. Variable name: JEAN_ALLOWED_ORIGINS"},
	}},
	{"", "Admin", []fieldSpec{
		{label: "User", keys: "SERVICE_USER_ADMIN", rules: "required", readonly: true},
		{label: "Password", keys: "SERVICE_PASSWORD_ADMIN", rules: "required", isPassword: true},
		{label: "Email", keys: "ADMIN_EMAIL", rules: "required|email"},
	}},
	{"postgres", "PostgreSQL", []fieldSpec{
		{label: "User", keys: "SERVICE_USER_POSTGRES SERVICE_USER_POSTGRESQL", rules: "required"},
		{label: "Password", keys: "SERVICE_PASSWORD_POSTGRES SERVICE_PASSWORD_POSTGRESQL", rules: "required", isPassword: true},
		{label: "Database Name", keys: "POSTGRESQL_DATABASE POSTGRES_DB", rules: "required"},
	}},
	{"mysql", "MySQL", []fieldSpec{
		{label: "User", keys: "SERVICE_USER_MYSQL SERVICE_USER_WORDPRESS MYSQL_USER", rules: "required"},
		{label: "Password", keys: "SERVICE_PASSWORD_MYSQL SERVICE_PASSWORD_WORDPRESS MYSQL_PASSWORD SERVICE_PASSWORD_64_MYSQL", rules: "required", isPassword: true},
		{label: "Root Password", keys: "SERVICE_PASSWORD_MYSQLROOT SERVICE_PASSWORD_ROOT SERVICE_PASSWORD_64_MYSQLROOT", rules: "required", isPassword: true},
		{label: "Database Name", keys: "MYSQL_DATABASE", rules: "required"},
	}},
	{"mariadb", "MariaDB", []fieldSpec{
		{label: "User", keys: "SERVICE_USER_MARIADB SERVICE_USER_WORDPRESS SERVICE_USER_MYSQL MYSQL_USER", rules: "required"},
		{label: "Password", keys: "SERVICE_PASSWORD_MARIADB SERVICE_PASSWORD_WORDPRESS _APP_DB_PASS MYSQL_PASSWORD", rules: "required", isPassword: true},
		{label: "Root Password", keys: "SERVICE_PASSWORD_MARIADBROOT SERVICE_PASSWORD_ROOT _APP_DB_ROOT_PASS MYSQL_ROOT_PASSWORD", rules: "required", isPassword: true},
		{label: "Database Name", keys: "SERVICE_DATABASE_MARIADB SERVICE_DATABASE_WORDPRESS _APP_DB_SCHEMA MYSQL_DATABASE", rules: "required"},
	}},
}

// ExtraFields returns the editable settings for the images in a stack.
// Values may contain credentials. Callers must check sensitive read access.
func ExtraFields(db *store.DB, r *store.Row) *doc.Map {
	vars := db.All("environment_variables", "resourceable_type = ? AND resourceable_id = ? AND is_preview = 0 ORDER BY id", app.Class("services"), r.ID())
	byKey := map[string]*store.Row{}
	for _, v := range vars {
		byKey[v.Str("key")] = v
	}
	e := env.New(db, r)
	result := doc.New()
	for _, part := range Parts(db, r) {
		image := part.Str("image")
		if image == "" {
			continue
		}
		image, _, _ = strings.Cut(image, "@")
		if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") {
			image = image[:i]
		}
		for _, group := range groups {
			database := group.images == "postgres" || group.images == "mysql" || group.images == "mariadb"
			if database != (part.T.Name == "service_databases") || !matchesImage(group.images, image) {
				continue
			}
			fields := doc.New()
			for index, s := range group.fields {
				key := s.keys
				v := byKey[key]
				if strings.Contains(key, " ") {
					keys := strings.Fields(key)
					for _, item := range vars {
						if slices.Contains(keys, item.Str("key")) {
							key = item.Str("key")
							v = item
							break
						}
					}
				}
				field := doc.New("key", key)
				if s.value != "" {
					field.Set("value", s.value)
				} else if v == nil {
					continue
				} else {
					locked := e.Locked(v)
					if ref, ok := strings.CutPrefix(v.Str("value"), "$"); ok && strings.HasPrefix(ref, "SERVICE_") && byKey[ref] != nil {
						v = byKey[ref]
						locked = locked || e.Locked(v)
					}
					if locked {
						field.Set("value", nil).Set("isLocked", true)
					} else {
						field.Set("value", v.Get("value"))
					}
				}
				if s.rules != "" {
					field.Set("rules", s.rules)
				}
				if s.isPassword {
					field.Set("isPassword", true)
				}
				if s.readonly {
					field.Set("readonly", true)
				}
				if s.customHelper != "" {
					field.Set("customHelper", s.customHelper)
				}
				if group.images == "coollabsio/jean-server" {
					field.Set("sortOrder", index+1)
				}
				fields.Set(s.label, field)
			}
			result.Set(group.title, fields)
			break
		}
	}
	return result
}

func matchesImage(pattern, image string) bool {
	switch pattern {
	case "registry":
		return image == pattern
	case "grafana/grafana":
		if host, rest, ok := strings.Cut(image, "/"); ok && (host == "localhost" || strings.ContainsAny(host, ".:")) {
			image = rest
		}
		return image == pattern || image == pattern+"-oss" || image == pattern+"-enterprise"
	}
	for _, part := range strings.Split(pattern, "|") {
		if strings.Contains(image, part) {
			return true
		}
	}
	return false
}

func SaveExtraFields(db *store.DB, r *store.Row, fields *doc.Map) error {
	return db.Tx(func(d *store.DB) error {
		for _, name := range fields.Keys() {
			field := fields.Map(name)
			key := field.Str("key")
			if key == "" || store.ToBool(field.Get("isLocked")) || store.ToBool(field.Get("readonly")) {
				continue
			}
			v := d.One("environment_variables", "resourceable_type = ? AND resourceable_id = ? AND key = ? AND is_preview = 0", app.Class("services"), r.ID(), key)
			if v != nil {
				d.Update(v, map[string]any{"value": field.Get("value")})
			} else {
				d.Create("environment_variables", map[string]any{"resourceable_type": app.Class("services"), "resourceable_id": r.ID(), "is_preview": false, "key": key, "value": field.Get("value")})
			}
		}
		return nil
	})
}
