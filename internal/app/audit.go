package app

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/store"
)

// By is who made a change. It travels with the database handle of a request (store.DB.As).
type By struct {
	Actor  *access.Actor
	IP     string
	Agent  string
	Method string
	Path   string
	Bridge bool // the request came through an MCP tool
	Mute   bool // rows that change as part of a larger change get no audit rows of their own
}

func byOf(db *store.DB) *By { b, _ := db.By.(*By); return b }

type origin struct{}

// WithOrigin remembers who asked for the work, for code that only has the context.
func WithOrigin(ctx context.Context, db *store.DB) context.Context {
	return context.WithValue(ctx, origin{}, byOf(db))
}

// AuditFrom records an event with the source "api", "ui" or "system", depending on who asked for the work.
func (a *App) AuditFrom(ctx context.Context, event string, details map[string]any, level ...string) {
	source := "system"
	db := a.DB
	if by, _ := ctx.Value(origin{}).(*By); by != nil && by.Actor != nil {
		db, source = db.As(by), "ui"
		if by.Actor.Token != nil {
			source = "api"
		}
	}
	a.Audit(db, source+"."+event, details, level...)
}

// Mute returns the database handle for changes that need no audit rows of their own.
func Mute(db *store.DB) *store.DB {
	b := By{}
	if old := byOf(db); old != nil {
		b = *old
	}
	b.Mute = true
	return db.As(&b)
}

var sensitiveFields = strings.Fields(`git_full_url install_command build_command start_command health_check_command health_check_response_text
	custom_docker_run_options pre_deployment_command post_deployment_command docker_compose_custom_start_command docker_compose_custom_build_command
	custom_nginx_configuration postgres_conf mysql_conf mariadb_conf mongo_conf redis_conf keydb_conf internal_db_url external_db_url init_scripts
	dockerfile docker_compose docker_compose_raw custom_labels last_saved_proxy_configuration environment_variables environment_variables_preview
	validation_logs server_metadata logs configuration_snapshot configuration_diff content file_storage_content`)

var (
	sensitiveName  = regexp.MustCompile(`(?i)password|secret|token|private_key|signature|credential|invitation_email|api_key|access_key|authorization|cookie|license_key`)
	harmlessName   = regexp.MustCompile(`(?i)_(id|uuid|name)$`)
	urlCredentials = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^/?#\s]+@`)
	authDenied     = regexp.MustCompile(`^(api|mcp)\.auth\.(ability|scope)_denied$`)
	webhookFailed  = regexp.MustCompile(`(?i)^webhook\.[a-z0-9_-]+\.signature_failed$`)
)

// Redact hides secrets in values for the audit log.
func Redact(v any, key string) any {
	if slices.Contains(sensitiveFields, key) || !harmlessName.MatchString(key) && sensitiveName.MatchString(key) {
		return "[REDACTED]"
	}
	switch x := v.(type) {
	case string:
		return redactText(urlCredentials.ReplaceAllString(x, "$1"), nil, nil, false)
	case map[string]any:
		out := map[string]any{}
		for k, item := range x {
			out[k] = Redact(item, k)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = Redact(item, "")
		}
		return out
	}
	return v
}

// Audit records an event such as "api.project.created". The context has the uuid and the name of the resource.
func (a *App) Audit(db *store.DB, event string, context map[string]any, level ...string) {
	l := "info"
	if len(level) > 0 {
		l = level[0]
	}
	a.audit(db, event, context, nil, l)
}

func (a *App) audit(db *store.DB, event string, context, changes map[string]any, level string) {
	by := byOf(db)
	if by == nil {
		by = &By{}
	}
	if by.Bridge && strings.HasPrefix(event, "api.") {
		event = "mcp." + event[4:]
	}
	if context == nil {
		context = map[string]any{}
	}
	if window := repeatWindow(event, context); window > 0 {
		ip := by.IP
		if context["token_id"] != nil { // a token used from many IPs gets one row
			ip = ""
		}
		key, _ := json.Marshal([]any{event, ip, context["reason"], context["server_uuid"], context["application_uuid"], context["github_app_id"],
			strings.ToLower(strings.TrimSpace(store.String(context["attempted_email"]))), context["token_id"], context["required_abilities"]})
		if !a.Limits.Once("audit:"+string(key), window) {
			return
		}
	}
	var user, token *store.Row
	if by.Actor != nil {
		user, token = by.Actor.User, by.Actor.Token
	}
	parts := strings.Split(event, ".")
	row := map[string]any{"event": event, "source": parts[0], "action": parts[len(parts)-1], "level": level, "changes": changes, "created_at": store.Now()}
	if token != nil {
		row["team_id"], row["actor_token_id"], row["actor_token_name"] = token.Get("team_id"), token.ID(), token.Str("name")
	} else if t, ok := context["team_id"]; ok {
		row["team_id"] = t
	}
	switch {
	case slices.Contains([]string{"mcp", "webhook", "system", "scheduler"}, parts[0]):
		row["actor_type"] = parts[0]
	case token != nil:
		row["actor_type"] = "api_token"
	case user != nil:
		row["actor_type"] = "user"
	default:
		row["actor_type"] = "system"
	}
	if user != nil {
		row["actor_id"], row["actor_name"], row["actor_email"] = user.ID(), user.Str("name"), user.Str("email")
	}
	for _, k := range []string{"actor_id", "actor_name", "actor_email"} {
		if v, ok := context[k]; ok {
			row[k] = v
		}
	}
	if v := context["action"]; v != nil {
		row["action"] = v
	}
	kind := ""
	if len(parts) > 1 {
		kind = parts[1]
	}
	if v := store.String(context["resource"]); v != "" {
		kind = v
	}
	first := func(suffix string) any {
		if v := context[kind+suffix]; v != nil && v != "" {
			return v
		}
		names := make([]string, 0, len(context))
		for k := range context {
			if strings.HasSuffix(k, suffix) {
				names = append(names, k)
			}
		}
		slices.Sort(names)
		if len(names) == 0 {
			return nil
		}
		return context[names[0]]
	}
	row["resource_type"], row["resource_uuid"], row["resource_name"] = kind, first("_uuid"), first("_name")
	name := store.String(row["resource_name"])
	if name == "" {
		name = Headline(kind)
	}
	row["description"] = strings.TrimSpace(name + " " + Headline(store.String(row["action"])))
	if v := context["audit_description"]; v != nil {
		row["description"] = v
	}
	metadata := map[string]any{}
	for k, v := range context {
		if !slices.Contains([]string{"audit_changes", "actor_email", "actor_ip", "actor_user_agent"}, k) {
			metadata[k] = v
		}
	}
	raw, _ := json.Marshal(metadata)
	json.Unmarshal(raw, &metadata)
	row["metadata"] = Redact(store.Normalize(metadata), "")
	agent := by.Agent
	if len(agent) > 200 {
		agent = agent[:200]
	}
	if by.IP != "" {
		row["ip_address"] = by.IP
	}
	if agent != "" {
		row["user_agent"] = agent
	}
	db.AfterCommit(func() {
		defer Recover("audit")
		a.DB.Create("audit_events", row)
	})
}

// repeatWindow is the time in which the same failure from one source is recorded once.
func repeatWindow(event string, context map[string]any) time.Duration {
	reason := context["reason"]
	switch {
	case event == "auth.user.login_failed", event == "auth.oauth.callback_failed":
		return time.Minute
	case event == "webhook.sentinel.signature_failed" && (reason == "server_not_found" || reason == "subscription_unpaid"):
		return time.Hour
	case event == "api.auth.unauthenticated", authDenied.MatchString(event), webhookFailed.MatchString(event):
		return 5 * time.Minute
	}
	return 0
}

// unaudited columns change as a side effect of status checks, so they are not changes of a user.
var unaudited = strings.Fields(`updated_at order status last_online_at restart_count last_restart_at last_restart_type restart_limit_reached container_present
	started_at config_hash custom_healthcheck_found domain_dns_statuses sentinel_updated_at sentinel_waiting_since unreachable_count
	high_disk_usage_notification_sent log_drain_notification_sent validation_logs is_validating detected_traefik_version traefik_outdated_info
	hetzner_server_status vultr_instance_status digitalocean_droplet_status canvas_position canvas_positions`)

// auditRow records the change of a row by a user or a token.
func (a *App) auditRow(db *store.DB, e store.Event, r *store.Row) {
	by := byOf(db)
	if by == nil || by.Mute || by.Actor == nil || by.Actor.User == nil || e == store.Saving || e == store.Purging {
		return
	}
	team, ok := a.TeamOf(db, r)
	if !ok {
		return
	}
	action := map[store.Event]string{store.Created: "created", store.Updated: "updated", store.Deleting: "deleted"}[e]
	fields := []any{}
	changes := map[string]any{}
	for _, c := range r.T.Cols {
		if e == store.Updated {
			if !r.Dirty(c.Name) || slices.Contains(unaudited, c.Name) {
				continue
			}
			fields = append(fields, c.Name)
		}
		if slices.Contains([]string{"local_file_volumes", "local_persistent_volumes", "service_applications", "service_databases", "application_settings"}, r.T.Name) {
			continue
		}
		if c.Hidden || c.Kind == store.Encrypted || c.Kind == store.EncryptedJSON || strings.HasSuffix(c.Name, "_id") || strings.HasSuffix(c.Name, "_at") ||
			slices.Contains([]string{"id", "uuid", "order", "status"}, c.Name) || slices.Contains(sensitiveFields, c.Name) || sensitiveName.MatchString(c.Name) {
			continue
		}
		change := map[string]any{"old": nil, "new": nil}
		if e != store.Created {
			change["old"] = Redact(r.Original(c.Name), "")
		}
		if e != store.Deleting {
			change["new"] = Redact(r.Get(c.Name), "")
		}
		if change["old"] != nil || change["new"] != nil {
			changes[c.Name] = change
		}
	}
	if e == store.Updated && len(fields) == 0 {
		return
	}
	if e == store.Created && r.T.Name == "environment_variables" {
		changes = nil
	}
	kind, source := Snake(r.T.Name), "ui"
	if by.Actor.Token != nil {
		source = "api"
	}
	context := map[string]any{"team_id": team, "changed_fields": fields}
	if r.Has("uuid") {
		context[kind+"_uuid"] = r.UUID()
	}
	if r.Has("name") {
		context[kind+"_name"] = r.Str("name")
	} else if r.Has("key") {
		context[kind+"_name"] = r.Str("key")
	}
	a.audit(db, source+"."+kind+"."+action, context, changes, "info")
}

// TeamOf returns the team that owns a row, through its project, environment, server, or resource.
func (a *App) TeamOf(db *store.DB, r *store.Row) (int64, bool) {
	if r == nil {
		return 0, false
	}
	set := func(c string) bool { return r.Has(c) && !r.Null(c) }
	switch {
	case r.T.Name == "teams":
		return r.ID(), true
	case set("team_id"):
		return r.Int("team_id"), true
	case set("project_id"):
		return a.TeamOf(db, db.Find("projects", r.Get("project_id")))
	case set("environment_id"):
		return a.TeamOf(db, db.Find("environments", r.Get("environment_id")))
	case set("server_id"):
		return a.TeamOf(db, db.Find("servers", r.Get("server_id")))
	case set("resourceable_id"):
		return a.TeamOf(db, Morph(db, r, "resourceable"))
	case set("resource_id") && r.Has("resource_type"):
		return a.TeamOf(db, Morph(db, r, "resource"))
	case set("application_id"):
		return a.TeamOf(db, db.Find("applications", r.Get("application_id")))
	case set("service_id"):
		return a.TeamOf(db, db.Find("services", r.Get("service_id")))
	}
	return 0, false
}

func PruneAudit(db *store.DB) {
	before := store.Now().AddDate(0, 0, -90)
	for db.Exec("DELETE FROM audit_events WHERE id IN (SELECT id FROM audit_events WHERE created_at < ? LIMIT 1000)", before) == 1000 {
	}
}
