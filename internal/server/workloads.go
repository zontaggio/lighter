package server

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/dns"
	"github.com/zontaggio/lighter/internal/sshkey"
	"github.com/zontaggio/lighter/internal/store"
)

type payload = map[string]any

// Only database-independent values cross instances. Resolve every local relation
// against the imported records, including when UUIDs are regenerated.
func portable(name string) bool {
	switch name {
	case "repository_project_id", "app_id", "installation_id", "client_id", "oauth_id", "provider_zone_id", "provider_record_id", "account_id", "runner_group_id", "deploy_key_id", "pull_request_issue_comment_id":
		return true
	case "id", "uuid", "created_at", "updated_at", "deleted_at", "destination_type", "source_type", "resource_type", "resourceable_type", "is_system_wide", "status", "last_online_at", "standalone_sqlite_id":
		return false
	}
	return !strings.HasSuffix(name, "_id")
}

// movesSetting excludes what belongs to one instance: its identity, the health it saw, and counters.
func movesSetting(name string) bool {
	switch name {
	case "id", "server_id", "created_at", "updated_at", "is_reachable", "is_usable", "force_disabled", "server_role", "is_build_server",
		"sentinel_token", "sentinel_custom_url", "is_sentinel_enabled", "is_sentinel_debug_enabled", "cloudflare_tunnel_integration_token_id",
		"patch_check_result", "patch_check_error", "patch_checked_at", "image_candidate_scans_today", "image_candidate_scans_date",
		"ssh_host_key_source", "ssh_host_key_pending":
		return false
	}
	return true
}
func attributes(r *store.Row) payload {
	m := payload{}
	for _, col := range r.T.Cols {
		if portable(col.Name) {
			m[col.Name] = r.Get(col.Name)
		}
	}
	return m
}
func selected(r *store.Row, names string) payload {
	m := payload{}
	for _, k := range strings.Fields(names) {
		if r.Has(k) {
			m[k] = r.Get(k)
		}
	}
	return m
}
func addItem(m payload, name string, item payload) { m[name] = append(list(m[name]), item) }

func exportShared(db *store.DB, team int64, kind string, id int64) []any {
	out := []any{}
	for _, r := range db.All("shared_environment_variables", "team_id=? AND type=? AND "+kind+"_id=?", team, kind, id) {
		if kind == "server" && strings.HasPrefix(r.Str("key"), "COOLIFY_SERVER_") {
			continue
		}
		out = append(out, selected(r, "key value is_multiline is_literal is_shown_once comment"))
	}
	return out
}

type exporter struct {
	db     *store.DB
	team   int64
	bundle payload
	seen   map[string]bool
	refs   map[string]payload // nil for a record that goes away with the server
}

func (e *exporter) warn(format string, args ...any) {
	if text := fmt.Sprintf(format, args...); !slices.Contains(list(e.bundle["warnings"]), any(text)) {
		e.bundle["warnings"] = append(list(e.bundle["warnings"]), text)
	}
}

func (e *exporter) dependency(table string, id any) (string, error) {
	r := e.db.Find(table, id)
	if r == nil || r.Has("team_id") && r.Int("team_id") != e.team {
		return "", fmt.Errorf("Missing team dependency in %s.", table)
	}
	uuid := r.UUID()
	if e.seen[table+":"+uuid] {
		return uuid, nil
	}
	e.seen[table+":"+uuid] = true
	m := attributes(r)
	m["uuid"] = uuid
	if table == "private_keys" {
		if why := sshkey.Check(r.Str("private_key"), false); why != "" {
			e.warn("SSH key %s: %s The key moves unchanged. Rotate it to an Ed25519 key after the transfer.", r.Str("name"), why)
		}
	}
	if r.Has("private_key_id") && !r.Null("private_key_id") {
		key, err := e.dependency("private_keys", r.Get("private_key_id"))
		if err != nil {
			return "", err
		}
		m["private_key_uuid"] = key
	}
	if table == "dns_provider_zones" {
		token, err := e.dependency("integration_tokens", r.Get("integration_token_id"))
		if err != nil {
			return "", err
		}
		m["integration_token_uuid"] = token
		table = "dns_zones"
	}
	addItem(e.bundle, table, m)
	return uuid, nil
}

func (e *exporter) reference(r *store.Row) {
	e.refs[fmt.Sprint(app.Class(r.T.Name), ":", r.ID())] = payload{"kind": app.Snake(r.T.Name), "uuid": r.UUID()}
}

func (e *exporter) resource(r *store.Row) (payload, error) {
	table := r.T.Name
	m := payload{"uuid": r.UUID(), "attributes": attributes(r), "type": app.Snake(table)}
	if r.Has("status") {
		object(m["attributes"])["status"] = r.Get("status")
	}
	if strings.HasPrefix(table, "service_") {
		m["name"] = r.Str("name")
	}
	e.reference(r)
	if r.Has("destination_id") && !r.Null("destination_id") {
		typ := app.TableOf(r.Str("destination_type"))
		if typ != "standalone_dockers" && typ != "swarm_dockers" {
			return nil, errors.New("Unknown destination type.")
		}
		dest := e.db.Find(typ, r.Int("destination_id"))
		if dest == nil {
			return nil, errors.New("Missing destination.")
		}
		m["destination_uuid"] = dest.UUID()
	}
	switch table {
	case "applications":
		if e.db.Exists("additional_destinations", "application_id=?", r.ID()) {
			return nil, errors.New("Remove additional destinations before transferring this application.")
		}
		if settings := e.db.One("application_settings", "application_id=?", r.ID()); settings != nil {
			m["settings"] = attributes(settings)
		}
		m["had_git_source"], m["had_private_key"], m["checks_health_check_response_text"] = !r.Null("source_id"), !r.Null("private_key_id"), true
		if !r.Null("private_key_id") {
			key, err := e.dependency("private_keys", r.Int("private_key_id"))
			if err != nil {
				return nil, err
			}
			m["private_key_uuid"] = key
		}
		if !r.Null("source_id") {
			source := app.TableOf(r.Str("source_type"))
			if !slices.Contains([]string{"github_apps", "gitlab_apps", "gitea_apps"}, source) {
				return nil, errors.New("Invalid Git source.")
			}
			src := e.db.Find(source, r.Int("source_id"))
			if src == nil {
				break // It was deleted. The import asks for a new one.
			}
			if src.Bool("is_system_wide") {
				label := map[string]string{"github_apps": "GitHub", "gitlab_apps": "GitLab", "gitea_apps": "Gitea"}[source]
				e.warn("Some applications use a system-wide %[1]s App, which is not exported. The import links them to a matching system-wide %[1]s App on the target instance (by UUID) if one exists.", label)
			} else if _, err := e.dependency(source, src.ID()); err != nil {
				return nil, err
			}
			m["source"] = payload{"type": app.Snake(source), "system_wide": src.Bool("is_system_wide"), "uuid": src.UUID()}
		}
	case "services":
		for _, name := range []string{"applications", "databases"} {
			for _, part := range e.db.All("service_"+name, "service_id=?", r.ID()) {
				child, err := e.resource(part)
				if err != nil {
					return nil, err
				}
				addItem(m, name, child)
			}
		}
	default:
		if slices.Contains(access.DatabaseTables, table) {
			m["model"] = app.Class(table)
			m["type"] = strings.TrimPrefix(app.Class(table), `App\Models\`)
		}
	}
	for _, rel := range resourceChildren {
		for _, item := range e.db.All(rel.table, rel.link+"_id=? AND "+rel.link+"_type=?", r.ID(), app.Class(table)) {
			name := rel.name
			if rel.table == "environment_variables" && item.Bool("is_preview") {
				name += "_preview"
			}
			data := attributes(item)
			data["uuid"] = item.UUID()
			if rel.table != "environment_variables" {
				if item.Has("standalone_sqlite_id") && !item.Null("standalone_sqlite_id") {
					if db := e.db.Find("standalone_sqlites", item.Get("standalone_sqlite_id")); db != nil {
						data["standalone_sqlite_uuid"] = db.UUID()
					}
				}
				if err := e.backups(item, m, true); err != nil {
					return nil, err
				}
			}
			addItem(m, name, data)
		}
	}
	if err := e.security(r, m); err != nil {
		return nil, err
	}
	return m, e.attachments(r, m)
}

var resourceChildren = []struct{ name, table, link string }{
	{"environment_variables", "environment_variables", "resourceable"},
	{"persistent_storages", "local_persistent_volumes", "resource"},
	{"file_storages", "local_file_volumes", "resource"},
}

var teamRef = regexp.MustCompile(`[{][{]\s*team\.([^}]+?)[[:space:]]*[}][}]`)

func teamReferences(values any, keys map[string]bool) {
	switch v := values.(type) {
	case payload:
		for k, x := range v {
			switch k {
			case "value":
				for _, match := range teamRef.FindAllStringSubmatch(store.String(x), -1) {
					keys[match[1]] = true
				}
			case "team", "server", "projects", "environments", "applications", "services", "databases", "environment_variables", "environment_variables_preview", "shared_environment_variables":
				teamReferences(x, keys)
			}
		}
	case []any:
		for _, item := range v {
			teamReferences(item, keys)
		}
	}
}

func exportWorkloads(db *store.DB, h *store.Row, b payload) error {
	team := h.Int("team_id")
	host := object(b["server"])
	e := exporter{db, team, b, map[string]bool{}, map[string]payload{}}
	e.reference(h)
	if !h.Null("cloud_provider_token_id") {
		uuid, err := e.dependency("cloud_provider_tokens", h.Get("cloud_provider_token_id"))
		if err != nil {
			return err
		}
		host["cloud_provider_token_uuid"] = uuid
		maps.Copy(host, selected(h, "hetzner_server_id vultr_instance_id digitalocean_droplet_id hostinger_virtual_machine_id"))
	}
	st := app.SettingsOf(db, h)
	if !st.Null("cloudflare_tunnel_integration_token_id") {
		uuid, err := e.dependency("integration_tokens", st.Get("cloudflare_tunnel_integration_token_id"))
		if err != nil {
			return err
		}
		if object(host["settings"]) == nil {
			host["settings"] = payload{}
		}
		object(host["settings"])["cloudflare_tunnel_integration_token_uuid"] = uuid
	}
	if db.Exists("image_scan_ignores", "team_id=? AND resource_type IS NULL", team) {
		e.warn("Team-wide vulnerability ignores stay on this instance.")
	}
	runners := db.One("github_runner_configs", "server_id=?", h.ID())
	if runners != nil {
		config := attributes(runners)
		config["uuid"] = runners.UUID()
		if src := db.Find("github_apps", runners.Get("github_app_id")); src != nil {
			if !src.Bool("is_system_wide") {
				if _, err := e.dependency("github_apps", src.ID()); err != nil {
					return err
				}
			}
			config["github_app_uuid"] = src.UUID()
		}
		b["github_runner_config"] = config
	}
	b["shared_environment_variables"] = payload{"server": exportShared(db, team, "server", h.ID())}
	projects, envs := map[int64]payload{}, map[int64]payload{}
	for _, table := range access.ResourceTables {
		for _, r := range Resources(db, h, table) {
			env := db.Find("environments", r.Get("environment_id"))
			if env == nil {
				return errors.New("Missing environment.")
			}
			p := db.One("projects", "id=? AND team_id=?", env.Get("project_id"), team)
			if p == nil {
				return errors.New("Project is outside this team.")
			}
			if projects[p.ID()] == nil {
				item := selected(p, "uuid name description")
				item["shared_environment_variables"] = exportShared(db, team, "project", p.ID())
				projects[p.ID()] = item
				addItem(b, "projects", item)
			}
			if envs[env.ID()] == nil {
				item := selected(env, "uuid name description")
				item["shared_environment_variables"] = exportShared(db, team, "environment", env.ID())
				envs[env.ID()] = item
				addItem(projects[p.ID()], "environments", item)
			}
			item, err := e.resource(r)
			if err != nil {
				return err
			}
			e.seen["resource:"+r.UUID()] = true
			kind := table
			if slices.Contains(access.DatabaseTables, table) {
				kind = "databases"
			}
			addItem(envs[env.ID()], kind, item)
		}
	}
	refs := map[string]bool{}
	teamReferences(b, refs)
	for _, v := range exportShared(db, team, "team", team) {
		if refs[store.String(object(v)["key"])] {
			addItem(object(b["shared_environment_variables"]), "team", object(v))
		}
	}
	leftOut := 0
	for id, item := range envs {
		env := db.Find("environments", id)
		positions := payload{}
		for uuid, position := range env.Map("canvas_positions") {
			if e.seen["resource:"+uuid] {
				positions[uuid] = position
			}
		}
		item["canvas_positions"] = positions
		for _, link := range db.All("resource_links", "environment_id=? ORDER BY id", id) {
			source, target := e.refs[link.Str("source_type")+":"+link.Str("source_id")], e.refs[link.Str("target_type")+":"+link.Str("target_id")]
			if source == nil || target == nil {
				leftOut++
				continue
			}
			addItem(item, "resource_links", payload{"uuid": link.UUID(), "label": link.Get("label"), "source": canvasEnd(source), "target": canvasEnd(target)})
		}
	}
	if leftOut == 1 {
		e.warn("1 link between resources on the environment canvas is not transferred, because one of the linked resources stays on this instance.")
	} else if leftOut > 1 {
		e.warn("%d links between resources on the environment canvas are not transferred, because one of the linked resources stays on this instance.", leftOut)
	}
	if err := e.dnsRecords(); err != nil {
		return err
	}
	if len(list(b["s3_storages"])) > 0 {
		e.warn("S3 storage credentials were exported. Confirm endpoint access from the target instance and that bucket policies still apply.")
	}
	e.checklist(h, runners != nil)
	return e.security(h, host)
}

func canvasEnd(ref payload) payload {
	kind := ref["kind"]
	if kind != "application" && kind != "service" {
		kind = "database"
	}
	return payload{"kind": kind, "uuid": ref["uuid"]}
}

func (e *exporter) dnsRecords() error {
	db := e.db
	for _, r := range db.All("managed_dns_records", "1 ORDER BY name") {
		m := selected(r, "uuid provider_record_id type name content owned")
		used, shared := false, false
		for _, ref := range db.All("managed_dns_record_references", "managed_dns_record_id=?", r.ID()) {
			target, known := e.refs[fmt.Sprint(ref.Str("resource_type"), ":", ref.Int("resource_id"))]
			used, shared = used || known, shared || !known
			if target != nil {
				addItem(m, "references", target)
			}
		}
		if !used {
			continue
		}
		token := db.One("integration_tokens", "id=? AND team_id=?", r.Get("integration_token_id"), e.team)
		zone := db.One("dns_provider_zones", "id=? AND integration_token_id=?", r.Get("dns_provider_zone_id"), r.Get("integration_token_id"))
		if r.Int("team_id") != e.team || token == nil || zone == nil {
			e.warn("DNS record %s is not transferred, because its DNS provider token belongs to another team. The target instance does not manage it.", r.Str("name"))
			continue
		}
		if shared {
			e.warn("DNS record %s stays managed by this instance, because a resource that is not transferred also uses it. The target instance does not update or delete it.", r.Str("name"))
			continue
		}
		if len(list(m["references"])) == 0 {
			continue
		}
		if _, err := e.dependency("dns_provider_zones", zone.ID()); err != nil {
			return err
		}
		m["integration_token_uuid"], m["dns_provider_zone_uuid"] = token.UUID(), zone.UUID()
		m["ownership_comment"] = dns.OwnershipComment(r.UUID())
		addItem(e.bundle, "managed_dns_records", m)
	}
	return nil
}

// checklist lists what nobody but the user can do after the transfer.
func (e *exporter) checklist(h *store.Row, runners bool) {
	step := func(format string, args ...any) {
		e.bundle["post_transfer_checklist"] = append(list(e.bundle["post_transfer_checklist"]), fmt.Sprintf(format, args...))
	}
	var manual []string
	for _, r := range Resources(e.db, h, "applications") {
		if manualWebhook(e.db, r) {
			manual = append(manual, r.Str("name"))
		}
	}
	if len(manual) > 0 {
		var hooks []string
		for _, provider := range []string{"github", "gitlab", "bitbucket", "gitea"} {
			hooks = append(hooks, "{target_url}/webhooks/source/"+provider+"/events/manual")
		}
		step("If a repository of these applications has a manual webhook to this instance, change its URL to the target: %s. Use %s, or %s.", strings.Join(manual, ", "), strings.Join(hooks[:3], ", "), hooks[3])
	}
	for _, v := range list(e.bundle["github_apps"]) {
		step("On GitHub, open the settings of GitHub App %s. Set the Webhook URL to {target_url}/webhooks/source/github/events, the Setup URL to {target_url}/webhooks/source/github/install, and the Callback URL to {target_url}/login/github/app.", object(v)["name"])
	}
	for _, v := range list(e.bundle["gitlab_apps"]) {
		step("In GitLab, open Settings > Webhooks of every project that uses GitLab App %s, and set the webhook URL to {target_url}/webhooks/source/gitlab/events.", object(v)["name"])
	}
	for _, v := range list(e.bundle["gitea_apps"]) {
		step("In Gitea, open the OAuth2 application of Gitea App %s and set the redirect URI to {target_url}/webhooks/source/gitea/redirect. Then set the webhook URL of every repository that uses it to {target_url}/webhooks/source/gitea/events.", object(v)["name"])
	}
	if runners {
		step("After the GitHub App sends webhooks to {target_url}, open this server there, check the runner requirements, and enable GitHub runners. Enabling them stops runners that another instance started on this server.")
	}
	step("This instance keeps a copy of the SSH key of the server. On {target_url}, open the SSH key of the server and rotate it. It moves the server to a new key and removes the old public key from ~/.ssh/authorized_keys on the server.")
}

// manualWebhook tells whether an application deploys from Git without a private App, so its repository may have a
// webhook that somebody made by hand.
func manualWebhook(db *store.DB, r *store.Row) bool {
	if r.Str("build_pack") == "dockerimage" || r.Blank("git_repository") {
		return false
	}
	src := app.Morph(db, r, "source")
	return src == nil || src.Bool("is_public")
}
