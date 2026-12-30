package server

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"jangada/internal/access"
	"jangada/internal/app"
	"jangada/internal/store"
)

type payload = map[string]any

// Only database-independent values cross instances. Resolve every local relation
// against the imported records, including when UUIDs are regenerated.
func portable(name string) bool {
	switch name {
	case "repository_project_id", "app_id", "installation_id", "client_id", "oauth_id", "provider_zone_id", "provider_record_id", "account_id":
		return true
	case "id", "uuid", "created_at", "updated_at", "deleted_at", "destination_type", "source_type", "resource_type", "resourceable_type", "is_system_wide", "is_public", "status", "last_online_at", "standalone_sqlite_id":
		return false
	}
	return !strings.HasSuffix(name, "_id")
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
	refs   map[string]payload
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
				return nil, errors.New("Missing Git source.")
			}
			if !src.Bool("is_system_wide") {
				if _, err := e.dependency(source, src.ID()); err != nil {
					return nil, err
				}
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
			if rel.table != "environment_variables" {
				data["uuid"] = item.UUID()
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
	for _, r := range db.All("managed_dns_records", "team_id=?", team) {
		m := selected(r, "uuid provider_record_id type name content owned")
		for _, ref := range db.All("managed_dns_record_references", "managed_dns_record_id=?", r.ID()) {
			if target := e.refs[fmt.Sprint(ref.Str("resource_type"), ":", ref.Int("resource_id"))]; target != nil {
				addItem(m, "references", target)
			}
		}
		if len(list(m["references"])) == 0 {
			continue
		}
		token, err := e.dependency("integration_tokens", r.Get("integration_token_id"))
		if err != nil {
			return err
		}
		zone, err := e.dependency("dns_provider_zones", r.Get("dns_provider_zone_id"))
		if err != nil {
			return err
		}
		m["integration_token_uuid"] = token
		m["dns_provider_zone_uuid"] = zone
		addItem(b, "managed_dns_records", m)
	}
	return e.security(h, host)
}
