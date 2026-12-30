package server

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"jangada/internal/access"
	"jangada/internal/app"
	"jangada/internal/sshkey"
	"jangada/internal/store"
)

type importer struct {
	db       *store.DB
	host     *store.Row
	preserve bool
	records  map[string]*store.Row
}

func fillPortable(r *store.Row, m payload) {
	for k, v := range m {
		if r.Has(k) && portable(k) {
			r.Set(k, v)
		}
	}
}
func (i *importer) save(r *store.Row, m payload) error {
	uuid := store.String(m["uuid"])
	if uuid != "" && r.Has("uuid") {
		if !transferID.MatchString(uuid) {
			return errors.New("Invalid resource UUID.")
		}
		key := r.T.Name + ":" + uuid
		if i.records[key] != nil {
			return fmt.Errorf("Duplicate record in %s.", r.T.Name)
		}
		if i.preserve {
			if slices.Contains(access.ResourceTables, r.T.Name) {
				for _, table := range access.ResourceTables {
					if table != r.T.Name && i.db.ByUUID(table, uuid) != nil {
						return errors.New("The resource UUID cannot be used on this instance.")
					}
				}
			}
			if other := i.db.ByUUID(r.T.Name, uuid); other != nil && other.ID() != r.ID() {
				return errors.New("The resource UUID cannot be used on this instance.")
			}
			r.Set("uuid", uuid)
		}
		i.records[key] = r
	}
	i.db.Save(r)
	return nil
}
func (i *importer) shared(kind string, id int64, items any) error {
	team := i.host.Int("team_id")
	for _, v := range list(items) {
		m := object(v)
		key := store.String(m["key"])
		if key == "" {
			return errors.New("Shared variable is missing its key.")
		}
		if kind == "server" && strings.HasPrefix(key, "COOLIFY_SERVER_") {
			continue
		}
		if i.db.Exists("shared_environment_variables", "team_id=? AND type=? AND "+kind+"_id=? AND key=?", team, kind, id, key) {
			continue
		}
		r := i.db.New("shared_environment_variables")
		for _, name := range strings.Fields("key value is_multiline is_literal is_shown_once comment") {
			if val, ok := m[name]; ok {
				r.Set(name, val)
			}
		}
		r.Fill(payload{"type": kind, "team_id": team, kind + "_id": id})
		i.db.Save(r)
	}
	return nil
}

func (i *importer) dependencies(b payload) error {
	db, team := i.db, i.host.Int("team_id")
	for _, table := range strings.Fields("private_keys github_apps gitlab_apps gitea_apps cloud_provider_tokens integration_tokens dns_provider_zones s3_storages") {
		section := table
		if table == "dns_provider_zones" {
			section = "dns_zones"
		}
		for _, v := range list(b[section]) {
			m := object(v)
			uuid := store.String(m["uuid"])
			if i.preserve && uuid != "" && table != "private_keys" && table != "dns_provider_zones" {
				if existing := db.One(table, "team_id=? AND uuid=?", team, uuid); existing != nil {
					i.records[table+":"+uuid] = existing
					continue
				}
			}
			r := db.New(table)
			fillPortable(r, m)
			if table == "private_keys" {
				material := r.Str("private_key")
				if why := sshkey.Check(material, true); why != "" {
					return errors.New(why)
				}
				if found := db.One(table, "team_id=? AND fingerprint=?", team, sshkey.Fingerprint(material)); found != nil {
					i.records[table+":"+uuid] = found
					continue
				}
				r.With("legacy", true)
			}
			if r.Has("team_id") {
				r.Set("team_id", team)
			}
			if r.Has("private_key_id") && m["private_key_uuid"] != nil {
				key := i.records["private_keys:"+store.String(m["private_key_uuid"])]
				if key == nil {
					return errors.New("Git source key not found.")
				}
				r.Set("private_key_id", key.ID())
			}
			if table == "dns_provider_zones" {
				token := i.records["integration_tokens:"+store.String(m["integration_token_uuid"])]
				if token == nil {
					return errors.New("DNS provider not found.")
				}
				r.Set("integration_token_id", token.ID())
			}
			if err := i.save(r, m); err != nil {
				return err
			}
		}
	}
	host := object(b["server"])
	if host["cloud_provider_token_uuid"] != nil {
		token := i.records["cloud_provider_tokens:"+store.String(host["cloud_provider_token_uuid"])]
		if token == nil {
			return errors.New("Cloud provider not found.")
		}
		vals := payload{"cloud_provider_token_id": token.ID()}
		for _, key := range strings.Fields("hetzner_server_id vultr_instance_id digitalocean_droplet_id hostinger_virtual_machine_id") {
			if host[key] != nil {
				vals[key] = host[key]
			}
		}
		db.Update(i.host, vals)
	}
	return nil
}

func (i *importer) resource(table string, parent *store.Row, m payload) error {
	db := i.db
	r := db.New(table)
	fillPortable(r, object(m["attributes"]))
	if parent.T.Name == "services" {
		r.Set("service_id", parent.ID())
	} else {
		dest := i.records["dest:"+store.String(m["destination_uuid"])]
		if m["destination_uuid"] == nil {
			dest = db.One("standalone_dockers", "server_id=?", i.host.ID())
		}
		if dest == nil {
			return errors.New("Destination missing from transfer.")
		}
		r.Fill(payload{"destination_id": dest.ID(), "destination_type": app.Class(dest.T.Name), "environment_id": parent.ID(), "server_id": i.host.ID()})
	}
	if table == "applications" {
		if source := object(m["source"]); source != nil {
			typ := map[string]string{"github_app": "github_apps", "gitlab_app": "gitlab_apps", "gitea_app": "gitea_apps"}[store.String(source["type"])]
			if typ == "" {
				return errors.New("Unknown Git source.")
			}
			uuid := store.String(source["uuid"])
			src := i.records[typ+":"+uuid]
			if store.ToBool(source["system_wide"]) {
				src = db.One(typ, "uuid=? AND is_system_wide=1", uuid)
			}
			if src == nil {
				return errors.New("Git source not found.")
			}
			r.Fill(payload{"source_type": app.Class(typ), "source_id": src.ID()})
		}
		if m["private_key_uuid"] != nil {
			key := i.records["private_keys:"+store.String(m["private_key_uuid"])]
			if key == nil {
				return errors.New("Deploy key not found.")
			}
			r.Set("private_key_id", key.ID())
		}
	}
	if err := i.save(r, m); err != nil {
		return err
	}
	if table == "applications" {
		st := db.One("application_settings", "application_id=?", r.ID())
		if st == nil {
			st = db.New("application_settings", payload{"application_id": r.ID()})
		}
		fillPortable(st, object(m["settings"]))
		db.Save(st)
	}
	if table == "services" {
		for _, name := range []string{"applications", "databases"} {
			for _, item := range list(m[name]) {
				if err := i.resource("service_"+name, r, object(item)); err != nil {
					return err
				}
			}
		}
	}
	for _, rel := range resourceChildren {
		groups := []string{rel.name}
		if rel.name == "environment_variables" {
			groups = append(groups, rel.name+"_preview")
		}
		for _, name := range groups {
			for _, v := range list(m[name]) {
				// Database creation hooks may already have made the default volumes.
				var child *store.Row
				switch rel.table {
				case "local_persistent_volumes":
					child = db.One(rel.table, "resource_type=? AND resource_id=? AND name=?", app.Class(table), r.ID(), object(v)["name"])
				case "local_file_volumes":
					child = db.One(rel.table, "resource_type=? AND resource_id=? AND mount_path=?", app.Class(table), r.ID(), object(v)["mount_path"])
				case "environment_variables":
					child = db.One(rel.table, "resourceable_type=? AND resourceable_id=? AND key=? AND is_preview=?", app.Class(table), r.ID(), object(v)["key"], name != rel.name)
				}
				if child == nil {
					child = db.New(rel.table)
				}
				fillPortable(child, object(v))
				child.Fill(payload{rel.link + "_type": app.Class(table), rel.link + "_id": r.ID(), "is_preview": name != rel.name})
				if err := i.save(child, object(v)); err != nil {
					return err
				}
			}
		}
	}
	if err := i.secretLink(r, m); err != nil {
		return err
	}
	return i.attachments(r, m)
}
func (i *importer) dns(b payload) error {
	for _, v := range list(b["managed_dns_records"]) {
		m := object(v)
		zone := i.records["dns_provider_zones:"+store.String(m["dns_provider_zone_uuid"])]
		token := i.records["integration_tokens:"+store.String(m["integration_token_uuid"])]
		if zone == nil || token == nil || zone.Int("integration_token_id") != token.ID() {
			return errors.New("DNS zone and token do not match.")
		}
		row := i.db.New("managed_dns_records")
		fillPortable(row, m)
		row.Fill(payload{"owned": false, "team_id": i.host.Int("team_id"), "integration_token_id": token.ID(), "dns_provider_zone_id": zone.ID()})
		if err := i.save(row, m); err != nil {
			return err
		}
		for _, value := range list(m["references"]) {
			ref := object(value)
			table := map[string]string{"server": "servers", "application": "applications", "service_application": "service_applications"}[store.String(ref["kind"])]
			target := i.records[table+":"+store.String(ref["uuid"])]
			if table == "" || target == nil {
				return errors.New("DNS reference not found.")
			}
			i.db.Create("managed_dns_record_references", payload{"managed_dns_record_id": row.ID(), "resource_type": app.Class(table), "resource_id": target.ID()})
		}
	}
	return nil
}

func (i *importer) workloads(b payload) error {
	if err := i.dependencies(b); err != nil {
		return err
	}
	shared := object(b["shared_environment_variables"])
	team := i.host.Int("team_id")
	if err := i.shared("team", team, shared["team"]); err != nil {
		return err
	}
	if err := i.shared("server", i.host.ID(), shared["server"]); err != nil {
		return err
	}
	for _, p := range list(b["projects"]) {
		m := object(p)
		var project *store.Row
		if i.preserve && m["uuid"] != nil {
			project = i.db.One("projects", "team_id=? AND uuid=?", team, m["uuid"])
		}
		if project == nil {
			project = i.db.New("projects", payload{"team_id": team, "name": m["name"], "description": m["description"]})
		}
		if err := i.save(project, m); err != nil {
			return err
		}
		if err := i.shared("project", project.ID(), m["shared_environment_variables"]); err != nil {
			return err
		}
		for _, v := range list(m["environments"]) {
			e := object(v)
			env := i.db.One("environments", "project_id=? AND name=?", project.ID(), e["name"])
			if env == nil {
				env = i.db.New("environments", payload{"project_id": project.ID(), "name": e["name"]})
			}
			env.Set("description", e["description"])
			if err := i.save(env, e); err != nil {
				return err
			}
			if err := i.shared("environment", env.ID(), e["shared_environment_variables"]); err != nil {
				return err
			}
			for _, kind := range []string{"applications", "services", "databases"} {
				for _, item := range list(e[kind]) {
					resource := object(item)
					table := kind
					if kind == "databases" {
						table = app.TableOf(store.String(resource["type"]))
						if !slices.Contains(access.DatabaseTables, table) {
							return errors.New("Unknown database type.")
						}
					}
					if err := i.resource(table, env, resource); err != nil {
						return err
					}
				}
			}
		}
	}
	for _, v := range list(b["volume_backups"]) {
		m := object(v)
		table := map[string]string{"persistent_volume": "local_persistent_volumes", "file_volume": "local_file_volumes"}[store.String(m["backupable_kind"])]
		volume := i.records[table+":"+store.String(m["backupable_uuid"])]
		if volume == nil {
			return errors.New("Volume missing from transfer.")
		}
		if err := i.backup(volume, m, true); err != nil {
			return err
		}
	}
	return i.dns(b)
}
