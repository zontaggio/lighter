package server

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/dns"
	"github.com/zontaggio/jangada/internal/sshkey"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

type importer struct {
	db       *store.DB
	host     *store.Row
	preserve bool // keep the UUIDs of the bundle
	adopt    bool // the containers keep running, so a resource needs its UUID
	records  map[string]*store.Row
	warnings []string
	gitCheck []*store.Row // applications whose Git source needs a look
	adoption map[int64]string
	icons    map[*store.Row]payload
}

func (i *importer) warn(format string, args ...any) {
	if text := fmt.Sprintf(format, args...); !slices.Contains(i.warnings, text) {
		i.warnings = append(i.warnings, text)
	}
}

func fillPortable(r *store.Row, m payload) {
	for _, c := range r.T.Cols {
		if v, ok := m[c.Name]; ok && portable(c.Name) && (v != nil || c.Nullable) {
			r.Set(c.Name, v)
		}
	}
}

func (i *importer) used(table, uuid string, except int64) bool {
	return i.db.Value("SELECT 1 FROM "+table+" WHERE uuid=? AND id<>?", uuid, except) != nil
}

// save stores a record under the UUID of the bundle. A UUID that is taken here, also by a deleted record or another
// team, gives the record a new one, unless running containers have the UUID in their names.
func (i *importer) save(r *store.Row, m payload) error {
	uuid, table := store.String(m["uuid"]), r.T.Name
	if uuid != "" && r.Has("uuid") {
		if !transferID.MatchString(uuid) {
			return errors.New("Invalid resource UUID.")
		}
		key := table + ":" + uuid
		if i.records[key] != nil {
			return fmt.Errorf("Duplicate record in %s.", table)
		}
		i.records[key] = r
		if i.preserve {
			taken := i.used(table, uuid, r.ID())
			if resource := slices.Contains(access.ResourceTables, table); resource || strings.HasPrefix(table, "service_") {
				for _, other := range append([]string{"service_applications", "service_databases"}, access.ResourceTables...) {
					taken = taken || other != table && i.used(other, uuid, 0)
				}
				if taken && resource && i.adopt {
					kind := app.Snake(table)
					if slices.Contains(access.DatabaseTables, table) {
						kind = "database"
					}
					return fmt.Errorf("The %[1]s UUID %[2]s cannot be used on this instance. Adopt mode needs the same UUID to keep the running containers. If you deleted the %[1]s on this instance, delete it permanently first.", kind, uuid)
				}
			}
			if !taken {
				r.Set("uuid", uuid)
			}
		}
	}
	if r.Has("is_shown_once") {
		r.With("moved", true) // Names from before the rule for names stay, and a preview has the variables it had.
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
			if kind == "team" {
				i.warn("Team shared variable %s already exists on this instance. It keeps its value here, which can differ from the value on the source instance.", key)
			}
			continue
		}
		r := i.db.New("shared_environment_variables")
		copyFields(r, m, "key value is_multiline is_literal is_shown_once comment")
		r.Fill(payload{"type": kind, "team_id": team, kind + "_id": id})
		i.db.Save(r)
	}
	return nil
}

func (i *importer) dependencies(b payload) error {
	db, team := i.db, i.host.Int("team_id")
	for _, table := range strings.Fields("private_keys github_apps gitlab_apps gitea_apps cloud_provider_tokens integration_tokens s3_storages") {
		for _, v := range list(b[table]) {
			m := object(v)
			uuid := store.String(m["uuid"])
			if store.ToBool(m["is_system_wide"]) {
				continue
			}
			known := table + ":" + uuid
			if i.preserve && uuid != "" && table != "private_keys" {
				if existing := db.One(table, "team_id=? AND uuid=?", team, uuid); existing != nil {
					i.records[known] = existing
					continue
				}
			}
			r := db.New(table)
			fillPortable(r, m)
			r.Set("team_id", team)
			if r.Has("name") && r.Blank("name") {
				r.Set("name", "Imported "+strings.ReplaceAll(app.Snake(table), "_", " "))
			}
			if key := store.String(m["private_key_uuid"]); r.Has("private_key_id") && key != "" {
				if row := i.records["private_keys:"+key]; row != nil {
					r.Set("private_key_id", row.ID())
				} else if table == "s3_storages" {
					return errors.New("Backup storage private key is missing.")
				}
			}
			var same *store.Row
			switch table {
			case "private_keys":
				material := r.Str("private_key")
				if why := sshkey.Check(material, true); why != "" {
					return errors.New(why)
				}
				same = db.One(table, "team_id=? AND fingerprint=?", team, sshkey.Fingerprint(material))
				r.With("legacy", true)
			case "s3_storages":
				// Not usable until this instance reached it itself.
				r.Set("is_usable", false)
				if m["type"] != "sftp" {
					for _, storage := range db.All(table, "team_id=? AND type='s3' AND endpoint=? AND bucket=?", team, m["endpoint"], m["bucket"]) {
						if same == nil && storage.Str("key") == r.Str("key") {
							same = storage
						}
					}
				}
			}
			if same != nil {
				i.records[known] = same
				continue
			}
			if err := i.save(r, m); err != nil {
				return err
			}
		}
	}
	for _, v := range list(b["dns_zones"]) {
		m := object(v)
		token := i.records["integration_tokens:"+store.String(m["integration_token_uuid"])]
		if token == nil {
			continue
		}
		zone := db.One("dns_provider_zones", "integration_token_id=? AND provider_zone_id=?", token.ID(), store.String(m["provider_zone_id"]))
		if zone != nil {
			i.records["dns_provider_zones:"+store.String(m["uuid"])] = zone
			continue
		}
		zone = db.New("dns_provider_zones")
		fillPortable(zone, m)
		zone.Set("integration_token_id", token.ID())
		if err := i.save(zone, m); err != nil {
			return err
		}
	}
	host := object(b["server"])
	vals := payload{}
	for _, key := range strings.Fields("hetzner_server_id vultr_instance_id digitalocean_droplet_id hostinger_virtual_machine_id proxy_error_page swarm_cluster") {
		if host[key] != nil {
			vals[key] = host[key]
		}
	}
	if token := i.records["cloud_provider_tokens:"+store.String(host["cloud_provider_token_uuid"])]; token != nil {
		vals["cloud_provider_token_id"] = token.ID()
	}
	db.Update(i.host, vals)
	if uuid := store.String(object(host["settings"])["cloudflare_tunnel_integration_token_uuid"]); uuid != "" {
		if token := i.token(uuid, "The Cloudflare tunnel of this server: its Cloudflare API token was not found on this instance; select it again in the Cloudflare tunnel settings."); token != nil {
			db.Update(app.SettingsOf(db, i.host), payload{"cloudflare_tunnel_integration_token_id": token.ID()})
		}
	}
	return i.runners(object(b["github_runner_config"]))
}

func (i *importer) token(uuid, missing string) *store.Row {
	token := i.records["integration_tokens:"+uuid]
	if token == nil {
		i.warn("%s", missing)
	}
	return token
}

// gitSource finds a source that came with the bundle, then a system-wide one, then one of the team.
func (i *importer) gitSource(kind, uuid string) *store.Row {
	table := map[string]string{"github_app": "github_apps", "gitlab_app": "gitlab_apps", "gitea_app": "gitea_apps"}[kind]
	if table == "" || uuid == "" {
		return nil
	}
	if src := i.records[table+":"+uuid]; src != nil {
		return src
	}
	if src := i.db.One(table, "uuid=? AND is_system_wide=1", uuid); src != nil {
		return src
	}
	return i.db.One(table, "uuid=? AND team_id=?", uuid, i.host.Int("team_id"))
}

var runnerRules = valid.Rules{
	"labels": {"required", "array", "min:1"}, "labels.*": {"string", regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,99}$`)},
	"max_runners": {"required", "integer", "between:1,32"}, "docker_mode": {"required", "in:none,dind,sysbox"},
	"runner_image": {"nullable", "string", "max:255", regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9./:_@-]*$`)},
	"cpu_limit":    {"nullable", "string", regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)}, "memory_limit": {"nullable", "string", regexp.MustCompile(`(?i)^[0-9]+[bkmg]?$`)},
	"capacity_wait_timeout": {"required", "integer", "between:1,1440"}, "idle_timeout": {"required", "integer", "between:1,1440"}, "job_timeout": {"required", "integer", "between:1,7200"},
}

// runners keeps the runner settings, disabled: the GitHub App still sends its webhooks to the other instance.
func (i *importer) runners(m payload) error {
	if m == nil {
		return nil
	}
	src := i.gitSource("github_app", store.String(m["github_app_uuid"]))
	if src == nil {
		i.warn("The GitHub runner settings of this server were not imported, because their GitHub App was not found on this instance. Set up GitHub runners on the server again.")
		return nil
	}
	if errs := valid.Check(m, runnerRules); len(errs) > 0 {
		field := slices.Sorted(maps.Keys(errs))[0]
		i.warn("The GitHub runner settings of this server were not imported, because they are not valid: %s Set up GitHub runners on the server again.", errs[field][0])
		return nil
	}
	r := i.db.New("github_runner_configs")
	fillPortable(r, m)
	r.Fill(payload{"server_id": i.host.ID(), "github_app_id": src.ID(), "is_enabled": false})
	return i.save(r, m)
}

func (i *importer) resource(table string, parent *store.Row, m payload) error {
	db := i.db
	r := db.New(table)
	attrs := object(m["attributes"])
	if attrs == nil {
		attrs = m // Older exports have the fields of service parts at the top.
	}
	fillPortable(r, attrs)
	if r.Has("status") {
		r.Set("status", "exited")
		if status := store.String(attrs["status"]); i.adopt && status != "" {
			r.Set("status", status)
		}
	}
	if parent.T.Name == "services" {
		r.Set("service_id", parent.ID())
	} else {
		dest := i.records["dest:"+store.String(m["destination_uuid"])]
		if dest == nil {
			dest = i.records["dest:"]
		}
		if dest == nil {
			return errors.New("No destination available for imported resource.")
		}
		r.Fill(payload{"destination_id": dest.ID(), "destination_type": app.Class(dest.T.Name), "environment_id": parent.ID(), "server_id": i.host.ID()})
	}
	if table == "applications" {
		if !store.ToBool(m["checks_health_check_response_text"]) {
			r.Set("health_check_response_text", nil) // That version saved the text but never checked it.
		}
		i.applicationSource(r, m)
	}
	if err := i.save(r, m); err != nil {
		return err
	}
	// The bundle has every variable and volume, so defaults that a new record gets are not wanted.
	for _, rel := range resourceChildren {
		db.Exec("DELETE FROM "+rel.table+" WHERE "+rel.link+"_type=? AND "+rel.link+"_id=?", app.Class(table), r.ID())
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
		if err := i.children(r, rel.table, rel.link, m[rel.name], false); err != nil {
			return err
		}
	}
	if err := i.children(r, "environment_variables", "resourceable", m["environment_variables_preview"], true); err != nil {
		return err
	}
	if err := i.secretLink(r, m); err != nil {
		return err
	}
	return i.attachments(r, m)
}

func (i *importer) children(r *store.Row, table, link string, items any, preview bool) error {
	last := map[string]int{}
	rows := list(items)
	if table == "environment_variables" {
		for n, v := range rows {
			last[fmt.Sprint(object(v)["key"], store.ToBool(object(v)["is_preview"]))] = n
		}
	}
	for n, v := range rows {
		m := object(v)
		child := i.db.New(table)
		switch table {
		case "environment_variables":
			if last[fmt.Sprint(m["key"], store.ToBool(m["is_preview"]))] != n {
				continue
			}
			child.Set("uses_legacy_escaping", true) // Bundles without the flag are older than it.
		case "local_persistent_volumes":
			child.Set("ignores_compose_driver_options", true)
		}
		fillPortable(child, m)
		if table == "environment_variables" {
			child.Set("is_preview", preview || store.ToBool(m["is_preview"]))
		}
		child.Fill(payload{link + "_type": app.Class(r.T.Name), link + "_id": r.ID()})
		if err := i.save(child, m); err != nil {
			return err
		}
		if uuid := store.String(m["standalone_sqlite_uuid"]); uuid != "" && table == "local_persistent_volumes" {
			child.With("sqlite", uuid)
			i.records["sqlite:"+fmt.Sprint(child.ID())] = child
		}
	}
	return nil
}

func (i *importer) applicationSource(r *store.Row, m payload) {
	source := object(m["source"])
	src := i.gitSource(store.String(source["type"]), store.String(source["uuid"]))
	if src != nil {
		r.Fill(payload{"source_type": app.Class(src.T.Name), "source_id": src.ID()})
	}
	missing := src == nil && (store.ToBool(m["had_git_source"]) || source != nil)
	if missing || store.ToBool(source["system_wide"]) {
		i.gitCheck = append(i.gitCheck, r)
	}
	if missing {
		label := map[string]string{"github_app": "GitHub App", "gitlab_app": "GitLab App", "gitea_app": "Gitea App"}[store.String(source["type"])]
		if label == "" {
			label = "git source"
		}
		i.warn("Application %s: its %s was not found on this instance; set the source again.", r.Str("name"), label)
	}
	if key := i.records["private_keys:"+store.String(m["private_key_uuid"])]; key != nil {
		r.Set("private_key_id", key.ID())
	} else if store.ToBool(m["had_private_key"]) || m["private_key_uuid"] != nil {
		i.warn("Application %s: its private key was not found on this instance; select the private key again.", r.Str("name"))
	}
}

// linkSqlite protects a volume that belongs to a SQLite database.
func (i *importer) linkSqlite() {
	for key, volume := range i.records {
		if !strings.HasPrefix(key, "sqlite:") {
			continue
		}
		if db := i.records["standalone_sqlites:"+store.String(volume.Get("sqlite"))]; db != nil {
			i.db.Update(volume, payload{"standalone_sqlite_id": db.ID()})
		} else {
			i.warn("Volume %s mounts a SQLite database that is not part of this transfer. Jangada does not protect it when that database or its applications are deleted.", volume.Str("name"))
		}
	}
}

func (i *importer) canvas(env *store.Row, m payload) error {
	find := func(v any, kind string) *store.Row {
		tables := []string{kind + "s"}
		if kind == "database" || kind == "" {
			tables = access.DatabaseTables
		}
		if kind == "" {
			tables = access.ResourceTables
		}
		for _, table := range tables {
			if r := i.records[table+":"+store.String(v)]; r != nil && r.Int("environment_id") == env.ID() {
				return r
			}
		}
		return nil
	}
	positions := maps.Clone(env.Map("canvas_positions"))
	if positions == nil {
		positions = payload{}
	}
	for uuid, position := range object(m["canvas_positions"]) {
		if r := find(uuid, ""); r != nil {
			positions[r.UUID()] = position
		}
	}
	if len(positions) > 0 {
		i.db.Update(env, payload{"canvas_positions": positions})
	}
	for _, v := range list(m["resource_links"]) {
		link := object(v)
		source, target := object(link["source"]), object(link["target"])
		from, to := find(source["uuid"], store.String(source["kind"])), find(target["uuid"], store.String(target["kind"]))
		if from == nil || to == nil || from == to || source["kind"] == nil || target["kind"] == nil {
			i.warn("A link between resources on the canvas of environment %s was not imported, because one of its resources was not imported.", env.Str("name"))
			continue
		}
		ends := payload{"environment_id": env.ID(), "source_type": app.Class(from.T.Name), "source_id": from.ID(), "target_type": app.Class(to.T.Name), "target_id": to.ID()}
		if i.db.Exists("resource_links", "environment_id=? AND source_type=? AND source_id=? AND target_type=? AND target_id=?", ends["environment_id"], ends["source_type"], ends["source_id"], ends["target_type"], ends["target_id"]) {
			continue
		}
		r := i.db.New("resource_links", ends)
		if label := []rune(strings.TrimSpace(store.String(link["label"]))); len(label) > 0 {
			r.Set("label", string(label[:min(len(label), 64)]))
		}
		if err := i.save(r, link); err != nil {
			return err
		}
	}
	return nil
}

func (i *importer) dns(b payload) error {
	for _, v := range list(b["managed_dns_records"]) {
		m := object(v)
		zone := i.records["dns_provider_zones:"+store.String(m["dns_provider_zone_uuid"])]
		var targets []*store.Row
		for _, value := range list(m["references"]) {
			ref := object(value)
			table := map[string]string{"server": "servers", "application": "applications", "preview": "application_previews", "service_application": "service_applications"}[store.String(ref["kind"])]
			if target := i.records[table+":"+store.String(ref["uuid"])]; target != nil {
				targets = append(targets, target)
			}
		}
		if zone == nil || len(targets) == 0 {
			i.warn("DNS record %s: its DNS zone or resources were not imported, so this instance does not manage it.", store.String(m["name"]))
			continue
		}
		row := i.db.One("managed_dns_records", "dns_provider_zone_id=? AND provider_record_id=?", zone.ID(), store.String(m["provider_record_id"]))
		if row == nil {
			row = i.db.New("managed_dns_records")
			fillPortable(row, m)
			// The provider still names the other instance as the owner. It is asked after the import.
			row.Fill(payload{"owned": false, "team_id": i.host.Int("team_id"), "integration_token_id": zone.Int("integration_token_id"), "dns_provider_zone_id": zone.ID()})
			if err := i.save(row, m); err != nil {
				return err
			}
			if previous := store.String(m["ownership_comment"]); previous != "" && store.ToBool(m["owned"]) {
				i.adoption[row.ID()] = previous
			}
		}
		for _, target := range targets {
			ref := payload{"managed_dns_record_id": row.ID(), "resource_type": app.Class(target.T.Name), "resource_id": target.ID()}
			if !i.db.Exists("managed_dns_record_references", "managed_dns_record_id=? AND resource_type=? AND resource_id=?", row.ID(), ref["resource_type"], target.ID()) {
				i.db.Create("managed_dns_record_references", ref)
			}
		}
	}
	return nil
}

func (i *importer) project(m payload) (*store.Row, error) {
	team, uuid := i.host.Int("team_id"), store.String(m["uuid"])
	if i.preserve && uuid != "" {
		if p := i.db.One("projects", "team_id=? AND uuid=?", team, uuid); p != nil {
			i.records["projects:"+uuid] = p
			return p, nil
		}
	}
	name := store.String(m["name"])
	if name == "" {
		name = store.NewID()
	}
	p := i.db.New("projects", payload{"team_id": team, "name": name, "description": m["description"]})
	return p, i.save(p, m)
}

func (i *importer) environment(project *store.Row, m payload) (*store.Row, error) {
	uuid, name := store.String(m["uuid"]), store.String(m["name"])
	if name == "" {
		name = "production"
	}
	var env *store.Row
	if i.preserve && uuid != "" {
		env = i.db.One("environments", "project_id=? AND uuid=?", project.ID(), uuid)
	}
	if env == nil {
		env = i.db.One("environments", "project_id=? AND name=?", project.ID(), name)
	}
	if env == nil {
		env = i.db.New("environments", payload{"project_id": project.ID(), "name": name})
	}
	if text := store.String(m["description"]); text != "" {
		env.Set("description", text)
	}
	return env, i.save(env, m)
}

func (i *importer) workloads(b payload) error {
	if err := i.dependencies(b); err != nil {
		return err
	}
	shared := object(b["shared_environment_variables"])
	if err := i.shared("team", i.host.Int("team_id"), shared["team"]); err != nil {
		return err
	}
	if err := i.shared("server", i.host.ID(), shared["server"]); err != nil {
		return err
	}
	for _, p := range list(b["projects"]) {
		m := object(p)
		project, err := i.project(m)
		if err != nil {
			return err
		}
		if icon := object(m["icon"]); icon != nil && project.Blank("icon_path") {
			i.icons[project] = icon
		}
		if err := i.shared("project", project.ID(), m["shared_environment_variables"]); err != nil {
			return err
		}
		for _, v := range list(m["environments"]) {
			e := object(v)
			env, err := i.environment(project, e)
			if err != nil {
				return err
			}
			if err := i.shared("environment", env.ID(), e["shared_environment_variables"]); err != nil {
				return err
			}
			for _, kind := range []string{"applications", "databases", "services"} {
				for _, item := range list(e[kind]) {
					resource := object(item)
					table := kind
					if kind == "databases" {
						table = app.TableOf(`App\Models\` + strings.TrimPrefix(store.String(resource["type"]), `App\Models\`))
						if !slices.Contains(access.DatabaseTables, table) {
							return fmt.Errorf("Unsupported database type: %s", store.String(resource["type"]))
						}
					}
					if err := i.resource(table, env, resource); err != nil {
						return err
					}
				}
			}
			if err := i.canvas(env, e); err != nil {
				return err
			}
		}
	}
	i.linkSqlite()
	for _, v := range list(b["volume_backups"]) {
		m := object(v)
		var volume *store.Row
		for _, table := range []string{"local_persistent_volumes", "local_file_volumes"} {
			if r := i.records[table+":"+store.String(m["backupable_uuid"])]; r != nil && volume == nil {
				volume = r
			}
		}
		if volume == nil {
			i.warn("A volume backup was not imported, because its volume is not in the bundle.")
			continue
		}
		if err := i.backup(volume, m, true); err != nil {
			return err
		}
	}
	return i.dns(b)
}

func bundleChecklist(a *app.App, b payload) []string {
	out := []string{}
	for _, v := range list(b["post_transfer_checklist"]) {
		if text, ok := v.(string); ok {
			if text = strings.ReplaceAll(text, "{target_url}", instanceAddress(a)); !slices.Contains(out, text) {
				out = append(out, text)
			}
		}
	}
	return out
}

func instanceAddress(a *app.App) string {
	address := a.Settings().Str("fqdn")
	if address == "" {
		address = a.URL
	}
	return strings.TrimRight(address, "/")
}

// PreviewBundle tells what an import would do.
func PreviewBundle(a *app.App, team int64, b map[string]any, preserve bool) map[string]any {
	db, h := a.DB, object(b["server"])
	created := map[string]int{}
	for _, name := range strings.Fields("projects environments applications databases services destinations private_keys github_apps gitlab_apps gitea_apps s3_storages cloud_provider_tokens integration_tokens managed_dns_records ssl_certificates image_scan_policies image_scan_ignores volume_backups") {
		created[name] = len(list(b[name]))
	}
	created["private_keys"], created["previews"] = max(1, created["private_keys"]), 0
	each("", b["projects"], func(_ string, p payload) {
		created["environments"] += len(list(p["environments"]))
		each("", p["environments"], func(_ string, e payload) {
			for _, name := range []string{"applications", "services", "databases"} {
				created[name] += len(list(e[name]))
			}
			each("", e["applications"], func(_ string, m payload) { created["previews"] += len(list(m["previews"])) })
		})
	})
	warnings := []string{}
	if created["destinations"] == 0 {
		warnings = append(warnings, "Bundle has no destinations; a default destination will be used.")
	}
	for _, v := range list(b["warnings"]) {
		if text, ok := v.(string); ok && !slices.Contains(warnings, text) {
			warnings = append(warnings, text)
		}
	}
	var uuid any
	archive := int64(-1)
	if preserve {
		uuid = h["uuid"]
		if r := Archive(db, team, store.String(uuid)); r != nil {
			archive = r.ID()
		} else if db.Value("SELECT 1 FROM servers WHERE uuid=?", uuid) != nil {
			warnings = append(warnings, "A server with UUID "+store.String(uuid)+" already exists on this instance.")
		}
	}
	if db.Exists("servers", "ip=? AND port=? AND id<>?", h["ip"], h["port"], archive) {
		warnings = append(warnings, "A server with IP/domain "+store.String(h["ip"])+" and SSH port "+store.String(h["port"])+" already exists on this instance.")
	}
	return map[string]any{"dry_run": true, "warnings": warnings, "server_uuid": uuid, "private_key_uuid": object(b["private_key"])["uuid"], "created": created, "preserved_uuids": preserve, "export_id": b["export_id"], "claimed": false, "claim": nil, "checklist": bundleChecklist(a, b)}
}

// createHost makes the server with its settings. Its health is unknown until this instance validated it.
func createHost(db *store.DB, team int64, key *store.Row, b payload, preserve, adopt bool) *store.Row {
	h := object(b["server"])
	user, name := store.String(h["user"]), store.String(h["name"])
	if user == "" {
		user = "root"
	}
	if name == "" {
		name = store.NewID()
	}
	transfer := payload{"status": "imported", "export_id": b["export_id"], "source_instance_url": object(b["source_instance"])["url"], "imported_at": store.Now().UTC().Format(time.RFC3339), "adopt_mode": adopt}
	values := payload{"team_id": team, "name": name, "description": h["description"], "ip": h["ip"], "port": h["port"], "user": user, "private_key_id": key.ID(), "server_metadata": payload{"transfer": transfer}}
	if preserve {
		values["uuid"] = h["uuid"]
	}
	proxy := maps.Clone(object(h["proxy"]))
	if typ := proxy["type"]; typ == "TRAEFIK" || typ == "CADDY" || typ == "NONE" {
		if !adopt || proxy["status"] == nil {
			proxy["status"] = "exited"
		}
		values["proxy"] = proxy
	}
	host := db.Create("servers", values)
	role := store.String(h["server_role"])
	if role != "deployment" && role != "build" && role != "both" {
		role = "both"
		if store.ToBool(h["is_build_server"]) {
			role = "build"
		}
	}
	st, settings := app.SettingsOf(db, host), object(h["settings"])
	for _, c := range st.T.Cols {
		if v, ok := settings[c.Name]; ok && movesSetting(c.Name) && (v != nil || c.Nullable) {
			st.Set(c.Name, v)
		}
	}
	if st.Blank("ssh_host_key") {
		st.Fill(payload{"ssh_host_key": nil, "ssh_host_key_source": nil, "ssh_host_key_trusted_at": nil})
	} else {
		st.Set("ssh_host_key_source", "transfer")
	}
	db.Update(st, payload{"is_reachable": false, "is_usable": false, "force_disabled": false, "is_sentinel_enabled": false, "server_role": role, "is_build_server": role == "build"})
	return host
}

func (i *importer) destinations(b payload) {
	db := i.db
	spare := db.One("standalone_dockers", "server_id=?", i.host.ID())
	i.records["dest:"] = spare
	for n, value := range list(b["destinations"]) {
		d := object(value)
		table, network := "standalone_dockers", "coolify"
		if d["type"] == "swarm" {
			table, network = "swarm_dockers", "coolify-overlay"
		}
		if d["network"] != nil {
			network = store.String(d["network"])
		}
		name := store.String(d["name"])
		if name == "" {
			name = network
		}
		vals := payload{"name": name, "network": network, "server_id": i.host.ID()}
		if uuid := store.String(d["uuid"]); i.preserve && uuid != "" && !i.used(table, uuid, 0) {
			vals["uuid"] = uuid
		}
		dest := spare
		if table == "standalone_dockers" && spare != nil {
			db.Update(spare, vals)
			spare = nil
		} else {
			dest = db.Create(table, vals)
		}
		i.records["dest:"+store.String(d["uuid"])] = dest
		if n == 0 {
			i.records["dest:"] = dest
		}
	}
	if spare != nil && len(list(b["destinations"])) > 0 {
		db.Purge(spare) // A swarm has only the networks of the bundle.
	}
}

// ImportHost makes the server and its resources from a checked bundle and then takes over the management. Either
// everything is imported or nothing.
func ImportHost(ctx context.Context, a *app.App, team int64, b map[string]any, preserve, adopt bool) (map[string]any, error) {
	result := PreviewBundle(a, team, b, preserve)
	h, k := object(b["server"]), object(b["private_key"])
	material := store.String(k["private_key"])
	if why := sshkey.Check(material, true); why != "" {
		return nil, errors.New(why)
	}
	var imp importer
	err := a.DB.Tx(func(db *store.DB) error {
		if preserve {
			if archive := Archive(db, team, store.String(h["uuid"])); archive != nil {
				replaceArchive(db, archive)
			}
		}
		if db.Exists("servers", "ip=? AND port=?", h["ip"], h["port"]) {
			return fmt.Errorf("A server with IP/domain %s and SSH port %s already exists on this instance. Remove it first.", h["ip"], store.String(h["port"]))
		}
		if preserve && db.Value("SELECT 1 FROM servers WHERE uuid=?", h["uuid"]) != nil {
			return fmt.Errorf("A server with UUID %s already exists on this instance. Delete/transfer it first, or import with preserve_uuids=false.", h["uuid"])
		}
		key := db.One("private_keys", "team_id=? AND fingerprint=?", team, sshkey.Fingerprint(material))
		if key == nil {
			name := store.String(k["name"])
			if name == "" {
				name = "Imported transfer key"
			}
			key = db.New("private_keys", payload{"name": name, "private_key": material, "team_id": team, "description": k["description"], "is_git_related": store.ToBool(k["is_git_related"])}).With("legacy", true)
			if preserve && k["uuid"] != nil && db.Value("SELECT 1 FROM private_keys WHERE uuid=?", k["uuid"]) == nil {
				key.Set("uuid", k["uuid"])
			}
			db.Save(key)
		}
		host := createHost(db, team, key, b, preserve, adopt)
		imp = importer{db: db, host: host, preserve: preserve, adopt: adopt, adoption: map[int64]string{}, icons: map[*store.Row]payload{},
			records: map[string]*store.Row{"servers:" + store.String(h["uuid"]): host, "private_keys:" + store.String(k["uuid"]): key}}
		imp.destinations(b)
		if e := imp.workloads(b); e != nil {
			return e
		}
		imp.security(b)
		meta := maps.Clone(host.Map("server_metadata"))
		transfer := maps.Clone(object(meta["transfer"]))
		check := []any{}
		for _, r := range imp.gitCheck {
			check = append(check, r.UUID())
		}
		transfer["git_source_applications"] = check
		meta["transfer"] = transfer
		db.Update(host, payload{"server_metadata": meta})
		result["server_uuid"], result["private_key_uuid"], result["dry_run"] = host.UUID(), key.UUID(), false
		return nil
	})
	if err != nil {
		return nil, err
	}
	for id, previous := range imp.adoption {
		record := a.DB.Find("managed_dns_records", id)
		if record == nil {
			continue
		}
		if err := dns.AdoptRecord(ctx, a, record, previous); err != nil {
			imp.warn("DNS record %s: this instance could not take ownership; it will not change or delete it.", record.Str("name"))
		}
	}
	for project, icon := range imp.icons {
		data, err := base64.StdEncoding.DecodeString(store.String(icon["content_base64"]))
		why := ""
		switch {
		case err != nil || len(data) == 0:
			why = "its content is not valid"
		case len(data) > maxProjectIcon:
			why = "it is larger than 2 MB"
		case http.DetectContentType(data) != "image/jpeg":
			why = "it is not a JPEG image"
		case a.SaveProjectIcon == nil || a.SaveProjectIcon(project, data) != nil:
			why = "the icon storage of this instance is not available"
		}
		if why != "" {
			imp.warn("The icon of project %s was not imported, because %s. Upload it again in the project settings.", project.Str("name"), why)
		}
	}
	host := a.DB.Find("servers", imp.host.ID())
	claim, err := Claim(ctx, a, host)
	if err != nil {
		imp.warn("Server imported, but automatic claim failed: %s", err.Error())
	} else {
		result["claimed"], result["claim"] = true, claim
		result["server_url"] = instanceAddress(a) + "/server/" + host.UUID()
		a.Jobs.Push("validate_and_install_server", payload{"server": host.ID()})
		if a.Jobs.Has("notify") {
			steps := len(list(FinishState(a.DB.Find("servers", host.ID()))["items"]))
			a.Jobs.Push("notify", payload{"team": team, "event": "general_notification", "message": fmt.Sprintf("Server '%s' was transferred to this instance. Open the server to finish the transfer: %d steps to check.", host.Str("name"), steps)})
		}
	}
	for _, text := range imp.warnings {
		if known := result["warnings"].([]string); !slices.Contains(known, text) {
			result["warnings"] = append(known, text)
		}
	}
	return result, nil
}
