package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"jangada/internal/access"
	"jangada/internal/app"
	"jangada/internal/dns"
	"jangada/internal/remote"
	"jangada/internal/schedule"
	"jangada/internal/sshkey"
	"jangada/internal/store"
	"jangada/internal/valid"
	"maps"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
)

func MarkTransferred(a *app.App, s *store.Row, target, export string, marker bool) {
	meta := maps.Clone(s.Map("server_metadata"))
	if meta == nil {
		meta = map[string]any{}
	}
	t, _ := meta["transfer"].(map[string]any)
	t = maps.Clone(t)
	if t == nil {
		t = map[string]any{}
	}
	t["status"] = "transferred"
	t["target_instance_url"] = target
	t["claimed_by_marker"] = marker
	t["transferred_at"] = store.Now().UTC().Format(time.RFC3339)
	if export != "" {
		t["export_id"] = export
	}
	delete(t, "finish")
	delete(t, "taken_back_at")
	delete(t, "owner_marker_conflict")
	meta["transfer"] = t
	a.DB.Tx(func(db *store.DB) error {
		t["parked_dns_record_ids"] = append(list(t["parked_dns_record_ids"]), dns.Park(db, s)...)
		db.Update(app.SettingsOf(db, s), map[string]any{"force_disabled": true, "is_sentinel_enabled": false})
		db.Update(s, map[string]any{"server_metadata": meta})
		return nil
	})
	a.DropConnection(s.ID())
}
func released(a *app.App, s *store.Row, raw string) bool {
	t, _ := s.Map("server_metadata")["transfer"].(map[string]any)
	if s.ID() == 0 || t["status"] != "claimed" {
		return false
	}
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) != nil {
		return false
	}
	claim, _ := t["claim"].(map[string]any)
	id, _ := m["claim_id"].(string)
	if id == "" || id == claim["claim_id"] {
		return false
	}
	address, _ := m["instance_url"].(string)
	u, e := url.Parse(address)
	ours := store.ParseTime(store.String(claim["claimed_at"]))
	theirs := store.ParseTime(store.String(m["claimed_at"]))
	if e != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || ours.IsZero() || !theirs.After(ours) {
		return false
	}
	MarkTransferred(a, s, strings.TrimRight(address, "/"), "", true)
	return true
}

func BundleErrors(b map[string]any) []string {
	var errs []string
	if b["schema_version"] == nil {
		errs = append(errs, "Missing schema_version.")
	} else if store.ToInt(b["schema_version"]) != 1 {
		errs = append(errs, "Unsupported schema_version "+store.String(b["schema_version"])+". Expected 1.")
	}
	v, _ := b["coolify_version"].(string)
	if v == "" {
		errs = append(errs, "Missing coolify_version. Export the server again with Coolify "+app.Version+" or newer.")
	}
	if newerVersion(v, app.Version) {
		errs = append(errs, fmt.Sprintf("This bundle was exported from Coolify %s. Upgrade this instance (Jangada %s) to %s or newer before you import it.", v, app.Version, v))
	}
	if id, _ := b["export_id"].(string); id == "" {
		errs = append(errs, "Missing export_id.")
	}
	if h, ok := b["server"].(map[string]any); !ok {
		errs = append(errs, "Missing server payload.")
	} else {
		for _, k := range strings.Fields("uuid name ip port user") {
			if _, ok := h[k]; !ok {
				errs = append(errs, "Missing server."+k+".")
			}
		}
	}
	if key, ok := b["private_key"].(map[string]any); !ok {
		errs = append(errs, "Missing private_key payload.")
	} else if store.String(key["private_key"]) == "" {
		errs = append(errs, "Missing private_key.private_key material.")
	}
	for _, k := range []string{"destinations", "projects"} {
		if _, ok := b[k].([]any); !ok {
			errs = append(errs, "Missing "+k+" array.")
		}
	}
	return append(errs, transferFieldErrors(b)...)
}

const transferSettings = "ssh_host_key ssh_host_key_trusted_at is_ssh_host_key_check_enforced is_terminal_enabled is_metrics_enabled is_swarm_manager is_swarm_worker public_ipv4 public_ipv6 patch_check_frequency is_auto_security_updates_enabled auto_security_updates_time server_disk_usage_check_frequency docker_cleanup_frequency"

var transferPorts = regexp.MustCompile(`^(?:(?:[0-9.]+|\[[a-fA-F0-9:]+\]):)?(?:(?:[0-9]+(?:-[0-9]+)?)?:)?[0-9]+(?:-[0-9]+)?(?:/(?:udp|tcp|sctp))?$`)
var certificateName = regexp.MustCompile(`^(?:\*\.)?[A-Za-z0-9_][A-Za-z0-9_.-]*$`)

func transferFieldErrors(b payload) []string {
	var errs []string
	bad := func(field string) { errs = append(errs, "Invalid "+field+" in transfer bundle.") }
	if len(list(b["warnings"])) > 1000 {
		bad("warnings")
	}
	checkIDs := func(m payload) {
		for key, id := range m {
			if id != nil && (key == "uuid" || strings.HasSuffix(key, "_uuid")) && !transferID.MatchString(store.String(id)) {
				bad(key)
			}
		}
	}
	for _, key := range []string{"server", "private_key"} {
		checkIDs(object(b[key]))
	}
	for _, entry := range list(b["destinations"]) {
		dest := object(entry)
		checkIDs(dest)
		if dest["network"] != nil && !valid.NetworkPattern.MatchString(store.String(dest["network"])) {
			bad("network")
		}
	}
	checkURL := func(m payload, key string) {
		if raw := store.String(m[key]); raw != "" {
			u, err := url.Parse(raw)
			if err != nil || u.Hostname() == "" || u.User != nil || u.Scheme != "https" && u.Scheme != "http" {
				bad(key)
			}
		}
	}
	for _, provider := range []string{"github_apps", "gitlab_apps", "gitea_apps"} {
		for _, entry := range list(b[provider]) {
			checkURL(object(entry), "html_url")
			checkURL(object(entry), "api_url")
		}
	}
	proxy := object(object(b["server"])["proxy"])
	checkURL(proxy, "redirect_url")
	if hash := store.String(proxy["last_saved_settings"]); hash != "" && strings.Trim(hash, "0123456789abcdefABCDEF") != "" {
		bad("last_saved_settings")
	}
	st := object(object(b["server"])["settings"])
	for _, field := range []string{"server_disk_usage_check_frequency", "docker_cleanup_frequency", "patch_check_frequency"} {
		if st[field] != nil {
			if _, err := schedule.Parse(store.String(st[field])); err != nil {
				bad(field)
			}
		}
	}
	if raw := st["auto_security_updates_time"]; raw != nil {
		if _, err := time.Parse("15:04", store.String(raw)); err != nil {
			bad("auto_security_updates_time")
		}
	}
	for field := range valid.Check(st, valid.Rules{"public_ipv4": {"nullable", "ipv4"}, "public_ipv6": {"nullable", "ipv6"}}) {
		bad(field)
	}
	for _, backup := range list(b["volume_backups"]) {
		for _, id := range list(object(backup)["s3_storage_uuids"]) {
			if !transferID.MatchString(store.String(id)) {
				bad("s3_storage_uuids")
			}
		}
	}
	for _, item := range list(b["s3_storages"]) {
		s := object(item)
		u, err := url.Parse(store.String(s["endpoint"]))
		sftp := s["type"] == "sftp"
		if !sftp && !valid.Bucket(store.String(s["bucket"])) {
			bad("bucket")
		}
		if err != nil || u.User != nil || u.Hostname() == "" || sftp && u.Scheme != "sftp" || !sftp && u.Scheme != "https" && u.Scheme != "http" {
			bad("endpoint")
			continue
		}
		host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		if ip, e := netip.ParseAddr(host); host == "localhost" || strings.HasSuffix(host, ".localhost") || e == nil && !dns.PublicAddress(ip) {
			bad("endpoint")
		}
	}
	for _, item := range list(b["ssl_certificates"]) {
		cert := object(item)
		for _, field := range []string{"ssl_certificate", "ssl_private_key"} {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(store.String(cert[field]))), "file:") {
				bad(field)
			}
		}
		if cn := cert["common_name"]; cn != nil && !certificateName.MatchString(store.String(cn)) && !(cert["is_ca_certificate"] == true && cn == "Coolify CA Certificate") {
			bad("common_name")
		}
		if raw := cert["subject_alternative_names"]; raw != nil {
			names, ok := raw.([]any)
			if !ok {
				bad("subject_alternative_names")
			}
			for _, v := range names {
				kind, name, _ := strings.Cut(store.String(v), ":")
				_, e := netip.ParseAddr(name)
				if !(kind == "IP" && e == nil || kind == "DNS" && certificateName.MatchString(name)) {
					bad("subject_alternative_names")
				}
			}
		}
	}
	for _, project := range list(b["projects"]) {
		for _, env := range list(object(project)["environments"]) {
			checkIDs(object(project))
			checkIDs(object(env))
			for _, kind := range []string{"applications", "services", "databases"} {
				for _, item := range list(object(env)[kind]) {
					m := object(item)
					checkIDs(m)
					if fqdn := object(m["attributes"])["fqdn"]; fqdn != nil && len(valid.DomainErrors(fqdn)) > 0 {
						bad("fqdn")
					}
					for _, task := range list(m["scheduled_tasks"]) {
						if _, err := schedule.Parse(store.String(object(task)["frequency"])); err != nil {
							bad("frequency")
						}
					}
					for _, volume := range list(m["persistent_storages"]) {
						for _, field := range []string{"mount_path", "host_path"} {
							if path := store.String(object(volume)[field]); path != "" && valid.ShellPath(path, field) != nil {
								bad(field)
							}
						}
					}
					if kind == "services" {
						for _, collection := range []string{"applications", "databases"} {
							for _, child := range list(m[collection]) {
								for _, record := range []payload{object(child), object(object(child)["attributes"])} {
									if name := record["name"]; name != nil && !valid.ContainerPattern.MatchString(store.String(name)) {
										bad("name")
									}
								}
							}
						}
					}
				}
			}
			for _, db := range list(object(env)["databases"]) {
				attrs := object(object(db)["attributes"])
				if raw := attrs["ports_mappings"]; raw != nil {
					value, ok := raw.(string)
					if !ok || strings.ContainsAny(value, "\r\n") {
						bad("ports_mappings")
						continue
					}
					for _, mapping := range strings.Split(value, ",") {
						if port := strings.TrimSpace(mapping); port != "" && !transferPorts.MatchString(port) {
							bad("ports_mappings")
							break
						}
					}
				}
				if len(valid.Check(attrs, valid.Rules{"public_port": {"nullable", "integer", "between:1,65535"}})) > 0 {
					bad("public_port")
				}
			}
			for _, app := range list(object(env)["applications"]) {
				attrs := object(object(app)["attributes"])
				for field := range valid.Check(attrs, valid.Rules{
					"http_basic_auth_bcrypt_cost":          {"nullable", "integer", "between:4,14"},
					"http_basic_auth_argon2id_memory_cost": {"nullable", "integer", "between:8192,262144"},
					"http_basic_auth_argon2id_time_cost":   {"nullable", "integer", "between:1,12"},
				}) {
					bad(field)
				}
				for _, entry := range append([]any{attrs}, list(object(app)["previews"])...) {
					raw := object(entry)["docker_compose_domains"]
					if raw == nil || raw == "" || raw == "[]" {
						continue
					}
					domains := object(raw)
					if domains == nil && json.Unmarshal([]byte(store.String(raw)), &domains) != nil {
						bad("docker_compose_domains")
						continue
					}
					for _, service := range domains {
						if domain := object(service)["domain"]; domain != nil && len(valid.DomainErrors(domain)) > 0 {
							bad("docker_compose_domains")
						}
					}
				}
			}
		}
	}
	return errs
}

func PreviewBundle(db *store.DB, b map[string]any, preserve bool) map[string]any {
	h := b["server"].(map[string]any)
	k := b["private_key"].(map[string]any)
	created := map[string]int{}
	for _, name := range strings.Fields("projects environments applications databases services destinations private_keys github_apps gitlab_apps gitea_apps s3_storages cloud_provider_tokens integration_tokens managed_dns_records ssl_certificates image_scan_policies image_scan_ignores volume_backups previews") {
		items, _ := b[name].([]any)
		created[name] = len(items)
	}
	created["private_keys"] = max(1, created["private_keys"])
	for _, project := range b["projects"].([]any) {
		p, _ := project.(map[string]any)
		envs, _ := p["environments"].([]any)
		created["environments"] += len(envs)
		for _, env := range envs {
			e, _ := env.(map[string]any)
			for _, name := range []string{"applications", "services", "databases"} {
				items, _ := e[name].([]any)
				created[name] += len(items)
			}
		}
	}
	warnings := []string{}
	if created["destinations"] == 0 {
		warnings = append(warnings, "Bundle has no destinations; a default destination will be used.")
	}
	var uuid any
	if preserve {
		uuid = h["uuid"]
		if db.Exists("servers", "uuid=?", uuid) {
			warnings = append(warnings, "A server with UUID "+store.String(uuid)+" already exists on this instance.")
		}
	}
	if db.Exists("servers", "ip=? AND port=?", h["ip"], h["port"]) {
		warnings = append(warnings, "A server with IP/domain "+store.String(h["ip"])+" and SSH port "+store.String(h["port"])+" already exists on this instance.")
	}
	return map[string]any{"dry_run": true, "warnings": warnings, "server_uuid": uuid, "private_key_uuid": k["uuid"], "created": created, "preserved_uuids": preserve, "export_id": b["export_id"], "claimed": false, "claim": nil, "checklist": []string{}}
}

var transferID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

func Archive(db *store.DB, team int64, uuid string) *store.Row {
	h := db.One("servers", "uuid=? AND team_id=? AND id<>0", uuid, team)
	if h != nil && Transferred(h) {
		return h
	}
	return nil
}

// Deleting the local archive must never enqueue removal of containers on the host.
func replaceArchive(db *store.DB, h *store.Row) {
	for _, table := range access.ResourceTables {
		for _, r := range serverResources(db, h, table, true) {
			db.Exec("DELETE FROM managed_dns_record_references WHERE resource_type=? AND resource_id=?", app.Class(table), r.ID())
			if table == "services" {
				db.Exec("DELETE FROM managed_dns_record_references WHERE resource_type=? AND resource_id IN (SELECT id FROM service_applications WHERE service_id=?)", app.Class("service_applications"), r.ID())
			}
			app.PurgeResource(db, r)
		}
	}
	db.Exec("DELETE FROM managed_dns_record_references WHERE resource_type=? AND resource_id=?", app.Class("servers"), h.ID())
	db.Exec("DELETE FROM additional_destinations WHERE server_id=?", h.ID())
	db.Purge(h)
}

func ImportHost(ctx context.Context, a *app.App, team int64, b map[string]any, preserve bool) (map[string]any, error) {
	result := PreviewBundle(a.DB, b, preserve)
	h, k := object(b["server"]), object(b["private_key"])
	for _, section := range strings.Fields("team_shared_environment_variables") {
		if len(list(b[section])) > 0 || len(object(b[section])) > 0 {
			return nil, fmt.Errorf("Import of %s is not supported. No records were created.", section)
		}
	}
	if len(list(b["private_keys"])) > 1000 || len(list(b["destinations"])) > 1000 {
		return nil, errors.New("Unsupported transfer bundle size.")
	}
	material := store.String(k["private_key"])
	if why := sshkey.Check(material, true); why != "" {
		return nil, errors.New(why)
	}
	for _, id := range []any{h["uuid"], k["uuid"], b["export_id"]} {
		if id != nil && !transferID.MatchString(store.String(id)) {
			return nil, errors.New("Invalid transfer identifier.")
		}
	}
	for _, value := range list(b["destinations"]) {
		d := object(value)
		if d == nil || d["uuid"] != nil && !transferID.MatchString(store.String(d["uuid"])) || d["network"] != nil && !valid.NetworkPattern.MatchString(store.String(d["network"])) || d["type"] != nil && d["type"] != "swarm" && d["type"] != "standalone" {
			return nil, errors.New("Invalid destination in transfer bundle.")
		}
	}
	var host *store.Row
	err := a.DB.Tx(func(db *store.DB) error {
		if preserve {
			if archive := Archive(db, team, store.String(h["uuid"])); archive != nil {
				replaceArchive(db, archive)
				result["warnings"] = []string{}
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
			key = db.New("private_keys", map[string]any{"name": name, "private_key": material, "team_id": team, "description": k["description"]}).With("legacy", true)
			if preserve && k["uuid"] != nil && db.Value("SELECT 1 FROM private_keys WHERE uuid=?", k["uuid"]) == nil {
				key.Set("uuid", k["uuid"])
			}
			db.Save(key)
		}
		role := store.String(h["server_role"])
		if role != "deployment" && role != "build" && role != "both" {
			role = "both"
			if store.ToBool(h["is_build_server"]) {
				role = "build"
			}
		}
		user := store.String(h["user"])
		if user == "" {
			user = "root"
		}
		name := store.String(h["name"])
		if name == "" {
			name = store.NewID()
		}
		transfer := map[string]any{"status": "imported", "export_id": b["export_id"], "imported_at": store.Now().UTC().Format(time.RFC3339)}
		values := map[string]any{"team_id": team, "name": name, "description": h["description"], "ip": h["ip"], "port": h["port"], "user": user, "private_key_id": key.ID(), "server_metadata": map[string]any{"transfer": transfer}}
		if preserve {
			values["uuid"] = h["uuid"]
		}
		proxy := object(h["proxy"])
		if typ := proxy["type"]; typ == "TRAEFIK" || typ == "CADDY" || typ == "NONE" {
			values["proxy"] = map[string]any{"type": typ, "status": "exited", "redirect_enabled": proxy["redirect_enabled"]}
		}
		host = db.Create("servers", values)
		st := app.SettingsOf(db, host)
		settings := map[string]any{"is_reachable": false, "is_usable": false, "force_disabled": false, "is_sentinel_enabled": false, "server_role": role, "is_build_server": role == "build"}
		for _, field := range strings.Fields(transferSettings) {
			if v, ok := object(h["settings"])[field]; ok {
				settings[field] = v
			}
		}
		db.Update(st, settings)
		imp := importer{db, host, preserve, map[string]*store.Row{"servers:" + store.String(h["uuid"]): host, "private_keys:" + store.String(k["uuid"]): key}}
		defaultDest := db.One("standalone_dockers", "server_id=?", host.ID())
		for _, value := range list(b["destinations"]) {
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
			vals := map[string]any{"name": name, "network": network, "server_id": host.ID()}
			if preserve && d["uuid"] != nil && db.ByUUID(table, d["uuid"]) == nil {
				vals["uuid"] = d["uuid"]
			}
			var dest *store.Row
			if table == "standalone_dockers" && defaultDest != nil {
				dest = defaultDest
				db.Update(defaultDest, vals)
				defaultDest = nil
			} else {
				dest = db.Create(table, vals)
			}
			imp.records["dest:"+store.String(d["uuid"])] = dest
		}
		if e := imp.workloads(b); e != nil {
			return e
		}
		imp.security(b, result)
		result["server_uuid"] = host.UUID()
		result["private_key_uuid"] = key.UUID()
		result["dry_run"] = false
		return nil
	})
	if err != nil {
		return nil, err
	}
	claim, err := Claim(ctx, a, host)
	if err != nil {
		result["warnings"] = append(result["warnings"].([]string), "Server imported, but automatic claim failed: "+err.Error())
		return result, nil
	}
	result["claimed"] = true
	result["claim"] = claim
	result["server_url"] = store.String(object(claim["claim"])["instance_url"]) + "/server/" + host.UUID()
	a.Jobs.Push("validate_and_install_server", map[string]any{"server": host.ID()})
	return result, nil
}

func Claim(ctx context.Context, a *app.App, h *store.Row) (map[string]any, error) {
	if h.ID() == 0 {
		return nil, errors.New("Cannot claim the Jangada host itself.")
	}
	address := a.Settings().Str("fqdn")
	if address == "" {
		address = a.URL
	}
	address = strings.TrimRight(address, "/")
	if address == "" {
		return nil, errors.New("Instance URL (FQDN or APP_URL) must be set before claiming a server.")
	}
	meta := maps.Clone(h.Map("server_metadata"))
	if meta == nil {
		meta = map[string]any{}
	}
	t := maps.Clone(object(meta["transfer"]))
	if t == nil {
		t = map[string]any{}
	}
	now := store.Now().UTC().Format(time.RFC3339)
	claim := map[string]any{"claim_id": store.NewID(), "instance_url": address, "server_uuid": h.UUID(), "claimed_at": now}
	marker, _ := json.Marshal(claim)
	claim["export_id"] = t["export_id"]
	claim["team_id"] = h.Int("team_id")
	claim["schema_version"] = 1
	if err := remote.WriteOwnership(ctx, a.Remote, h, string(marker)); err != nil {
		return nil, err
	}
	parked := list(t["parked_dns_record_ids"])
	delete(t, "parked_dns_record_ids")
	t["status"] = "claimed"
	t["finish"] = newChecklist(a.DB, h)
	t["claimed_at"] = now
	t["claim"] = claim
	delete(t, "owner_marker_conflict")
	delete(t, "claimed_by_marker")
	meta["transfer"] = t
	err := a.DB.Tx(func(db *store.DB) error {
		token := app.NewSentinelToken(db, h)
		db.Update(app.SettingsOf(db, h), map[string]any{"sentinel_custom_url": address, "sentinel_token": token, "is_sentinel_enabled": true, "force_disabled": false})
		db.Update(h, map[string]any{"server_metadata": meta})
		return nil
	})
	if err != nil {
		return nil, err
	}
	var pending []any
	for _, id := range parked {
		if r := a.DB.One("managed_dns_records", "id = ? AND team_id = ? AND owned = 0", id, h.Int("team_id")); r != nil {
			if err := dns.AdoptRecord(ctx, a, r, ""); err != nil {
				pending = append(pending, r.UUID())
			}
		}
	}
	return map[string]any{"server_uuid": h.UUID(), "claim": claim, "message": "This Jangada instance now manages the server.", "unclaimed_dns_records": pending}, nil
}
