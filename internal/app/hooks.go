package app

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/sshkey"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

// Secret returns random letters and digits, as Str::random does.
func Secret(n int) string { return store.RandomString(n, letters) }

var (
	postgresMajor = regexp.MustCompile(`(?i):(?:pg)?(\d+)`)
	sharedValue   = regexp.MustCompile(`(?s)^\{\{\s*(?:team|project|environment|server)\..*\}\}$`)
)

// databaseVolumes are the name prefix and mount path of the volumes that a new database gets.
var databaseVolumes = map[string][][2]string{
	"standalone_mysqls":      {{"mysql-data", "/var/lib/mysql"}},
	"standalone_mariadbs":    {{"mariadb-data", "/var/lib/mysql"}},
	"standalone_redis":       {{"redis-data", "/data"}},
	"standalone_keydbs":      {{"keydb-data", "/data"}},
	"standalone_dragonflies": {{"dragonfly-data", "/data"}},
	"standalone_clickhouses": {{"clickhouse-data", "/var/lib/clickhouse"}},
	"standalone_mongodbs":    {{"mongodb-configdb", "/data/configdb"}, {"mongodb-db", "/data/db"}},
	"standalone_sqlites":     {{"sqlite-data", "/var/lib/sqlite"}},
}

func on(db *store.DB, table string, e store.Event, f func(*store.DB, *store.Row)) {
	db.On(table, func(d *store.DB, got store.Event, r *store.Row) {
		if got == e {
			f(d, r)
		}
	})
}

// hooks keep the rows that belong together in step, as the model events of Coolify do.
func (a *App) hooks() {
	db := a.DB
	for _, t := range []string{"scheduled_task_executions", "scheduled_database_backup_executions", "scheduled_volume_backup_executions"} {
		on(db, t, store.Saving, func(_ *store.DB, r *store.Row) {
			if !r.Stored && r.Null("worker_host") {
				host, _ := os.Hostname()
				r.Set("worker_host", host)
			}
		})
	}
	for _, t := range strings.Fields(`standalone_mysqls teams standalone_sqlites servers standalone_redis tags applications standalone_dragonflies standalone_mongodbs
		scheduled_tasks standalone_postgresqls s3_storages standalone_keydbs services standalone_dockers standalone_mariadbs projects standalone_clickhouses environments private_keys`) {
		on(db, t, store.Saving, func(_ *store.DB, r *store.Row) {
			for _, c := range []string{"name", "description"} {
				if r.Has(c) && !r.Null(c) && (!r.Stored || r.Dirty(c)) {
					r.Set(c, StripTags(r.Str(c)))
				}
			}
		})
	}
	on(db, "tags", store.Saving, func(_ *store.DB, r *store.Row) { r.Set("name", strings.ToLower(r.Str("name"))) })
	on(db, "environments", store.Saving, func(_ *store.DB, r *store.Row) {
		r.Set("name", strings.ReplaceAll(strings.TrimSpace(strings.ToLower(r.Str("name"))), "/", "-"))
	})
	on(db, "teams", store.Created, func(d *store.DB, r *store.Row) {
		for _, kind := range []string{"email", "discord", "slack", "telegram", "pushover", "webhook"} {
			d.Create(kind+"_notification_settings", map[string]any{"team_id": r.ID()})
		}
	})
	on(db, "teams", store.Deleting, DeleteTeamRecords)
	on(db, "users", store.Saving, func(_ *store.DB, r *store.Row) { r.Set("email", strings.ToLower(r.Str("email"))) })
	on(db, "users", store.Created, a.userCreated)
	on(db, "projects", store.Created, func(d *store.DB, r *store.Row) {
		d.Create("project_settings", map[string]any{"project_id": r.ID()})
		d.Create("environments", map[string]any{"name": "production", "project_id": r.ID()})
	})
	on(db, "projects", store.Deleting, func(d *store.DB, r *store.Row) {
		for _, e := range d.All("environments", "project_id = ?", r.ID()) {
			d.Delete(e)
		}
		d.Exec("DELETE FROM project_settings WHERE project_id = ?", r.ID())
		d.Exec("DELETE FROM shared_environment_variables WHERE project_id = ?", r.ID())
	})
	on(db, "environments", store.Deleting, func(d *store.DB, r *store.Row) {
		d.Exec("DELETE FROM shared_environment_variables WHERE environment_id = ?", r.ID())
	})
	a.serverHooks()
	a.keyHooks()
	a.applicationHooks()
	a.databaseHooks()
	a.variableHooks()
	on(db, "local_file_volumes", store.Saving, func(_ *store.DB, r *store.Row) {
		if !r.Stored || r.Dirty("fs_path") {
			r.Set("fs_path_hash", fmt.Sprintf("%x", sha256.Sum256([]byte(r.Str("fs_path")))))
		}
	})
	on(db, "s3_storages", store.Saving, func(_ *store.DB, r *store.Row) {
		if !r.Null("key") {
			r.Set("key", strings.TrimSpace(r.Str("key")))
		}
		r.Set("secret", strings.TrimSpace(r.Str("secret")))
	})
	on(db, "scheduled_tasks", store.Saving, func(_ *store.DB, r *store.Row) {
		if r.Dirty("enabled") && r.Bool("enabled") {
			r.Fill(map[string]any{"consecutive_failures": 0, "failing_since": nil, "disabled_reason": nil})
		}
	})
	on(db, "application_deployment_queues", store.Saving, func(_ *store.DB, r *store.Row) {
		if r.Dirty("status") && r.Null("finished_at") && slices.Contains([]string{"finished", "failed", "cancelled-by-user"}, r.Str("status")) {
			r.Set("finished_at", store.Now())
		}
	})
	for _, t := range strings.Fields(`teams applications standalone_postgresqls services standalone_mysqls standalone_sqlites github_apps servers projects standalone_redis
		standalone_dragonflies tags s3_storages standalone_clickhouses standalone_mongodbs environment_variables gitea_apps gitlab_apps standalone_mariadbs
		standalone_keydbs environments shared_environment_variables private_keys local_file_volumes local_persistent_volumes service_applications service_databases application_settings standalone_dockers swarm_dockers`) {
		db.On(t, a.auditRow)
	}
	// Open pages load the state again when a row of their team changes.
	for _, t := range append([]string{"servers", "projects", "environments", "service_applications", "service_databases", "application_previews", "application_deployment_queues"}, access.ResourceTables...) {
		db.On(t, func(d *store.DB, e store.Event, r *store.Row) {
			if e == store.Saving || e == store.Purging {
				return
			}
			if team, ok := a.TeamOf(d, r); ok {
				m := Message{Team: team, Type: t}
				if r.Has("uuid") {
					m.UUID = r.UUID()
				}
				d.AfterCommit(func() { a.Events.Send(m) })
			}
		})
	}
}

var Announcements = map[string]struct{ Title, Body string }{
	"4.7.13": {"Safer database imports", "For a 5 GiB backup, allow 11 GiB of free space in both /tmp and the Docker data directory. A dot beside Deployment Logs indicates queued or running deployments. Filter API and MCP logs by time to investigate a crash."},
}

func DismissAnnouncement(d *store.DB, id int64) {
	if _, ok := Announcements[Version]; ok {
		d.Exec("INSERT OR IGNORE INTO user_changelog_reads(user_id,release_tag,read_at) VALUES(?,?,?)", id, "announcement:"+Version, store.Now())
	}
}

func (a *App) userCreated(d *store.DB, u *store.Row) {
	PersonalTeam(d, u)
	DismissAnnouncement(d, u.ID())
}

// PersonalTeam makes the user the owner of a new team. The first user gets the root team.
func PersonalTeam(d *store.DB, u *store.Row) int64 {
	team := map[string]any{"name": PersonalTeamName(u.Str("name")), "personal_team": true, "show_boarding": true}
	var t *store.Row
	if u.ID() == 0 {
		team["name"] = "Root Team"
		if t = d.Find("teams", 0); t != nil {
			d.Update(t, team)
		} else {
			team["id"] = 0
		}
	}
	if t == nil {
		t = d.Create("teams", team)
	}
	d.Exec("INSERT INTO team_user (team_id, user_id, role, created_at, updated_at) VALUES (?,?,'owner',?,?) ON CONFLICT (team_id, user_id) DO UPDATE SET role = 'owner'",
		t.ID(), u.ID(), store.Now(), store.Now())
	return t.ID()
}

var badNameLetters = regexp.MustCompile(`[^\p{L}\p{M}\p{N}\s\-_.@/&()#,:+]`)

func PersonalTeamName(user string) string {
	name := []rune(badNameLetters.ReplaceAllString(StripTags(user), ""))
	if s := strings.TrimSpace(string(name[:min(len(name), 250)])); s != "" {
		return s + " Team"
	}
	return "Personal Team"
}

func DeleteTeamRecords(d *store.DB, t *store.Row) {
	d.Exec("DELETE FROM personal_access_tokens WHERE team_id = ?", t.ID())
	for _, table := range []string{"github_apps", "gitlab_apps", "gitea_apps"} {
		for _, s := range d.All(table, "team_id = ?", t.ID()) {
			if s.Bool("is_system_wide") {
				d.Update(s, map[string]any{"team_id": 0})
			} else {
				d.Delete(s)
			}
		}
	}
	for _, table := range []string{"private_keys", "tags", "shared_environment_variables", "s3_storages"} {
		for _, r := range d.All(table, "team_id = ?", t.ID()) {
			d.Delete(r)
		}
	}
	d.Exec("DELETE FROM image_scan_policies WHERE scope_type = ? AND scope_id = ?", Class("teams"), t.ID())
	d.Exec("DELETE FROM image_scan_ignores WHERE team_id = ?", t.ID())
}

const placeholderIP = "1.2.3.4"

func (a *App) serverHooks() {
	db := a.DB
	on(db, "servers", store.Saving, func(_ *store.DB, r *store.Row) {
		if r.Dirty("user") {
			r.Set("user", strings.TrimSpace(r.Str("user")))
		}
		if !r.Stored || r.Dirty("ip") {
			ip := strings.Trim(strings.TrimSpace(r.Str("ip")), "[]")
			if p, err := netip.ParseAddr(ip); err == nil {
				ip = p.String()
			}
			old := store.String(r.Original("ip"))
			r.Set("ip", ip)
			if r.Stored && old != ip && old != "" && old != placeholderIP && !r.Dirty("ip_previous") {
				r.Set("ip_previous", old)
			}
		}
		proxy := r.Map("proxy")
		if proxy == nil {
			proxy = map[string]any{}
		}
		if r.Stored && r.Dirty("proxy") && proxy["type"] != "TRAEFIK" {
			r.Set("detected_traefik_version", nil)
			r.Set("traefik_outdated_info", nil)
		}
		if proxy["redirect_enabled"] == nil {
			next := map[string]any{"redirect_enabled": true}
			for k, v := range proxy {
				if v != nil || k != "redirect_enabled" {
					next[k] = v
				}
			}
			r.Set("proxy", next)
		}
	})
	on(db, "servers", store.Created, func(d *store.DB, r *store.Row) {
		url := SentinelURL(d.Find("instance_settings", 0))
		if r.ID() == 0 {
			url = "http://coolify:8080"
		}
		d.Create("server_settings", map[string]any{"server_id": r.ID(), "sentinel_token": NewSentinelToken(d, r), "sentinel_custom_url": url})
		network := map[string]any{"name": "coolify", "network": "coolify", "server_id": r.ID()}
		if r.ID() == 0 {
			network["id"] = 0
		}
		d.Create("standalone_dockers", network)
		for _, v := range [][2]string{{"COOLIFY_SERVER_UUID", r.UUID()}, {"COOLIFY_SERVER_NAME", r.Str("name")}} {
			Mute(d).Create("shared_environment_variables", map[string]any{"key": v[0], "value": v[1], "type": "server", "server_id": r.ID(), "team_id": r.Get("team_id"), "is_literal": true})
		}
	})
	on(db, "servers", store.Updated, func(d *store.DB, r *store.Row) {
		if r.Dirty("ip") || r.Dirty("port") {
			d.Exec("UPDATE server_settings SET ssh_host_key = NULL,ssh_host_key_pending=NULL,ssh_host_key_source=NULL,ssh_host_key_trusted_at=NULL WHERE server_id = ?", r.ID())
		}
		if r.Dirty("ip") || r.Dirty("port") || r.Dirty("user") || r.Dirty("private_key_id") {
			d.AfterCommit(func() { a.DropConnection(r.ID()) })
		}
	})
	on(db, "servers", store.Purging, func(d *store.DB, r *store.Row) {
		d.Exec("DELETE FROM notification_throttles WHERE notifiable_type=? AND notifiable_id=?", Class("servers"), r.ID())
		for _, t := range []string{"standalone_dockers", "swarm_dockers", "github_runner_configs", "server_settings", "ssl_certificates", "github_runner_executions"} {
			d.Exec("DELETE FROM "+t+" WHERE server_id = ?", r.ID())
		}
		d.Exec("DELETE FROM image_scan_policies WHERE scope_type = ? AND scope_id = ?", Class("servers"), r.ID())
	})
	on(db, "servers", store.Deleting, func(d *store.DB, r *store.Row) {
		for _, q := range d.All("application_deployment_queues", "server_id = ? AND status = 'queued'", r.ID()) {
			d.Update(q, map[string]any{"status": "failed"})
		}
		d.AfterCommit(func() { a.DropConnection(r.ID()) })
	})
	on(db, "server_settings", store.Saving, func(_ *store.DB, r *store.Row) {
		if BuildOnly(r) {
			r.Fill(map[string]any{"is_metrics_enabled": false, "is_sentinel_enabled": false, "is_sentinel_debug_enabled": false})
		}
	})
	on(db, "server_settings", store.Updated, func(d *store.DB, r *store.Row) {
		if r.Dirty("is_cloudflare_tunnel") && !r.Dirty("ssh_host_key") {
			d.Exec("UPDATE server_settings SET ssh_host_key = NULL,ssh_host_key_pending=NULL,ssh_host_key_source=NULL,ssh_host_key_trusted_at=NULL WHERE id = ?", r.ID())
			d.AfterCommit(func() { a.DropConnection(r.Int("server_id")) })
		}
	})
}

// SentinelURL is the address that the agents on other servers report to, from the settings of the instance.
func SentinelURL(s *store.Row) any {
	switch {
	case !s.Blank("fqdn"):
		return s.Str("fqdn")
	case !s.Blank("public_ipv4"):
		return "http://" + s.Str("public_ipv4") + ":8000"
	case !s.Blank("public_ipv6"):
		return "http://" + URLHost(s.Str("public_ipv6")) + ":8000"
	}
	return nil
}

func (a *App) KeyPath(uuid string) string {
	return filepath.Join(a.DataDir, "ssh", "keys", "ssh_key@"+uuid)
}

func (a *App) keyHooks() {
	on(a.DB, "private_keys", store.Saving, func(d *store.DB, r *store.Row) {
		changed := !r.Stored || r.Dirty("private_key")
		key := sshkey.Format(r.Str("private_key"))
		r.Set("private_key", key)
		if changed {
			_, legacy := r.Extra["legacy"]
			delete(r.Extra, "legacy")
			if why := sshkey.Check(key, legacy); why != "" {
				panic(Invalid("private_key", why))
			}
			r.Set("fingerprint", sshkey.Fingerprint(key))
		}
		if r.Str("fingerprint") != "" && d.Exists("private_keys", "team_id = ? AND fingerprint = ? AND id IS NOT ?", r.Get("team_id"), r.Str("fingerprint"), r.Get("id")) {
			panic(Invalid("private_key", "This private key already exists."))
		}
	})
	write := func(d *store.DB, r *store.Row, created bool) {
		if err := a.StoreKey(r); err != nil {
			panic(fmt.Errorf("store SSH key: %w", err))
		}
		path := a.KeyPath(r.UUID())
		previous := store.String(r.Original("private_key"))
		d.OnRollback(func() {
			var err error
			if created {
				err = os.Remove(path)
			} else {
				err = writeKey(path, previous)
			}
			if err != nil {
				slog.Error("restore SSH key after rollback", "error", err)
			}
		})
		d.AfterCommit(func() {
			for _, id := range a.DB.Ints("SELECT id FROM servers WHERE private_key_id = ? AND deleted_at IS NULL", r.ID()) {
				a.DropConnection(id)
			}
		})
	}
	a.DB.On("private_keys", func(d *store.DB, e store.Event, r *store.Row) {
		if e == store.Created || e == store.Updated && r.Dirty("private_key") {
			write(d, r, e == store.Created)
		}
		if e == store.Deleting {
			d.AfterCommit(func() { os.Remove(a.KeyPath(r.UUID())) })
		}
	})
}

// StoreKey writes the key to disk, for git and ssh commands that need a file.
func (a *App) StoreKey(r *store.Row) error {
	a.KeyFiles.Lock()
	defer a.KeyFiles.Unlock()
	if r.UUID() == "" || strings.ContainsAny(r.UUID(), "/\\") {
		return fmt.Errorf("invalid key identifier")
	}
	path, key := a.KeyPath(r.UUID()), r.Str("private_key")
	if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() && info.Size() == int64(len(key)) {
		if data, err := os.ReadFile(path); err == nil && string(data) == key {
			if info.Mode().Perm() != 0600 {
				return os.Chmod(path, 0600)
			}
			return nil
		}
	}
	return writeKey(path, key)
}

func writeKey(path, key string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".key-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.WriteString(key)
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	data, err := os.ReadFile(file.Name())
	if err != nil {
		return err
	}
	if string(data) != key {
		return fmt.Errorf("SSH key verification failed")
	}
	return os.Rename(file.Name(), path)
}

// Domains returns the domains of an application or a part of a service, also those of its compose services.
func Domains(r *store.Row) []string {
	out := valid.DomainList(r.Str("fqdn"))
	if r.Has("docker_compose_domains") {
		compose := r.Get("docker_compose_domains")
		if s, ok := compose.(string); ok {
			json.Unmarshal([]byte(s), &compose)
		}
		if m, ok := compose.(map[string]any); ok {
			for _, entry := range m {
				out = append(out, valid.DomainList(ComposeDomain(entry))...)
			}
		}
	}
	return out
}

// ComposeDomain reads one entry of docker_compose_domains: a string, a list, or {"domain": ...}.
func ComposeDomain(entry any) string {
	switch x := entry.(type) {
	case string:
		return x
	case map[string]any:
		return ComposeDomain(x["domain"])
	case []any:
		var out []string
		for _, v := range x {
			if s := ComposeDomain(v); s != "" {
				out = append(out, s)
			}
		}
		return strings.Join(out, ",")
	}
	return ""
}

func normalizeDomains(r *store.Row) {
	fqdn, ports := valid.SplitPorts(r.Str("fqdn"), r.Map("domain_port_overrides"))
	r.Set("fqdn", nilIfEmpty(fqdn))
	if ports == nil {
		r.Set("domain_port_overrides", nil)
	} else {
		r.Set("domain_port_overrides", ports)
	}
	if r.Has("noindex_domains") && len(r.List("noindex_domains")) > 0 {
		r.Set("noindex_domains", valid.NoindexDomains(r.List("noindex_domains"), Domains(r)))
	}
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (a *App) applicationHooks() {
	db := a.DB
	on(db, "applications", store.Saving, func(d *store.DB, r *store.Row) {
		if !r.Stored {
			for _, p := range []string{"github", "gitlab", "bitbucket", "gitea"} {
				if r.Null("manual_webhook_secret_" + p) {
					r.Set("manual_webhook_secret_"+p, Secret(40))
				}
			}
			r.Set("compose_parsing_version", "5")
		}
		if r.Stored && (r.Dirty("environment_id") || r.Dirty("destination_id") || r.Dirty("destination_type")) && !r.Dirty("docker_compose") {
			r.Set("docker_compose", nil)
		}
		if r.Dirty("fqdn") {
			if r.Str("fqdn") == "" {
				r.Set("fqdn", nil)
			}
			if r.Str("build_pack") != "dockercompose" || !r.Blank("fqdn") {
				normalizeDomains(r)
			}
		}
		for _, c := range []string{"install_command", "build_command", "start_command", "base_directory", "publish_directory", "git_repository", "git_branch", "git_commit_sha"} {
			if r.Dirty(c) {
				r.Set(c, strings.TrimSpace(r.Str(c)))
			}
		}
		if r.Dirty("status") {
			r.Set("last_online_at", store.Now())
		}
		if r.Dirty("noindex_domains") && !r.Dirty("fqdn") {
			r.Set("noindex_domains", valid.NoindexDomains(r.List("noindex_domains"), Domains(r)))
		}
		if r.Dirty("custom_nginx_configuration") && r.Str("custom_nginx_configuration") == "" {
			r.Set("custom_nginx_configuration", nil)
		}
		if r.Dirty("custom_network_aliases") {
			r.Set("custom_network_aliases", aliases(NetworkAliases(r)))
		}
		if r.Stored && r.Dirty("build_pack") {
			switch r.Original("build_pack") {
			case "dockercompose":
				r.Fill(map[string]any{"docker_compose_domains": nil, "docker_compose_raw": nil, "docker_compose": nil})
				d.Exec(`DELETE FROM environment_variables WHERE resourceable_type = ? AND resourceable_id = ? AND (key LIKE 'SERVICE\_FQDN\_%' ESCAPE '\' OR key LIKE 'SERVICE\_URL\_%' ESCAPE '\')`, Class("applications"), r.ID())
			case "dockerfile":
				r.Fill(map[string]any{"dockerfile": nil, "dockerfile_location": nil, "dockerfile_target_build": nil, "custom_healthcheck_found": false})
			}
		}
	})
	on(db, "applications", store.Updated, func(d *store.DB, r *store.Row) {
		if r.Dirty("git_repository") || r.Dirty("source_id") || r.Dirty("source_type") {
			d.Exec("UPDATE application_previews SET is_same_repository = 0 WHERE application_id = ?", r.ID())
		}
	})
	on(db, "applications", store.Created, func(d *store.DB, r *store.Row) {
		d.Create("application_settings", map[string]any{"application_id": r.ID()})
		if r.Str("build_pack") == "nixpacks" {
			d.Create("environment_variables", map[string]any{"key": "NIXPACKS_NODE_VERSION", "value": "22", "is_buildtime": true, "is_runtime": false,
				"resourceable_type": Class("applications"), "resourceable_id": r.ID()})
		}
	})
	on(db, "applications", store.Purging, func(d *store.DB, r *store.Row) {
		d.Exec("DELETE FROM application_settings WHERE application_id = ?", r.ID())
		DeleteBelongings(d, r)
		d.Exec("DELETE FROM application_previews WHERE application_id = ?", r.ID())
		d.Exec("DELETE FROM application_deployment_queues WHERE application_id = ?", r.ID())
	})
	on(db, "application_previews", store.Saving, func(_ *store.DB, r *store.Row) {
		if r.Dirty("status") {
			r.Set("last_online_at", store.Now())
		}
		if r.Dirty("fqdn") {
			normalizeDomains(r)
		}
	})
	on(db, "service_applications", store.Saving, func(_ *store.DB, r *store.Row) {
		if r.Dirty("status") {
			r.Set("last_online_at", store.Now())
		}
		if r.Dirty("fqdn") {
			had := store.String(r.Original("fqdn")) != ""
			normalizeDomains(r)
			if statuses := r.Map("domain_dns_statuses"); len(statuses) > 0 {
				keep := map[string]any{}
				for _, key := range valid.DomainList(r.Str("fqdn")) {
					if state, ok := statuses[key]; ok {
						keep[key] = state
					}
				}
				r.Set("domain_dns_statuses", keep)
			}
			if !r.Blank("fqdn") {
				r.Set("is_domain_removed", false)
			} else if had {
				r.Set("is_domain_removed", true)
			}
		}
	})
	on(db, "service_databases", store.Saving, func(_ *store.DB, r *store.Row) {
		if r.Dirty("status") {
			r.Set("last_online_at", store.Now())
		}
	})
	for _, t := range []string{"service_applications", "service_databases"} {
		on(db, t, store.Deleting, func(d *store.DB, r *store.Row) { DeleteBelongings(d, r) })
	}
	on(db, "services", store.Saving, func(_ *store.DB, r *store.Row) {
		if !r.Stored {
			if r.Blank("name") {
				r.Set("name", "service-"+store.NewID())
			}
			r.Set("compose_parsing_version", "5")
		} else if (r.Dirty("environment_id") || r.Dirty("server_id")) && !r.Dirty("docker_compose") {
			r.Set("docker_compose", nil)
		}
	})
}

// NetworkAliases reads the JSON list stored in a text column by Coolify.
func NetworkAliases(r *store.Row) []string {
	var names []string
	raw := r.Str("custom_network_aliases")
	if raw != "" && json.Unmarshal([]byte(raw), &names) != nil {
		return strings.Split(raw, ",")
	}
	return names
}

func aliases(list []string) any {
	out := []any{}
	for _, s := range list {
		if s = strings.ReplaceAll(strings.TrimSpace(s), " ", "-"); s != "" && !slices.Contains(out, any(s)) {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// DeleteBelongings removes the volumes, files, variables, tasks, backups, and tags of a resource.
func DeleteBelongings(d *store.DB, r *store.Row) {
	class, id := Class(r.T.Name), r.ID()
	d.Exec("DELETE FROM local_persistent_volumes WHERE resource_type = ? AND resource_id = ?", class, id)
	d.Exec("DELETE FROM local_file_volumes WHERE resource_type = ? AND resource_id = ?", class, id)
	d.Exec("DELETE FROM environment_variables WHERE resourceable_type = ? AND resourceable_id = ?", class, id)
	d.Exec("DELETE FROM taggables WHERE taggable_type = ? AND taggable_id = ?", class, id)
	d.Exec("DELETE FROM scheduled_database_backups WHERE database_type = ? AND database_id = ?", class, id)
	d.Exec("DELETE FROM image_scan_policies WHERE scope_type = ? AND scope_id = ?", class, id)
	for _, t := range []string{"image_scans", "image_scan_ignores", "image_scan_notification_states"} {
		d.Exec("DELETE FROM "+t+" WHERE resource_type = ? AND resource_id = ?", class, id)
	}
	switch r.T.Name {
	case "applications":
		d.Exec("DELETE FROM scheduled_tasks WHERE application_id = ?", id)
	case "services":
		d.Exec("DELETE FROM scheduled_tasks WHERE service_id = ?", id)
	}
}

func (a *App) databaseHooks() {
	for _, t := range access.DatabaseTables {
		on(a.DB, t, store.Saving, func(_ *store.DB, r *store.Row) {
			if r.Dirty("status") {
				r.Set("last_online_at", store.Now())
			}
		})
		on(a.DB, t, store.Created, func(d *store.DB, r *store.Row) {
			volumes := databaseVolumes[t]
			if t == "standalone_postgresqls" {
				path := "/var/lib/postgresql/data"
				if m := postgresMajor.FindStringSubmatch(r.Str("image")); m != nil && store.ToInt(m[1]) >= 18 {
					path = "/var/lib/postgresql"
				}
				volumes = [][2]string{{"postgres-data", path}}
			}
			for _, v := range volumes {
				d.Create("local_persistent_volumes", map[string]any{"name": v[0] + "-" + r.UUID(), "mount_path": v[1], "resource_type": Class(t), "resource_id": r.ID()})
			}
		})
		on(a.DB, t, store.Purging, func(d *store.DB, r *store.Row) { DeleteBelongings(d, r) })
	}
}

// IsShared tells whether the value is only a reference such as {{team.KEY}}.
func IsShared(value string) bool { return sharedValue.MatchString(strings.TrimSpace(value)) }

// EdgeBreaks removes line breaks at the edges of a single line, which a paste often adds. Spaces stay: they can be part
// of a password. Texts with more lines stay as they are, because OpenSSH needs the last line break of a key.
func EdgeBreaks(value string) string {
	if t := strings.Trim(value, "\r\n"); !strings.Contains(t, "\n") {
		return t
	}
	return value
}

// GitBasic returns the credentials of the repository for an Authorization header.
func GitBasic(application *store.Row) string {
	return base64.StdEncoding.EncodeToString([]byte(application.Str("git_https_username") + ":" + application.Str("git_https_password")))
}

func (a *App) variableHooks() {
	db := a.DB
	keep := func(r *store.Row) { // a lock is permanent, so that the value is never shown again
		if r.Stored && store.ToBool(r.Original("is_shown_once")) {
			r.Set("is_shown_once", true)
		}
		if strings.Contains(r.Str("value"), "\x00") {
			panic(Invalid("value", "The value cannot contain a NUL character."))
		}
		if r.Dirty("value") && !r.Null("value") {
			r.Set("value", EdgeBreaks(r.Str("value")))
		}
		r.Set("key", strings.TrimSpace(r.Str("key")))
		if _, moved := r.Extra["moved"]; !moved && r.Dirty("key") && !valid.EnvKeyPattern.MatchString(r.Str("key")) {
			panic(Invalid("key", "The key must start with a letter or underscore and contain only letters, digits, underscores and dots."))
		}
	}
	on(db, "shared_environment_variables", store.Saving, func(_ *store.DB, r *store.Row) { keep(r) })
	on(db, "environment_variables", store.Saving, func(_ *store.DB, r *store.Row) {
		keep(r)
		if !r.Stored {
			r.Set("version", Version)
		}
		if r.Dirty("value") && !r.Null("value") {
			r.Set("preserve_compose_null", false)
		}
		r.Set("is_shared", IsShared(r.Str("value")))
	})
	on(db, "environment_variables", store.Created, func(d *store.DB, r *store.Row) {
		if _, moved := r.Extra["moved"]; moved || r.Str("resourceable_type") != Class("applications") || r.Bool("is_preview") {
			return
		}
		if d.Exists("environment_variables", "key = ? AND resourceable_type = ? AND resourceable_id = ? AND is_preview = 1", r.Str("key"), r.Str("resourceable_type"), r.Get("resourceable_id")) {
			return
		}
		app := d.Find("applications", r.Get("resourceable_id"))
		if app == nil || app.Str("build_pack") == "dockercompose" && IsMagic(r.Str("key")) {
			return
		}
		preview := map[string]any{"resourceable_type": r.Str("resourceable_type"), "resourceable_id": r.Get("resourceable_id"), "is_preview": true}
		for _, c := range []string{"key", "value", "is_multiline", "is_literal", "is_runtime", "is_buildtime", "is_required", "is_shown_once", "comment"} {
			preview[c] = r.Get(c)
		}
		Mute(d).Create("environment_variables", preview)
	})
}

var magicKey = regexp.MustCompile(`^SERVICE_(USER|LOWERCASEUSER|PASSWORD(WITHSYMBOLS)?(_64)?|(REAL)?BASE64(_(32|64|128))?|HEX_(32|64|128)|SUPABASEANON|SUPABASESERVICE)_[^_]+$`)

// IsMagic tells whether Coolify generates the value of the variable from its name.
func IsMagic(key string) bool { return magicKey.MatchString(key) }

func randomMinute() string { return fmt.Sprintf("%d 0 * * *", rand.IntN(60)) }

// StopGracePeriod also handles values saved before range validation.
func StopGracePeriod(settings *store.Row) int64 {
	if n := settings.Int("stop_grace_period"); n >= 1 && n <= 3600 {
		return n
	}
	return 30
}

func NewSentinelToken(d *store.DB, h *store.Row) string {
	plain, _ := json.Marshal(map[string]any{"server_uuid": h.UUID()})
	return d.Crypt().Encrypt(fmt.Sprintf(`s:%d:"%s";`, len(plain), plain))
}

// ProxyMismatch explains why the domains of an application cannot work on another server, or returns "".
func ProxyMismatch(primary, other *store.Row) string {
	p1, p2 := store.String(primary.Map("proxy")["type"]), store.String(other.Map("proxy")["type"])
	if known := []string{"TRAEFIK", "CADDY"}; p1 == p2 || !slices.Contains(known, p1) || !slices.Contains(known, p2) {
		return ""
	}
	return fmt.Sprintf("The primary server uses %s and %s uses %s. All servers of an application must use the same proxy, because they share the same proxy labels.", p1, other.Str("name"), p2)
}
