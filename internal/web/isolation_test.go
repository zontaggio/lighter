package web

import (
	"cmp"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/sshkey"
	"github.com/zontaggio/lighter/internal/store"
)

const marker = "secret-marker-"

// estate gives a team one row of everything that a path can name. Each hidden column holds a marker.
// The keys of the result are the parameters of the routes, with the segment before them when they need it.
func (x *site) estate(team, user int64) map[string]string {
	db := x.app.DB
	n := 0
	add := func(table string, values body) *store.Row {
		n++
		r := db.New(table)
		for _, c := range r.T.Cols {
			_, given := values[c.Name]
			switch {
			case given:
				r.Set(c.Name, values[c.Name])
			case c.Name == "team_id":
				r.Set(c.Name, team)
			case c.Hidden && (c.Kind == store.Text || c.Kind == store.Encrypted):
				r.Set(c.Name, fmt.Sprintf("%s%s-%s-%d", marker, table, c.Name, team))
			case !c.Nullable && c.Default == nil && c.Kind == store.Text && c.Name != "uuid":
				r.Set(c.Name, fmt.Sprintf("%s-%d-%d", c.Name, team, n))
			case !c.Nullable && c.Default == nil && c.Kind == store.JSON:
				r.Set(c.Name, body{})
			}
		}
		db.Save(r)
		return r
	}
	private, _, err := sshkey.Generate(0)
	if err != nil {
		x.Fatal(err)
	}
	key := add("private_keys", body{"private_key": private})
	server := db.Find("servers", 0)
	if team != 0 {
		server = add("servers", body{"private_key_id": key.ID(), "ip": fmt.Sprintf("192.0.2.%d", team)})
	}
	db.Update(app.SettingsOf(db, server), body{"is_reachable": true, "is_usable": true, "is_metrics_enabled": true, "sentinel_token": marker + "sentinel"})
	docker := add("standalone_dockers", body{"server_id": server.ID()})
	other := add("standalone_dockers", body{"server_id": server.ID()})
	project := add("projects", nil)
	environment := db.One("environments", "project_id=?", project.ID())
	place := body{"environment_id": environment.ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": docker.ID()}
	in := func(more body) body {
		for k, v := range place {
			more[k] = v
		}
		return more
	}
	application := add("applications", in(body{"build_pack": "nixpacks", "dockerfile": nil, "private_key_id": key.ID(), "ports_exposes": "80", "fqdn": fmt.Sprintf("https://web%d.example.com", team), "git_repository": "git@git.example.com:a/b.git", "git_branch": "main"}))
	database := add("standalone_postgresqls", in(body{"image": "postgres:17"}))
	service := add("services", in(body{"server_id": server.ID(), "docker_compose_raw": "services:\n  web:\n    image: nginx\n"}))
	add("additional_destinations", body{"application_id": application.ID(), "server_id": server.ID(), "standalone_docker_id": other.ID()})
	part := add("service_applications", body{"service_id": service.ID(), "name": "web"})
	partDB := add("service_databases", body{"service_id": service.ID(), "name": "db", "image": "postgres:17"})
	s3 := add("s3_storages", body{"endpoint": "https://s3.example.com"})
	out := map[string]string{
		"applications": application.UUID(), "databases": database.UUID(), "services": service.UUID(), "servers": server.UUID(), "projects": project.UUID(),
		"application": application.UUID(), "database": database.UUID(), "service": service.UUID(), "server": server.UUID(), "project": project.UUID(),
		"{application}": application.UUID(), "{project}": project.UUID(), "{environment}": environment.UUID(),
		"applications/{part}": part.UUID(), "container/{part}": part.UUID(), "{legacy...}": part.UUID(), "databases/{part}": partDB.UUID(),
		"s3-storages": s3.UUID(), "storages": s3.UUID(), "keys": key.UUID(), "private-key": key.UUID(), "destinations": docker.UUID(), "destination": docker.UUID(), "environment": environment.UUID(), "{destination}": other.UUID(),
		"cloud-tokens":       add("cloud_provider_tokens", body{"provider": "hetzner"}).UUID(),
		"cloud-init-scripts": add("cloud_init_scripts", nil).UUID(),
		"teams":              fmt.Sprint(team), "{team_id}": fmt.Sprint(team), "{user_id}": fmt.Sprint(user), "deployment-log": application.UUID(), "members": fmt.Sprint(user), "users": fmt.Sprint(user),
		"{pr}": fmt.Sprint(100 + team), "{hostname}": fmt.Sprintf("web%d.example.com", team),
		"tokens":   add("personal_access_tokens", body{"tokenable_type": app.Class("users"), "tokenable_id": user}).Str("id"),
		"passkeys": add("passkeys", body{"user_id": user}).Str("id"),
	}
	for _, kind := range []string{"github", "gitlab", "gitea"} {
		r := add(kind+"_apps", body{"private_key_id": key.ID(), "is_public": false, "api_url": "https://api.example.com", "html_url": "https://example.com"})
		out[kind+"-apps"], out[kind] = r.Str("id"), r.UUID()
	}
	for owner, r := range map[string]*store.Row{"applications": application, "databases": database, "services": service} {
		class := app.Class(r.T.Name)
		on := body{"resource_type": class, "resource_id": r.ID()}
		tag := add("tags", body{"name": owner + fmt.Sprint(team)})
		add("taggables", body{"tag_id": tag.ID(), "taggable_id": r.ID(), "taggable_type": class})
		out[owner+"{tag}"], out["tags"], out["{name}"] = tag.UUID(), tag.UUID(), tag.Str("name")
		out[owner+"{variable}"] = add("environment_variables", body{"key": "KEY", "value": marker + "variable", "resourceable_type": class, "resourceable_id": r.ID()}).UUID()
		holder := on
		if owner == "services" {
			holder = body{"resource_type": app.Class("service_applications"), "resource_id": part.ID()}
		}
		volume := add("local_persistent_volumes", holder)
		out[owner+"{storage_uuid}"], out[owner+"{storage}"], out["{file}"] = volume.UUID(), volume.UUID(), add("local_file_volumes", holder).UUID()
		sbom := add("image_sboms", body{"server_id": server.ID(), "image_id": owner, "packages": []any{}, "last_used_at": store.Now()})
		out[owner+"{scan}"] = add("image_scans", body{"server_id": server.ID(), "image_id": owner, "image_ref": "nginx", "status": "completed", "resource_type": holder["resource_type"], "resource_id": holder["resource_id"], "image_sbom_id": sbom.ID()}).UUID()
		backup := add("scheduled_volume_backups", body{"backupable_type": app.Class("local_persistent_volumes"), "backupable_id": volume.ID(), "frequency": "daily"})
		out[owner+"{schedule}"] = backup.UUID()
		out[owner+"{execution}"] = add("scheduled_volume_backup_executions", body{"scheduled_volume_backup_id": backup.ID()}).UUID()
		out["{waiver}"] = add("image_scan_ignores", on).UUID()
		if owner != "databases" {
			task := add("scheduled_tasks", body{strings.TrimSuffix(owner, "s") + "_id": r.ID(), "frequency": "daily"})
			add("scheduled_task_executions", body{"scheduled_task_id": task.ID()})
			out[owner+"{task}"] = task.UUID()
		}
	}
	for owner, r := range map[string]*store.Row{"databases": database, "services": partDB} {
		backup := add("scheduled_database_backups", body{"database_type": app.Class(r.T.Name), "database_id": r.ID(), "frequency": "daily", "s3_storage_id": s3.ID()})
		out[owner+"{scheduled_backup_uuid}"] = backup.UUID()
		out[owner+"{execution_uuid}"] = add("scheduled_database_backup_executions", body{"scheduled_database_backup_id": backup.ID()}).UUID()
		out[owner+"{activity}"] = add("activity_log", body{"description": "Database import", "subject_type": app.Class(r.T.Name), "subject_id": r.ID(), "properties": body{"operation": "database_import", "type_uuid": r.UUID(), "team_id": team}}).Str("id")
	}
	add("application_previews", body{"application_id": application.ID(), "pull_request_id": 100 + team})
	deployment := add("application_deployment_queues", body{"application_id": application.ID(), "server_id": server.ID(), "status": "finished", "logs": "[]"})
	out["deployments"], out["{deployment}"] = deployment.Str("deployment_uuid"), deployment.Str("deployment_uuid")
	cloudflare := add("integration_tokens", body{"provider": "cloudflare", "capabilities": []string{"dns"}})
	zone := add("dns_provider_zones", body{"integration_token_id": cloudflare.ID(), "name": "example.com"})
	record := add("managed_dns_records", body{"integration_token_id": cloudflare.ID(), "dns_provider_zone_id": zone.ID(), "type": "A", "name": out["{hostname}"]})
	add("managed_dns_record_references", body{"managed_dns_record_id": record.ID(), "resource_type": app.Class("applications"), "resource_id": application.ID()})
	out["integration-tokens"], out["{record}"] = cloudflare.UUID(), record.UUID()
	invitation := add("team_invitations", body{"email": fmt.Sprintf("guest%d@example.com", team)})
	out["invitations"] = invitation.UUID()
	for scope, on := range map[string]body{"team": nil, "projects": {"project_id": project.ID()}, "environments": {"project_id": project.ID(), "environment_id": environment.ID()}, "servers": {"server_id": server.ID()}} {
		if on == nil {
			on = body{}
		}
		on["key"] = "TEST_" + scope
		out[scope+"/envs"] = add("shared_environment_variables", on).Str("id")
	}
	out["{execution}"] = add("github_runner_executions", body{"server_id": server.ID(), "github_app_id": out["github-apps"], "trigger_workflow_job_id": team}).UUID()
	return out
}

// constants are parameters that name no row.
var constants = map[string]string{"{filter}": "deleted", "{kind}": "application", "{scope}": "application", "{provider}": "github", "{op}": "list", "{action}": "refresh",
	"{operation}": "restart", "{key}": "sponsor", "{registry}": "ghcr.io", "{owner}": "a", "{repo}": "b", "{format}": "spdx", "{as}": "csv", "{service}": "web"}

// fill puts rows into a path. The first parameter that names a row comes from parent, the others from child.
func fill(t *testing.T, path string, parent, child map[string]string) (url string, names int) {
	raw := strings.Split(strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(path, "/api/v1"), "/api/ui"), "/"), "/")
	kind := ""
	for _, p := range raw {
		p = strings.TrimSuffix(p, "s") + "s"
		if kind == "" && (p == "applications" || p == "databases" || p == "services") {
			kind = p
		}
	}
	if strings.Contains(path, "{kind}") || strings.Contains(path, "/backups/volume/") {
		kind = "applications"
	}
	parts := slices.Clone(raw)
	for i, param := range raw {
		if !strings.HasPrefix(param, "{") {
			continue
		}
		if v := constants[param]; v != "" {
			parts[i] = v
			continue
		}
		from := child
		if names == 0 {
			from = parent
		}
		names++
		before := parts[i-1]
		scope := raw[0]
		if slices.Contains(raw, "environments") {
			scope = "environments"
		}
		parts[i] = ""
		for _, k := range []string{kind + param, before + "/" + param, param, scope + "/" + before, before} {
			parts[i] = cmp.Or(parts[i], from[k])
		}
		if parts[i] == "" {
			t.Errorf("%s: the estate has nothing for %s", path, param)
		}
	}
	return strings.TrimSuffix(path, strings.Join(raw, "/")) + strings.Join(parts, "/"), names
}

// dump returns the content of all tables that requests of another team may not change.
func dump(db *store.DB) map[string]string {
	out := map[string]string{}
	for _, r := range db.Rows("SELECT name FROM sqlite_master WHERE type = 'table'") {
		table := store.String(r[0])
		if !slices.Contains([]string{"sqlite_sequence", "sessions", "personal_access_tokens", "audit_events", "activity_log", "users"}, table) {
			out[table] = fmt.Sprint(db.Rows("SELECT * FROM " + table))
		}
	}
	return out
}

// Every route that names rows is tried with real rows: those of another team are never found, also not
// below a row of one's own team, and readers never see a secret.
func TestIsolation(t *testing.T) {
	x := start(t)
	db := x.app.DB
	mine := x.estate(0, 0)
	u := x.user("other@example.org")
	team := db.Ints("SELECT team_id FROM team_user WHERE user_id=?", u.ID())[0]
	theirs := x.estate(team, u.ID())
	member := x.user("member@example.org")
	db.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", member.ID())
	x.app.UpdateSettings(body{"is_api_enabled": true})
	elsewhere := db.Create("projects", body{"name": "elsewhere", "team_id": 0})
	type client struct {
		*browser
		token string
	}
	signIn := func(email string, id, team int64, ability string) client {
		b := x.login(email, rootPassword)
		b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
		if team == 0 && id != 0 {
			b.must("POST", "/ui/team/switch", body{"team": team})
		}
		token, _ := api.CreateToken(db, id, team, ability, []string{ability}, nil)
		return client{b, token}
	}
	stranger := signIn("other@example.org", u.ID(), team, "root")
	reader := signIn("member@example.org", member.ID(), 0, "read")
	limited := x.user("limited@example.org")
	db.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", limited.ID())
	owner := signIn("root@example.com", 0, 0, "root")
	call := func(c client, method, url, in string) (int, string) {
		r, _ := http.NewRequest(method, x.url+url, strings.NewReader(in))
		web := c.http
		r.Header.Set("Content-Type", "application/json")
		if strings.HasPrefix(url, "/api/v1/") && c.token != "" {
			web = http.DefaultClient
			r.Header.Set("Authorization", "Bearer "+c.token)
		} else {
			r.Header.Set("X-Requested-With", "Lighter")
		}
		res, err := web.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(raw)
	}
	owner.must("PATCH", "/ui/team/members/"+limited.Str("id")+"/access", body{"grant_write": []any{"project:" + elsewhere.UUID()}})
	guest := signIn("limited@example.org", limited.ID(), 0, "root")
	guest.sees("/project/"+elsewhere.UUID(), "elsewhere")
	input := func(method, path string) string {
		for _, v := range [][2]string{
			{"/clone", `{"destination_uuid":"` + theirs["destinations"] + `"}`}, {"applications/{uuid}/destinations", `{"destination_uuid":"` + theirs["destinations"] + `"}`},
			{"servers/{uuid}/destinations", `{"name":"x","network":"x"}`}, {"/proxy", `{"proxy_type":"CADDY"}`}, {"/proxy/configuration", `{"configuration":"services: {}"}`},
			{"/registries", `{"registry":"ghcr.io","username":"a","password":"b"}`}, {"/rollback", `{"commit":"abc"}`},
			{"/backups", `{"frequency":"daily"}`}, {"/backups/{scheduled_backup_uuid}", `{"frequency":"daily"}`},
		} {
			if method != "GET" && strings.HasSuffix(path, v[0]) {
				return v[1]
			}
		}
		return `{"name":"taken"}`
	}
	refused := func(c client, what, method, path, url string) {
		status, text := call(c, method, url, input(method, path))
		// A missing tag and a tag from another team both return to the list.
		if path == "/tags/{name}" && method == "GET" && status == 302 && strings.TrimSpace(text) == `<a href="/tags">Found</a>.` {
			return
		}
		// The legacy URL is an unconditional redirect, even for nonexistent keys.
		if path == "/security/private-key/{uuid}" && method == "GET" && status == 302 && strings.TrimSpace(text) == `<a href="/security/private-key">Found</a>.` {
			return
		}
		if status != 404 && status != 403 && status != 405 {
			t.Errorf("%s: %s %s = %d %.200s", what, method, path, status, text)
		}
	}
	// Not there for the owner either: no picture, no file, no secret manager, not a cloud server, the first server...
	absent := strings.Fields(`
		/api/v1/applications/{uuid}/secret-manager/keys /api/v1/services/{uuid}/secret-manager/keys /api/v1/databases/{uuid}/secret-manager/keys
		/api/v1/services/{uuid}/logs /team/{team_id}/avatar /team/members/{user_id}/avatar /project/{project}/icon /team/members/{id}/access
		/settings/backup/{execution} /files/database/{uuid}/download /files/application/{uuid}/download /files/service/{uuid}/download /backups/{kind}/{uuid}/{schedule}/{execution}
		/server/{uuid}/cloud /server/{uuid}/github-runners /server/{uuid}/delete /project/{project}/environment/{environment}/application/{uuid}/swarm
		/project/{project}/environment/{environment}/database/{uuid}/connections`)
	// A page reaches the public API with the access of its user, not with that of the whole team.
	page := func(c client, path string) (int, string) {
		c.token = ""
		return call(c, "GET", "/api/v1"+path, "")
	}
	for _, path := range []string{"/servers", "/destinations", "/security/keys", "/teams/current/members", "/cloud-tokens"} {
		if status, text := page(guest, path); status != 403 {
			t.Errorf("a limited member gets %d from %s: %.100s", status, path, text)
		}
	}
	for _, path := range []string{"/security/keys", "/security/keys/" + mine["keys"]} {
		if status, text := page(owner, path); status != 200 || strings.Contains(text, "PRIVATE KEY") || !strings.Contains(text, "public_key") {
			t.Errorf("a page reads %s: %d %.100s", path, status, text)
		}
	}
	// The output of a program can hold its secrets.
	for _, kind := range []string{"applications", "services", "databases"} {
		path := "/" + kind + "/" + mine[kind] + "/logs?sub_service_name=web"
		if status, text := page(reader, path); status != 403 {
			t.Errorf("a member reads the logs of %s: %d %.100s", kind, status, text)
		}
	}
	before := dump(db)
	try := func(method, path string) {
		switch path {
		case "/api/ui/invitations/{uuid}", "/invitations/{uuid}", "/email/verify/{id}/{hash}", "/reset-password/{token}", "/assets/{name}", "/{$}":
			return // for an address, or public
		}
		if !strings.Contains(path, "{") || strings.Contains(path, "terminal/{id}") { // a terminal belongs to a session
			return
		}
		foreign, names := fill(t, path, mine, mine)
		if names == 0 {
			return
		}
		if strings.HasSuffix(path, "services/{uuid}/logs") {
			foreign += "?sub_service_name=web"
		}
		refused(stranger, "row of another team", method, path, foreign)
		if names > 1 {
			mixed, _ := fill(t, path, theirs, mine)
			refused(stranger, "part of another team in a row of mine", method, path, mixed)
		}
		refused(guest, "row outside of the access of a member", method, path, foreign)
		if method != "GET" {
			return
		}
		if status, _ := call(owner, method, foreign, ""); (status == 404) != slices.Contains(absent, path) {
			t.Errorf("the owner gets %d for %s", status, path)
		}
		if _, text := call(reader, method, foreign, ""); strings.Contains(text, marker) {
			_, text, _ = strings.Cut(text, marker)
			t.Errorf("a member reads a secret at %s: %.60s", path, text)
		}
	}
	x.web.api.Actions(func(method, path string) bool { try(method, path); return true })
	for _, pattern := range x.web.mux.(*pagePatterns).paths {
		if method, path, ok := strings.Cut(pattern, " "); ok {
			try(method, path)
		}
	}
	for table, rows := range dump(db) {
		if rows != before[table] {
			t.Errorf("a stranger changed %s", table)
		}
	}
}
