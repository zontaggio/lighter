package web

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/account"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

func TestProjectActions(t *testing.T) {
	x := start(t)
	b := x.root()
	b.sees("/projects", "New project")
	id := b.must("POST", "/projects", body{"name": "Atlantic"})["uuid"].(string)
	page := "/project/" + id
	path := "/projects/" + id
	b.sees(page, "production", "New environment")
	b.sees(page+"/edit", "Delete Project")
	b.must("PATCH", path, body{"name": "Ocean"})
	b.must("POST", path+"/environments", body{"name": "staging"})
	b.sees(page, "Ocean", "staging")
	e := x.app.DB.One("environments", "name='staging'")
	at := page + "/environment/" + e.UUID()
	b.must("POST", "/projects", body{"name": "alpha"})
	b.sees(at, "Settings", "New resource", "Filter projects")
	_, html := b.open(at)
	_, crumbs, _ := strings.Cut(html, `data-project-filter`)
	crumbs, _, _ = strings.Cut(crumbs, "</div>")
	if !strings.Contains(crumbs, ">alpha<") || strings.Index(crumbs, ">alpha<") >= strings.Index(crumbs, ">Ocean<") || strings.Contains(crumbs, "Atlantic") {
		t.Fatal(crumbs)
	}
	b.sees(at+"/edit", "staging", "Delete")
	endpoint := path + "/environments/" + e.UUID()
	b.refused(409, "already exists", "POST", path+"/environments", body{"name": "staging"})
	b.refused(409, "already exists", "PATCH", endpoint, body{"name": "production"})
	b.must("PATCH", endpoint, body{"name": "staging"})
	other := b.must("POST", "/projects", body{"name": "Another"})["uuid"].(string)
	b.must("POST", "/projects/"+other+"/environments", body{"name": "staging"})
	b.must("PATCH", endpoint, body{"name": "testing"})
	b.sees(at, "testing")
	b.must("DELETE", endpoint, body{})
	b.must("DELETE", path, body{})
	if x.app.DB.ByUUID("projects", id) != nil {
		t.Error("project still present")
	}
}

func TestSharedVariablePages(t *testing.T) {
	x := start(t)
	x.resources()
	b := x.root()
	d := x.app.DB
	p := d.One("projects", "name='sea'").UUID()
	e := d.One("environments", "project_id = ?", d.ByUUID("projects", p).ID()).UUID()
	server := d.Find("servers", 0).UUID()
	b.sees("/shared-variables", "Choose a scope")
	for _, v := range []struct{ scope, id, index, page, endpoint string }{
		{"team", "current", "", "team", "/team/envs"},
		{"project", p, "projects", "project/" + p, "/projects/" + p + "/envs"},
		{"environment", e, "environments", "environments/project/" + p + "/environment/" + e, "/projects/" + p + "/environments/" + e + "/envs"},
		{"server", server, "servers", "server/" + server, "/servers/" + server + "/envs"},
	} {
		if v.index != "" {
			b.sees("/shared-variables/"+v.index, v.page)
		}
		page := "/shared-variables/" + v.page
		b.sees(page, "Developer View")
		b.must("POST", v.endpoint, body{"key": "LOCATION", "value": "island"})
		b.refused(409, "already exists", "POST", v.endpoint, body{"key": "LOCATION", "value": "other"})
		b.sees(page, v.scope+".LOCATION", "island")
		if v.scope == "team" {
			appRow := d.One("applications", "1")
			b.must("POST", "/applications/"+appRow.UUID()+"/envs", body{"key": "COUNTRY", "value": "{{team.LOCATION}} {{team.MISSING}}"})
			b.sees("/shared-variables", "team.LOCATION", "1 resource", "1 missing")
			if _, html := b.open("/shared-variables"); strings.Contains(html, "island") {
				t.Fatal("overview exposed value")
			}
		}
		b.must("POST", "/ui/variables/"+v.scope+"/"+v.id, body{"variables": "LOCATION=coast"})
		row := d.One("shared_environment_variables", "type = ? AND key='LOCATION'", v.scope)
		path := v.endpoint + "/" + row.Str("id")
		b.must("PATCH", path, body{"is_shown_once": true})
		status, html := b.open(page)
		if status != 200 || !strings.Contains(html, "Locked") || strings.Contains(html, "coast") {
			t.Fatal(v.scope, "lock")
		}
		b.must("DELETE", path, body{})
	}
}

func TestCommonActions(t *testing.T) {
	x := start(t)
	pages := x.resources()
	b := x.root()
	d := x.app.DB
	r := d.One("applications", "1")
	path := "/applications/" + r.UUID()
	page := pages["application"]
	b.sees("/tags", "Create Tag")
	tag := b.must("POST", "/tags", body{"name": "preview"})["uuid"].(string)
	b.must("POST", path+"/tags", body{"tag_name": "preview"})
	b.sees(page+"/tags", "Detach", "preview")
	b.sees("/tags/preview", "web", "Webhook", "Deploy")
	b.must("POST", "/deploy", body{"tag": "preview"})
	b.must("DELETE", path+"/tags/"+tag, body{})
	b.must("PATCH", "/tags/"+tag, body{"name": "stable"})
	b.sees("/tags/stable", "No resources")
	b.must("DELETE", "/tags/"+tag, body{})
	b.sees(page+"/resource-limits", "Memory")
	b.must("PATCH", path, body{"limits_memory": "128m"})
	b.sees(page+"/resource-limits", "128m")
	taskPath := path + "/scheduled-tasks"
	b.sees(page+"/scheduled-tasks", "New Scheduled Task")
	b.must("POST", taskPath, body{"name": "Archive", "command": "pwd", "frequency": "daily"})
	task := d.One("scheduled_tasks", "name='Archive'")
	taskPath += "/" + task.UUID()
	b.redirects(page+"/tasks/"+task.UUID(), page+"/scheduled-tasks?task_uuid="+task.UUID())
	b.sees(page+"/scheduled-tasks?task_uuid="+task.UUID(), `data-opens="task-`+task.UUID(), "Delete Task", "use_shell")
	if code, _ := b.open(page + "/tasks/missing"); code != 404 {
		t.Fatal(code)
	}
	b.must("PATCH", taskPath, body{"frequency": "hourly"})
	d.Create("scheduled_task_executions", body{"scheduled_task_id": task.ID(), "message": "execution-output", "status": "success"})
	b.sees(page+"/scheduled-tasks", "hourly", "Run Now", "execution-output")
	if !x.app.Jobs.Has("scheduled_task") {
		x.app.Jobs.Register("scheduled_task", app.Kind{Run: func(app.Job) error { return nil }})
	}
	b.must("POST", taskPath+"/execute", body{})
	b.must("DELETE", taskPath, body{})
	dest := d.Find("standalone_dockers", 0)
	target := d.Create("environments", body{"name": "target", "project_id": d.Find("environments", r.Int("environment_id")).Int("project_id")})
	b.sees(page+"/resource-operations", "target", "Clone")
	b.must("POST", path+"/clone", body{"destination_uuid": dest.UUID(), "name": "other"})
	b.must("POST", path+"/move", body{"environment_uuid": target.UUID()})
	if d.Find("applications", r.ID()).Int("environment_id") != target.ID() {
		t.Fatal("move")
	}
}

func TestVariableEditor(t *testing.T) {
	x := start(t)
	pages := x.resources()
	b := x.root()
	d := x.app.DB
	r := d.One("services", "1")
	d.Update(r, body{"docker_compose_raw": "services:\n  web:\n    image: nginx\n    environment:\n      INLINE: embedded\n"})
	path := "/services/" + r.UUID()
	page := pages["service"] + "/environment-variables"
	b.sees(page, "INLINE", "embedded")
	copied := b.must("POST", "/ui/variables/service/"+r.UUID()+"/compose-value", body{"service": "web", "key": "INLINE"})
	if copied["show"].(body)["value"] != "embedded" {
		t.Fatal("wrong compose value")
	}
	b.must("POST", path+"/envs", body{"key": "NAME", "value": "test"})
	b.must("PATCH", path+"/envs", body{"key": "NAME", "value": "changed", "comment": "helpful"})
	b.sees(page+"?edit="+d.One("environment_variables", "key='NAME'").UUID(), "changed", "helpful")
	variable := d.One("environment_variables", "key='NAME'")
	d.Update(variable, body{"is_required": true, "value": nil})
	sign, _ := render(Badge{"Required", "bad"})
	requiredBadge := string(sign)
	b.sees(page, requiredBadge)
	b.refused(422, "Required environment", "PATCH", path+"/envs", body{"key": "NAME", "value": "", "comment": "not saved"})
	if d.Find(variable.T.Name, variable.ID()).Str("comment") != "helpful" {
		t.Fatal("partial update")
	}
	b.must("PATCH", path+"/envs", body{"key": "NAME", "value": "updated"})
	if _, html := b.open(page); strings.Contains(html, requiredBadge) {
		t.Fatal("stale required badge")
	}
	b.must("DELETE", path+"/envs/"+d.One("environment_variables", "key='NAME'").UUID(), body{})
	b.must("POST", path+"/envs", body{"key": "ADDED_KEY", "value": "fresh", "comment": "new comment"})
	b.sees(page, "ADDED_KEY", "new comment")
	if _, html := b.open(page); strings.Contains(html, "helpful") || strings.Contains(html, "NAME=changed") {
		t.Fatal("removed variable visible")
	}
	token := d.Create("integration_tokens", body{"team_id": 0, "name": "My vault", "provider": "vault", "capabilities": []string{"secrets"}, "token": "dummy"})
	b.sees(page, "My vault")
	b.must("PATCH", "/ui/variables/service/"+r.UUID()+"/secret-manager", body{"integration_token_uuid": token.UUID(), "mount": "secret", "path": "testing"})
	b.sees(page, "Disconnect", "Import references", "Browse keys", "/secret-manager/keys")
	next := d.Create("integration_tokens", body{"team_id": 0, "name": "Second", "provider": "vault", "capabilities": []string{"secrets"}, "token": "dummy2"})
	switchPath := "/ui/variables/service/" + r.UUID() + "/secret-manager"
	b.refused(422, "mount", "PATCH", switchPath, body{"integration_token_uuid": next.UUID(), "mount": "", "path": "demo"})
	if d.One("secret_manager_links", "1").Int("integration_token_id") != token.ID() {
		t.Fatal("invalid source saved")
	}
	b.must("PATCH", switchPath, body{"integration_token_uuid": next.UUID(), "mount": "kv", "path": "demo", "ignored": "value"})
	if settings := d.One("secret_manager_links", "1").Map("settings"); len(settings) != 2 || settings["mount"] != "kv" {
		t.Error(settings)
	}
	b.must("PATCH", switchPath, body{"integration_token_uuid": token.UUID()})
	if !d.One("secret_manager_links", "1").Null("settings") {
		t.Fatal("inherited provider settings")
	}
	b.must("DELETE", path+"/secret-manager", body{})
}

func TestDomainChecks(t *testing.T) {
	for value, warn := range map[string]bool{"": false, "  ": false, "https://example.org,http://a.sslip.io": false, "http://example.org,https://a.sslip.io": true} {
		if (domainWarning(value) != "") != warn {
			t.Error(value)
		}
	}
	x := start(t)
	pages := x.resources()
	b := x.root()
	d := x.app.DB
	x.app.UpdateSettings(body{"is_dns_validation_enabled": false})
	r := d.One("applications", "1")
	page := pages["application"] + "/dns"
	path := "/ui/dns/application/" + r.UUID() + "/check"
	b.sees(page, "web.example.com", "Check DNS")
	x.app.UpdateSettings(body{"public_ipv4": "8.8.8.8", "public_ipv6": "2606:4700::1111"})
	d.Update(r, body{"fqdn": "https://web.example.com,https://api.example.com/path,http://web.example.com"})
	b.sees(page, "Copy all", "api.example.com.  IN A     8.8.8.8\nweb.example.com.  IN A     8.8.8.8\napi.example.com.  IN AAAA  2606:4700::1111\nweb.example.com.  IN AAAA  2606:4700::1111\n</textarea>")
	d.Update(r, body{"fqdn": "https://web.example.com"})
	b.refused(404, "", "POST", path, body{"hostname": "another.example.com"})
	b.must("POST", path, body{"hostname": "web.example.com"})
	b.sees(page, "checking")
	if err := x.app.Jobs.RunStep(t.Context(), "check_domain_dns", body{"table": "applications", "id": r.ID(), "check_id": "old", "status_key": "http://web.example.com"}); err != nil {
		t.Fatal(err)
	}
	b.sees(page, "checking")
	x.app.Jobs.Drain()
	b.sees(page, "skipped", "DNS validation is disabled")
	b.sees(pages["application"]+"/domains", "DNS validation is disabled")
}

func TestServiceFileActions(t *testing.T) {
	x := start(t)
	pages := x.resources()
	b := x.root()
	d := x.app.DB
	service := d.One("services", "1")
	part := d.Create("service_applications", body{"service_id": service.ID(), "name": "web"})
	page := pages["service"] + "/storages"
	base := "/services/" + service.UUID() + "/storages"
	b.sees(page, "Add File", "Add Directory")
	b.must("POST", base, body{"resource_uuid": part.UUID(), "type": "file", "mount_path": "/app/demo", "content": "start"})
	f := d.One("local_file_volumes", "mount_path='/app/demo'")
	path := "/ui/storage/service/" + service.UUID() + "/" + f.UUID()
	state := "file"
	x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		switch {
		case strings.Contains(cmd, "base=$(resolve"):
			return remote.Result{Stdout: "OK"}
		case strings.Contains(cmd, "rm -rf"):
			state = "missing"
		case strings.Contains(cmd, "state=missing"):
			return remote.Result{Stdout: "1:" + state}
		case strings.Contains(cmd, "head -c"):
			return remote.Result{Stdout: "cmVtb3Rl"}
		}
		return remote.Result{}
	}}
	b.must("POST", path+"/load", body{})
	page += "?file=" + f.UUID()
	b.sees(page, "remote", "Convert to directory")
	b.must("PATCH", base, body{"type": "file", "uuid": f.UUID(), "content": "new-file"})
	b.sees(page, "new-file")
	b.must("POST", path+"/convert", body{})
	b.sees(page, "Convert to file")
	b.must("POST", path+"/convert", body{})
	b.sees(page, "Convert to directory")
	b.sees(page, "Also delete the file on the server")
	x.app.Remote.(*apptest.Remote).Calls()
	b.refused(423, "Confirm your password", "DELETE", base+"/"+f.UUID(), body{"delete_on_server": false})
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	b.must("DELETE", base+"/"+f.UUID(), body{"delete_on_server": false})
	if d.Find("local_file_volumes", f.ID()) != nil || strings.Contains(strings.Join(x.app.Remote.(*apptest.Remote).Calls(), "\n"), "rm -rf") {
		t.Fatal("file still exists")
	}
	b.must("POST", base, body{"resource_uuid": part.UUID(), "type": "file", "mount_path": "/app/other"})
	x.app.Remote.(*apptest.Remote).Calls()
	b.must("DELETE", base+"/"+d.One("local_file_volumes", "mount_path='/app/other'").UUID(), body{"delete_on_server": true})
	if !strings.Contains(strings.Join(x.app.Remote.(*apptest.Remote).Calls(), "\n"), "rm -rf") {
		t.Error("file kept on the server")
	}
	b.must("POST", base, body{"resource_uuid": part.UUID(), "type": "file", "mount_path": "/app/etc", "fs_path": "/etc/app", "is_directory": true})
	b.sees(pages["service"]+"/storages", "The directory is not deleted on the server")
}

func TestReadOnlyCommonTabs(t *testing.T) {
	x := start(t)
	pages := x.resources()
	b := x.root()
	d := x.app.DB
	r := d.One("applications", "1")
	base := "/applications/" + r.UUID()
	b.must("POST", base+"/storages", body{"type": "file", "mount_path": "/app/server", "content": "content-not-public"})
	b.must("POST", base+"/scheduled-tasks", body{"name": "backup", "command": "command-not-public", "frequency": "daily"})
	task := d.One("scheduled_tasks", "name='backup'")
	d.Create("scheduled_task_executions", body{"scheduled_task_id": task.ID(), "message": "log-not-public"})
	u := x.user("viewer@example.com")
	d.Exec(`INSERT INTO team_user (team_id,user_id,role,access) VALUES(0,?,'member','[{"scope":"team","levels":["read"]}]')`, u.ID())
	viewer := x.login(u.Str("email"), rootPassword)
	viewer.must("POST", "/ui/team/switch", body{"team": 0})
	for _, tab := range []string{"persistent-storage", "scheduled-tasks", "tags", "dns"} {
		status, page := viewer.open(pages["application"] + "/" + tab)
		if status != 200 || strings.Contains(page, "not-public") || strings.Contains(page, "Run Now") {
			t.Error(tab, status)
		}
	}
	file := d.One("local_file_volumes", "mount_path='/app/server'")
	viewer.refused(403, "", "POST", "/ui/storage/application/"+r.UUID()+"/"+file.UUID()+"/convert", body{})
	viewer.refused(403, "", "POST", base+"/scheduled-tasks/"+task.UUID()+"/execute", body{})
	viewer.refused(403, "", "POST", base+"/tags", body{"tag_name": "foreign"})
}

func TestVariableFiltersAndExternalMounts(t *testing.T) {
	x := start(t)
	pages := x.resources()
	b := x.root()
	d := x.app.DB
	r := d.One("applications", "1")
	b.must("POST", "/ui/variables/application/"+r.UUID(), body{"variables": "ONE=first\n# coolify: literal\nTWO=second"})
	path := pages["application"] + "/environment-variables?environment=production&per_page=1"
	b.sees(path, "Page 1 of 2", "Next", "ONE", "Developer View")
	b.sees(path+"&developer=1&search=TWO", "ONE=first", "TWO=second")
	b.sees(path+"&page=2", "Page 2 of 2", "Previous")
	b.sees(path+"&literal=false&multiline=false&buildtime=false&runtime=false", "Page 1 of 2", "More filters", `data-value="all" aria-selected="true">All`)
	if _, html := b.open(path); strings.Contains(html, "data-filter") {
		t.Error("duplicate table filter")
	}
	for _, filter := range []string{"literal=true", "search=TWO"} {
		status, page := b.open(path + "&" + filter)
		if status != 200 || strings.Contains(page, "Page 1 of 2") || !strings.Contains(page, "TWO") {
			t.Error(filter)
		}
	}
	d.Update(r, body{"build_pack": "dockercompose", "compose_parsing_version": 3, "docker_compose_raw": "services:\n  web:\n    image: nginx\n    volumes: [data:/data]\nvolumes:\n  data:\n    external: true\n    name: shared-data"})
	b.sees(pages["application"]+"/persistent-storage", "shared-data", "web /data")
}

func TestChallengeRevocation(t *testing.T) {
	x := start(t)
	d := x.app.DB
	u := d.Find("users", 0)
	account.StartTwoFactor(d, u)
	d.Update(u, body{"two_factor_confirmed_at": store.Now()})
	codes := account.RecoveryCodes(d, u)
	for _, changed := range []bool{false, true} {
		b := x.browser()
		b.must("POST", "/ui/login", body{"email": u.Str("email"), "password": rootPassword})
		b.refused(422, "invalid", "POST", "/ui/two-factor", body{"code": "invalid"})
		if !d.Exists("audit_events", "event='auth.user.two_factor_failed' AND actor_id=0") {
			t.Fatal("missing actor")
		}
		if changed {
			d.Update(u, body{"password": app.HashPassword("New!password42")})
		}
		out := b.must("POST", "/ui/two-factor", body{"recovery_code": codes[0]})
		if (out["redirect"] == "/login") != changed {
			t.Fatal(out)
		}
		next := account.RecoveryCodes(d, d.Find("users", 0))
		if (next[0] == codes[0]) != changed {
			t.Fatal("unexpected recovery code consumption")
		}
		codes = next
	}
}

func TestMemberSecurity(t *testing.T) {
	x := start(t)
	d := x.app.DB
	root := d.Find("users", 0)
	d.Exec("DELETE FROM team_user WHERE user_id=0")
	for range 2 {
		if app.PersonalTeam(d, root) != 0 || account.Role(d, 0, 0) != "owner" {
			t.Fatal("root membership")
		}
		d.Exec("UPDATE team_user SET role='member' WHERE user_id=0")
	}
	app.PersonalTeam(d, root)
	u := x.user("second@example.test")
	m := d.Create("team_user", body{"team_id": 0, "user_id": u.ID(), "role": "owner"})
	b := x.login(u.Str("email"), rootPassword)
	b.must("POST", "/ui/team/switch", body{"team": 0})
	b.refused(400, "root user", "DELETE", "/ui/team/members/0", nil)
	b.refused(400, "root user", "PATCH", "/ui/team/members/0", body{"role": "admin"})
	d.Update(root, body{"two_factor_confirmed_at": store.Now()})
	path := "/team/members"
	for _, role := range []string{"owner", "admin", "member"} {
		d.Update(m, body{"role": role})
		if role == "member" {
			status, page := b.open(path)
			if status != 200 || strings.Contains(page, "2FA") || strings.Contains(page, "Two-factor authentication is") {
				t.Error("member can see status", status)
			}
			continue
		}
		b.sees(path, "2FA", "1 of 2 members does not have", "Two-factor authentication is disabled", "Two-factor authentication is enabled", "(You)")
	}
	d.Update(m, body{"role": "admin"})
	d.Update(u, body{"two_factor_confirmed_at": store.Now()})
	b.sees(path, "All members have two-factor authentication enabled")
}

func TestQuickAddTag(t *testing.T) {
	x := start(t)
	pages := x.resources()
	d := x.app.DB
	r := d.One("applications", "1")
	u := x.user("writer@example.test")
	other := d.One("team_user", "user_id=?", u.ID()).Int("team_id")
	d.Create("team_user", body{"team_id": 0, "user_id": u.ID(), "role": "member", "access": []any{body{"scope": "resource", "uuid": r.UUID(), "levels": []any{"read", "write"}}}})
	foreign := d.Create("tags", body{"team_id": other, "name": "other"})
	tag := d.Create("tags", body{"team_id": 0, "name": "writer's"})
	b := x.login(u.Str("email"), rootPassword)
	b.must("POST", "/ui/team/switch", body{"team": 0})
	path := "/ui/tags/application/" + r.UUID() + "/"
	api := "/applications/" + r.UUID() + "/tags"
	b.sees(pages["application"]+"/tags", path+tag.UUID())
	b.refused(404, "Tag not found", "POST", path+foreign.UUID(), nil)
	b.must("POST", path+tag.UUID(), nil)
	b.sees(pages["application"]+"/tags", "Detach")
	b.must("DELETE", api+"/"+tag.UUID(), nil)
	b.must("POST", api, body{"tag_name": tag.Str("name")})
	b.refused(403, "", "POST", api, body{"tag_name": "unknown"})
	if d.Count("taggables", "tag_id=?", tag.ID()) != 1 || d.Exists("tags", "name='unknown'") {
		t.Fatal("tags")
	}
}

func TestEnvironmentOrder(t *testing.T) {
	x := start(t)
	b := x.root()
	p := x.app.DB.Create("projects", body{"team_id": 0, "name": "ordered"})
	for _, name := range []string{"deprecated", "staging", "qa", "development", "demo"} {
		x.app.DB.Create("environments", body{"project_id": p.ID(), "name": name})
	}
	path := "/project/" + p.UUID()
	_, page := b.open(path)
	for _, name := range []string{"production", "staging", "development", "demo", "deprecated", "qa"} {
		var found bool
		_, page, found = strings.Cut(page, "Open "+name)
		if !found {
			t.Fatal(name)
		}
	}
	for _, route := range []string{path, "/api/v1/projects"} {
		res, err := b.http.Get(b.url + route)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		cache := res.Header.Get("Cache-Control")
		if strings.Contains(cache, "no-transform") != (route == path) || route == path && (!strings.Contains(cache, "private") || !strings.Contains(cache, "no-cache")) {
			t.Error(route, cache)
		}
	}
}

func TestTagOverview(t *testing.T) {
	x := start(t)
	x.resources()
	b := x.root()
	b.redirects("/tags/missing", "/tags")
	d := x.app.DB
	r := d.One("applications", "1")
	id := b.must("POST", "/tags", body{"name": "review"})["uuid"].(string)
	path := "/tags/review"
	connect := path + "?connect=1"
	action := "/ui/tags/application/" + r.UUID() + "/" + id
	b.sees(path, "Connect resources", "No resources.")
	b.sees(connect, "sea / production", action)
	b.must("POST", action, body{})
	b.sees(connect, "Disconnect")
	for _, row := range [][3]string{{"zeta-app", "B", "queued"}, {"mid-app", "A", "in_progress"}, {"alpha-app", "C", "queued"}} {
		d.Create(deploymentTable, body{"application_id": r.ID(), "application_name": row[0], "server_name": row[1], "status": row[2], "deployment_uuid": store.NewID()})
	}
	for sort, want := range map[string]string{"": "zeta-app mid-app alpha-app", "resource-asc": "alpha-app mid-app zeta-app", "server-desc": "alpha-app zeta-app mid-app", "status-desc": "zeta-app alpha-app mid-app", "deployment_url-asc": "zeta-app mid-app alpha-app"} {
		_, page := b.open(path + "?sort=" + sort)
		for _, label := range append([]string{"Active deployments"}, strings.Fields(want)...) {
			_, rest, ok := strings.Cut(page, label)
			if !ok {
				t.Fatal(sort, label)
			}
			page = rest
		}
	}
	b.must("DELETE", "/applications/"+r.UUID()+"/tags/"+id, body{})
	b.sees(path, "No resources.")
}

func TestCreationTags(t *testing.T) {
	x := start(t)
	x.resources()
	x.app.Remote = &apptest.Remote{}
	d := x.app.DB
	p := d.One("projects", "name='sea'")
	e := d.One("environments", "project_id=?", p.ID())
	h := d.Create("servers", body{"name": "remote", "team_id": 0, "private_key_id": 0, "ip": "192.0.2.35"})
	d.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1")
	d.Update(d.One("applications", "name='web'"), body{"destination_id": d.One("standalone_dockers", "server_id=?", h.ID()).ID()})
	user := x.user("project-writer@example.test")
	d.Create("team_user", body{"team_id": 0, "user_id": user.ID(), "role": "member", "access": []any{body{"scope": "project", "uuid": p.UUID(), "levels": []any{"read", "write"}}}})
	b := x.login(user.Str("email"), rootPassword)
	b.must("POST", "/ui/team/switch", body{"team": 0})
	tag := d.Create("tags", body{"name": "production", "team_id": 0})
	for _, tc := range []struct {
		table, endpoint string
		input           body
	}{
		{"standalone_postgresqls", "/v1/databases/postgresql", body{}},
		{"applications", "/v1/applications/public", body{"git_repository": "https://example.org/org/project", "git_branch": "main", "build_pack": "static", "ports_exposes": "80"}},
		{"services", "/v1/services", body{"docker_compose_raw": base64.StdEncoding.EncodeToString([]byte("services:\n  web:\n    image: nginx\n"))}},
	} {
		v := tc.input
		v["server_uuid"], v["project_uuid"], v["environment_uuid"] = h.UUID(), p.UUID(), e.UUID()
		count := d.Count(tc.table, "1")
		v["tags"] = []any{"production", "unknown"}
		b.refused(403, "", "POST", tc.endpoint, v)
		if d.Count(tc.table, "1") != count || d.Exists("tags", "name='unknown'") {
			t.Fatal(tc.table, "unauthorized creation was not rolled back")
		}
		v["tags"] = []any{"<i>PRODUCTION</i>", "production"}
		result := b.must("POST", tc.endpoint, v)
		r := d.ByUUID(tc.table, result["uuid"])
		if r == nil || d.Count("taggables", "taggable_type=? AND taggable_id=? AND tag_id=?", app.Class(tc.table), r.ID(), tag.ID()) != 1 {
			t.Fatal(tc.table, "missing existing tag")
		}
	}
}

func TestSecretAutocomplete(t *testing.T) {
	x := start(t)
	b := x.root()
	x.resources()
	d := x.app.DB
	r := d.One("services", "1")
	token := d.Create("integration_tokens", body{"team_id": 0, "name": "fixture", "provider": "vault", "capabilities": []string{"secrets"}, "token": "fixture", "metadata": body{"base_url": "https://example.com"}})
	link := d.Create("secret_manager_links", body{"integration_token_id": token.ID(), "resourceable_type": app.Class("services"), "resourceable_id": r.ID(), "settings": body{"mount": "kv", "path": "demo"}})
	count := 0
	x.app.HTTP = apptest.HTTP(func(*http.Request) (int, string) {
		count++
		return 200, `{"data":{"data":{"B":"private","A":"private"}}}`
	})
	path := "/services/" + r.UUID() + "/secret-manager/keys"
	for i := range 10 {
		d.Update(link, body{"settings": body{"mount": "kv", "path": "demo" + text(i)}})
		for range 2 {
			keys := b.must("GET", path, nil)["keys"].([]any)
			if len(keys) != 2 || keys[0] != "A" || keys[1] != "B" {
				t.Fatal("unexpected autocomplete")
			}
		}
	}
	d.Update(link, body{"settings": body{"mount": "kv", "path": "other"}})
	b.refused(429, "Too many", "GET", path, nil)
	if count != 10 {
		t.Fatal(count)
	}
}

func TestTeamResourceAccess(t *testing.T) {
	x := start(t)
	id, _ := x.shells("running false")
	b := x.root()
	d := x.app.DB
	h := d.ByUUID("servers", id)
	foreign := d.Create("teams", body{"name": "Other"})
	key := d.Find("private_keys", 0)
	for _, team := range []int64{0, foreign.ID()} {
		ip := "192.0.2." + text(team+10)
		other := d.Create("servers", body{"team_id": team, "name": "other", "ip": ip, "port": 22, "private_key_id": 0})
		b.refused(400, "A server with this IP/Domain and SSH port is already in use.", "POST", "/v1/servers", body{"ip": ip, "name": "duplicate", "private_key_uuid": key.UUID(), "user": "root"})
		d.Create("docker_cleanup_executions", body{"server_id": other.ID(), "message": "unrelated-run"})
	}
	d.Create("docker_cleanup_executions", body{"server_id": h.ID(), "message": "local-run", "cleanup_log": []any{body{"command": "docker image prune -f", "output": "Total reclaimed space: 5GB"}, body{"command": "docker builder prune -af", "output": ""}}})
	b.sees("/server/"+id+"/docker-cleanup", "Total reclaimed space: 5GB", "$ docker image prune -f", "No output returned.")
	if status, html := b.open("/server/" + id + "/docker-cleanup"); status != 200 || !strings.Contains(html, "local-run") || strings.Contains(html, "unrelated-run") {
		t.Fatal("cleanup history scope", status)
	}
}

func TestTeamOAuthSetup(t *testing.T) {
	x := start(t)
	b := x.root()
	d := x.app.DB
	d.Create("oauth_identities", body{"user_id": 0, "provider": "github", "provider_user_id": "123", "issuer": "github", "email": "root@example.com"})
	d.Exec("UPDATE teams SET is_two_factor_required=1 WHERE id=0")
	b.must("POST", "/ui/profile/two-factor", nil)
	b.sees("/two-factor-required", "otpauth://totp/")
	d.Exec("UPDATE users SET two_factor_confirmed_at=CURRENT_TIMESTAMP WHERE id=0")
	for _, enabled := range []bool{false, true} {
		b.must("PATCH", "/ui/team", body{"is_two_factor_required": enabled})
		if d.Find("teams", 0).Bool("is_two_factor_required") != enabled {
			t.Fatal("admin could not set requirement")
		}
	}
}

func TestVariableListRefresh(t *testing.T) {
	x := start(t)
	b := x.root()
	pages := x.resources()
	d := x.app.DB
	for _, table := range []string{"services", "applications", "standalone_postgresqls"} {
		r := d.One(table, "1")
		kind := kinds[table][0]
		page := pages[kind] + "/environment-variables"
		path := "/" + kind + "s/" + r.UUID() + "/envs"
		b.must("POST", path, body{"key": "REFRESH_ADDED", "value": "initial"})
		b.sees(page, "REFRESH_ADDED")
		v := d.One("environment_variables", "resourceable_type=? AND resourceable_id=? AND key='REFRESH_ADDED' AND is_preview=0", app.Class(table), r.ID())
		b.must("PATCH", path, body{"key": "REFRESH_ADDED", "value": "latest-value"})
		b.sees(page+"?edit="+v.UUID(), "latest-value")
		b.must("DELETE", path+"/"+v.UUID(), body{})
		if code, html := b.open(page + "?environment=production"); code != 200 || strings.Contains(html, "REFRESH_ADDED") {
			t.Error(table, "deleted variable still visible")
		}
	}
}

func TestDatabaseImageChoice(t *testing.T) {
	x := start(t)
	x.app.Remote = &apptest.Remote{}
	x.resources()
	d := x.app.DB
	b := x.root()
	p := d.One("projects", "name='sea'")
	e := d.One("environments", "project_id=?", p.ID())
	d.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1")
	d.Exec("UPDATE servers SET ip='192.0.2.31'")
	before := d.Count("standalone_postgresqls", "1")
	for _, image := range []string{"postgres:18-alpine", "postgres:17"} {
		b.sees(environmentURL(p, e)+"/new?type=postgresql&database_image="+image, image, "Create")
	}
	if d.Count("standalone_postgresqls", "1") != before {
		t.Fatal("an unconfirmed image was deployed")
	}
	b.sees(environmentURL(p, e)+"/new", "Create PostgreSQL on", "submission")
	choice := body{"name": "confirmed", "project_uuid": p.UUID(), "environment_uuid": e.UUID(), "server_uuid": d.Find("servers", 0).UUID(), "image": "postgres:18-alpine", "submission": store.NewID()}
	out := b.must("POST", "/v1/databases/postgresql", choice)
	if again := b.must("POST", "/v1/databases/postgresql", choice); again["uuid"] != out["uuid"] {
		t.Fatal("duplicate creation")
	}
	choice["image"] = "example.com/other:18"
	b.refused(422, "already been used", "POST", "/v1/databases/postgresql", choice)
	if d.Count("standalone_postgresqls", "1") != before+1 || d.ByUUID("standalone_postgresqls", out["uuid"]).Str("image") != "postgres:18-alpine" {
		t.Fatal("different choice deployed")
	}
	before = d.Count("standalone_mongodbs", "1")
	for _, raw := range b.must("GET", "/ui/search?q=new+mongodb", nil)["items"].([]any) {
		item := raw.(body)
		if item["create"] != "/api/v1/databases/mongodb" {
			continue
		}
		input := item["body"].(body)
		if input["environment_uuid"] != e.UUID() {
			continue
		}
		for range 2 {
			b.must("POST", "/v1/databases/mongodb", input)
		}
		break
	}
	if d.Count("standalone_mongodbs", "1") != before+1 {
		t.Fatal("global search should create once")
	}
}

func TestFormSubmission(t *testing.T) { runScript(t, "forms") }

func TestDeletedServiceTask(t *testing.T) {
	x := start(t)
	page := x.resources()["service"] + "/scheduled-tasks"
	d := x.app.DB
	base := "/services/" + d.One("services", "1").UUID() + "/scheduled-tasks"
	b := x.root()
	b.must("POST", base, body{"name": "Archive", "command": "pwd", "frequency": "daily"})
	task := d.One("scheduled_tasks", "name='Archive'")
	d.Create("scheduled_task_executions", body{"scheduled_task_id": task.ID(), "message": "archived-output", "status": "success"})
	active := page + "?task_uuid=" + task.UUID()
	b.sees(active, "Delete Task", "archived-output", `data-opens="task-`+task.UUID())
	b.must("DELETE", base+"/"+task.UUID(), body{})
	for _, url := range []string{page, active} {
		if status, html := b.open(url); status != 200 || strings.Contains(html, task.UUID()) || strings.Contains(html, "archived-output") {
			t.Error(status, url)
		}
	}
}

func TestSharedScopeAccess(t *testing.T) {
	x := start(t)
	x.resources()
	b, d := x.root(), x.app.DB
	p := d.One("projects", "name='sea'")
	e := d.One("environments", "project_id=?", p.ID())
	host := d.Find("servers", 0)
	a := d.One("applications", "name='web'")
	other := d.Create("projects", body{"team_id": 0, "name": "Different project"})
	foreign := d.Create("applications", body{"environment_id": d.One("environments", "project_id=?", other.ID()).ID(), "name": "foreign-app", "build_pack": "dockerimage", "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "git_repository": "a/b", "git_branch": "main", "ports_exposes": "3000"})
	d.Create("shared_environment_variables", body{"type": "project", "team_id": 0, "project_id": other.ID(), "key": "COLOR", "value": "secret-marker"})
	d.Create("environment_variables", body{"resourceable_id": a.ID(), "resourceable_type": app.Class(a.T.Name), "key": "HOST", "value": "{{server.COOLIFY_SERVER_UUID}}"})
	u := x.user("canvas-reader@example.org")
	personal := d.One("team_user", "user_id=?", u.ID()).Int("team_id")
	d.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", u.ID())
	member := x.login(u.Str("email"), rootPassword)
	member.must("POST", "/ui/team/switch", body{"team": 0})
	for _, tc := range []struct{ scope, id, page, endpoint string }{
		{"team", "current", "team", "/team/envs"},
		{"project", p.UUID(), "project/" + p.UUID(), "/projects/" + p.UUID() + "/envs"},
		{"environment", e.UUID(), "environments/project/" + p.UUID() + "/environment/" + e.UUID(), "/projects/" + p.UUID() + "/environments/" + e.UUID() + "/envs"},
		{"server", host.UUID(), "server/" + host.UUID(), "/servers/" + host.UUID() + "/envs"},
	} {
		page := "/shared-variables/" + tc.page
		graph := "/ui/canvas/shared-variables/" + tc.scope
		if tc.scope != "team" {
			graph += "/" + tc.id
		}
		graph += "/canvas"
		b.sees(page+"/canvas", "Add variable", "New Variable")
		b.redirects(page, page+"/canvas")
		b.sees(page+"?view=list", "Developer View")
		edit := "/ui/variables/" + tc.scope + "/" + tc.id
		key := "COLOR_" + strings.ToUpper(tc.scope)
		if tc.scope == "project" {
			key = "COLOR"
		}
		for _, value := range []string{"first", "secret-marker"} {
			b.must("POST", edit, body{"variables": key + "=" + value + " # updated comment\nCOOLIFY_SERVER_NAME=changed", "delete_missing": true})
			if !d.Exists("shared_environment_variables", "type=? AND key=? AND comment=? AND value IS NOT NULL", tc.scope, key, "updated comment") {
				t.Fatal(tc.scope)
			}
		}
		row := d.One("shared_environment_variables", "type=? AND key=? AND comment=?", tc.scope, key, "updated comment")
		if row.Str("value") != "secret-marker" {
			t.Fatal(tc.scope)
		}
		if tc.scope == "server" {
			b.sees(page, "COOLIFY_SERVER_UUID", "COOLIFY_SERVER_NAME", "Managed")
			member.sees(page, "COOLIFY_SERVER_UUID", "COOLIFY_SERVER_NAME")
			b.refused(422, "read-only", "POST", tc.endpoint, body{"key": "COOLIFY_SERVER_NAME", "value": "x"})
			if d.One("shared_environment_variables", "type='server' AND key='COOLIFY_SERVER_NAME'").Str("value") != host.Str("name") {
				t.Fatal("changed builtin")
			}
		}
		input := body{"source": "variable:" + row.Str("id"), "target": a.UUID()}
		if tc.scope == "project" {
			b.refused(422, "target", "POST", graph+"/links", body{"source": input["source"], "target": foreign.UUID()})
		}
		member.refused(403, "", "POST", graph+"/links", input)
		id := b.must("POST", graph+"/links", input)["id"].(string)
		member.refused(403, "", "DELETE", graph+"/links/"+id, nil)
		member.refused(403, "", "POST", edit, body{"variables": "OTHER=42"})
		if _, html := member.open(page); strings.Contains(html, "secret-marker") {
			t.Fatal("member secret")
		}
		payload := member.must("GET", graph, nil)
		if len(payload["links"].([]any)) != 1 {
			t.Fatal(tc.scope, payload["links"])
		}
		for _, item := range payload["nodes"].([]any) {
			n := item.(body)
			if n["value"] != nil || tc.scope == "server" && strings.HasPrefix(text(n["name"]), "COOLIFY_SERVER_") || tc.scope == "project" && n["id"] == foreign.UUID() {
				t.Fatal(tc.scope, n)
			}
		}
		member.must("POST", "/ui/team/switch", body{"team": personal})
		req, _ := http.NewRequest("POST", member.url+"/api"+tc.endpoint, strings.NewReader(`{"key":"ADDED","value":"new"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Page-Team", "0")
		req.Header.Set("X-Requested-With", "Lighter")
		res, err := member.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 403 {
			t.Fatal(tc.scope, res.StatusCode)
		}
		if tc.scope != "team" {
			member.sees(page+"/canvas", "data-team=\"0\"")
		} else {
			member.must("POST", "/ui/team/switch", body{"team": 0})
		}
	}
	d.Create("shared_environment_variables", body{"type": "team", "team_id": personal, "key": "OTHER_TEAM", "value": "secret-marker"})
	_, html := b.open("/shared-variables")
	if strings.Contains(html, "OTHER_TEAM") || strings.Contains(html, "secret-marker") || strings.Count(html, "project.COLOR<") != 2 || strings.Count(html, "1 resource<") != 4 || !strings.Contains(html, "0 resources") {
		t.Fatal("overview", strings.Count(html, "project.COLOR<"), strings.Count(html, "1 resource<"))
	}
}
