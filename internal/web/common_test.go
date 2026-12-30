package web

import (
	"strings"
	"testing"

	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/remote"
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
	b.sees(at, "Settings", "New resource")
	b.sees(at+"/edit", "staging", "Delete")
	endpoint := path + "/environments/" + e.UUID()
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
		b.sees(page, v.scope+".LOCATION", "island")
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
	b.sees(page, "changed", "helpful")
	b.must("DELETE", path+"/envs/"+d.One("environment_variables", "key='NAME'").UUID(), body{})
	token := d.Create("integration_tokens", body{"team_id": 0, "name": "My vault", "provider": "vault", "capabilities": []string{"secrets"}, "token": "dummy"})
	b.sees(page, "My vault")
	b.must("PATCH", "/ui/variables/service/"+r.UUID()+"/secret-manager", body{"integration_token_uuid": token.UUID(), "mount": "secret", "path": "testing"})
	b.sees(page, "Disconnect", "Import references")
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
	b.sees(page, "remote", "Convert to directory")
	b.must("PATCH", base, body{"type": "file", "uuid": f.UUID(), "content": "new-file"})
	b.sees(page, "new-file")
	b.must("POST", path+"/convert", body{})
	b.sees(page, "Convert to file")
	b.must("POST", path+"/convert", body{})
	b.sees(page, "Convert to directory")
	b.must("DELETE", base+"/"+f.UUID(), body{})
	if d.Find("local_file_volumes", f.ID()) != nil {
		t.Fatal("file still exists")
	}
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
