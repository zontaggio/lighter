package web

import (
	"strings"
	"testing"

	"jangada/internal/app"
	"jangada/internal/env"
	"jangada/internal/resource"
)

func TestDeveloperVariables(t *testing.T) {
	x := start(t)
	pages := x.resources()
	b := x.root()
	d := x.app.DB
	r := d.One("applications", "1")
	path := "/ui/variables/application/" + r.UUID()
	page := pages["application"] + "/environment-variables"
	b.must("POST", path, body{"variables": "# coolify: literal runtime=false\nFIRST=private-one\nSECOND=private-two # example"})
	v := d.One("environment_variables", "key='FIRST'")
	if !v.Bool("is_literal") || v.Bool("is_runtime") {
		t.Fatal("directive ignored")
	}
	for _, row := range d.All("environment_variables", "key='FIRST'") {
		d.Update(row, body{"is_shown_once": true})
	}
	d.Create("shared_environment_variables", body{"team_id": 0, "type": "team", "key": "SUGGESTED", "value": "hidden-value"})
	b.sees(page, "{{team.SUGGESTED}}", "SECOND", "private-two", "Locked", "example")
	_, html := b.open(page)
	if strings.Contains(html, "hidden-value") || strings.Contains(html, "private-one") {
		t.Error("locked value visible")
	}
	for _, bad := range []string{"# coolify:", "A=a\nA=b", "# coolify: literal\n\nA=a", "# coolify: runtime=yes\nA=a", "# coolify: unknown\nA=a"} {
		b.refused(422, "", "POST", path, body{"variables": bad})
	}
	u := x.user("reader@example.com")
	d.Exec(`INSERT INTO team_user (team_id, user_id, role, access) VALUES (0, ?, 'member', '[{"scope":"team","levels":["read"]}]')`, u.ID())
	reader := x.login(u.Str("email"), rootPassword)
	reader.must("POST", "/ui/team/switch", body{"team": 0})
	status, html := reader.open(page)
	if status != 200 || strings.Contains(html, "private-") || strings.Contains(html, "Developer View") {
		t.Errorf("reader got status %d or sensitive data", status)
	}
	reader.refused(403, "", "POST", path, body{"variables": "SECOND=new"})
	b.must("POST", path, body{"variables": "THIRD=three", "delete_missing": true})
	if d.Exists("environment_variables", "key='SECOND' AND is_preview=0") || d.Find("environment_variables", v.ID()).Str("value") != "private-one" {
		t.Error("unexpected deletion")
	}
	b.must("POST", "/ui/variables/team/current", body{"variables": "# coolify: literal\nSHARED=hello"})
	b.sees("/shared-variables/team", "team.SHARED", "hello")
}

func TestStorageTab(t *testing.T) {
	x := start(t)
	pages := x.resources()
	b := x.root()
	r := x.app.DB.One("applications", "1")
	path := "/applications/" + r.UUID() + "/storages"
	b.must("POST", path, body{"type": "persistent", "name": "files", "mount_path": "/data"})
	b.must("POST", path, body{"type": "file", "content": "demo-data", "mount_path": "/app/settings"})
	b.sees(pages["application"]+"/persistent-storage", "/data", "demo-data", "Convert to directory", "Load from server")
	file := x.app.DB.One("local_file_volumes", "1")
	for _, value := range []string{"demo-data", "changed-data"} {
		b.must("PATCH", path, body{"type": "file", "uuid": file.UUID(), "content": value})
	}
	if x.app.DB.Count("audit_events", "event='ui.application.storage_created'") != 2 || x.app.DB.Count("audit_events", "event='ui.application.storage_updated' AND metadata LIKE '%content%'") != 1 || x.app.DB.Exists("audit_events", "metadata LIKE '%demo-data%' OR metadata LIKE '%changed-data%'") {
		t.Error("storage audit")
	}
	b.refused(404, "", "POST", "/ui/storage/database/"+x.app.DB.One("standalone_postgresqls", "1").UUID()+"/"+file.UUID()+"/convert", body{})
}

func TestCloneEnvironment(t *testing.T) {
	x := start(t)
	paths := x.resources()
	d := x.app.DB
	b := x.root()
	token := d.Create("integration_tokens", body{"team_id": 0, "provider": "vault", "name": "v", "token": "fixture", "capabilities": []any{}})
	for _, table := range []string{"applications", "standalone_postgresqls"} {
		r := d.One(table, "")
		d.Create("secret_manager_links", body{"resourceable_type": app.Class(table), "resourceable_id": r.ID(), "integration_token_id": token.ID()})
		d.Create(resource.Files, body{"resource_type": app.Class(table), "resource_id": r.ID(), "fs_path": resource.Directory(x.app.BasePath, d, r) + "/file", "mount_path": "/etc/file", "content": "hello"})
	}
	path := strings.Split(paths["application"], "/application/")[0] + "/clone"
	b.sees(path, "Clone Environment", "Copy volume data")
	input := body{"name": "staging", "destination_uuid": d.One("standalone_dockers", "server_id=0").UUID()}
	other := x.login(x.user("outside@example.com").Str("email"), rootPassword)
	other.refused(404, "", "POST", "/ui"+path, input)
	b.must("POST", "/ui"+path, input)
	b.refused(422, "", "POST", "/ui"+path, input)
	e := d.One("environments", "name = 'staging'")
	for _, table := range []string{"applications", "services", "standalone_postgresqls"} {
		if d.Count(table, "environment_id = ?", e.ID()) != 1 {
			t.Error(table)
		}
	}
	for _, table := range []string{"applications", "standalone_postgresqls"} {
		r := d.One(table, "environment_id=?", e.ID())
		if !d.Exists("secret_manager_links", "resourceable_type=? AND resourceable_id=? AND integration_token_id=?", app.Class(table), r.ID(), token.ID()) || !d.Exists(resource.Files, resource.Scope+" AND fs_path=?", app.Class(table), r.ID(), resource.Directory(x.app.BasePath, d, r)+"/file") {
			t.Error(table, "missing cloned dependencies")
		}
	}
	input["project"] = true
	b.must("POST", "/ui"+path, input)
	if !d.Exists("projects", "name = 'staging'") {
		t.Fatal("missing project")
	}
}

func TestDeveloperDirectives(t *testing.T) {
	x := start(t)
	x.resources()
	b := x.root()
	d := x.app.DB
	r := d.One("services", "1")
	path := "/ui/variables/service/" + r.UUID()
	b.must("POST", "/services/"+r.UUID()+"/envs", body{"key": "SERVICE_FQDN_WEB", "value": "generated"})
	for _, test := range []struct {
		line             string
		literal, runtime bool
	}{
		{"# coolify: literal runtime=false\nVAR=first", true, false},
		{"VAR=second", true, false},
		{"# coolify: literal=false runtime=true\nVAR=third", false, true},
	} {
		b.must("POST", path, body{"variables": test.line + "\nSERVICE_FQDN_WEB=override", "delete_missing": true})
		row := d.One("environment_variables", "key='VAR'")
		if row.Bool("is_literal") != test.literal || row.Bool("is_runtime") != test.runtime {
			t.Error(test)
		}
		if d.One("environment_variables", "key='SERVICE_FQDN_WEB'").Str("value") != "generated" {
			t.Fatal("overwrote generated variable")
		}
	}
	d.Update(r, body{"docker_compose_raw": "services:\n  web:\n    image: nginx\n    environment:\n      OTHER: ${VAR:-value}\n"})
	b.refused(422, "Docker Compose", "POST", path, body{"variables": "ADDED=bad", "delete_missing": true})
	if d.Exists("environment_variables", "key='ADDED'") {
		t.Error("partial save")
	}
	b.refused(422, "", "POST", "/ui/variables/team/current", body{"variables": "# coolify: buildtime=false\nA=x"})
}

func TestLockedEditor(t *testing.T) {
	x := start(t)
	pages := x.resources()
	d := x.app.DB
	b := x.root()
	r := d.One("applications", "1")
	path := "/applications/" + r.UUID() + "/envs"
	b.must("POST", path, body{"key": "KEY", "value": "initial-secret", "is_shown_once": true})
	page := pages["application"] + "/environment-variables"
	b.sees(page, "Replace locked value")
	v := d.One("environment_variables", "key='KEY' AND is_preview=0")
	d.Update(v, body{"is_required": true})
	b.must("PATCH", path, body{"key": "KEY", "is_shown_once": false, "value": "ignored", "is_runtime": true})
	v = d.Find("environment_variables", v.ID())
	if !v.Bool("is_shown_once") || !v.Bool("is_runtime") || v.Str("value") != "initial-secret" {
		t.Fatal("changed locked value")
	}
	b.refused(422, "", "PATCH", path, body{"key": "KEY", "comment": strings.Repeat("a", 257)})
	d.Update(v, body{"value": nil})
	b.refused(422, "Required environment", "PATCH", path, body{"key": "KEY", "is_runtime": true})
	b.must("PATCH", path, body{"key": "KEY", "new_locked_value": "rotated-secret"})
	if d.Find("environment_variables", v.ID()).Str("value") != "rotated-secret" {
		t.Fatal("rotation")
	}
	shared := d.Create("shared_environment_variables", body{"team_id": 0, "type": "team", "key": "TOKEN", "value": "shared-secret", "is_shown_once": true})
	b.must("PATCH", "/team/envs/"+shared.Str("id"), body{"comment": "rotated monthly"})
	if d.Find("shared_environment_variables", shared.ID()).Str("value") != "shared-secret" {
		t.Fatal("shared value lost")
	}
	d.Create("shared_environment_variables", body{"team_id": 0, "type": "team", "key": "PUBLIC", "value": "visible-reference"})
	b.must("POST", path, body{"key": "REF", "value": "prefix-{{team.TOKEN}}-{{team.PUBLIC}}"})
	copy := b.must("POST", "/ui/variables/application/"+r.UUID()+"/copy/"+d.One("environment_variables", "key='REF'").UUID(), nil)
	if copy["show"].(body)["value"] != "prefix-{{team.TOKEN}}-visible-reference" {
		t.Error("copy value")
	}
	b.refused(404, "", "POST", "/ui/variables/application/"+r.UUID()+"/copy/"+v.UUID(), nil)
	_, html := b.open(page)
	if strings.Contains(html, "rotated-secret") || strings.Contains(html, "shared-secret") || !strings.Contains(html, "prefix-{{team.TOKEN}}-visible-reference") {
		t.Fatal("resolved value")
	}
}

func TestSharedReferenceDisplay(t *testing.T) {
	x := start(t)
	pages := x.resources()
	b := x.root()
	d := x.app.DB
	for _, table := range []string{"applications", "services"} {
		r := d.One(table, "1")
		e := env.New(d, r)
		for kind, id := range e.IDs() {
			key := strings.ToUpper(kind) + "_TOKEN"
			if !d.Exists("shared_environment_variables", "key=?", key) {
				values := body{"type": kind, "team_id": 0, "key": key, "value": "never-show", "is_shown_once": true}
				values[kind+"_id"] = id
				d.Create("shared_environment_variables", values)
			}
			ref := "prefix-{{" + kind + "." + key + "}}"
			v := d.Create("environment_variables", body{"resourceable_type": app.Class(table), "resourceable_id": r.ID(), "key": key, "value": ref})
			copy := b.must("POST", "/ui/variables/"+strings.TrimSuffix(table, "s")+"/"+r.UUID()+"/copy/"+v.UUID(), nil)
			if copy["show"].(body)["value"] != ref {
				t.Fatal("copy", kind)
			}
			if e.Real(v, true, nil) != "prefix-never-show" {
				t.Fatal("unresolved deployment", kind)
			}
		}
		d.Update(r, body{"docker_compose": "services:\n  web:\n    image: nginx\n    environment: [KEY=never-show, PLAIN=visible]"})
		_, html := b.open(pages[strings.TrimSuffix(table, "s")] + "/environment-variables")
		if strings.Contains(html, "never-show") || !strings.Contains(html, "PLAIN=visible") || !strings.Contains(html, "prefix-{{team.TEAM_TOKEN}}") {
			t.Error(table)
		}
	}
}

func TestEnvironmentCommentsAndQuotes(t *testing.T) {
	for _, tc := range []struct{ value, want, comment string }{
		{"simple", "simple", ""}, {"", "", ""}, {"value=a=b", "value=a=b", ""}, {"value #", "value", ""}, {"value#hash # note # next", "value#hash", "note # next"},
		{" \tvalue \t# note", "value", "note"}, {`" secret # text " # note`, " secret # text ", "note"}, {`' secret' # note`, " secret", "note"}, {`"test\" #test" # tail`, `test" #test`, "tail"},
	} {
		out := parseDeveloper("# ignored\n\nKEY="+tc.value+"\r\n", false)
		if len(out) != 1 || out[0]["value"] != tc.want || text(out[0]["comment"]) != tc.comment {
			t.Error(tc, out)
		}
	}
}
