package web

import (
	"strings"
	"testing"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/compose"
	"github.com/zontaggio/jangada/internal/env"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/resource"
	"github.com/zontaggio/jangada/internal/store"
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
	b.sees(page+"?developer=1", "{{team.SUGGESTED}}", "SECOND", "private-two", "Locked", "example")
	_, html := b.open(page)
	if strings.Contains(html, "hidden-value") || strings.Contains(html, "private-one") {
		t.Error("locked value visible")
	}
	for _, bad := range []string{"# coolify:", "A=a\nA=b", "# coolify: literal\n\nA=a", "# coolify: runtime=yes\nA=a", "# coolify: unknown\nA=a"} {
		b.refused(422, "", "POST", path, body{"variables": bad})
	}
	d.Update(r, body{"build_pack": "dockercompose", "docker_compose_raw": "services:\n  web:\n    image: nginx\n    environment:\n      - 'BACKUP_KEEP=${BACKUP_KEEP:-3}'\n"})
	b.must("POST", path, body{"variables": "BACKUP_KEEP="})
	backup := d.One("environment_variables", "key='BACKUP_KEEP' AND is_preview=0")
	b.sees(page+"?developer=1", "# Compose default: 3\nBACKUP_KEEP=", "Use Compose default")
	b.must("POST", path, body{"variables": "# Compose default: 3\nBACKUP_KEEP="})
	if d.Find(backup.T.Name, backup.ID()).Str("value") != "" {
		t.Error("default saved as value")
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
	if !strings.Contains(html, "Used by: web") {
		t.Error("missing Compose services")
	}
	if strings.Contains(html, "Compose default") {
		t.Error("disclosed default")
	}
	use := path + "/compose-default"
	d.Update(backup, body{"value": "stored-value"})
	reader.refused(403, "", "POST", use, body{"variable": backup.UUID()})
	if d.Find(backup.T.Name, backup.ID()).Str("value") != "stored-value" {
		t.Fatal("reader reset value")
	}
	reader.must("POST", "/ui/team/switch", body{"team": d.Ints("SELECT team_id FROM team_user WHERE user_id=? AND team_id<>0", u.ID())[0]})
	if status, html := reader.open(page); status != 200 || strings.Contains(html, "Compose default") || strings.Contains(html, "stored-value") {
		t.Fatal("team switch exposed default")
	}
	b.must("POST", use, body{"variable": backup.UUID()})
	if !d.Find(backup.T.Name, backup.ID()).Null("value") {
		t.Error("default ignored")
	}
	d.Update(r, body{"docker_compose_raw": ""})
	b.must("POST", path, body{"variables": "THIRD=three", "delete_missing": true})
	if d.Exists("environment_variables", "key='SECOND' AND is_preview=0") || d.Find("environment_variables", v.ID()).Str("value") != "private-one" {
		t.Error("unexpected deletion")
	}
	b.must("POST", "/ui/variables/team/current", body{"variables": "# coolify: literal\nSHARED=hello"})
	b.sees("/shared-variables/team", "team.SHARED", "hello")
}

func storageRemote(result remote.Result) *apptest.Remote {
	return &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "base=$(resolve") {
			return remote.Result{Stdout: "OK"}
		}
		if strings.Contains(cmd, "state=missing") {
			return remote.Result{Stdout: "1:file"}
		}
		return result
	}}
}

func TestStorageTab(t *testing.T) {
	x := start(t)
	x.app.Remote = storageRemote(remote.Result{})
	pages := x.resources()
	b := x.root()
	r := x.app.DB.One("applications", "1")
	path := "/applications/" + r.UUID() + "/storages"
	b.must("POST", path, body{"type": "persistent", "name": "files", "mount_path": "/data"})
	b.must("POST", path, body{"type": "file", "content": "demo-data", "mount_path": "/app/settings"})
	b.refused(422, "in use", "POST", path, body{"type": "persistent", "name": "files", "mount_path": "/other"})
	page := pages["application"] + "/persistent-storage"
	b.sees(page, "/data", "View file content", "Convert to directory", "Load from server")
	if _, html := b.open(page); strings.Contains(html, "demo-data") {
		t.Fatal("loaded content for collapsed file")
	}
	file := x.app.DB.One("local_file_volumes", "1")
	b.sees(page+"?file="+file.UUID(), "demo-data")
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
	for _, url := range []string{path, paths["application"] + "/resource-operations", paths["database"] + "/resource-operations", paths["service"] + "/resource-operations"} {
		b.sees(url, "Copy volume data", "temporarily stops running sources", `name="clone_volumes"`)
	}
	input := body{"name": "staging", "destination_uuid": d.One("standalone_dockers", "server_id=0").UUID()}
	// The same browser may have switched teams after the form opened.
	foreign := d.Create("teams", body{"name": "Elsewhere", "show_boarding": false})
	d.Create("team_user", body{"user_id": 0, "team_id": foreign.ID(), "role": "owner"})
	host := d.Create("servers", body{"name": "External server", "team_id": foreign.ID(), "ip": "192.0.2.137", "private_key_id": 0})
	dest := d.One("standalone_dockers", "server_id=?", host.ID())
	if _, page := b.open(path); strings.Contains(page, dest.UUID()) {
		t.Error("foreign destination offered")
	}
	for _, project := range []bool{false, true} {
		attempt := body{"name": "other-copy", "destination_uuid": dest.UUID(), "project": project}
		b.refused(404, "", "POST", "/ui"+path, attempt)
		b.must("POST", "/ui/team/switch", body{"team": foreign.ID()})
		b.refused(404, "", "POST", "/ui"+path, attempt)
		b.must("POST", "/ui/team/switch", body{"team": 0})
	}
	if d.Exists("projects", "name='other-copy'") || d.Exists("environments", "name='other-copy'") {
		t.Fatal("clone crossed teams")
	}
	d.Exec("CREATE TRIGGER reject_copy BEFORE INSERT ON services BEGIN SELECT RAISE(ABORT,'reject'); END")
	b.refused(500, "", "POST", "/ui"+path, body{"name": "failed-copy", "project": true, "destination_uuid": input["destination_uuid"]})
	d.Exec("DROP TRIGGER reject_copy")
	if d.Exists("projects", "name='failed-copy'") || d.Count("applications", "") != 1 {
		t.Fatal("partial clone")
	}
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
	b.refused(422, "Allowed flags: literal.", "POST", "/ui/variables/team/current", body{"variables": "# coolify: buildtime=false\nA=x"})
}

func TestGeneratedVariableKeys(t *testing.T) {
	for k, want := range map[string]bool{"SERVICE_FQDN_APP": true, "SERVICE_URL_WEB": true, "SERVICE_NAME_APP": true, "SERVICE_FQDN_APP_8080": true, "SERVICE_URL_WEB_9000": true, "DATABASE_URL": false, "SECRET_KEY": false} {
		if protectedKey(k) != want {
			t.Error(k)
		}
	}
}

func TestStorageEdits(t *testing.T) {
	x := start(t)
	pages := x.resources()
	owner := x.root()
	d := x.app.DB
	u := x.user("storage-reader@example.test")
	d.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", u.ID())
	reader := x.login(u.Str("email"), rootPassword)
	reader.must("POST", "/ui/team/switch", body{"team": 0})
	path := pages["database"] + "/persistent-storage"
	owner.sees(path, "Add Volume", "Configure backup")
	if code, page := reader.open(path); code != 200 || strings.Contains(page, "Add Volume") || strings.Contains(page, "Configure backup") {
		t.Error("storage write permission", code)
	}
	r := d.One("applications", "name='web'")
	api := "/applications/" + r.UUID() + "/storages"
	base := resource.Directory(x.app.BasePath, d, r)
	owner.sees(pages["application"]+"/persistent-storage", "Host file path", base)
	dir := body{"type": "file", "mount_path": "/dir", "fs_path": "./dir", "is_directory": true}
	reader.refused(403, "", "POST", api, dir)
	owner.refused(422, "", "POST", api, body{"type": "file", "mount_path": "/foo/../bar"})
	x.app.Remote = &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Stdout: "LINK"} }}
	owner.refused(422, "fs_path", "POST", api, dir)
	if d.Exists(resource.Files, "resource_type=? AND resource_id=?", app.Class(r.T.Name), r.ID()) {
		t.Fatal("rejected mount persisted")
	}
	x.app.Remote = &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Stdout: "OK"} }}
	owner.must("POST", api, dir)
	owner.must("POST", api, body{"type": "file", "mount_path": "/outside", "fs_path": "/srv/data", "is_directory": true})
	owner.must("POST", api, body{"type": "file", "mount_path": "/socket", "fs_path": "/etc/hostname", "is_host_file": true})
	owner.sees(pages["application"]+"/persistent-storage", base+"/dir", "/srv/data", "/etc/hostname")
	for _, field := range []string{"chown", "chmod"} {
		owner.refused(422, field, "POST", api, body{"type": "file", "mount_path": "/etc/config", field: "777"})
	}
	for _, kind := range []string{"persistent", "file"} {
		for _, name := range []string{"first", "second"} {
			fields := body{"type": kind, "mount_path": "/" + kind + "-" + name}
			if kind == "persistent" {
				fields["name"] = name
			}
			owner.must("POST", api, fields)
		}
	}
	v := d.One("local_file_volumes", "resource_id=? AND resource_type=? AND mount_path='/file-first' ORDER BY id", r.ID(), app.Class(r.T.Name))
	d.Update(v, body{"fs_path": x.app.BasePath + "/applications/" + r.UUID() + "/changed"})
	vol := d.One("local_persistent_volumes", "resource_id=? AND resource_type=? ORDER BY id", r.ID(), app.Class(r.T.Name))
	d.Update(vol, body{"name": "renamed"})
	_, page := owner.open(pages["application"] + "/persistent-storage")
	for _, kind := range []string{"persistent", "file"} {
		i, j := strings.Index(page, "/"+kind+"-first"), strings.Index(page, "/"+kind+"-second")
		if i < 0 || i >= j {
			t.Error(kind, "storage order")
		}
	}
	owner.refused(422, "mount_path", "PATCH", api, body{"type": "file", "uuid": v.UUID(), "mount_path": "/foo/../bar"})
	crypt, err := store.NewCrypt(x.app.AppKey)
	if err != nil {
		t.Fatal(err)
	}
	x.app.Remote = storageRemote(remote.Result{Code: 1, Stderr: "denied"})
	for _, value := range []string{"plain", crypt.Encrypt("opaque")} {
		d.Update(v, body{"content": value})
		owner.refused(422, "Could not save", "PATCH", api, body{"type": "file", "uuid": v.UUID(), "content": "rejected"})
		if d.Find(v.T.Name, v.ID()).Str("content") != value {
			t.Error("changed content on failed write")
		}
	}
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
	for _, key := range []string{"TEMP_FIRST", "TEMP_SECOND"} {
		b.must("POST", path, body{"key": key, "value": "temporary"})
		b.must("PATCH", path, body{"key": key, "is_shown_once": true})
		b.sees(page, key)
		tmp := d.One("environment_variables", "key=? AND is_preview=0", key)
		if !tmp.Bool("is_shown_once") {
			t.Error("lock not saved")
		}
		b.must("DELETE", path+"/"+tmp.UUID(), nil)
		if d.Find("environment_variables", tmp.ID()) != nil {
			t.Error("variable remained")
		}
		b.sees(page, "Replace locked value")
	}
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
	copy := b.must("POST", "/ui/variables/application/"+r.UUID()+"/copy", body{"id": d.One("environment_variables", "key='REF'").ID()})
	if copy["show"].(body)["value"] != "prefix-{{team.TOKEN}}-visible-reference" {
		t.Error("copy value")
	}
	b.refused(404, "", "POST", "/ui/variables/application/"+r.UUID()+"/copy", body{"id": v.ID()})
	_, html := b.open(page + "?edit=" + d.One("environment_variables", "key='REF' AND is_preview=0").UUID())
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
			copy := b.must("POST", "/ui/variables/"+strings.TrimSuffix(table, "s")+"/"+r.UUID()+"/copy", body{"id": v.ID()})
			if copy["show"].(body)["value"] != ref {
				t.Fatal("copy", kind)
			}
			if e.Real(v, true, nil) != "prefix-never-show" {
				t.Fatal("unresolved deployment", kind)
			}
		}
		d.Update(r, body{"docker_compose": "services:\n  web:\n    image: nginx\n    environment: [KEY=never-show, PLAIN=visible]"})
		_, html := b.open(pages[strings.TrimSuffix(table, "s")] + "/environment-variables?developer=1")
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
		out := parseDeveloper("# ignored\n\nKEY="+tc.value+"\r\n", false, false)
		if len(out) != 1 || out[0]["value"] != tc.want || text(out[0]["comment"]) != tc.comment {
			t.Error(tc, out)
		}
	}
}

func TestScopedSuggestions(t *testing.T) {
	x := start(t)
	b := x.root()
	page := x.resources()["application"]
	d := x.app.DB
	p := d.One("projects", "name='sea'")
	e := d.Find("environments", d.One("applications", "1").Int("environment_id"))
	for scope, id := range map[string]int64{"team": 0, "project": p.ID(), "environment": e.ID(), "server": 0} {
		d.Create("shared_environment_variables", body{"team_id": 0, "type": scope, scope + "_id": id, "key": "SAMPLE", "value": "synthetic-shared-value"})
	}
	other := d.Create("teams", body{"name": "another"})
	d.Create("shared_environment_variables", body{"team_id": other.ID(), "type": "team", "key": "HIDDEN_KEY", "value": "synthetic-other"})
	page += "/environment-variables"
	x.browser().redirects(page, "/login")
	b.sees(page, "team.SAMPLE", "project.SAMPLE", "environment.SAMPLE", "server.SAMPLE", "data-insert")
	if _, html := b.open(page); strings.Contains(html, "HIDDEN_KEY") || strings.Contains(html, "synthetic-shared-value") {
		t.Fatal("leaked shared variable")
	}
}

func TestProjectPicker(t *testing.T) {
	x := start(t)
	b := x.root()
	page := x.resources()["application"]
	for _, name := range []string{"Zebra End", "apple First", "Middle Test"} {
		x.app.DB.Create("projects", body{"name": name, "team_id": 0})
	}
	b.sees(page, "data-project-filter", "apple First", "Middle Test", "Zebra End")
	_, html := b.open(page)
	if strings.Index(html, "apple First") > strings.Index(html, "Middle Test") || strings.Index(html, "Middle Test") > strings.Index(html, "Zebra End") {
		t.Fatal("project order")
	}
}

func TestDeveloperRoundTrip(t *testing.T) {
	x := start(t)
	pages := x.resources()
	b := x.root()
	d := x.app.DB
	r := d.One("applications", "1")
	path := "/ui/variables/application/" + r.UUID()
	for _, table := range []string{"environment_variables", "shared_environment_variables"} {
		shared := table == "shared_environment_variables"
		for _, value := range []string{"", "plain", "\"abc\"", "'$FOO'", "\"abc", "He said \"hi\" and 'bye'", "value #not-a-comment", "value#hash", "\"Example\" <test@example.org>", " secret", "secret\t", "path\\file"} {
			v := d.New(table, body{"key": "KEY", "value": value, "is_literal": true})
			flags := "# coolify: literal"
			if !shared {
				v.Set("is_buildtime", false)
				v.Set("is_runtime", false)
				flags += " buildtime=false runtime=false"
			}
			line := developerLine(v)
			got := parseDeveloper(line, shared, false)
			if !strings.HasPrefix(line, flags+"\nKEY=") || len(got) != 1 || got[0]["value"] != value || got[0]["is_literal"] != true || got[0]["comment"] != nil {
				t.Error(value, line, got)
			}
		}
	}
	for value, want := range map[string]string{"'\"both\" quotes'": cannotShow, "one\ntwo": cannotShow} {
		v := d.New("environment_variables", body{"key": "KEY", "value": value, "is_literal": true})
		if developerLine(v) != "KEY="+want {
			t.Error(value)
		}
	}
	for scope, owner := range map[string]*store.Row{"environment": d.Find("environments", r.Int("environment_id")), "server": d.Find("servers", 0), "project": d.One("projects", "name='sea'")} {
		endpoint := "/ui/variables/" + scope + "/" + owner.UUID()
		key := "REMOVE_" + strings.ToUpper(scope)
		b.must("POST", endpoint, body{"variables": key + "=one"})
		b.must("POST", endpoint, body{"variables": "KEEP_ME=value", "delete_missing": true})
		if !d.Exists("audit_events", "team_id=0 AND event='ui.shared_environment_variable.deleted' AND json_extract(metadata,'$.shared_environment_variable_name')=?", key) {
			t.Error(scope, "missing audit")
		}
	}
	b.must("POST", path, body{"variables": "# coolify: literal=false buildtime runtime=true\nCOMMENT=one # " + strings.Repeat("x", 256)})
	b.refused(422, "256", "POST", path, body{"variables": "COMMENT=two # " + strings.Repeat("x", 257)})
	if d.Count("environment_variables", "key='COMMENT' AND value IS NOT NULL AND length(comment)=256 AND is_buildtime=1 AND is_runtime=1 AND is_literal=0") != 2 {
		t.Error("comment or flags")
	}
	b.refused(422, "Preview deployments: Line 2:", "POST", path, body{"variables": "A=1\n# coolify: literal", "preview": true})
	b.must("POST", path, body{"variables": "ZEBRA=1\nALPHA=2\nMIDDLE=3", "preview": true})
	d.Update(d.One("applications", "1"), body{"git_repository": "org/project", "build_pack": "nixpacks"})
	b.sees(pages["application"]+"/environment-variables?developer=1", "ZEBRA=1\nALPHA=2\nMIDDLE=3")
	for _, endpoint := range []string{path, "/ui/variables/team/current"} {
		b.must("POST", endpoint, body{"variables": "# coolify: literal\nFIRST=one # original\nSECOND=two\nTHIRD=three"})
		b.must("POST", endpoint, body{"variables": "FIRST=changed\nSECOND=two # added\nTHIRD=three"})
		table, kind := "environment_variables", "environment_variable"
		if endpoint != path {
			table, kind = "shared_environment_variables", "shared_environment_variable"
		}
		v := d.One(table, "key='FIRST' ORDER BY id")
		if !v.Bool("is_literal") || v.Str("comment") != "original" || d.One(table, "key='SECOND' ORDER BY id").Str("comment") != "added" {
			t.Error(table, "flags or comments lost")
		}
		d.Update(v, body{"value": "'\"both\" quotes'"})
		b.must("POST", endpoint, body{"variables": developerLine(v), "delete_missing": true})
		if d.Find(table, v.ID()).Str("value") != v.Str("value") {
			t.Error("placeholder written")
		}
		for _, key := range []string{"SECOND", "THIRD"} {
			if !d.Exists("audit_events", "team_id=0 AND event=? AND json_extract(metadata,?)=?", "ui."+kind+".deleted", "$."+kind+"_name", key) {
				t.Error("missing audit", kind, key)
			}
		}
	}
}

func TestCopyVariable(t *testing.T) {
	x := start(t)
	pages := x.resources()
	b := x.root()
	d := x.app.DB
	r := d.One("applications", "1")
	path := "/ui/variables/application/" + r.UUID()
	shared := d.Create("shared_environment_variables", body{"key": "TEAM_WIDE", "value": "shared-value", "team_id": 0, "type": "team"})
	copyAt := func(path string, args body, want string) {
		t.Helper()
		if got := b.must("POST", path, args)["show"].(body)["value"]; got != want {
			t.Errorf("copy = %v, want %s", got, want)
		}
	}
	copyAt("/ui/variables/team/current/copy", body{"id": shared.ID()}, "shared-value")
	add := func(key, value string, literal, locked bool) *store.Row {
		return d.Create("environment_variables", body{"resourceable_type": app.Class(r.T.Name), "resourceable_id": r.ID(), "key": key, "value": value, "is_literal": literal, "is_shown_once": locked})
	}
	target := add("TARGET", "resolved", false, false)
	secret := add("HIDDEN", "never-show", false, true)
	for _, tc := range []struct {
		key, value, want string
		literal          bool
	}{
		{"PLAIN", "text", "text", false}, {"BARE", "$TARGET", "resolved", false}, {"BRACED", "${TARGET}", "resolved", false}, {"SHARED", "{{team.TEAM_WIDE}}", "shared-value", false}, {"UNKNOWN", "$UNKNOWN_KEY", "$UNKNOWN_KEY", false}, {"EMBED", "http://$TARGET", "http://$TARGET", false}, {"SECRET_REF", "$HIDDEN", "$HIDDEN", false}, {"LITERAL", "$TARGET", "$TARGET", true}, {"PASSWORD", "pa$$word", "pa$$word", true},
	} {
		v := add(tc.key, tc.value, tc.literal, false)
		copyAt(path+"/copy", body{"id": v.ID()}, tc.want)
	}
	b.refused(404, "", "POST", path+"/copy", body{"id": secret.ID()})
	d.Update(r, body{"docker_compose_raw": "services:\n  web:\n    image: nginx\n    environment:\n      USER: $TARGET\n      PASSWORD: $HIDDEN\n"})
	copyAt(path+"/compose-value", body{"service": "web", "key": "USER"}, "resolved")
	copyAt(path+"/compose-value", body{"service": "web", "key": "PASSWORD"}, "$HIDDEN")
	b.refused(422, "", "POST", path+"/compose-value", body{"service": "web", "key": "USER", "value": "$HIDDEN"})
	u := x.user("member@example.test")
	d.Exec(`INSERT INTO team_user (team_id,user_id,role,access) VALUES(0,?,'member','[{"scope":"team","levels":["read"]}]')`, u.ID())
	reader := x.login(u.Str("email"), rootPassword)
	reader.must("POST", "/ui/team/switch", body{"team": 0})
	if _, html := reader.open(pages["application"] + "/environment-variables"); strings.Contains(html, "Copy value") || strings.Contains(html, "never-show") {
		t.Error("member sees copy option")
	}
	reader.refused(403, "", "POST", path+"/copy", body{"id": target.ID()})
	reader.must("POST", "/ui/team/switch", body{"team": d.Ints("SELECT team_id FROM team_user WHERE user_id=? AND team_id!=0", u.ID())[0]})
	reader.refused(404, "", "POST", path+"/copy", body{"id": target.ID()})
	reader.must("POST", "/ui/team/switch", body{"team": 0})
	reader.refused(403, "", "POST", path+"/compose-value", body{"service": "web", "key": "USER"})
}
func TestComposeStorageActions(t *testing.T) {
	x := start(t)
	pages := x.resources()
	b := x.root()
	d := x.app.DB
	d.Exec("UPDATE server_settings SET is_usable=1,is_reachable=1")
	fake := &apptest.Remote{}
	x.app.Remote = fake
	u := x.user("viewer@example.com")
	d.Exec("INSERT INTO team_user (team_id,user_id,role) VALUES (0,?,'member')", u.ID())
	member := x.login(u.Str("email"), rootPassword)
	member.must("POST", "/ui/team/switch", body{"team": 0})
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	for _, kind := range []string{"application", "service"} {
		r := d.One(kind+"s", "")
		if kind == "application" {
			d.Update(r, body{"build_pack": "dockercompose"})
		}
		const raw = `services:
  web:
    image: nginx
    volumes:
      - '${DATA_DIR:-./local}:/data:ro'
      - first:/first
`
		parse := func(content string, pr int64) string {
			d.Update(r, body{"docker_compose_raw": content})
			m, err := compose.Parse(d, r, pr)
			if err != nil {
				t.Fatal(err)
			}
			return m.Map("services").Map("web").List("volumes")[0].(string)
		}
		prev := parse(raw+"      - old:/old\n", 0)
		d.Create("environment_variables", body{"key": "DATA_DIR", "value": "/mnt/custom", "resourceable_type": app.Class(r.T.Name), "resourceable_id": r.ID(), "is_runtime": true})
		if got := parse(raw, 0); got != prev {
			t.Fatal("moved existing bind", got, prev)
		}
		owner := r
		if kind == "service" {
			owner = d.One("service_applications", "service_id=? AND name='web'", r.ID())
		}
		file := d.One(resource.Files, resource.Scope+" AND mount_path='/data'", app.Class(owner.T.Name), owner.ID())
		base := "/ui/storage/" + kind + "/" + r.UUID() + "/"
		action := base + file.UUID() + "/variable"
		b.sees(pages[kind]+map[string]string{"application": "/persistent-storage", "service": "/storages"}[kind], "Use the variable path", "Delete unused volume")
		member.refused(403, "", "POST", action, body{})
		b.must("POST", action, body{})
		b.refused(422, "", "POST", action, body{})
		if got := parse(raw, 0); got != "/mnt/custom:/data:ro" || !resource.ReadOnly(d, x.app.BasePath, r, owner, d.Find(resource.Files, file.ID())) {
			t.Fatal(kind, got)
		}
		volume := func(key string) string {
			return base + d.One(resource.Volumes, "name=?", r.UUID()+"_"+key).UUID() + "/unused"
		}
		b.refused(422, "", "POST", volume("first"), body{})
		fake.Calls()
		b.must("POST", volume("old"), body{"delete_volume": kind == "application"})
		if strings.Contains(strings.Join(fake.Calls(), " "), "docker volume rm -f '"+r.UUID()+"_old'") != (kind == "application") {
			t.Error("Docker removal", kind)
		}
		if kind == "application" {
			preview := d.Create("application_previews", body{"application_id": r.ID(), "pull_request_id": 7, "pull_request_html_url": "https://example.org/pull/7"})

			previewVar := d.One("environment_variables", "resourceable_id=? AND resourceable_type=? AND key='DATA_DIR' AND is_preview=1", r.ID(), app.Class(r.T.Name))
			if previewVar == nil {
				previewVar = d.Create("environment_variables", body{"resourceable_type": app.Class(r.T.Name), "resourceable_id": r.ID(), "is_preview": true, "key": "DATA_DIR"})
			}
			d.Update(previewVar, body{"value": "/mnt/preview"})
			if !resource.ReadOnly(d, x.app.BasePath, r, r, d.New(resource.Files, body{"fs_path": "/mnt/preview", "mount_path": "/data"})) {
				t.Fatal("preview path not protected")
			}
			parse(raw, 7)
			path := volume("first-pr-7")
			b.refused(422, "", "POST", path, body{})
			d.Delete(preview)
			b.must("POST", path, body{})
		}
	}
}

func TestVariableInput(t *testing.T) {
	f := Field{Name: "value", Type: "area"}
	raw, err := render(f)
	if err != nil {
		t.Fatal(err)
	}
	for _, prop := range []string{"required", "disabled", "readonly", "autofocus", "data-insert"} {
		if strings.Contains(string(raw), prop) {
			t.Fatal(prop)
		}
	}
	f.ID = "variable-value"
	f.Suggestions = []string{"{{team.NAME}}", "{{project.KEY}}", "{{environment.DEBUG}}"}
	f.Autofocus, f.ReadOnly, f.Required, f.Disabled = true, true, true, true
	raw, err = render(f)
	if err != nil {
		t.Fatal(err)
	}
	for _, prop := range []string{`id="variable-value"`, `for="variable-value"`, `data-insert="variable-value"`, "team.NAME", "project.KEY", "environment.DEBUG", "autofocus", "required", "disabled", "readonly"} {
		if !strings.Contains(string(raw), prop) {
			t.Fatal(prop)
		}
	}
}

func TestCloneResourceEnvironment(t *testing.T) {
	x := start(t)
	pages := x.resources()
	d, b := x.app.DB, x.root()
	r := d.One("applications", "name='web'")
	p := d.Create("projects", body{"name": "Other project", "team_id": 0})
	e := d.One("environments", "project_id=?", p.ID())
	b.sees(pages["application"]+"/resource-operations", "Other project / production")
	input := body{"environment_uuid": e.UUID(), "destination_uuid": d.Find("standalone_dockers", 0).UUID()}
	path := "/applications/" + r.UUID() + "/clone"
	result := b.must("POST", path, input)
	if result["project_uuid"] != p.UUID() || result["environment_uuid"] != e.UUID() || !d.Exists("applications", "uuid=? AND environment_id=?", result["uuid"], e.ID()) {
		t.Fatal(result)
	}
	input["environment_uuid"] = "unknown"
	b.refused(404, "", "POST", path, input)
}

func TestMigrationVisibility(t *testing.T) {
	x := start(t)
	path := x.resources()["application"] + "/resource-operations"
	b := x.root()
	d := x.app.DB
	d.Create("servers", body{"name": "other", "team_id": 0, "ip": "192.0.2.32", "private_key_id": 0})
	for _, mode := range []string{"production", "local"} {
		t.Setenv("APP_ENV", mode)
		status, html := b.open(path)
		if status != 200 || strings.Contains(html, "Migrate to another server") != (mode == "local") {
			t.Error(mode, status)
		}
	}
}

func TestVariablePages(t *testing.T) {
	x := start(t)
	b := x.root()
	page := x.resources()["application"] + "/environment-variables"
	d := x.app.DB
	r := d.One("applications", "1")
	d.Update(r, body{"build_pack": "nixpacks", "git_repository": "org/project"})
	path := "/ui/variables/application/" + r.UUID()
	for range 2 {
		b.must("POST", path, body{"variables": "B_ONE=private-first\nAXONE=private-second"})
	}
	v := d.One("environment_variables", "key='B_ONE' AND is_preview=0")
	if d.Count(v.T.Name, "key IN ('B_ONE','AXONE')") != 4 {
		t.Fatal("duplicate rows")
	}
	for range 2 {
		_, html := b.open(page + "?per_page=1")
		if !strings.Contains(html, "B_ONE") || strings.Contains(html, "AXONE") || strings.Contains(html, "private-") {
			t.Error("list leaked value or extra row")
		}
	}
	b.sees(page+"?per_page=3", "Page 1 of 2", "Preview Deployments", "AXONE", "B_ONE")
	b.sees(page+"?per_page=3&page=2", "Page 2 of 2", "Preview Deployments", "AXONE")
	b.sees(page+"?edit="+v.UUID(), "private-first")
	for _, scope := range []string{"production", "preview"} {
		_, html := b.open(page + "?search=_oNe&environment=" + scope)
		if strings.Contains(html, "AXONE") || !strings.Contains(html, "B_ONE") {
			t.Error(scope, "wildcard search")
		}
	}
	d.Exec("UPDATE application_settings SET is_env_sorting_enabled=1 WHERE application_id=?", r.ID())
	b.sees(page+"?per_page=1", "AXONE")
	d.Update(r, body{"build_pack": "dockerimage", "git_repository": nil})
	if _, html := b.open(page + "?environment=preview"); strings.Contains(html, "Preview Deployments") {
		t.Error("non-git preview")
	}
	d.Create(v.T.Name, body{"resourceable_id": r.ID(), "resourceable_type": app.Class(r.T.Name), "key": "SERVICE_URL_APP", "value": "generated-hidden"})
	b.must("POST", path, body{"variables": "NEW=updated", "delete_missing": true})
	if _, html := b.open(page + "?developer=1"); !strings.Contains(html, "SERVICE_URL_APP") || strings.Contains(html, "generated-hidden") || !strings.Contains(html, "NEW=updated") {
		t.Error("generated variable changed or exported")
	}
}

func TestLegacyVariableEditor(t *testing.T) {
	x := start(t)
	b := x.root()
	pages := x.resources()
	d := x.app.DB
	for _, table := range []string{"applications", "services", "standalone_postgresqls"} {
		r := d.One(table, "1")
		kind := kinds[table][0]
		path := "/" + kind + "s/" + r.UUID() + "/envs"
		b.must("POST", path, body{"key": "HINT", "value": "plain"})
		v := d.One("environment_variables", "key='HINT' AND resourceable_type=? AND is_preview=0", app.Class(table))
		if v.Bool("uses_legacy_escaping") {
			t.Fatal("legacy by default")
		}
		d.Update(v, body{"uses_legacy_escaping": true})
		page := pages[kind] + "/environment-variables?edit=" + v.UUID()
		for _, tc := range []struct {
			value         string
			literal, warn bool
		}{{"plain", false, false}, {"a'b", false, true}, {"plain", true, kind == "database"}} {
			b.must("PATCH", path, body{"key": "HINT", "value": tc.value, "is_literal": tc.literal})
			b.must("PATCH", path, body{"key": "HINT", "comment": "note"})
			_, html := b.open(page)
			if strings.Contains(html, "Legacy escaping changes this value") != tc.warn || !d.Find(v.T.Name, v.ID()).Bool("uses_legacy_escaping") {
				t.Error(kind, tc)
			}
		}
		b.must("DELETE", path+"/"+v.UUID(), body{})
		b.must("POST", path, body{"key": "HINT", "value": "plain"})
		if d.Exists(v.T.Name, "key='HINT' AND resourceable_type=? AND is_preview=0 AND uses_legacy_escaping=1", app.Class(table)) {
			t.Error("legacy on recreation")
		}
	}
}

func TestComposeOverrides(t *testing.T) {
	x := start(t)
	b := x.root()
	page := x.resources()["service"] + "/environment-variables"
	d := x.app.DB
	r := d.One("services", "1")
	raw := "services:\n  web:\n    image: nginx\n    environment:\n      LEVEL: ${LEVEL:-info}\n      LITERAL: baked\n      SECOND: other-literal\n"
	d.Update(r, body{"docker_compose_raw": raw})
	if _, err := compose.Parse(d, r, 0); err != nil {
		t.Fatal(err)
	}
	v := d.One("environment_variables", "key='LEVEL'")
	path := "/services/" + r.UUID() + "/envs"
	duplicate := d.Create(v.T.Name, body{"resourceable_type": app.Class("services"), "resourceable_id": r.ID(), "key": "LEVEL", "value": "other"})
	b.must("POST", "/ui/variables/service/"+r.UUID(), body{"variables": "LEVEL=sync"})
	if d.Find(v.T.Name, v.ID()).Str("value") != "sync" || d.Find(v.T.Name, duplicate.ID()).Str("value") != "sync" {
		t.Error("duplicate not updated")
	}
	b.must("DELETE", path+"/"+duplicate.UUID(), body{})
	b.refused(422, "Docker Compose", "DELETE", path+"/"+v.UUID(), body{})
	d.Update(v, body{"preserve_compose_null": true, "value": nil})
	b.must("PATCH", path, body{"key": "LEVEL", "comment": "metadata"})
	if !d.Find(v.T.Name, v.ID()).Bool("preserve_compose_null") {
		t.Error("lost migrated null")
	}
	release := "/ui/variables/service/" + r.UUID() + "/compose-default"
	b.must("POST", release, body{"variable": v.UUID()})
	if d.Find(v.T.Name, v.ID()).Bool("preserve_compose_null") {
		t.Error("still preserving null")
	}
	for _, val := range []string{"debug", ""} {
		b.must("PATCH", path, body{"key": "LEVEL", "value": val})
		if got := d.Find(v.T.Name, v.ID()); got.Null("value") || got.Str("value") != val {
			t.Error("lost explicit value")
		}
	}
	b.must("POST", release, body{"variable": v.UUID()})
	if !d.Find(v.T.Name, v.ID()).Null("value") || d.Find(r.T.Name, r.ID()).Str("docker_compose_raw") != raw {
		t.Error("changed compose or retained override")
	}
	if _, html := b.open(page + "?search=litEr"); !strings.Contains(html, "baked") || strings.Contains(html, "other-literal") {
		t.Error("literal filter")
	}
}

func TestRequiredVariableOrder(t *testing.T) {
	x := start(t)
	b := x.root()
	page := x.resources()["service"] + "/environment-variables?per_page=1"
	d := x.app.DB
	r := d.One("services", "1")
	for i, key := range []string{"FIRST_OPTION", "MISSING_SETTING"} {
		d.Create("environment_variables", body{"resourceable_type": app.Class(r.T.Name), "resourceable_id": r.ID(), "key": key, "order": i, "is_required": i == 1, "value": ""})
	}
	b.sees(page, "MISSING_SETTING", "Required")
	b.must("PATCH", "/services/"+r.UUID()+"/envs", body{"key": "MISSING_SETTING", "value": "configured"})
	b.sees(page, "FIRST_OPTION")
}

func TestExternalVolumeMigration(t *testing.T) {
	x := start(t)
	pages := x.resources()
	b := x.root()
	d := x.app.DB
	d.Exec("UPDATE server_settings SET is_usable=1,is_reachable=1")
	fake := &apptest.Remote{}
	x.app.Remote = fake
	u := x.user("viewer@example.com")
	member := x.login(u.Str("email"), rootPassword)
	outsider := x.login(x.user("outsider@example.com").Str("email"), rootPassword)
	d.Exec("INSERT INTO team_user (team_id,user_id,role) VALUES (0,?,'member')", u.ID())
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	for _, kind := range []string{"application", "service"} {
		r := d.One(kind+"s", "")
		if kind == "application" {
			d.Update(r, body{"build_pack": "dockercompose"})
		}
		const raw = `services:
  web:
    image: nginx
    volumes:
      - shared:/one:ro
      - {type: volume, source: shared, target: /two}
volumes:
  shared: {external: true, name: live}
`
		d.Update(r, body{"docker_compose_raw": raw})
		parse := func(source string) {
			t.Helper()
			m, err := compose.Parse(d, r, 0)
			if err != nil || m.Map("services").Map("web").List("volumes")[0] != source+":/one:ro" {
				t.Fatal(err, source)
			}
		}
		parse("shared")
		owner := r
		if kind == "service" {
			owner = d.One("service_applications", "service_id=? AND name='web'", r.ID())
		}
		old := r.UUID() + "_shared"
		v := d.Create(resource.Volumes, body{"resource_id": owner.ID(), "resource_type": app.Class(owner.T.Name), "mount_path": "/one", "name": old})
		parse(old)
		page := pages[kind] + map[string]string{"application": "/persistent-storage", "service": "/storages"}[kind]
		b.sees(page, "Replaces the external volume live", "Delete storage entry")
		if _, html := b.open(page); strings.Contains(html, "External Docker volume: live") {
			t.Fatal("premature migration")
		}
		action := "/ui/storage/" + kind + "/" + r.UUID() + "/" + v.UUID() + "/unused"
		member.must("POST", "/ui/team/switch", body{"team": 0})
		member.refused(403, "", "POST", action, body{})
		fake.Calls()
		b.must("POST", action, body{"delete_volume": kind == "application"})
		calls := strings.Join(fake.Calls(), " ")
		if strings.Contains(calls, "'live'") || strings.Contains(calls, "docker volume rm -f '"+old+"'") != (kind == "application") || d.Find(resource.Volumes, v.ID()) != nil {
			t.Fatal(calls)
		}
		parse("shared")
		member.sees(page, "External Docker volume: live", "web /one", "web /two")
		if _, html := outsider.open(page); strings.Contains(html, "External Docker volume: live") {
			t.Fatal("foreign storage")
		}
	}
}
