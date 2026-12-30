package api

import (
	"context"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/remote"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDeployTargets(t *testing.T) {
	for _, field := range []string{"uuid", "tag"} {
		f := commonFixture(t, "applications")
		f.path = "/api/v1/deploy"
		call := func(values []string, status int) map[string]any {
			t.Helper()
			return f.call("POST", "", `{"`+field+`":"`+strings.Join(values, ",")+`"}`, status).(map[string]any)
		}
		var ids []string
		for i := 1; i <= 101; i++ {
			ids = append(ids, strconv.Itoa(i))
		}
		call(ids[:100], 404)
		if !strings.Contains(call(ids, 400)["message"].(string), "Too many") {
			t.Fatal(field)
		}
		target, key := f.row.UUID(), "deployments"
		if field == "tag" {
			target, key = "production", "message"
			tag := f.DB.Create("tags", map[string]any{"name": target, "team_id": 0})
			f.DB.Create("taggables", map[string]any{"tag_id": tag.ID(), "taggable_id": f.row.ID(), "taggable_type": app.Class("applications")})
			team := f.DB.Create("teams", card{"name": "other"})
			project := f.DB.Create("projects", card{"team_id": team.ID(), "name": "other"})
			foreign := f.DB.Create("applications", card{"environment_id": f.DB.One("environments", "project_id=?", project.ID()).ID(), "name": "foreign", "build_pack": "dockerimage", "git_repository": "", "git_branch": "", "destination_id": 0, "destination_type": app.Class("standalone_dockers")})
			f.DB.Create("taggables", card{"tag_id": tag.ID(), "taggable_id": foreign.ID(), "taggable_type": app.Class("applications")})
			for _, name := range []string{"1.0", "1.00"} {
				numeric := f.DB.Create("tags", card{"team_id": 0, "name": name})
				r := f.DB.Create("applications", card{"name": name, "environment_id": f.row.Get("environment_id"), "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "build_pack": "dockerimage", "git_repository": "", "git_branch": ""})
				f.DB.Create("taggables", card{"tag_id": numeric.ID(), "taggable_id": r.ID(), "taggable_type": app.Class("applications")})
			}
			if len(call([]string{"1.0", "1.00"}, 200)[key].([]any)) != 2 || f.DB.Count(deploymentTable, "1=1") != 2 {
				t.Fatal("numeric tags collapsed")
			}
			f.DB.Exec("DELETE FROM " + deploymentTable)
		}
		for i := range ids {
			ids[i] = target
		}
		out := call(ids, 200)
		if len(out[key].([]any)) != 1 || f.DB.Count(deploymentTable, "application_id=?", f.row.ID()) != 1 || f.DB.Count(deploymentTable, "1") != 1 {
			t.Fatal(out)
		}
	}
}

func TestDeploymentScope(t *testing.T) {
	f := commonFixture(t, "applications")
	f.path = "/api/v1/deployments"
	root := f.token
	team := f.DB.Create("teams", card{"name": "other"})
	f.DB.Create("team_user", card{"team_id": team.ID(), "user_id": 0, "role": "owner"})
	foreign, _ := CreateToken(f.DB, 0, team.ID(), "foreign", []string{"root"}, nil)
	for _, state := range []string{"finished", "failed", "cancelled-by-user", "queued", "in_progress"} {
		q := f.DB.Create(deploymentTable, card{"deployment_uuid": "probe-" + state, "application_id": f.row.ID(), "server_id": 0, "status": state})
		path := "/" + q.Str("deployment_uuid")
		for _, tc := range []struct {
			token, path string
			code        int
		}{{"", path, 401}, {foreign, path, 404}, {root, "/missing", 404}} {
			f.token = tc.token
			f.call("GET", tc.path, "", tc.code)
			reply := f.call("POST", tc.path+"/cancel", "{}", tc.code).(card)
			if tc.code == 404 && reply["message"] != "Deployment not found." || f.DB.Find(deploymentTable, q.ID()).Str("status") != state {
				t.Fatal(reply)
			}
		}
		f.token = foreign
		f.DB.Exec("UPDATE servers SET team_id=? WHERE id=0", team.ID())
		if reply := f.call("POST", path+"/cancel", "{}", 404).(card); reply["message"] != "Deployment not found." || f.DB.Find(deploymentTable, q.ID()).Str("status") != state {
			t.Fatal(reply)
		}
		f.DB.Exec("UPDATE servers SET team_id=0 WHERE id=0")
		if len(f.call("GET", "", "", 200).([]any)) != 0 {
			t.Fatal("another team's deployments")
		}
		f.token = root
		detail := f.call("GET", path, "", 200).(card)
		if detail["application_id"] != f.row.Str("id") || detail["application"] != nil || detail["deployment_uuid"] != q.Str("deployment_uuid") {
			t.Error(detail)
		}
		if state == "queued" || state == "in_progress" {
			list := f.call("GET", "", "", 200).([]any)
			if len(list) != 1 || list[0].(card)["deployment_uuid"] != q.Str("deployment_uuid") || list[0].(card)["application"] != nil {
				t.Error(list)
			}
			reply := f.call("POST", path+"/cancel", "{}", 200).(card)
			if reply["message"] != "Deployment cancelled successfully." || reply["deployment_uuid"] != q.Str("deployment_uuid") || reply["status"] != "cancelled-by-user" {
				t.Fatal(reply)
			}
			state = "cancelled-by-user"
		}
		if reply := f.call("POST", path+"/cancel", "{}", 400).(card); !strings.Contains(reply["message"].(string), "Deployment cannot be cancelled") {
			t.Fatal(reply)
		}
		if f.DB.Find(deploymentTable, q.ID()).Str("status") != state {
			t.Error(state)
		}
	}
	if f.call("GET", "/applications/missing", "", 404).(card)["message"] != "Application not found." {
		t.Error("wrong 404")
	}
}

func TestDeleteAbility(t *testing.T) {
	for _, table := range []string{"applications", "services", "standalone_postgresqls", "application_previews"} {
		name := table
		if name == "application_previews" {
			name = "applications"
		}
		f := commonFixture(t, name)
		target := f.row
		if table == "application_previews" {
			target = f.DB.Create(table, card{"application_id": f.row.ID(), "pull_request_id": 42, "pull_request_html_url": "https://example.test"})
			f.path += "/previews/42"
		}
		f.token, _ = CreateToken(f.DB, 0, 0, "deploy", []string{"write", "deploy"}, nil)
		if f.call("DELETE", "", "", 403).(card)["message"] != "Missing required permissions: delete" || f.DB.Find(table, target.ID()) == nil || len(f.DB.Rows("SELECT id FROM jobs WHERE kind='delete_resource'")) != 0 {
			t.Fatal(table)
		}
		f.token, _ = CreateToken(f.DB, 0, 0, "delete", []string{"delete"}, nil)
		f.call("DELETE", "", "", 200)
		if f.DB.Find(table, target.ID()) != nil || len(f.DB.Rows("SELECT id FROM jobs WHERE kind='delete_resource' AND json_extract(args,'$.table')=?", table)) != 1 {
			t.Fatal(table)
		}
	}
}

func TestCancellationAdvancesQueue(t *testing.T) {
	f := commonFixture(t, "applications")
	f.path = "/api/v1/deployments"
	first := f.DB.Create(deploymentTable, card{"deployment_uuid": "first", "application_id": f.row.ID(), "server_id": 0, "status": "in_progress"})
	next := f.DB.Create(deploymentTable, card{"deployment_uuid": "next", "application_id": f.row.ID(), "server_id": 0, "status": "queued", "commit": "HEAD"})
	h := cancellationHost(f, "first")
	f.call("POST", "/first/cancel", "{}", 200)
	if !h.removed || h.wrong {
		t.Fatal("wrong helper or remote kill")
	}
	if f.DB.Find(deploymentTable, first.ID()).Str("status") != "cancelled-by-user" || f.DB.Find(deploymentTable, next.ID()).Str("status") != "in_progress" {
		t.Fatal(f.DB.Find(deploymentTable, next.ID()).Str("status"))
	}
	if f.DB.Value("SELECT 1 FROM jobs WHERE kind='application_deployment' AND json_extract(args,'$.id')=?", next.ID()) == nil {
		t.Fatal("next deployment not dispatched")
	}
	if k := f.Jobs.Kind("remove_container"); k.Tries < 2 || k.Timeout <= 60*time.Second {
		t.Fatal("cleanup can time out before docker")
	}
}

func TestDockerPreviewTag(t *testing.T) {
	f := commonFixture(t, "applications")
	f.path = "/api/v1/deploy"
	db := f.DB
	call := func(fields string, status int) string {
		t.Helper()
		result := f.call("POST", "", `{"uuid":"`+f.row.UUID()+`",`+fields+`}`, status).(card)
		if status != 200 {
			return result["message"].(string)
		}
		row := result["deployments"].([]any)[0].(card)
		if row["resource_uuid"] != f.row.UUID() {
			t.Fatal(row)
		}
		return row["message"].(string)
	}
	if call(`"docker_tag":"tag"`, 400) != "docker_tag requires pull_request_id." {
		t.Fatal("missing PR")
	}
	const pr = `"pull_request_id":7,"docker_tag":"`
	for _, tag := range []string{"-leading", "a;id", "$TAG", "a:b", strings.Repeat("a", 129)} {
		if !strings.Contains(call(pr+tag+`"`, 400), "valid Docker tag") {
			t.Error(tag)
		}
	}
	if db.Count("application_previews", "")+db.Count(deploymentTable, "") != 0 {
		t.Fatal("invalid preview persisted")
	}
	check := func(tag string) {
		t.Helper()
		p := db.One("application_previews", "pull_request_id=7")
		q := db.One(deploymentTable, "pull_request_id=7")
		if p == nil || q == nil || p.Str("docker_registry_image_tag") != tag || q.Str("docker_registry_image_tag") != tag {
			t.Fatal(tag)
		}
		db.Exec("DELETE FROM application_deployment_queues")
	}
	for _, tag := range []string{"pr_7", "new"} {
		call(pr+tag+`"`, 200)
		check(tag)
	}
	db.Update(f.row, card{"build_pack": "nixpacks"})
	if !strings.Contains(call(pr+`changed"`, 200), "only be used") {
		t.Fatal("non-image")
	}
	db.Update(f.row, card{"build_pack": "dockerimage"})
	u := db.Create("users", card{"name": "member", "email": "member@example.org", "password": "x"})
	db.Create("team_user", card{"team_id": 0, "user_id": u.ID(), "role": "member", "access": []card{{"scope": "team", "levels": []string{"read"}}, {"scope": "project", "uuid": "other", "levels": []string{"deploy"}}}})
	member, _ := CreateToken(db, u.ID(), 0, "member", []string{"read", "deploy"}, nil)
	deployOnly, _ := CreateToken(db, 0, 0, "deploy", []string{"deploy"}, nil)
	for _, fields := range []string{pr + `changed"`, `"pull_request_id":123,"docker_tag":"other"`} {
		f.token = member
		call(fields, 403)
		f.token = deployOnly
		if !strings.Contains(call(fields, 200), "permissions: write") {
			t.Fatal("missing write")
		}
	}
	if db.Count("application_previews", "") != 1 || db.Count(deploymentTable, "") != 0 {
		t.Fatal("unauthorized deployment")
	}
	call(pr+`new"`, 200)
	check("new")
}

type cancelHost struct {
	*apptest.Remote
	host                      int64
	name                      string
	removed, wrong, contacted bool
}

func (h *cancelHost) Do(ctx context.Context, c remote.Call) (remote.Result, error) {
	if c.Server.ID() == h.host {
		h.contacted = true
	}
	cmd := c.Command + c.Script
	if strings.Contains(cmd, "kill ") {
		h.wrong = true
	}
	if strings.Contains(cmd, "docker ps -a --filter name=") && c.Server.ID() == h.host {
		return remote.Result{Stdout: h.name + "\nother"}, nil
	}
	if strings.Contains(cmd, "docker rm -f") && strings.Contains(cmd, h.name) {
		if c.Server.ID() == h.host {
			h.removed = true
		} else if strings.Contains(cmd, "docker rm -f "+h.name) {
			h.wrong = true
		}
	}
	return h.Remote.Do(ctx, c)
}
func cancellationHost(f *resourceFixture, id string) *cancelHost {
	s := f.DB.Create("servers", card{"name": "builder", "ip": "builder", "team_id": 0, "private_key_id": 0})
	f.DB.Update(f.DB.One(deploymentTable, "deployment_uuid=?", id), card{"build_server_id": s.ID(), "current_process_id": 12345})
	h := &cancelHost{Remote: &apptest.Remote{}, host: s.ID(), name: id}
	f.Remote = h
	return h
}

func TestHelperOwnership(t *testing.T) {
	for _, mode := range []string{"delete", "local", "foreign"} {
		f := commonFixture(t, "applications")
		db := f.DB
		db.Update(app.SettingsOf(db, db.Find("servers", 0)), card{"is_usable": true, "is_reachable": true, "concurrent_builds": 1})
		db.Create(deploymentTable, card{"application_id": f.row.ID(), "server_id": 0, "status": "in_progress", "deployment_uuid": "active"})
		h := cancellationHost(f, "active")
		if mode == "foreign" {
			db.Update(db.Find("servers", h.host), card{"team_id": db.Create("teams", card{"name": "outside"}).ID()})
			f.path = "/api/v1/deployments"
			f.call("POST", "/active/cancel", "{}", 200)
			if h.removed || h.wrong || h.contacted {
				t.Fatal("accessed foreign builder")
			}
			continue
		}
		other := db.Create("applications", card{"environment_id": f.row.Int("environment_id"), "git_repository": "", "git_branch": "", "name": "other", "build_pack": "dockerimage", "destination_id": 0, "destination_type": app.Class("standalone_dockers")})
		next := db.Create(deploymentTable, card{"application_id": other.ID(), "server_id": 0, "status": "queued", "deployment_uuid": "waiting", "commit": "HEAD"})
		db.Delete(f.row)
		if err := f.Jobs.RunStep(t.Context(), "delete_resource", card{"table": "applications", "id": f.row.ID(), "delete_from_coolify_only": mode == "local"}); err != nil {
			t.Fatal(err)
		}
		if mode == "local" {
			if h.contacted || len(h.Calls()) != 0 {
				t.Fatal("SSH during local deletion")
			}
		} else if !h.removed || h.wrong || db.Find(deploymentTable, next.ID()).Str("status") != "in_progress" {
			t.Fatal("helper or queue left behind")
		}
	}
}

func TestPrivateDeploymentLogs(t *testing.T) {
	f := commonFixture(t, "applications")
	f.path = "/api/v1/deployments"
	f.DB.Create(deploymentTable, card{"deployment_uuid": "test", "application_id": f.row.ID(), "server_id": 0, "status": "failed", "logs": `[{"output":"ordinary line"},{"output":"private hook output","admin_only":true}]`})
	u := f.DB.Create("users", card{"name": "reader", "email": "reader@example.test", "password": "x"})
	f.DB.Create("team_user", card{"user_id": u.ID(), "team_id": 0, "role": "member", "access": []card{{"scope": "team", "levels": []string{"read:sensitive"}}}})
	for _, id := range []int64{u.ID(), 0} {
		f.token, _ = CreateToken(f.DB, id, 0, "logs", []string{"read", "read:sensitive"}, nil)
		logs, _ := f.call("GET", "/test", "", 200).(card)["logs"].(string)
		if !strings.Contains(logs, "ordinary line") || strings.Contains(logs, "private hook output") != (id == 0) {
			t.Error(id, logs)
		}
	}
}
