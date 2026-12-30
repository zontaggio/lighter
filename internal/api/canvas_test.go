package api

import (
	"encoding/json"
	"fmt"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/session"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCanvas(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	s := New(a)
	login := httptest.NewRecorder()
	s.Sessions.Start(login, httptest.NewRequest("GET", "/", nil), session.Session{User: 0, Team: 0})
	cookie := login.Result().Cookies()[0]
	for _, method := range []string{"GET", "PATCH"} {
		r := httptest.NewRequest(method, "/canvas/api/projects/canvas", nil)
		if method == "PATCH" {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		s.ServeCanvas(w, r)
		if w.Code != 401 && w.Code != 403 {
			t.Fatal("missing authentication or CSRF guard", w.Code)
		}
	}
	p := d.Create("projects", card{"name": "One", "team_id": 0})
	e := d.One("environments", "project_id = ?", p.ID())
	add := func(name string) string {
		return d.Create("applications", card{"name": name, "environment_id": e.ID(), "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "build_pack": "nixpacks", "git_repository": "a/b", "git_branch": "main", "ports_exposes": "3000"}).UUID()
	}
	x, y := add("web"), add("worker")
	request := func(method, path, body string, status int) card {
		t.Helper()
		r := httptest.NewRequest(method, "/api/ui/canvas"+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		r.AddCookie(cookie)
		r.Header.Set("X-Requested-With", "Jangada")
		s.ServeHTTP(w, r)
		if w.Code != status || strings.Contains(w.Body.String(), "hidden-value") {
			t.Fatalf("%s %s %d %s", method, path, w.Code, w.Body)
		}
		var m card
		json.Unmarshal(w.Body.Bytes(), &m)
		return m
	}
	a.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "docker ps") {
			return remote.Result{Stdout: `{"ID":"one","Names":"web","State":"running","Status":"Up (healthy)"}
{"ID":"two","Labels":"coolify.managed=true"}`}
		}
		sample := fmt.Sprintf(`[{"time":%d,"percent":1.23,"usedPercent":45,"mount":"/"}]`, time.Now().UnixMilli())
		return remote.Result{Stdout: strings.Join([]string{sample, sample, sample}, "\x1e")}
	}}
	host := d.Find("servers", 0)
	d.Update(app.SettingsOf(d, host), card{"is_metrics_enabled": true, "is_reachable": true, "is_usable": true})
	apiPath := "/servers/" + host.UUID() + "/canvas/"
	nodes := request("GET", apiPath+"containers", "", 200)["nodes"].([]any)
	if len(nodes) != 1 || nodes[0].(card)["status"] != "running:healthy" {
		t.Fatal(nodes)
	}
	usage := request("GET", apiPath+"usage", "", 200)
	if usage["cpu"] != 1.2 || usage["disk"] != float64(45) {
		t.Fatal(usage)
	}
	for i, status := range []string{"queued", "in_progress", "finished", "finished"} {
		id := d.ByUUID("applications", x).ID()
		if i == 2 {
			id = d.ByUUID("applications", y).ID()
		} else if i == 3 {
			id = 9999
		}
		d.Create("application_deployment_queues", card{"application_id": id, "server_id": 0, "deployment_uuid": fmt.Sprint(i), "status": status, "deployment_url": "/deployment/" + status})
	}
	dashboard := request("GET", "/dashboard/canvas", "", 200)
	runs := dashboard["deployments"].([]any)
	if dashboard["title"] != "Dashboard" || len(runs) != 3 || runs[0].(card)["status"] != "in_progress" || runs[1].(card)["status"] != "queued" || runs[2].(card)["application"] != y {
		t.Fatal(dashboard)
	}
	for _, raw := range dashboard["nodes"].([]any) {
		n := raw.(card)
		if n["id"] == x {
			run := n["deployment"].(card)
			if run["link"] != "/deployment/in_progress" || run["pull_request_id"] != nil {
				t.Fatal(run)
			}
		} else if n["deployment"] != nil {
			t.Fatal(n)
		}
	}
	request("GET", "/projects/canvas?team=7", "", 403)
	request("PATCH", "/projects/canvas/positions?team=0", `{"positions":{"`+p.UUID()+`":{"x":15,"y":20}}}`, 200)
	foreign := d.Create("servers", card{"name": "hidden-value", "team_id": d.Create("teams", card{"name": "other"}).ID(), "private_key_id": 0, "ip": "192.0.2.41"})
	request("GET", "/servers/"+foreign.UUID()+"/canvas/usage", "", 404)
	for _, name := range []string{"servers", "dashboard"} {
		url := "/" + name + "/canvas"
		saved := request("PATCH", url+"/positions?team=0", `{"positions":{"`+host.UUID()+`":{"x":10,"y":-12},"gone":{"x":0,"y":0},"`+foreign.UUID()+`":{"x":10,"y":12}}}`, 200)
		if len(saved["positions"].(card)) != 1 || !d.Find("servers", foreign.ID()).Null("canvas_position") {
			t.Fatal(saved)
		}
		for _, x := range []string{"0.5", "100001", `"left"`} {
			request("PATCH", url+"/positions", `{"positions":{"`+host.UUID()+`":{"x":`+x+`,"y":0}}}`, 422)
		}
		graph := request("GET", url, "", 200)
		z := graph["zones"].([]any)[0].(card)
		if z["position"].(card)["y"] != float64(-12) || z["ip"] != host.Str("ip") || graph["can_move_zones"] != true || graph["can_move_groups"] != true || graph["containers_endpoint"] != nil {
			t.Fatal(graph)
		}
	}
	path := "/projects/" + p.UUID() + "/environments/production/canvas"
	request("PATCH", path+"/positions", `{"positions":{"`+x+`":{"x":1,"y":-5},"gone":{}}}`, 200)
	request("PATCH", path+"/positions", `{"positions":{"`+x+`":{"x":100001,"y":-5}}}`, 422)
	d.Update(host, card{"server_metadata": card{"cpus": 4, "private": "hidden-value"}, "proxy": card{"type": "TRAEFIK", "status": "running", "configuration": "hidden-value"}})
	empty := d.Create("servers", card{"team_id": 0, "name": "zzz", "ip": "192.0.2.42", "user": "root", "port": 22, "private_key_id": 0})
	d.Create("environments", card{"project_id": p.ID(), "name": "empty"})
	graph := request("GET", "/servers/canvas", "", 200)
	cards := map[string]card{}
	for _, v := range graph["nodes"].([]any) {
		n := v.(card)
		cards[n["id"].(string)] = n
	}
	if cards[x]["context_link"] != "/project/"+p.UUID()+"/environment/"+e.UUID() || cards[y]["saved"] != nil || cards[x]["saved"].(card)["y"] != float64(-5) || cards[x]["context"] != "One / production" || cards["empty-server:"+empty.UUID()]["zone"] != empty.UUID() || len(cards) != 4 {
		t.Fatal(cards)
	}
	details := graph["zones"].([]any)[0].(card)["details"].(card)
	if details["usage_endpoint"] != apiPath+"usage" || details["cpus"] != float64(4) || details["proxy"].(card)["status"] != "running" {
		t.Fatal(details)
	}
	if one := request("GET", strings.TrimSuffix(apiPath, "/"), "", 200); one["can_move_zones"] != false || one["zones"].([]any)[0].(card)["position"] != nil || one["containers_endpoint"] != apiPath+"containers" || one["title_link"] != "/server/"+host.UUID() || len(one["nodes"].([]any)) != 2 {
		t.Fatal(one)
	}
	input := `{"source":"` + x + `","target":"` + y + `"}`
	request("POST", path+"/links", `{"source":"`+x+`","target":"`+x+`"}`, 422)
	other := "/projects/" + p.UUID() + "/environments/empty/canvas"
	request("POST", other+"/links", input, 422)
	link := request("POST", path+"/links", input, 201)["id"].(string)
	request("DELETE", other+"/links/"+link, "", 404)
	reverse := request("POST", path+"/links", `{"source":"`+y+`","target":"`+x+`"}`, 201)["id"].(string)
	request("DELETE", path+"/links/"+reverse, "", 200)
	request("POST", path+"/links", input, 422)
	request("PATCH", path+"/links/"+link, `{"label":"queue"}`, 200)
	g := request("GET", path, "", 200)
	if len(g["links"].([]any)) != 1 || len(g["positions"].(card)) != 1 {
		t.Fatal(g)
	}
	request("DELETE", path+"/links/"+link, "", 200)
	request("DELETE", path+"/links/"+link, "", 404)
	tag := d.Create("tags", card{"team_id": 0, "name": "web"})
	tagID, _ := sourceKey(tag)
	path = "/tags/canvas"
	input = `{"source":"` + tagID + `","target":"` + x + `"}`
	request("POST", path+"/links", input, 201)
	request("POST", path+"/links", input, 422)
	if len(request("GET", path, "", 200)["links"].([]any)) != 1 {
		t.Fatal("missing tag link")
	}
	request("DELETE", path+"/links/"+tagID+"|"+x, "", 200)
	request("DELETE", path+"/links/"+tagID+"|"+x, "", 404)
	variable := d.Create("shared_environment_variables", card{"team_id": 0, "type": "team", "key": "COLOR", "value": "hidden-value"})
	id, _ := sourceKey(variable)
	path = "/shared-variables/team/canvas"
	request("POST", path+"/links", `{"source":"`+id+`","target":"`+x+`"}`, 201)
	if len(request("GET", path, "", 200)["links"].([]any)) != 1 {
		t.Fatal("missing variable link")
	}
	d.Create("environment_variables", card{"resourceable_id": d.ByUUID("applications", x).ID(), "resourceable_type": app.Class("applications"), "key": "COMPOSITE", "value": "a-{{team.COLOR}}"})
	request("DELETE", path+"/links/"+id+"|"+x, "", 200)
	if d.Exists("environment_variables", "key='COLOR'") || d.Count("environment_variables", "key='COMPOSITE'") != 2 {
		t.Fatal("unlink changed embedded references or left preview copy")
	}
	request("POST", path+"/links", `{"source":"`+id+`","target":"`+x+`"}`, 201)
	d.Delete(variable)
	request("DELETE", path+"/links/missing:COLOR|"+x, "", 200)
	for _, p := range []string{"/projects", "/servers", "/tags", "/dashboard", "/projects/" + p.UUID()} {
		request("GET", p+"/canvas", "", 200)
	}
	a.Remote = &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Code: 1} }}
	if len(request("GET", apiPath+"containers", "", 200)["nodes"].([]any)) != 0 {
		t.Fatal("unmanaged containers on lookup error")
	}
	user := d.Create("users", card{"name": "reader", "email": "member@example.test", "password": "x"})
	d.Create("team_user", card{"user_id": user.ID(), "team_id": 0, "role": "member"})
	login = httptest.NewRecorder()
	s.Sessions.Start(login, httptest.NewRequest("GET", "/", nil), session.Session{User: user.ID(), Team: 0})
	cookie = login.Result().Cookies()[0]
	view := request("GET", "/servers/canvas", "", 200)
	if view["can_edit"] != false || view["can_move_groups"] != false || view["can_move_zones"] != false || view["zones"].([]any)[0].(card)["ip"] != nil {
		t.Fatal(view)
	}
	request("PATCH", "/servers/canvas/positions", `{"positions":{"`+host.UUID()+`":{"x":0,"y":0}}}`, 403)
}

func TestCanvasTwoFactor(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	s := New(a)
	login := httptest.NewRecorder()
	s.Sessions.Start(login, httptest.NewRequest("GET", "/", nil), session.Session{User: 0, Team: 0})
	cookie := login.Result().Cookies()[0]
	team := d.Create("teams", card{"name": "Protected", "is_two_factor_required": true})
	project := d.Create("projects", card{"name": "restricted", "team_id": team.ID()})
	check := func(method string, status int, want string) {
		t.Helper()
		r := httptest.NewRequest(method, "/canvas/api/projects", strings.NewReader(`{"name":"unexpected"}`))
		r.AddCookie(cookie)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Requested-With", "Jangada")
		r.Header.Set("X-Canvas-Team", team.Str("id"))
		w := httptest.NewRecorder()
		s.ServeCanvas(w, r)
		if w.Code != status || !strings.Contains(w.Body.String(), want) || s.Sessions.Get(r).Team != 0 {
			t.Error(w.Code, w.Body.String())
		}
	}
	check("GET", 401, "Unauthorized")
	d.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(?,0,'admin')", team.ID())
	check("GET", 403, needsTwoFactor)
	check("POST", 403, needsTwoFactor)
	if d.Exists("projects", "name='unexpected'") {
		t.Fatal("blocked write succeeded")
	}
	d.Exec("UPDATE users SET two_factor_confirmed_at=CURRENT_TIMESTAMP WHERE id=0")
	check("GET", 200, project.UUID())
}

// Environments and projects without resources have a card, which adds the first resource for those who may.
func TestCanvasPlaceholders(t *testing.T) {
	f := commonFixture(t, "applications")
	d := f.DB
	e := d.Find("environments", f.row.Int("environment_id"))
	shop := d.Find("projects", e.Int("project_id"))
	d.Update(shop, card{"name": "Shop"})
	spare := d.Create("environments", card{"name": "spare", "project_id": shop.ID()})
	bare := d.Create("projects", card{"name": "Bare", "team_id": 0})
	d.Exec("DELETE FROM environments WHERE project_id=?", bare.ID())
	other := d.Create("projects", card{"name": "Foreign", "team_id": d.Create("teams", card{"name": "other"}).ID()})
	user := d.Create("users", card{"name": "member", "email": "member@example.test", "password": "x"})
	d.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", user.ID())
	view := func(user int64, path string) (nodes map[string]card, zones []string) {
		t.Helper()
		login := httptest.NewRecorder()
		f.Sessions.Start(login, httptest.NewRequest("GET", "/", nil), session.Session{User: user, Team: 0})
		r := httptest.NewRequest("GET", "/api/ui/canvas"+path, nil)
		r.AddCookie(login.Result().Cookies()[0])
		r.Header.Set("X-Requested-With", "Jangada")
		w := httptest.NewRecorder()
		f.ServeHTTP(w, r)
		var data struct{ Nodes, Zones []card }
		if json.Unmarshal(w.Body.Bytes(), &data); w.Code != 200 {
			t.Fatal(path, w.Code, w.Body)
		}
		nodes = map[string]card{}
		for _, n := range data.Nodes {
			nodes[n["id"].(string)] = n
		}
		for _, z := range data.Zones {
			zones = append(zones, z["name"].(string))
		}
		return nodes, zones
	}
	host := d.Find("servers", 0)
	page := "/project/" + shop.UUID() + "/environment/" + spare.UUID()
	for user, link := range map[int64]string{0: "/canvas" + page, user.ID(): page} {
		nodes, zones := view(user, "/projects/"+shop.UUID()+"/canvas")
		n := nodes["empty:"+spare.UUID()]
		if len(nodes) != 2 || n["zone"] != host.UUID() || n["context"] != "spare" || n["link"] != link || n["context_link"] != page || !slices.Equal(zones, []string{host.Str("name")}) {
			t.Error(user, nodes, zones)
		}
	}
	nodes, zones := view(0, "/projects/"+bare.UUID()+"/canvas")
	if n := nodes["empty:"+bare.UUID()]; len(nodes) != 1 || n["name"] != "No environments yet" || !slices.Equal(zones, []string{"Empty environments"}) {
		t.Error(nodes, zones)
	}
	nodes, zones = view(0, "/projects/canvas")
	n := nodes["empty:"+bare.UUID()]
	if !slices.Equal(zones, []string{"Bare", "Shop"}) || len(nodes) != 3 || n["zone"] != bare.UUID() || n["link"] != "/project/"+bare.UUID() || n["environment"] != nil || nodes["empty:"+spare.UUID()]["zone"] != shop.UUID() || nodes[f.row.UUID()]["zone"] != shop.UUID() {
		t.Error(nodes, zones)
	}
	if _, found := nodes["empty:"+other.UUID()]; found {
		t.Error("project of another team")
	}
}
