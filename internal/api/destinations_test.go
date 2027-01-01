package api

import (
	"encoding/base64"
	"encoding/json"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/remote"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDockerfilePorts(t *testing.T) {
	f := commonFixture(t, "applications")
	f.path = "/api/v1/applications/dockerfile"
	d := f.DB
	e := d.Find("environments", f.row.Int("environment_id"))
	for _, tc := range []struct{ expose, ports, want string }{{"EXPOSE 3000", "4000,4001", "4000,4001"}, {"EXPOSE 3000", "", "3000"}, {"", "", "80"}} {
		v := card{"project_uuid": d.Find("projects", e.Int("project_id")).UUID(), "environment_uuid": e.UUID(), "server_uuid": d.Find("servers", 0).UUID(), "dockerfile": base64.StdEncoding.EncodeToString([]byte("FROM nginx:alpine\n" + tc.expose + "\n")), "autogenerate_domain": false}
		if tc.ports != "" {
			v["ports_exposes"] = tc.ports
		}
		raw, _ := json.Marshal(v)
		id := f.call("POST", "", string(raw), 201).(card)["uuid"]
		if got := d.ByUUID("applications", id).Str("ports_exposes"); got != tc.want {
			t.Error(got, tc)
		}
	}
}

func TestDestinations(t *testing.T) {
	f := commonFixture(t, "services")
	f.path = "/api/v1"
	d := f.DB
	host := d.Find("servers", 0)
	settings := app.SettingsOf(d, host)
	endpoint := "/servers/" + host.UUID() + "/destinations"
	team := d.Create("teams", card{"name": "Other"})
	other := d.Create("servers", card{"name": "other", "ip": "192.0.2.81", "team_id": team.ID(), "private_key_id": 0})
	foreign := "/destinations/" + d.One("standalone_dockers", "server_id=?", other.ID()).UUID()
	f.call("GET", foreign, "", 404)
	f.call("PATCH", foreign, `{"name":"changed"}`, 404)
	for _, path := range []string{endpoint, "/destinations"} {
		if rows := f.call("GET", path, "", 200).([]any); len(rows) != 1 || rows[0].(card)["server_uuid"] != host.UUID() || rows[0].(card)["uuid"] != d.Find("standalone_dockers", 0).UUID() || rows[0].(card)["id"] != nil {
			t.Fatal(rows)
		}
	}
	f.call("DELETE", "/destinations/"+d.Find("standalone_dockers", 0).UUID(), "", 409)
	fake := f.Remote.(*apptest.Remote)
	d.Update(settings, card{"is_reachable": false, "is_usable": false})
	const payload = `{"name":"API Standalone","network":"test-network"}`
	if reply := f.call("POST", endpoint, payload, 400).(card); reply["message"] != "Server is not functional." || d.Exists("standalone_dockers", "network=?", "test-network") {
		t.Fatal(reply)
	}
	if len(fake.Calls()) > 0 {
		t.Fatal("unreachable server contacted")
	}
	d.Update(settings, card{"is_reachable": true, "is_usable": true})
	req := httptest.NewRequest("POST", f.path+endpoint, strings.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+f.token)
	w := httptest.NewRecorder()
	f.ServeHTTP(w, req)
	if w.Code != 400 {
		t.Fatal(w.Code)
	}
	if reply := f.call("POST", endpoint, `{"network":"test","unexpected":true}`, 422).(card); reply["errors"].(card)["unexpected"] == nil {
		t.Fatal(reply)
	}
	f.call("POST", endpoint, `{"network":"test","type":"swarm"}`, 422)
	target := f.call("POST", endpoint, payload, 201).(card)
	if target["name"] != "API Standalone" || target["type"] != "standalone" || target["server_uuid"] != host.UUID() || target["network"] != "test-network" {
		t.Fatal(target)
	}
	path := "/destinations/" + target["uuid"].(string)
	calls := strings.Join(fake.Calls(), "\n")
	if !strings.Contains(calls, "--attachable --ipv6") || !strings.Contains(calls, "docker network connect --gw-priority -1 'test-network' coolify-proxy") {
		t.Error("proxy network creation")
	}
	root := f.token
	u := d.Create("users", card{"name": "Member", "email": "member@example.test", "password": "test"})
	d.Create("team_user", card{"user_id": u.ID(), "team_id": 0, "role": "member"})
	read, _ := CreateToken(d, 0, 0, "read", []string{"read"}, nil)
	member, _ := CreateToken(d, u.ID(), 0, "member", []string{"read", "write", "delete"}, nil)
	for _, token := range []string{member, read} {
		f.token = token
		f.call("POST", endpoint, `{"network":"new"}`, 403)
		f.call("PATCH", path, `{"name":"changed"}`, 403)
		f.call("DELETE", path, "", 403)
	}
	f.token = root
	f.call("POST", endpoint, payload, 409)
	if reply := f.call("PATCH", path, payload, 422).(card); reply["errors"].(card)["network"] == nil {
		t.Fatal(reply)
	}
	if v := f.call("PATCH", path, `{"name":"changed"}`, 200).(card); v["uuid"] != target["uuid"] || v["type"] != "standalone" || v["server_uuid"] != host.UUID() || v["name"] != "changed" || v["network"] != "test-network" {
		t.Fatal(v)
	}
	fake.Reply = func(cmd string) remote.Result {
		if strings.Contains(cmd, "docker network rm") {
			return remote.Result{Code: 1}
		}
		return remote.Result{}
	}
	f.call("DELETE", path, "", 400)
	f.call("GET", path, "", 200)
	fake.Reply = nil
	f.call("DELETE", path, "", 200)
	f.call("GET", path, "", 404)
	fake.Reply = func(cmd string) remote.Result {
		if strings.Contains(cmd, "docker network ls") {
			d.Create("standalone_dockers", card{"name": "raced", "network": "raced", "server_id": 0})
		}
		return remote.Result{}
	}
	if reply := f.call("POST", endpoint, `{"network":"raced"}`, 409).(card); reply["message"] != "A destination with this network already exists on the server." || d.Count("standalone_dockers", "network='raced'") != 1 {
		t.Fatal(reply)
	}
	fake.Reply = nil
	for _, swarm := range []bool{false, true} {
		d.Update(settings, card{"is_swarm_manager": swarm})
		for _, network := range []string{"bad;name", "net|bad", "net$(id)", "bad name"} {
			if reply := f.call("POST", endpoint, `{"network":"`+network+`"}`, 422).(card); reply["errors"].(card)["network"] == nil {
				t.Fatal(reply)
			}
		}
		for _, network := range []string{"simple", "my-network", "my_network"} {
			reply := f.call("POST", endpoint, `{"network":"`+network+`"}`, 201).(card)
			if swarm && !d.Exists("swarm_dockers", "network=? AND server_id=0 AND uuid=?", network, reply["uuid"]) {
				t.Fatal(reply)
			}
		}
	}
}
