package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/resource"
)

func TestStorages(t *testing.T) {
	for _, table := range []string{"applications", "standalone_postgresqls", "services"} {
		t.Run(table, func(t *testing.T) {
			f := commonFixture(t, table)
			d := f.DB
			owner, extra := f.row, ""
			if table == "services" {
				owner = d.Create("service_applications", card{"name": "web", "service_id": f.row.ID()})
				extra = `"resource_uuid":"` + owner.UUID() + `",`
			}
			d.Exec("DELETE FROM " + resource.Volumes)
			base := resource.Directory(f.BasePath, d, owner)
			refused := false
			f.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
				if strings.Contains(cmd, "state=missing") {
					return remote.Result{Stdout: "1:file"}
				}
				if refused {
					return remote.Result{Stdout: "OUTSIDE"}
				}
				return remote.Result{Stdout: "OK"}
			}}
			calls := func() string { return strings.Join(f.Remote.(*apptest.Remote).Calls(), "\n") }
			event := "api." + resourceKind(f.row) + ".storage_"
			audits := func(action string) int64 { return d.Count("audit_events", "event=?", event+action) }
			add := func(fields string, status int) card {
				return f.call("POST", "/storages", "{"+extra+fields+"}", status).(card)
			}

			volume := add(`"type":"persistent","name":"data","mount_path":"/data"`, 201)
			if volume["name"] != owner.UUID()+"-data" || volume["mount_path"] != "/data" {
				t.Fatal(volume)
			}
			add(`"type":"persistent","name":"data","mount_path":"/other"`, 422)
			other := add(`"type":"persistent","name":"other","mount_path":"/other"`, 201)
			file := add(`"type":"file","mount_path":"/app/app.conf","content":"synthetic-content"`, 201)
			dir := add(`"type":"file","mount_path":"/app/shared","is_directory":true,"fs_path":"/srv/shared"`, 201)
			host := add(`"type":"file","mount_path":"/etc/resolv.conf","is_host_file":true,"fs_path":"/etc/resolv.conf"`, 201)
			if file["fs_path"] != base+"/app/app.conf" || file["content"] != "synthetic-content" || dir["fs_path"] != "/srv/shared" || host["is_host_file"] != true || d.ByUUID(resource.Files, host["uuid"].(string)).Str("fs_path") != "/etc/resolv.conf" {
				t.Fatal(file, dir, host)
			}
			before := d.Count(resource.Volumes, "") + d.Count(resource.Files, "")
			for _, fields := range []string{
				`"type":"persistent","mount_path":"/data"`,
				`"type":"persistent","name":"x","mount_path":"/x","host_path":"/etc"`,
				`"type":"persistent","name":"x","mount_path":"/x","content":"x"`,
				`"type":"persistent","name":"x","mount_path":"/x","fs_path":"/etc"`,
				`"type":"file","name":"x","mount_path":"/x"`,
				`"type":"file","mount_path":"/x/../../etc/passwd"`,
				`"type":"file","mount_path":"/x","is_directory":true`,
				`"type":"file","mount_path":"/x","is_directory":true,"is_host_file":true,"fs_path":"/srv"`,
				`"type":"file","mount_path":"/x","is_directory":true,"fs_path":"/srv/../etc"`,
				`"type":"file","mount_path":"/x","is_directory":true,"fs_path":"~/data"`,
				`"type":"file","mount_path":"/x","is_host_file":true,"fs_path":"/etc/x","content":"x"`,
				`"type":"file","mount_path":"/x","is_host_file":true`,
			} {
				add(fields, 422)
			}
			refused = true
			add(`"type":"file","mount_path":"/x","is_directory":true,"fs_path":"./link"`, 422)
			refused = false
			if d.Count(resource.Volumes, "")+d.Count(resource.Files, "") != before {
				t.Fatal("refused input created a storage")
			}
			if audits("created") != 5 || d.Exists("audit_events", "metadata LIKE '%synthetic-content%'") {
				t.Error("audit of creation", audits("created"))
			}

			list := f.call("GET", "/storages", "", 200).(card)
			if len(list["persistent_storages"].([]any)) != 2 || len(list["file_storages"].([]any)) != 3 {
				t.Fatal(list)
			}
			root := f.token
			for _, tc := range []struct {
				abilities []string
				visible   bool
			}{{[]string{"read"}, false}, {[]string{"read", "read:sensitive"}, true}} {
				f.token, _ = CreateToken(d, 0, 0, "reader", tc.abilities, nil)
				raw, _ := json.Marshal(f.call("GET", "/storages", "", 200))
				if strings.Contains(string(raw), "synthetic-content") != tc.visible || strings.Contains(string(raw), "proxy") || strings.Contains(string(raw), `"resource":`) {
					t.Error(tc.abilities, string(raw))
				}
			}
			f.token = root

			patch := func(key string, id any, fields string, status int) {
				t.Helper()
				raw, _ := json.Marshal(id)
				f.call("PATCH", "/storages", `{"`+key+`":`+string(raw)+","+fields+"}", status)
			}
			// The volumes of a service belong to its Compose file.
			editable, saved, updates := 200, "/data2", int64(2)
			if table == "services" {
				editable, saved, updates = 422, "/data", 0
			}
			patch("uuid", volume["uuid"], `"type":"persistent","mount_path":"/changed"`, editable)
			patch("id", volume["id"], `"type":"persistent","mount_path":"/data2"`, editable)
			patch("uuid", volume["uuid"], `"type":"persistent","mount_path":"/data2"`, editable)
			patch("uuid", volume["uuid"], `"type":"persistent","name":"`+other["name"].(string)+`"`, 422)
			patch("uuid", volume["uuid"], `"type":"persistent","host_path":"/etc"`, 422)
			patch("uuid", "missing", `"type":"persistent","mount_path":"/x"`, 404)
			f.call("PATCH", "/storages", `{"type":"persistent","mount_path":"/x"}`, 422)
			if d.ByUUID(resource.Volumes, volume["uuid"].(string)).Str("mount_path") != saved || audits("updated") != updates {
				t.Error("volume update", audits("updated"))
			}
			patch("uuid", file["uuid"], `"type":"file","content":"changed-content"`, 200)
			if !d.Exists("audit_events", `event=? AND json_extract(metadata,'$.changed_fields')='["content"]'`, event+"updated") || d.Exists("audit_events", "metadata LIKE '%changed-content%'") {
				t.Error("audit of content")
			}

			calls()
			deletions := int64(4)
			if table == "services" {
				deletions = 3
				f.call("DELETE", "/storages/"+volume["uuid"].(string), "", 422)
				volume = other
				d.Exec("DELETE FROM "+resource.Volumes+" WHERE uuid=?", other["uuid"])
			}
			for _, tc := range []struct {
				v       card
				deletes string
			}{{file, "rm -rf -- '" + base + "/app/app.conf'"}, {dir, ""}, {host, ""}, {volume, ""}} {
				if !d.Exists(resource.Volumes, "uuid=?", tc.v["uuid"]) && !d.Exists(resource.Files, "uuid=?", tc.v["uuid"]) {
					continue
				}
				f.call("DELETE", "/storages/"+tc.v["uuid"].(string), "", 200)
				if got := calls(); strings.Contains(got, "rm -rf") != (tc.deletes != "") || !strings.Contains(got, tc.deletes) {
					t.Error(tc.v["mount_path"], got)
				}
				f.call("DELETE", "/storages/"+tc.v["uuid"].(string), "", 404)
			}
			if audits("deleted") != deletions {
				t.Error("audit of deletion", audits("deleted"))
			}

			u := d.Create("users", card{"name": "Reader", "email": "reader@example.com", "password": "x"})
			d.Create("team_user", card{"team_id": 0, "user_id": u.ID(), "role": "member", "access": []any{card{"scope": "team", "levels": []any{"read"}}}})
			f.token, _ = CreateToken(d, u.ID(), 0, "member", []string{"read"}, nil)
			add(`"type":"file","mount_path":"/x","is_directory":true,"fs_path":"/srv/x"`, 403)
			f.token = root
			f.path = "/api/v1/" + resourceKind(f.row) + "s/missing"
			f.call("GET", "/storages", "", 404)
		})
	}
}
