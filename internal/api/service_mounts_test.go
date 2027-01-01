package api

import (
	"testing"

	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/compose"
	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/resource"
)

func TestServiceStorageInGeneratedCompose(t *testing.T) {
	f := commonFixture(t, "services")
	f.Remote = &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Stdout: "OK"} }}
	f.DB.Update(f.row, map[string]any{"docker_compose_raw": "services:\n  web:\n    image: nginx:alpine\n    volumes: [old:/removed]\n"})
	if _, err := compose.Parse(f.DB, f.row, 0); err != nil {
		t.Fatal(err)
	}
	part := f.DB.One("service_applications", "service_id=?", f.row.ID())
	for _, item := range []any{f.call("GET", "/applications", "", 200).([]any)[0], f.call("GET", "/applications/"+part.UUID(), "", 200)} {
		data := item.(card)
		_, service := data["service"]
		_, server := data["server"]
		if data["name"] != "web" || service || server {
			t.Fatal("unexpected nested service data")
		}
	}
	for _, fields := range []string{
		`"type":"file","mount_path":"/usr/share/nginx/html/index.html","content":"original"`,
		`"type":"file","mount_path":"/files","is_directory":true,"fs_path":"./files"`,
		`"type":"persistent","mount_path":"/backup","name":"backup"`,
	} {
		f.call("POST", "/storages", `{"resource_uuid":"`+part.UUID()+`",`+fields+`}`, 201)
	}
	f.DB.Update(f.row, map[string]any{"docker_compose_raw": "services:\n  web:\n    image: nginx:alpine\n"})
	for range 2 {
		if _, err := compose.Parse(f.DB, f.row, 0); err != nil {
			t.Fatal(err)
		}
		root, err := doc.ParseMap(f.row.Str("docker_compose"))
		if err != nil {
			t.Fatal(err)
		}
		mounts := root.Map("services").Map("web").List("volumes")
		want := map[string]string{"/usr/share/nginx/html/index.html": "bind", "/files": "bind", "/backup": "volume"}
		if len(mounts) != len(want) {
			t.Fatal(f.row.Str("docker_compose"))
		}
		for _, v := range mounts {
			m := v.(*doc.Map)
			if want[m.Str("target")] != m.Str("type") || m.Str("source") == "" {
				t.Fatal(m)
			}
			if m.Str("type") == "volume" && root.Map("volumes").Map(m.Str("source")).Str("name") != part.UUID()+"-backup" {
				t.Fatal(m)
			}
			delete(want, m.Str("target"))
		}
	}

	clone := resource.Clone(f.App, f.DB, f.row, f.DB.Find("standalone_dockers", 0), f.row.Int("environment_id"), "copy", true)
	parsed, err := compose.Parse(f.DB, clone, 0)
	if err != nil {
		t.Fatal(err)
	}
	mounts := parsed.Map("services").Map("web").List("volumes")
	if len(mounts) != 3 {
		t.Fatal(mounts)
	}
	copyPart := f.DB.One("service_applications", "service_id=?", clone.ID())
	if !f.DB.Exists("local_persistent_volumes", "resource_id=? AND name=?", copyPart.ID(), copyPart.UUID()+"-backup") {
		t.Error("volume missing")
	}
	file := f.DB.One("local_file_volumes", "resource_id=? AND is_directory=0", copyPart.ID())
	if file == nil || file.Str("content") != "original" || !resource.Inside(resource.Directory(f.BasePath, f.DB, clone), file.Str("fs_path")) {
		t.Error("configuration not copied")
	}
}
