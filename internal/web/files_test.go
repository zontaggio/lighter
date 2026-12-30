package web

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/remote"
)

func TestFileBrowser(t *testing.T) {
	x := start(t)
	p := x.resources()["application"]
	b := x.root()
	db := x.app.DB
	db.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1")
	server := db.Find("servers", 0).UUID()
	id := db.One("applications", "name='web'").UUID()
	identity := "a1b2c3d4e5f6"
	size, content := "5", "text\n"
	fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
		switch {
		case strings.Contains(cmd, "docker ps"):
			return remote.Result{Stdout: "web-1 0|web||running|" + identity + "\npreview 23|worker||running|123456789abc\nstopped 0|||exited|123456789abd\n"}
		case strings.Contains(cmd, "stat -L"):
			return remote.Result{Stdout: size + " regular file"}
		case strings.Contains(cmd, "stat -c"):
			return remote.Result{Stdout: "644 4 1000 1001 regular file\nfile name\x00"}
		case strings.Contains(cmd, "head -c") && !strings.Contains(cmd, "test -f"):
			t.Error("reads a device, which may never end")
		case strings.Contains(cmd, "head -c"), strings.Contains(cmd, "cat --"):
			return remote.Result{Stdout: content}
		}
		return remote.Result{}
	}}
	x.app.Remote = fake
	b.sees(p+"/files", "Loading containers")
	if len(fake.Calls()) != 0 {
		t.Error("synchronous SSH")
	}
	b.sees(p+"/files?load=1", "file name", "Permissions")
	b.sees(p+"/files?path=/operator%27s", "file name", "operator&#39;s")
	ticket := func(path string) string {
		_, html := b.open(p + "/files?" + path)
		m := regexp.MustCompile(`name="ticket" value="([^"]+)"`).FindStringSubmatch(html)
		if len(m) != 2 {
			t.Fatal("file ticket missing")
		}
		if strings.Contains(html, ":preview") || strings.Contains(html, ":stopped") {
			t.Error("unavailable containers listed")
		}
		return m[1]
	}
	base := "/ui/files/application/" + id + "/"
	v := body{"server": server, "container": "web-1", "path": "/file name", "name": "new", "value": "updated", "mode": "644"}
	link := b.must("POST", base+"prepare", v)["redirect"].(string)
	if status, raw := b.open(link); status != 200 || raw != "text\n" {
		t.Fatal(status)
	}
	if status, _ := b.open(link); status != 404 {
		t.Fatal("reused download")
	}
	size = "1073741825"
	large := b.must("POST", base+"prepare", v)["redirect"].(string)
	if status, _ := b.open(large); status != 413 {
		t.Error("oversize", status)
	}
	size = "5"
	edit := "edit=/file%20name"
	content = "binary\x00data"
	b.sees(p+"/files?"+edit, "readable text file")
	content = "text\n"
	for _, bad := range []string{"...", "..", "a/b", "\x00"} {
		b.refused(422, "Invalid filename", "POST", base+"rename", body{"server": server, "container": "web-1", "path": "/file name", "name": bad})
	}
	v["ticket"] = ticket(edit)
	v["path"] = "/other"
	b.refused(422, "selection", "POST", base+"save", v)
	v["path"] = "/file name"
	v["ticket"] = ticket(edit)
	identity = "f1b2c3d4e5f6"
	b.refused(409, "changed", "POST", base+"save", v)
	v["ticket"] = ticket(edit)
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	for _, op := range []string{"save", "chmod", "rename", "delete", "file", "directory"} {
		b.must("POST", base+op, v)
	}
	if !strings.Contains(strings.Join(fake.Calls(), "\n"), "<<< updated") {
		t.Fatal("file body missing")
	}
	upload := func(name string, want int) {
		t.Helper()
		var buf bytes.Buffer
		m := multipart.NewWriter(&buf)
		for key, value := range map[string]string{"path": "/", "container": "web-1", "server": server, "ticket": ticket("load=1")} {
			if err := m.WriteField(key, value); err != nil {
				t.Fatal(err)
			}
		}
		part, err := m.CreateFormFile("file", name)
		if err != nil {
			t.Fatal(err)
		}
		part.Write([]byte("sample file"))
		m.Close()
		req, _ := http.NewRequest("POST", b.url+"/api"+base+"upload", &buf)
		req.Header.Set("Content-Type", m.FormDataContentType())
		req.Header.Set("X-Requested-With", "Jangada")
		res, err := b.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatal(name, res.StatusCode)
		}
	}
	for _, name := range []string{"", ".", "..", "...", "../..", `..\..`} {
		upload(name, 422)
	}
	for _, name := range []string{"../../nested/example.txt", `..\nested\example.txt`, "example.txt", "my file.txt", ".env", "it's.txt"} {
		upload(name, 200)
		calls := strings.Join(fake.Calls(), "\n")
		if strings.Contains(calls, "nested") || !strings.Contains(calls, "set -C; cat >") || strings.Contains(name, "nested") && !strings.Contains(calls, "/example.txt") {
			t.Fatal(name, calls)
		}
	}
	storage := db.Create("s3_storages", body{"name": "backup", "team_id": 0, "bucket": "files", "endpoint": "https://s3.amazonaws.com", "key": "test", "secret": "sample", "is_usable": true})
	x.app.UpdateSettings(body{"file_download_s3_storage_id": storage.ID()})
	size = "5368709121"
	b.refused(413, "too large", "POST", base+"prepare", v)
	size = "5"
	for range 3 {
		b.must("POST", base+"prepare", v)
	}
	b.refused(429, "downloads", "POST", base+"prepare", v)
	v["path"] = "/../etc"
	b.refused(422, "Invalid path", "POST", base+"delete", v)
	v["ticket"] = ticket(edit)
	v["container"] = "different"
	b.refused(422, "selection", "POST", base+"save", v)
}

func TestContainerListing(t *testing.T) {
	got := fileEntries("644 4 7 8 regular file\n./a name\x00755 0 0 0 directory\nz\x00755 0 0 0 directory\nB\x00644 1 0 0 regular file\n../bad\x00invalid")
	if len(got) != 3 || got[0].name != "B" || got[1].name != "z" || got[2].name != "a name" || got[2].owner != "7" || got[2].group != "8" {
		t.Fatal(got)
	}
}

func TestShellFreeFiles(t *testing.T) {
	x := start(t)
	page := x.resources()["database"] + "/files?load=1"
	b := x.root()
	d := x.app.DB
	d.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1")
	pg := d.One("standalone_postgresqls", "1")
	fail := false
	fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
		switch {
		case strings.Contains(cmd, "docker ps"):
			return remote.Result{Stdout: "pg 0|database||running|a1b2c3d4e5f6"}
		case strings.Contains(cmd, "Config.WorkingDir"):
			return remote.Result{Stdout: "/data"}
		case strings.Contains(cmd, "command -v stat"):
			return remote.Result{Code: 127}
		case strings.Contains(cmd, ".State.Pid"):
			return remote.Result{Stdout: "Uid: 1000 1001 1001 1001\nGid: 1000 1002 1002 1002\nGroups: 1002 42\nCapPrm: 0000000000000001\n"}
		case strings.Contains(cmd, "docker run"):
			for _, part := range []string{"--pid 'container:a1b2c3d4e5f6'", "--user 1001:1002 --group-add 42 --cap-drop ALL --cap-add CHOWN --security-opt no-new-privileges", "--network none", "--read-only", "/proc/1/root/data"} {
				if !strings.Contains(cmd, part) {
					t.Error("missing helper option", part)
				}
			}
			if fail {
				return remote.Result{Code: 1}
			}
			if strings.Contains(cmd, "head -c") {
				return remote.Result{Stdout: "FROM alpine\n"}
			}
			return remote.Result{Stdout: "644 12 1001 1002 regular file\nDockerfile\x00"}
		}
		return remote.Result{}
	}}
	x.app.Remote = fake
	d.Update(pg, body{"status": "exited"})
	b.sees(page, "No container is running")
	if len(fake.Calls()) != 0 {
		t.Fatal("SSH on stopped database")
	}
	d.Update(pg, body{"status": "running:healthy"})
	b.sees(page, "Dockerfile")
	b.sees(page+"&edit=/data/Dockerfile", "FROM alpine", "Language: dockerfile")
	fail = true
	b.sees(page, "helper image")
}
