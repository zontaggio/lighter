package web

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"

	"jangada/internal/apptest"
	"jangada/internal/remote"
)

func TestFileBrowser(t *testing.T) {
	x := start(t)
	p := x.resources()["application"]
	b := x.root()
	db := x.app.DB
	db.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1")
	server := db.Find("servers", 0).UUID()
	id := db.One("applications", "name='web'").UUID()
	fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
		switch {
		case strings.Contains(cmd, "docker ps"):
			return remote.Result{Stdout: "web-1 0\n"}
		case strings.Contains(cmd, "stat -L"):
			return remote.Result{Stdout: "5 regular file"}
		case strings.Contains(cmd, "stat -c"):
			return remote.Result{Stdout: "644 4 1000 1001 regular file\nfile name\x00"}
		case strings.Contains(cmd, "head -c"), strings.Contains(cmd, "cat --"):
			return remote.Result{Stdout: "text\n"}
		}
		return remote.Result{}
	}}
	x.app.Remote = fake
	b.sees(p+"/files", "file name", "Permissions")
	b.sees(p+"/files?edit=/file%20name", "text")
	if status, raw := b.open("/files/application/" + id + "/download?server=" + server + "&container=web-1&path=/file%20name"); status != 200 || raw != "text\n" {
		t.Fatal(status)
	}
	base := "/ui/files/application/" + id + "/"
	v := body{"server": server, "container": "web-1", "path": "/file name", "name": "new", "content": "updated", "mode": "644"}
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	for _, op := range []string{"save", "chmod", "rename", "delete", "file", "directory"} {
		b.must("POST", base+op, v)
	}
	var buf bytes.Buffer
	m := multipart.NewWriter(&buf)
	for key, value := range map[string]string{"path": "/", "container": "web-1", "server": server} {
		if err := m.WriteField(key, value); err != nil {
			t.Fatal(err)
		}
	}
	part, err := m.CreateFormFile("file", "example.txt")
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
	if res.StatusCode != 200 {
		t.Fatal(res.StatusCode)
	}
	storage := db.Create("s3_storages", body{"name": "backup", "team_id": 0, "bucket": "files", "endpoint": "https://s3.amazonaws.com", "key": "test", "secret": "sample", "is_usable": true})
	x.app.UpdateSettings(body{"file_download_s3_storage_id": storage.ID()})
	for range 3 {
		b.must("POST", base+"prepare", v)
	}
	b.refused(429, "downloads", "POST", base+"prepare", v)
	v["path"] = "/../etc"
	b.refused(422, "Invalid path", "POST", base+"delete", v)
	v["container"] = "different"
	b.refused(404, "Container", "POST", base+"save", v)
	if !strings.Contains(strings.Join(fake.Calls(), "\n"), "<<< updated") {
		t.Fatal("file body missing")
	}
}

func TestContainerListing(t *testing.T) {
	got := fileEntries("644 4 7 8 regular file\n./a name\x00755 0 0 0 directory\nz\x00755 0 0 0 directory\nB\x00644 1 0 0 regular file\n../bad\x00invalid")
	if len(got) != 3 || got[0].name != "B" || got[1].name != "z" || got[2].name != "a name" || got[2].owner != "7" || got[2].group != "8" {
		t.Fatal(got)
	}
}
