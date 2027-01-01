package web

import (
	"bytes"
	"encoding/json"
	"image"
	"image/jpeg"
	"image/png"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/apptest"
)

func (b *browser) upload(path, field string, data []byte, want int) {
	b.Helper()
	var buf bytes.Buffer
	m := multipart.NewWriter(&buf)
	f, _ := m.CreateFormFile(field, "test.png")
	f.Write(data)
	m.Close()
	req, _ := http.NewRequest("POST", b.url+"/api/ui"+path, &buf)
	req.Header.Set("Content-Type", m.FormDataContentType())
	req.Header.Set("X-Requested-With", "Lighter")
	res, err := b.http.Do(req)
	if err != nil {
		b.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != want {
		raw, _ := io.ReadAll(res.Body)
		b.Fatalf("upload %s = %d %s", path, res.StatusCode, raw)
	}
}
func TestPictures(t *testing.T) {
	x := start(t)
	root := x.root()
	other := x.login(x.user("other@example.com").Str("email"), rootPassword)
	var input bytes.Buffer
	png.Encode(&input, image.NewNRGBA(image.Rect(0, 0, 6001, 1)))
	root.upload("/profile/avatar", "avatar", input.Bytes(), 422)
	root.upload("/profile/avatar", "avatar", []byte("invalid"), 422)
	root.upload("/profile/avatar", "avatar", make([]byte, 5120<<10+1), 422)
	input.Reset()
	png.Encode(&input, image.NewNRGBA(image.Rect(0, 0, 512, 300)))
	uuid := root.must("POST", "/v1/projects", body{"name": "pics"})["uuid"].(string)
	for _, tc := range []struct{ action, get, field, page, file string }{
		{"/profile/avatar", "/profile/avatar", "avatar", "/profile", "avatars/0/avatar.jpg"},
		{"/team/avatar", "/team/0/avatar", "avatar", "/team", "team-avatars/0/avatar.jpg"},
		{"/project/" + uuid + "/icon", "/project/" + uuid + "/icon", "icon", "/projects", "project-icons/" + uuid + "/icon.jpg"},
	} {
		root.upload(tc.action, tc.field, input.Bytes(), 200)
		root.sees(tc.page, tc.get+"?v=")
		_, before := root.open(tc.page)
		res, err := root.http.Get(x.url + tc.get)
		if err != nil {
			t.Fatal(err)
		}
		img, err := jpeg.Decode(res.Body)
		res.Body.Close()
		if err != nil || img.Bounds().Dx() != 256 || img.Bounds().Dy() != 256 || !strings.Contains(res.Header.Get("Cache-Control"), "immutable") {
			t.Fatal("bad thumbnail", err)
		}
		if r, _, _, _ := img.At(0, 0).RGBA(); r < 65000 {
			t.Error("transparent area is not white")
		}
		get := tc.get
		if tc.action == "/profile/avatar" {
			get = "/team/members/0/avatar"
		}
		if status, _ := other.open(get); status != 404 {
			t.Fatalf("another team saw %s: %d", get, status)
		}
		var small bytes.Buffer
		jpeg.Encode(&small, image.NewRGBA(image.Rect(0, 0, 32, 10)), nil)
		root.upload(tc.action, tc.field, small.Bytes(), 200)
		_, after := root.open(tc.page)
		_, prev, _ := strings.Cut(before, tc.get+"?v=")
		version, _, _ := strings.Cut(prev, `"`)
		if version == "" || strings.Contains(after, tc.get+"?v="+version) {
			t.Error("unchanged picture URL")
		}
		file := filepath.Join(x.app.DataDir, "images", tc.file)
		saved, err := os.ReadFile(file)
		if err != nil || !bytes.Equal(saved, small.Bytes()) {
			t.Fatal("changed a browser JPEG", err)
		}
		root.must("DELETE", "/ui"+tc.action, nil)
		if _, err := os.Stat(file); !os.IsNotExist(err) {
			t.Error("file remains")
		}
	}
	db := x.app.DB
	u := db.One("users", "email='other@example.com'")
	db.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", u.ID())
	root.upload("/profile/avatar", "avatar", input.Bytes(), 200)
	if status, _ := other.open("/team/members/0/avatar"); status != 200 {
		t.Error(status)
	}
	other.must("POST", "/ui/team/switch", body{"team": 0})
	other.upload("/team/avatar", "avatar", input.Bytes(), 403)
	root.must("POST", "/ui/team", body{"name": "temporary"})
	root.upload("/team/avatar", "avatar", input.Bytes(), 200)
	team := db.One("teams", "name='temporary'")
	root.must("POST", "/ui/team/switch", body{"team": 0})
	root.sees("/", "/team/"+team.Str("id")+"/avatar?v=")
	if status, _ := root.open("/team/" + team.Str("id") + "/avatar"); status != 200 {
		t.Error(status)
	}
	db.Delete(team)
	if _, err := os.Stat(filepath.Join(x.app.DataDir, "images", team.Str("avatar_path"))); !os.IsNotExist(err) {
		t.Error("deleted team still has a picture")
	}
}

func TestPictureStorage(t *testing.T) {
	x := start(t)
	b := x.root()
	db := x.app.DB
	storage := db.Create("s3_storages", body{"team_id": 0, "name": "images", "key": "key", "secret": "secret", "is_usable": true})
	x.app.UpdateSettings(body{"avatar_storage_type": "s3", "avatar_s3_storage_id": storage.ID()})
	var img bytes.Buffer
	jpeg.Encode(&img, image.NewRGBA(image.Rect(0, 0, 10, 10)), nil)
	b.upload("/profile/avatar", "avatar", img.Bytes(), 400)
	files := map[string][]byte{}
	db.Update(storage, body{"endpoint": "https://s3.amazonaws.com", "bucket": "images"})
	x.app.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		if r.URL.Query().Get("X-Amz-Signature") == "" || (!strings.Contains(r.URL.Path, "avatars/") && !strings.Contains(r.URL.Path, "project-icons/")) {
			t.Error("unsigned or wrong object")
		}
		path := r.URL.Path
		switch r.Method {
		case "PUT":
			files[path], _ = io.ReadAll(r.Body)
		case "DELETE":
			delete(files, path)
		}
		return 200, string(files[path])
	})
	b.upload("/profile/avatar", "avatar", img.Bytes(), 200)
	uuid := b.must("POST", "/v1/projects", body{"name": "images"})["uuid"].(string)
	icon := "/project/" + uuid + "/icon"
	b.upload(icon, "icon", img.Bytes(), 200)
	b.sees("/projects", icon+"?v=")
	b.sees("/profile", "/profile/avatar?v=")
	if status, raw := b.open("/profile/avatar"); status != 200 || raw != img.String() {
		t.Fatal("bad proxy response")
	}
	x.app.UpdateSettings(body{"image_cdn_url": "https://cdn.example/"})
	b.sees("/profile", "https://cdn.example/avatars/0/avatar.jpg?v=")
	b.sees("/projects", "https://cdn.example/project-icons/"+uuid+"/icon.jpg?v=")
	b.upload("/team/avatar", "avatar", img.Bytes(), 200)
	b.sees("/team", "https://cdn.example/team-avatars/0/avatar.jpg?v=")
	b.must("DELETE", "/ui/team/avatar", nil)
	db.Update(storage, body{"is_usable": false})
	b.sees("/profile", "/profile/avatar?v=")
	if status, _ := b.open("/profile/avatar"); status != 404 {
		t.Error(status)
	}
	b.sees("/projects", icon+"?v=")
	db.Update(storage, body{"is_usable": true})
	b.must("DELETE", "/ui"+icon, nil)
	x.app.UpdateSettings(body{"avatar_storage_type": "local"})
	b.upload("/profile/avatar", "avatar", img.Bytes(), 200)
	if len(files) > 0 {
		t.Error("old object remains")
	}
}

func TestAppIcons(t *testing.T) {
	x := start(t)
	read := func(file string) []byte {
		res, err := http.Get(x.url + "/" + file)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != 200 {
			t.Fatal(file, err, res.StatusCode)
		}
		return data
	}
	for name, n := range map[string]int{"apple-touch-icon.png": 180, "icon-192.png": 192, "icon-512.png": 512, "icon-maskable-512.png": 512} {
		img, err := png.Decode(bytes.NewReader(read(name)))
		if err != nil || img.Bounds() != image.Rect(0, 0, n, n) || !img.(interface{ Opaque() bool }).Opaque() {
			t.Error(name, err)
		}
	}
	ico := read("favicon.ico")
	if len(ico) < 54 || ico[2] != 1 || ico[4] != 3 || ico[6] != 16 || ico[22] != 32 || ico[38] != 48 {
		t.Error("ico directory")
	}
	var manifest struct {
		Name, Display string
		Icons         []struct{ Src, Sizes, Purpose string }
	}
	if json.Unmarshal(read("site.webmanifest"), &manifest) != nil || manifest.Name != "Lighter" || manifest.Display != "standalone" || len(manifest.Icons) != 3 {
		t.Fatal("manifest")
	}
	for i, icon := range manifest.Icons {
		if icon.Src != []string{"/icon-192.png", "/icon-512.png", "/icon-maskable-512.png"}[i] || icon.Sizes != []string{"192x192", "512x512", "512x512"}[i] || (icon.Purpose == "maskable") != (i == 2) {
			t.Error(icon)
		}
	}
}
