package api

import (
	"bytes"
	"encoding/base64"
	"mime/multipart"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/remote"
)

func TestServiceDatabaseImport(t *testing.T) {
	a := apptest.New(t)
	s := New(a)
	a.UpdateSettings(map[string]any{"is_api_enabled": true})
	a.DB.Exec("UPDATE teams SET show_boarding=0")
	root, _ := CreateToken(a.DB, 0, 0, "test", []string{"root"}, nil)
	read, _ := CreateToken(a.DB, 0, 0, "read", []string{"read"}, nil)
	a.Remote = &apptest.Remote{Reply: func(script string) remote.Result {
		if strings.Contains(script, "lsjson --stat") {
			return remote.Result{Stdout: `{"Size":10,"IsDir":false}`}
		}
		if strings.HasPrefix(script, "stat") {
			return remote.Result{Stdout: "10"}
		}
		return remote.Result{Stdout: "private result"}
	}}
	p := a.DB.Create("projects", map[string]any{"name": "backup", "team_id": 0})
	stack := a.DB.Create("services", map[string]any{"name": "example", "environment_id": a.DB.One("environments", "project_id=?", p.ID()).ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": 0, "server_id": 0, "docker_compose_raw": "services: {db: {image: postgres}}"})
	r := a.DB.Create("service_databases", map[string]any{"service_id": stack.ID(), "name": "db", "image": "postgres:16", "status": "running:healthy"})
	base := "/api/v1/services/" + stack.UUID() + "/databases/" + r.UUID()
	call := func(method, path, token, kind, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, base+path, strings.NewReader(body))
		req.Header.Set("Content-Type", kind)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s %s got %d %s", method, path, w.Code, w.Body)
		}
		return w
	}
	checkImportAbilities(t, a, call)
	const upload = "11111111-2222-4333-8444-555555555555"
	stage := func(token string) {
		for _, tc := range []struct {
			name, index, data string
			want              int
		}{{"test.php.sql", "0", "test", 422}, {"test.sql", "0", "SELECT ", 200}, {"test.sql", "1", "1;\n", 201}} {
			var buf bytes.Buffer
			w := multipart.NewWriter(&buf)
			for k, v := range map[string]string{"upload_id": upload, "dztotalfilesize": "10", "dztotalchunkcount": "2", "dzchunkindex": tc.index} {
				if err := w.WriteField(k, v); err != nil {
					t.Fatal(err)
				}
			}
			part, err := w.CreateFormFile("file", tc.name)
			if err != nil {
				t.Fatal(err)
			}
			part.Write([]byte(tc.data))
			w.Close()
			call("POST", "/imports/uploads", token, w.FormDataContentType(), buf.String(), tc.want)
		}
	}
	stage(root)
	body := `{"source":"upload","upload_id":"` + upload + `"}`
	w := call("POST", "/imports", root, "application/json", body, 202)
	call("POST", "/imports", root, "application/json", body, 409)
	a.Jobs.Drain()
	path := strings.TrimPrefix(w.Header().Get("Location"), base)
	if got := call("GET", path, root, "", "", 200).Body.String(); !strings.Contains(got, "private result") || !strings.Contains(got, "finished") {
		t.Fatal(got)
	}
	if got := call("GET", path, read, "", "", 200).Body.String(); strings.Contains(got, "private result") {
		t.Fatal(got)
	}
	checkImportOutput(t, a, call, path)
	call("POST", "/imports", root, "application/json", body, 422)
	call("POST", "/imports", root, "application/json", `{"source":"server","path":"/tmp/../test.sql"}`, 422)
	call("PATCH", "", root, "application/json", `{"is_public":true}`, 422)
	a.DB.Update(r, card{"is_public": true, "public_port": nil})
	call("PATCH", "", root, "application/json", `{"description":"updated"}`, 200)
	a.DB.Update(r, card{"is_public": false})
	write, _ := CreateToken(a.DB, 0, 0, "writer", []string{"write"}, nil)
	deploy, _ := CreateToken(a.DB, 0, 0, "deployer", []string{"write", "deploy"}, nil)
	stage(deploy)
	call("POST", "/imports", deploy, "application/json", body, 202)
	a.Jobs.Drain()
	storage := a.DB.Create("s3_storages", card{"team_id": 0, "name": "source", "key": "example", "secret": "secret", "bucket": "archive", "region": "us-east-1", "endpoint": "https://s3.amazonaws.com", "is_usable": true})
	for _, token := range []string{deploy, root} {
		for _, source := range []string{`{"source":"server","path":"/tmp/backup.sql"}`, `{"source":"s3","path":"backup.sql","s3_storage_uuid":"` + storage.UUID() + `"}`} {
			call("POST", "/imports", token, "application/json", source, 202)
			a.Jobs.Drain()
		}
	}
	call("PATCH", "", write, "application/json", `{"is_public":true,"public_port":45432}`, 403)
	call("PATCH", "", deploy, "application/json", `{"is_public":"1","public_port":45432}`, 200)
	a.Jobs.Drain()
	commands := strings.Join(a.Remote.(*apptest.Remote).Calls(), "\n")
	var config strings.Builder
	for _, m := range regexp.MustCompile(`echo '([A-Za-z0-9+/=]+)' \| base64 -d`).FindAllStringSubmatch(commands, -1) {
		decoded, _ := base64.StdEncoding.DecodeString(m[1])
		config.Write(decoded)
	}
	if !strings.Contains(config.String(), "set $upstream db-"+stack.UUID()+":5432;") || !strings.Contains(config.String(), "container_name: "+r.UUID()+"-proxy") {
		t.Fatal("proxy did not target the stack database")
	}
	call("PATCH", "", root, "application/json", `{"public_port":null}`, 422)
	call("PATCH", "", write, "application/json", `{"is_public":0}`, 403)
	call("PATCH", "", deploy, "application/json", `{"is_public":0}`, 200)
	if a.DB.Find("service_databases", r.ID()).Bool("is_public") {
		t.Fatal("proxy still public")
	}
	a.Jobs.Drain()
}
