package api

import (
	"bytes"
	"mime/multipart"
	"net/http/httptest"
	"strings"
	"testing"

	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/remote"
)

func TestDatabaseImportAndVolumeSchedule(t *testing.T) {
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
	r := a.DB.Create("standalone_postgresqls", map[string]any{"name": "example", "environment_id": a.DB.One("environments", "project_id=?", p.ID()).ID(), "destination_type": app.Class("standalone_dockers"), "destination_id": 0, "postgres_password": app.Secret(32), "status": "running"})
	base := "/api/v1/databases/" + r.UUID()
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
	b := a.DB.Create("scheduled_database_backups", map[string]any{"team_id": 0, "database_type": app.Class(r.T.Name), "database_id": r.ID(), "frequency": "daily"})
	x := a.DB.Create("scheduled_database_backup_executions", map[string]any{"scheduled_database_backup_id": b.ID(), "message": "result " + r.Str("postgres_password"), "status": "success"})
	executions := "/backups/" + b.UUID() + "/executions"
	for _, token := range []string{read, root} {
		got := call("GET", executions, token, "", "", 200).Body.String()
		if strings.Contains(got, r.Str("postgres_password")) || strings.Contains(got, "result") != (token == root) {
			t.Fatal("invalid execution message visibility")
		}
	}
	call("DELETE", executions+"/"+x.UUID(), root, "", "", 200)
	if a.DB.Find(x.T.Name, x.ID()) != nil {
		t.Fatal("execution not deleted")
	}
	const upload = "11111111-2222-4333-8444-555555555555"
	const uploads = "/imports/uploads"
	call("POST", uploads, read, "application/json", "{}", 403)
	call("POST", uploads, root, "application/json", `{"file":"fake"}`, 422)
	other := a.DB.Create("teams", map[string]any{"name": "other"})
	a.DB.Create("team_user", map[string]any{"team_id": other.ID(), "user_id": 0, "role": "owner"})
	outside, _ := CreateToken(a.DB, 0, other.ID(), "other", []string{"root"}, nil)
	call("POST", uploads, outside, "application/json", "{}", 404)
	var bad bytes.Buffer
	writer := multipart.NewWriter(&bad)
	writer.WriteField("file", "not a file")
	writer.WriteField("upload_id", upload)
	writer.Close()
	call("POST", uploads, root, writer.FormDataContentType(), bad.String(), 422)
	for _, tc := range []struct {
		name, index, data string
		want              int
	}{{"test.php.sql", "0", "test", 422}, {"test.sql", "0", "SELECT too long", 422}, {"test.sql", "0", "SELECT ", 200}, {"test.sql", "0", "SELECT ", 200}, {"test.sql", "1", "1234567", 422}, {"test.sql", "1", "1;\n", 201}} {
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
		call("POST", "/imports/uploads", root, w.FormDataContentType(), buf.String(), tc.want)
	}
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
	a.DB.Exec("UPDATE activity_log SET properties=json_remove(properties,'$.team_id') WHERE description='Database import'")
	call("GET", path, root, "", "", 404)
	call("POST", "/imports", root, "application/json", body, 422)
	call("POST", "/imports", root, "application/json", `{"source":"server","path":"/tmp/../test.sql"}`, 422)
	for _, file := range []string{"plain.sql", "archive.sql.gz", "exportação"} {
		req := `{"source":"server","path":"/tmp/` + file + `"}`
		call("POST", "/imports", root, "application/json", req, 202)
		a.Jobs.Drain()
		if calls := strings.Join(a.Remote.(*apptest.Remote).Calls(), "\n"); !strings.Contains(calls, "/tmp/"+file) {
			t.Fatal(file)
		}
	}
	storage := a.DB.Create("s3_storages", map[string]any{"team_id": 0, "name": "Imports", "key": "test", "secret": "synthetic-storage-secret", "region": "us-east-2", "bucket": "example", "endpoint": "https://s3.amazonaws.com", "is_usable": true})
	body = `{"source":"s3","path":"backup.sql","s3_storage_uuid":"` + storage.UUID() + `"}`
	call("POST", "/imports", root, "application/json", body, 202)
	if a.DB.Value("SELECT 1 FROM jobs WHERE args LIKE '%synthetic-storage-secret%'") != nil || a.DB.Value("SELECT 1 FROM activity_log WHERE properties LIKE '%synthetic-storage-secret%'") != nil {
		t.Fatal("stored credentials")
	}
	a.Jobs.Drain()
	if calls := strings.Join(a.Remote.(*apptest.Remote).Calls(), "\n"); !strings.Contains(calls, "copyto") || !strings.Contains(calls, "storage:example/backup.sql") {
		t.Fatal("did not download")
	}
	a.Remote = &apptest.Remote{Reply: func(script string) remote.Result {
		if strings.Contains(script, "df -Pk") {
			return remote.Result{Stdout: "/dev/disk 10000000 9999999 1 99% /"}
		}
		return remote.Result{Stdout: "10"}
	}}
	call("POST", "/imports", root, "application/json", `{"source":"server","path":"/tmp/backup.sql"}`, 507)
	v := a.DB.One("local_persistent_volumes", "resource_type=? AND resource_id=?", app.Class(r.T.Name), r.ID())
	path = "/storages/" + v.UUID() + "/backups"
	for _, status := range []int{201, 200} {
		call("PUT", path, root, "application/json", `{"frequency":"daily"}`, status)
	}
	call("GET", path+"/executions", root, "", "", 200)
	call("DELETE", path, root, "", "", 200)
	call("GET", path+"/executions", root, "", "", 404)
}
