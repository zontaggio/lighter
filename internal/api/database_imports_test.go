package api

import (
	"bytes"
	"jangada/internal/database"
	"jangada/internal/doc"
	"mime/multipart"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	original := base
	base = "/api/v1/databases"
	for _, token := range []string{read, root} {
		for _, path := range []string{"", "/" + r.UUID() + "/backups"} {
			got := call("GET", path, token, "", "", 200).Body.String()
			if strings.Contains(got, r.Str("postgres_password")) && token == read || strings.Contains(got, "result "+r.Str("postgres_password")) || strings.Contains(got, "result") != (token == root) {
				t.Fatal("backup message visibility", path)
			}
		}
	}
	base = original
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
	checkImportAbilities(t, a, call)
	const upload = "11111111-2222-4333-8444-555555555555"
	const uploads = "/imports/uploads"
	call("POST", uploads, read, "application/json", "{}", 403)
	call("POST", uploads, root, "application/json", `{"file":"fake"}`, 422)
	outsideTeam := a.DB.Create("teams", map[string]any{"name": "outsideTeam"})
	a.DB.Create("team_user", map[string]any{"team_id": outsideTeam.ID(), "user_id": 0, "role": "owner"})
	outside, _ := CreateToken(a.DB, 0, outsideTeam.ID(), "outsideTeam", []string{"root"}, nil)
	call("POST", uploads, outside, "application/json", "{}", 404)
	var bad bytes.Buffer
	writer := multipart.NewWriter(&bad)
	writer.WriteField("file", "not a file")
	writer.WriteField("upload_id", upload)
	writer.Close()
	call("POST", uploads, root, writer.FormDataContentType(), bad.String(), 422)
	const second = "11111111-2222-4333-8444-555555555556"
	deploy, _ := CreateToken(a.DB, 0, 0, "writer", []string{"read", "write", "deploy"}, nil)
	chunk := func(id, name, index, total, count, data string, want int) {
		t.Helper()
		var buf bytes.Buffer
		w := multipart.NewWriter(&buf)
		for k, v := range map[string]string{"upload_id": id, "dzuuid": upload, "dztotalfilesize": total, "dztotalchunkcount": count, "dzchunkindex": index, "resumableTotalChunks": "1000"} {
			if v == "" {
				continue
			}
			if err := w.WriteField(k, v); err != nil {
				t.Fatal(err)
			}
		}
		part, err := w.CreateFormFile("file", name)
		if err != nil {
			t.Fatal(err)
		}
		part.Write([]byte(data))
		w.Close()
		call("POST", "/imports/uploads", root, w.FormDataContentType(), buf.String(), want)
	}
	file := database.UploadPath(a, 0, r, upload)
	dir := filepath.Dir(filepath.Dir(file))
	stage := func(path string, minutes int) {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(path, "restore"), []byte("old"), 0600); err != nil {
			t.Fatal(err)
		}
		stamp := time.Now().Add(time.Duration(minutes) * time.Minute)
		if err := os.Chtimes(path, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		free, disk, upload int64
		ok                 bool
	}{{15, 100, 6, false}, {15, 100, 4, true}, {4, 10, 3, false}, {4, 10, 2, true}} {
		if uploadFits(tc.free<<30, tc.disk<<30, tc.upload<<30) != tc.ok {
			t.Error(tc)
		}
	}
	for _, team := range []string{"0", "1"} {
		full := filepath.Join(filepath.Dir(filepath.Dir(dir)), team, "another", "full.chunks")
		if err := os.MkdirAll(full, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(full, ".size"), []byte("21474836480"), 0600); err != nil {
			t.Fatal(err)
		}
		if team == "0" {
			chunk(upload, "test.sql", "0", "10", "2", "SELECT ", 507)
		} else {
			chunk(second, "test.sql", "", "", "", "SELECT 1;", 201)
		}
		if err := os.RemoveAll(full); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.RemoveAll(filepath.Dir(database.UploadPath(a, 0, r, second))); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(filepath.Dir(dir), "another", "old")
	stage(other, 1)
	for i, n := range []string{"old", "new", "future"} {
		stage(filepath.Join(dir, n), i+1)
	}
	for _, tc := range []struct {
		id, name, index, size, count, data string
		want                               int
	}{
		{upload, "test.php.sql", "0", "10", "2", "test", 422},
		{upload, "test.sql", "0", "3", "2", "test", 422},
		{upload, "test.sql", "0", "10737418241", "2", "test", 422},
		{upload, "test.sql", "0", "", "2", "test", 422},
		{upload, "test.sql", "0", "10", "2", "SELECT ", 200},
		{upload, "test.sql", "0", "10", "2", "SELECT ", 200},
		{second, "test.sql", "1", "10", "2", "1;\n", 200},
		{upload, "test.sql", "1", "10", "2", "1234", 422},
		{upload, "test.sql", "1", "10", "2", "1;\n", 201},
	} {
		chunk(tc.id, tc.name, tc.index, tc.size, tc.count, tc.data, tc.want)
	}
	for _, path := range []string{file, filepath.Join(other, "restore"), filepath.Join(dir, "new", "restore"), filepath.Join(dir, "future", "restore")} {
		if _, err := os.Stat(path); err != nil {
			t.Error(err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "old")); !os.IsNotExist(err) {
		t.Error("old upload retained")
	}
	if _, err := os.Stat(database.UploadPath(a, 0, r, second)); !os.IsNotExist(err) {
		t.Error("mixed upload identifiers")
	}
	for _, bad := range []string{`{"source":"invalid"}`, `{"source":"server","path":"/tmp/a.sql","replace_existing":"yes"}`, `{"source":"server","path":"/tmp/a.sql","extra":true}`} {
		call("POST", "/imports", root, "application/json", bad, 422)
	}
	body := `{"source":"upload","upload_id":"` + upload + `"}`
	call("POST", "/imports", outside, "application/json", body, 404)
	call("POST", "/imports", root, "application/json", `{"source":"server","path":"/tmp/dump.sql","container":"other","server_id":0}`, 422)
	server := a.DB.Find("servers", 0)
	a.DB.Update(server, card{"team_id": outsideTeam.ID()})
	before := len(a.Remote.(*apptest.Remote).Calls())
	call("POST", "/imports", root, "application/json", `{"source":"server","path":"/tmp/dump.sql"}`, 400)
	if len(a.Remote.(*apptest.Remote).Calls()) != before {
		t.Fatal("inspected a foreign server")
	}
	a.DB.Update(server, card{"team_id": 0})
	w := call("POST", "/imports", deploy, "application/json", strings.TrimSuffix(body, "}")+`,"replace_existing":true}`, 202)
	if a.DB.Value("SELECT json_extract(args,'$.replace_existing') FROM jobs WHERE kind='database_import'") != int64(1) {
		t.Error("replacement flag missing")
	}
	if !a.DB.Exists("audit_events", "event='api.database.import_started'") {
		t.Error("missing audit")
	}
	chunk(upload, "test.sql", "", "", "", "SELECT 2;", 409)
	if raw, err := os.ReadFile(file); err != nil || string(raw) != "SELECT 1;\n" {
		t.Fatal("queued upload replaced")
	}
	call("POST", "/imports", root, "application/json", body, 409)
	a.Jobs.Drain()
	path := strings.TrimPrefix(w.Header().Get("Location"), base)
	call("GET", path, outside, "", "", 404)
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
	for _, token := range []string{deploy, root} {
		chunk(upload, "test.sql", "", "", "", "SELECT 1;", 201)
		for _, payload := range []string{body, `{"source":"upload","upload_id":"` + upload + `"}`, `{"source":"server","path":"/tmp/backup.sql","replace_existing":true}`} {
			call("POST", "/imports", token, "application/json", payload, 202)
			a.Jobs.Drain()
		}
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

func TestServerIPBrackets(t *testing.T) {
	for _, host := range []string{"192.168.1.10", "127.0.0.1", "169.254.1.10", "::1", "fd00::1", "[2a01:4f8::1]", "[2A01:04F8:0000:0000:0000:0000:0000:0001]"} {
		if len(validHost(host)) > 0 {
			t.Error(host)
		}
	}
	for _, host := range []string{"[192.168.1.10]", "[server.example.com]", "[2a01:4f8::1", "::1]", "[[::1]]"} {
		if len(validHost(host)) == 0 {
			t.Error(host)
		}
	}
}

func checkImportAbilities(t *testing.T, a *app.App, call func(string, string, string, string, string, int) *httptest.ResponseRecorder) {
	t.Helper()
	for _, abilities := range []string{"read deploy", "read write", "root"} {
		token, _ := CreateToken(a.DB, 0, 0, "access", strings.Fields(abilities), nil)
		status := 422
		if abilities == "read deploy" {
			status = 403
		}
		for _, suffix := range []string{"", "/uploads"} {
			call("POST", "/imports"+suffix, token, "application/json", "{}", status)
		}
		call("GET", "/imports/not-a-number", token, "", "", 404)
		if abilities == "read write" {
			for _, payload := range []string{`{"source":"server","path":"/tmp/a.sql"}`, `{"source":"s3","path":"a.sql","s3_storage_uuid":"test"}`, `{"source":"upload","upload_id":"11111111-2222-4333-8444-555555555555"}`} {
				w := call("POST", "/imports", token, "application/json", payload, 403)
				if !strings.Contains(w.Body.String(), "deploy") {
					t.Fatal("missing deploy check")
				}
			}
		}
	}
}

func TestDatabaseLogContainer(t *testing.T) {
	f := commonFixture(t, "standalone_postgresqls")
	f.Remote.(*apptest.Remote).Reply = func(script string) remote.Result {
		switch {
		case strings.Contains(script, "docker ps -a --filter 'label=coolify.databaseUuid="+f.row.UUID()+"' --format '{{.ID}}'"):
			return remote.Result{Stdout: "7ddca16ccb68\n"}
		case strings.Contains(script, "docker logs -n 100 '7ddca16ccb68' 2>&1"):
			return remote.Result{Stdout: "ready\n"}
		}
		return remote.Result{}
	}
	if out := f.call("GET", "/logs", "", 200).(card)["logs"]; out != "ready" {
		t.Fatal(out)
	}
}

func TestImportOpenAPI(t *testing.T) {
	raw, err := os.ReadFile("../../docs/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	spec, err := doc.ParseMap(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	paths := spec.Map("paths")
	standalone := "/databases/{uuid}"
	operations := []string{standalone + "/start", standalone + "/restart"}
	for _, base := range []string{standalone, "/services/{uuid}/databases/{database_uuid}"} {
		for _, suffix := range []string{"/imports", "/imports/uploads", "/imports/{activity_id}"} {
			operations = append(operations, base+suffix)
		}
	}
	for _, path := range operations {
		method := "post"
		if strings.HasSuffix(path, "{activity_id}") {
			method = "get"
		}
		op := paths.Map(path).Map(method)
		params := op.List("parameters")
		for _, v := range params {
			param := v.(*doc.Map)
			if param.Str("in") != "path" || param.Get("required") != true || !strings.Contains(path, "{"+param.Str("name")+"}") {
				t.Fatal(path, param)
			}
		}
		if len(params) != strings.Count(path, "{") {
			t.Fatal(path)
		}
		responses := op.Map("responses")
		if method == "get" {
			if responses.Map("200").Map("content").Map("application/json").Map("schema").Str("$ref") != "#/components/schemas/DatabaseImportStatus" {
				t.Fatal(path)
			}
		} else if !strings.HasSuffix(path, "/uploads") && responses.Map("409").Str("description") != "Another start, restart or import of this database is already in progress." {
			t.Fatal(path)
		}
	}
	schemas := spec.Map("components").Map("schemas")
	sources := schemas.Map("DatabaseImportRequest").List("oneOf")
	if !schemas.Has("DatabaseImportStatus") || len(sources) != 3 {
		t.Fatal(schemas.Keys())
	}
	for i, row := range sources {
		branch := row.(*doc.Map)
		props := branch.Map("properties")
		if branch.Get("additionalProperties") != false || props.Map("sqlite_database").Str("type") != "string" {
			t.Fatal(i)
		}
		for _, key := range strings.Fields([]string{"source upload_id", "source s3_storage_uuid path", "source path"}[i]) {
			if !props.Has(key) {
				t.Fatal(i, key)
			}
		}
		for _, key := range strings.Fields("replace_existing keep_owners restore_mysql_users dump_all") {
			if props.Map(key).Str("type") != "boolean" || props.Map(key).Get("default") != false {
				t.Fatal(i, key)
			}
		}
	}
}
