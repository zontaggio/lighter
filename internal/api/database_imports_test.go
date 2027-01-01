package api

import (
	"bytes"
	"encoding/json"

	"github.com/zontaggio/lighter/internal/database"
	"github.com/zontaggio/lighter/internal/doc"
	"mime/multipart"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/remote"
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
	x := a.DB.Create("scheduled_database_backup_executions", map[string]any{"scheduled_database_backup_id": b.ID(), "message": "result " + r.Str("postgres_password") + " rejected", "status": "success"})
	executions := "/backups/" + b.UUID() + "/executions"
	original := base
	base = "/api/v1/databases"
	for _, token := range []string{read, root} {
		for _, path := range []string{"", "/" + r.UUID() + "/backups"} {
			got := call("GET", path, token, "", "", 200).Body.String()
			if strings.Contains(got, r.Str("postgres_password")) && token == read || strings.Contains(got, "result "+r.Str("postgres_password")) || strings.Contains(got, "result") != (token == root) || token == root && !strings.Contains(got, "result "+app.Redacted+" rejected") {
				t.Fatal("backup message visibility", path)
			}
		}
	}
	base = original
	for _, token := range []string{read, root} {
		got := call("GET", executions, token, "", "", 200).Body.String()
		if strings.Contains(got, r.Str("postgres_password")) || strings.Contains(got, "result") != (token == root) || token == root && !strings.Contains(got, "result "+app.Redacted+" rejected") {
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
	chunk := func(id, name, index, total, count, data string, want int) string {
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
		return call("POST", "/imports/uploads", root, w.FormDataContentType(), buf.String(), want).Body.String()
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
			chunk(second, "test.sql", "0", "0", "1", "SELECT 1;", 201)
			if _, err := os.Stat(filepath.Dir(database.UploadPath(a, 0, r, second)) + ".chunks"); !os.IsNotExist(err) {
				t.Fatal("finished upload retained reservation")
			}
		}
		if err := os.RemoveAll(full); err != nil {
			t.Fatal(err)
		}
	}
	// A fresh upload reusing a completed ID needs its own reservation.
	chunk(second, "test.sql", "0", "10", "2", "SELECT ", 200)
	if raw, err := os.ReadFile(filepath.Join(dir, second+".chunks", ".size")); err != nil || string(raw) != "10" {
		t.Fatal("missing reservation", err)
	}
	chunk(second, "test.sql", "1", "10", "2", "1;\n", 201)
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
		result := chunk(tc.id, tc.name, tc.index, tc.size, tc.count, tc.data, tc.want)
		if tc.size == "10737418241" && !strings.Contains(result, "The backup exceeds the 10 GiB limit.") || tc.size == "" && !strings.Contains(result, "The total file size is required for an upload in more than one chunk.") || tc.want == 201 && !strings.Contains(result, `"size":10`) || tc.want == 200 && strings.Contains(result, "filename") {
			t.Fatal(result)
		}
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
	call("POST", "/imports", read, "application/json", `{"source":"server","path":"/tmp/a.sql"}`, 403)
	for _, bad := range []string{`{"source":"upload","path":"../bad"}`, `{"source":"invalid"}`, `{"source":"server","path":"/tmp/a.sql","replace_existing":"yes"}`, `{"source":"server","path":"/tmp/a.sql","extra":true}`} {
		reply := call("POST", "/imports", root, "application/json", bad, 422).Body.String()
		if strings.Contains(bad, "../bad") && (!strings.Contains(reply, `"upload_id":`) || !strings.Contains(reply, `"path":`)) || strings.Contains(bad, "extra") && !strings.Contains(reply, `"extra":["This field is not allowed."]`) || strings.Contains(bad, "replace_existing") && !strings.Contains(reply, `"replace_existing":`) {
			t.Fatal(reply)
		}
	}
	body := `{"source":"upload","upload_id":"` + upload + `"}`
	call("POST", "/imports", outside, "application/json", body, 404)
	for _, field := range []string{"container", "server_id", "resource_id", "resource_type", "resource_uuid", "resource_db_type"} {
		reply := call("POST", "/imports", root, "application/json", `{"source":"server","path":"/tmp/dump.sql","`+field+`":"other"}`, 422)
		if !strings.Contains(reply.Body.String(), `"`+field+`":`) {
			t.Fatal(field)
		}
	}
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
	if !a.DB.Exists("audit_events", `event='api.database.import_started' AND team_id=0 AND resource_uuid=? AND resource_name=?
		AND json_extract(metadata,'$.source')='upload' AND json_extract(metadata,'$.activity_id')=(SELECT id FROM activity_log WHERE description='Database import')`, r.UUID(), r.Str("name")) {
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
	checkImportOutput(t, a, call, path)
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

func checkImportOutput(t *testing.T, a *app.App, call func(string, string, string, string, string, int) *httptest.ResponseRecorder, path string) {
	t.Helper()
	x := a.DB.One("activity_log", "description='Database import'")
	u := a.DB.Create("users", card{"name": "reader", "email": "reader@example.com", "password": "x"})
	membership := a.DB.Create("team_user", card{"user_id": u.ID(), "team_id": 0, "role": "admin"})
	read, _ := CreateToken(a.DB, u.ID(), 0, "read", []string{"read"}, nil)
	sensitive, _ := CreateToken(a.DB, u.ID(), 0, "sensitive", []string{"read", "read:sensitive"}, nil)
	check := func(token string, status string, exit float64, visible bool) {
		t.Helper()
		raw := call("GET", path, token, "", "", 200).Body.Bytes()
		var result card
		if json.Unmarshal(raw, &result) != nil {
			t.Fatal(string(raw))
		}
		_, command := result["command"]
		output, present := result["output"]
		if command || !present || result["id"] != float64(x.ID()) || result["status"] != status || result["exit_code"] != exit || visible != strings.Contains(string(raw), "private result") || !visible && output != nil {
			t.Fatal(string(raw))
		}
	}
	check(sensitive, "finished", 0, true)
	p := a.DB.Find(x.T.Name, x.ID()).Map("properties")
	p["status"], p["exitCode"] = "error", 1
	a.DB.Update(x, card{"properties": p})
	check(sensitive, "error", 1, true)
	check(read, "error", 1, false)
	a.DB.Update(membership, card{"role": "member"})
	check(read, "error", 1, false)
	call("GET", path, sensitive, "", "", 403)
	p = a.DB.Find(x.T.Name, x.ID()).Map("properties")
	p["team_id"] = 42
	a.DB.Update(x, card{"properties": p})
	if w := call("GET", path, read, "", "", 404); strings.Contains(w.Body.String(), "private result") {
		t.Fatal(w.Body)
	}
}

func checkImportAbilities(t *testing.T, a *app.App, call func(string, string, string, string, string, int) *httptest.ResponseRecorder) {
	t.Helper()
	write, _ := CreateToken(a.DB, 0, 0, "only-write", []string{"write"}, nil)
	call("GET", "/imports/1", write, "", "", 403)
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
				if !strings.Contains(w.Body.String(), "Missing required permissions: deploy. An import runs the dump in the database container, so it needs a token with the deploy permission.") || a.DB.Exists("activity_log", "description='Database import'") {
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
