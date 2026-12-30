package database

import (
	"context"
	"crypto/ed25519"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/remote"
)

func TestFileDownload(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	f := &apptest.Remote{}
	a.Remote = f
	s := a.DB.Create("s3_storages", map[string]any{"team_id": 0, "name": "Downloads", "endpoint": "https://s3.amazonaws.com", "region": "us-east-1", "bucket": "downloads", "key": "example", "secret": "hidden", "is_usable": true})
	for _, fail := range []bool{false, true} {
		id := "success"
		if fail {
			id = "failure"
			f.Reply = func(script string) remote.Result { return remote.Result{Code: 1, Stderr: script} }
		}
		a.Jobs.Push("prepare_file_download", map[string]any{"download_id": id, "resource": "app", "container": "test-container", "user_id": 12, "server_id": 0, "s3_storage_id": s.ID(), "path": "/backup/file", "download_name": "backup file.sql"})
		a.Jobs.Drain()
		d := FileDownload(a, 12, id)
		if d == nil || FileDownload(a, 11, id) != nil {
			t.Fatal(d)
		}
		if fail {
			if d.Status != "failed" || strings.Contains(d.Message, "Signature") || d.URL != "" {
				t.Fatal("exposed URL after failure")
			}
		} else {
			if TakeFileDownload(a, 12, id, "other", "test-container") != nil || TakeFileDownload(a, 12, id, "app", "test-container") == nil || TakeFileDownload(a, 12, id, "app", "test-container") != nil {
				t.Fatal("invalid ticket scope or reuse")
			}
			u, err := url.Parse(d.URL)
			if err != nil || u.Query().Get("X-Amz-Expires") != "900" || u.Query().Get("X-Amz-Signature") == "" || !strings.Contains(u.Path, downloadPrefix) || strings.Contains(d.URL, "hidden") {
				t.Fatal("invalid download link")
			}
		}
	}
	if n := a.DB.Value("SELECT COUNT(*) FROM jobs WHERE kind='delete_file_download'"); n != int64(2) {
		t.Fatalf("cleanup jobs %v", n)
	}
}

func TestSFTPPinning(t *testing.T) {
	a := apptest.New(t)
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	var wrote, deleted bool
	a.Remote = &apptest.Remote{Reply: func(script string) remote.Result {
		if strings.Contains(script, "ssh-keyscan") {
			return remote.Result{Stdout: "example " + want}
		}
		if strings.Contains(script, ".coolify-write-test-") {
			wrote = wrote || strings.Contains(script, "rcat ")
			deleted = deleted || strings.Contains(script, "deletefile ")
		}
		if !strings.Contains(script, "host_keys = "+want) {
			t.Error("missing host key")
		}
		return remote.Result{}
	}}
	s := a.DB.Create("s3_storages", map[string]any{"name": "Remote", "type": "sftp", "endpoint": "sftp://8.8.8.8", "team_id": 0, "key": "example", "secret": "sample"})
	if validateStorage(t.Context(), a, s, false) == nil || !s.Blank("sftp_host_key") {
		t.Fatal("trusted without explicit validation")
	}
	if err := ValidateStorage(t.Context(), a, s); err != nil || s.Str("sftp_host_key") != want || !wrote || !deleted {
		t.Fatal(err)
	}
}

func TestDownloadLifecycle(t *testing.T) {
	a := apptest.New(t)
	s := a.DB.Create("s3_storages", map[string]any{"team_id": 0, "name": "Downloads", "endpoint": "https://s3.amazonaws.com", "region": "us-east-1", "bucket": "downloads", "key": "example", "secret": "hidden", "is_usable": true})
	anon := 200
	writes := 0
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		if r.URL.Query().Has("list-type") {
			if r.Header.Get("Authorization") != "" {
				t.Fatal("expected anonymous listing")
			}
			return anon, ""
		}
		if !r.URL.Query().Has("lifecycle") || r.Header.Get("Authorization") == "" {
			t.Fatal("unsigned lifecycle request")
		}
		if r.Method == "GET" {
			return 200, "<LifecycleConfiguration><Rule><ID>archives</ID><Status>Enabled</Status></Rule><Rule><ID>coolify-file-downloads</ID><Status>Disabled</Status></Rule></LifecycleConfiguration>"
		}
		data, _ := io.ReadAll(r.Body)
		raw := string(data)
		if r.Header.Get("Content-MD5") == "" || !strings.Contains(raw, "<ID>archives</ID>") || strings.Count(raw, "<ID>coolify-file-downloads</ID>") != 1 || !strings.Contains(raw, "<Days>1</Days>") {
			t.Error(raw)
		}
		writes++
		return 200, ""
	})
	if err := ConfigureDownloads(t.Context(), a, s); err == nil || writes != 0 {
		t.Fatal("accepted anonymous listing")
	}
	anon = 403
	if err := ConfigureDownloads(t.Context(), a, s); err != nil || writes != 1 {
		t.Fatal(err, writes)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	a.HTTP = &http.Client{}
	if err := ConfigureDownloads(ctx, a, s); err == nil || !strings.Contains(err.Error(), "Cannot reach") {
		t.Fatal(err)
	}
	s.Set("endpoint", "http://coolify-minio:9000")
	if err := ConfigureDownloads(ctx, a, s); err == nil || !strings.Contains(err.Error(), "Docker host") {
		t.Fatal(err)
	}
}

func TestDeleteDownload(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	s := a.DB.Create("s3_storages", map[string]any{"team_id": 0, "name": "Download", "key": "sample", "secret": "test", "endpoint": "https://s3.amazonaws.com", "bucket": "archive"})
	deletes := 0
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		if r.Method != "DELETE" || !strings.HasSuffix(r.URL.Path, downloadPrefix+"object") {
			t.Fatal("invalid deletion")
		}
		deletes++
		return 204, ""
	})
	for _, key := range []string{"other", downloadPrefix + "../elsewhere", downloadPrefix + "object"} {
		a.Jobs.Push("delete_file_download", map[string]any{"s3_storage_id": s.ID(), "key": key})
	}
	a.Jobs.Drain()
	if deletes != 1 {
		t.Fatal(deletes)
	}
}
