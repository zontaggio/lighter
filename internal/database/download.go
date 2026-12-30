package database

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"jangada/internal/app"
	"jangada/internal/notify"
	"jangada/internal/remote"
	"jangada/internal/store"
	"jangada/internal/valid"
)

const downloadPrefix = "coolify-file-downloads/"

var unsafeFilename = regexp.MustCompile("[^A-Za-z0-9._-]")

func temporaryURL(s *store.Row, method, key, name string, seconds int) (string, error) {
	u, err := bucketURL(s, s.Bool("use_path_style_endpoint"))
	if err != nil {
		return "", err
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/" + key
	date := store.Now().UTC().Format("20060102T150405Z")
	scope := date[:8] + "/" + s.Str("region") + "/s3/aws4_request"
	params := url.Values{"X-Amz-Algorithm": {"AWS4-HMAC-SHA256"}, "X-Amz-Credential": {s.Str("key") + "/" + scope}, "X-Amz-Date": {date}, "X-Amz-Expires": {fmt.Sprint(seconds)}, "X-Amz-SignedHeaders": {"host"}}
	if name != "" {
		fallback := unsafeFilename.ReplaceAllString(name, "_")
		if fallback == "" {
			fallback = "download"
		}
		params.Set("response-content-disposition", "attachment; filename=\""+fallback+"\"; filename*=UTF-8''"+strings.ReplaceAll(url.QueryEscape(name), "+", "%20"))
	}
	u.RawQuery = strings.ReplaceAll(params.Encode(), "+", "%20")
	canonical := method + "\n" + u.EscapedPath() + "\n" + u.RawQuery + "\nhost:" + u.Host + "\n\nhost\nUNSIGNED-PAYLOAD"
	u.RawQuery += fmt.Sprintf("&X-Amz-Signature=%x", awsSignature(s, date, scope, canonical))
	return u.String(), nil
}

type Download struct {
	Status  string `json:"status"`
	URL     string `json:"url,omitempty"`
	Message string `json:"message,omitempty"`
}

// FileDownload returns only the requesting user's unexpired result.
func FileDownload(a *app.App, user int64, id string) *Download {
	if !safeID.MatchString(id) {
		return nil
	}
	path := filepath.Join(a.DataDir, "downloads", fmt.Sprint(user), id)
	info, err := os.Stat(path)
	if err != nil || info.ModTime().Add(15*time.Minute).Before(store.Now()) {
		return nil
	}
	raw, err := os.ReadFile(path)
	var d Download
	if err != nil || json.Unmarshal(raw, &d) != nil {
		return nil
	}
	return &d
}

func registerDownloads(a *app.App) {
	a.Jobs.Register("prepare_file_download", app.Kind{Run: func(j app.Job) error {
		id := j.Str("download_id")
		if !safeID.MatchString(id) {
			return errors.New("Invalid download ID.")
		}
		dir := filepath.Join(a.DataDir, "downloads", fmt.Sprint(j.Int("user_id")))
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
		a.Jobs.PushAt(store.Now().Add(15*time.Minute+time.Hour), "", "expire_file_download", map[string]any{"download_id": id, "user_id": j.Int("user_id")})
		result := Download{Status: "failed", Message: "Download failed. The file could not be uploaded to the download storage. Try again, or ask your administrator to check the storage settings."}
		if link, err := prepareDownload(a, j); err == nil {
			result = Download{Status: "ready", URL: link}
		}
		raw, err := json.Marshal(result)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, id), raw, 0600); err != nil {
			return err
		}
		a.Events.Send(app.Message{Team: j.Int("team"), Type: "file_download"})
		return nil
	}})
	a.Jobs.Register("expire_file_download", app.Kind{Run: func(j app.Job) error {
		if safeID.MatchString(j.Str("download_id")) {
			return os.RemoveAll(filepath.Join(a.DataDir, "downloads", fmt.Sprint(j.Int("user_id")), j.Str("download_id")))
		}
		return nil
	}})
	a.Jobs.Register("delete_file_download", app.Kind{Tries: 3, Backoff: time.Minute, Run: func(j app.Job) error {
		s := a.DB.One("s3_storages", "id=? AND team_id=0 AND type='s3'", j.Int("s3_storage_id"))
		suffix, ok := strings.CutPrefix(j.Str("key"), downloadPrefix)
		if s == nil || !ok || !safeID.MatchString(suffix) {
			return nil
		}
		link, err := temporaryURL(s, "DELETE", j.Str("key"), "", 300)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(j.Context, "DELETE", link, nil)
		if err != nil {
			return errors.New("Invalid download endpoint.")
		}
		resp, err := notify.Do(a, req)
		if err != nil {
			return errors.New("Could not delete temporary download.")
		}
		defer resp.Body.Close()
		if resp.StatusCode/100 != 2 && resp.StatusCode != 404 {
			return errors.New("Could not delete temporary download.")
		}
		return nil
	}})
}
func prepareDownload(a *app.App, j app.Job) (string, error) {
	s := a.DB.One("s3_storages", "id=? AND team_id=0 AND type='s3' AND is_usable=1", j.Int("s3_storage_id"))
	server := a.DB.Find("servers", j.Int("server_id"))
	path, id := j.Str("path"), j.Str("container")
	if s == nil || server == nil || !strings.HasPrefix(path, "/") || filepath.Clean(path) != path || strings.ContainsAny(path, "\x00\r\n") || id != "" && !valid.ContainerPattern.MatchString(id) {
		return "", errors.New("Invalid download.")
	}
	if why := notify.Validate(a, "endpoint", s.Str("endpoint")); why != "" {
		return "", errors.New(why)
	}
	key := downloadPrefix + app.Secret(48)
	a.Jobs.PushAt(store.Now().Add(6*time.Hour), "", "delete_file_download", map[string]any{"s3_storage_id": s.ID(), "key": key})
	put, err := temporaryURL(s, "PUT", key, "", 3600)
	if err != nil {
		return "", err
	}
	q := remote.Quote
	cmd := "curl -fsS --retry 2 -T " + q(path) + " " + q(put)
	if id != "" {
		read := "cat -- " + q(path)
		if j.Bool("is_dir") {
			read = "tar -C " + q(path) + " -czf - ."
		}
		exec := "docker exec " + q(id) + " "
		if j.Bool("use_helper") {
			exec = "docker run --rm --network none --volumes-from " + q(id+":ro") + " alpine:3.22 "
		}
		cmd = "bash -o pipefail -c " + q(exec+read+" | curl -fsS -T - "+q(put))
	} else {
		cmd = "test -f " + q(path) + " && test \"$(stat -c %s -- " + q(path) + ")\" -le 5368709120 && " + cmd
	}
	if _, err := remote.Run(j.Context, a.Remote, server, cmd); err != nil {
		return "", errors.New("Download upload failed.")
	}
	return temporaryURL(s, "GET", key, j.Str("download_name"), 900)
}
