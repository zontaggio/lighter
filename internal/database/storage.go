package database

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"

	"jangada/internal/app"
	"jangada/internal/notify"
	"jangada/internal/remote"
	"jangada/internal/store"
)

var endpointScheme = regexp.MustCompile(`(?i)^(https?:|[a-z][a-z0-9+.-]*://)`)

func S3Endpoint(value string) string {
	value = strings.TrimSpace(value)
	if value != "" && !endpointScheme.MatchString(value) {
		value = "https://" + value
	}
	u, err := url.Parse(value)
	if err == nil && u.User == nil {
		parts := strings.Split(strings.ToLower(u.Hostname()), ".")
		if n := len(parts); n >= 4 && parts[n-2] == "digitaloceanspaces" && parts[n-1] == "com" {
			return "https://" + strings.Join(parts[n-3:], ".")
		}
	}
	return value
}

func PathStyle(host string) bool {
	host = strings.ToLower(host)
	for _, suffix := range []string{"aliyuncs.com", "myqcloud.com", "volces.com", "bytepluses.com"} {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return false
		}
	}
	return true
}

func Destinations(d *store.DB, b *store.Row) []*store.Row {
	key := strings.TrimSuffix(b.T.Name, "s")
	return d.All("s3_storages", "team_id = ? AND (id = ? OR id IN (SELECT s3_storage_id FROM "+key+"_s3_storage WHERE "+key+"_id = ?)) ORDER BY id = ? DESC, id", b.Int("team_id"), b.Get("s3_storage_id"), b.ID(), b.Get("s3_storage_id"))
}

func ValidateStorage(ctx context.Context, a *app.App, s *store.Row) error {
	return validateStorage(ctx, a, s, true)
}
func CheckStorage(ctx context.Context, a *app.App, s *store.Row, firstUse bool) error {
	var err error
	if s.Str("type") == "s3" && !s.Bool("skip_tls_verification") {
		err = listBucket(ctx, a, s, s.Bool("use_path_style_endpoint"))
		if errors.Is(err, errPathStyle) && s.Bool("use_path_style_endpoint") {
			err = listBucket(ctx, a, s, false)
			if err == nil {
				s.Set("use_path_style_endpoint", false)
			}
		}
	} else {
		server := a.DB.Find("servers", 0)
		if server == nil {
			return errors.New("No local server available.")
		}
		pin := s.Str("type") == "sftp" && s.Blank("sftp_host_key") && firstUse
		if pin {
			var key string
			key, err = scanHostKey(ctx, a, server, s)
			if err == nil {
				s.Set("sftp_host_key", key)
			}
		}
		if err == nil && s.Str("type") != "s3" {
			file := ".coolify-write-test-" + strings.ToLower(app.Secret(12))
			err = transfer(ctx, a, server, s, "probe", "", file)
			if err == nil {
				_ = transfer(ctx, a, server, s, "delete", "", file)
			}
		} else if err == nil {
			err = transfer(ctx, a, server, s, "list", "", "")
		}
		if pin && err != nil {
			s.Set("sftp_host_key", nil)
		}
	}
	return err
}
func validateStorage(ctx context.Context, a *app.App, s *store.Row, firstUse bool) error {
	err := CheckStorage(ctx, a, s, firstUse)
	s.Set("is_usable", err == nil)
	if err == nil {
		s.Set("unusable_email_sent", false)
	}
	settings := a.Settings()
	mail := err != nil && (settings.Bool("smtp_enabled") || settings.Bool("resend_enabled"))
	saveErr := a.DB.Tx(func(d *store.DB) error {
		current := d.Find("s3_storages", s.ID())
		if current == nil || current.Str("endpoint") != s.Str("endpoint") || current.Str("sftp_host_key") != "" && current.Str("sftp_host_key") != s.Str("sftp_host_key") {
			return errors.New("Storage changed during validation.")
		}
		mail = mail && !current.Bool("unusable_email_sent")
		if mail {
			s.Set("unusable_email_sent", true)
		}
		d.Save(s)
		return nil
	})
	if mail && saveErr == nil {
		for _, row := range a.DB.Rows("SELECT email FROM users JOIN team_user ON user_id=users.id WHERE team_id=? AND role IN ('admin','owner')", s.Int("team_id")) {
			if e := notify.Mail(a, store.String(row[0]), "storage_failure", map[string]string{"name": s.Str("name"), "url": strings.TrimRight(a.URL, "/") + "/storages/" + s.UUID()}); e != nil {
				a.DB.Exec("UPDATE s3_storages SET unusable_email_sent=0 WHERE id=? AND is_usable=0", s.ID())
				break
			}
		}
	}
	return errors.Join(err, saveErr)
}

var errPathStyle = errors.New("The storage requires a virtual-hosted style URL.")

func listBucket(ctx context.Context, a *app.App, s *store.Row, pathStyle bool) error {
	u, err := bucketURL(s, pathStyle)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if why := notify.Validate(a, "endpoint", s.Str("endpoint")); why != "" {
		return errors.New(why)
	}
	u.RawQuery = "list-type=2&max-keys=1"
	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return err
	}
	signBucket(s, req, "")
	res, err := notify.DoBucket(a, req, s.Str("endpoint"), s.Str("bucket"))
	if err != nil {
		return errors.New("Could not reach the storage endpoint.")
	}
	defer res.Body.Close()
	if res.StatusCode/100 == 2 {
		return nil
	}
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 8192))
	for _, marker := range []string{"secondleveldomainforbidden", "pathstyledomainforbidden", "virtual hosted style", "virtual-hosted style", "virtual-styled"} {
		if strings.Contains(strings.ToLower(string(raw)), marker) {
			return errPathStyle
		}
	}
	return fmt.Errorf("S3 storage connection failed (HTTP %d).", res.StatusCode)
}

// rclone stores an obscured password in its configuration. Its fixed key is public.
func obscure(value string) string {
	key, _ := hex.DecodeString("9c935b48730a554d6bfd7c63c886a92bd390198eb8128afbf4de162b8b95f638")
	block, _ := aes.NewCipher(key)
	data := make([]byte, aes.BlockSize+len(value))
	iv := data[:aes.BlockSize]
	rand.Read(iv)
	cipher.NewCTR(block, iv).XORKeyStream(data[aes.BlockSize:], []byte(value))
	return base64.RawURLEncoding.EncodeToString(data)
}

func rcloneConfig(d *store.DB, s *store.Row) (string, string, error) {
	u, err := url.Parse(s.Str("endpoint"))
	if err != nil || u.User != nil || u.Hostname() == "" || strings.IndexFunc(u.Path, unicode.IsControl) >= 0 {
		return "", "", errors.New("Invalid storage endpoint.")
	}
	kind := s.Str("type")
	prefix := strings.Trim(u.Path, "/")
	var pairs [][2]string
	switch kind {
	case "s3":
		prefix = s.Str("bucket")
		pairs = [][2]string{{"type", "s3"}, {"provider", "Other"}, {"max_upload_parts", "1000"}, {"endpoint", s.Str("endpoint")}, {"region", s.Str("region")}, {"access_key_id", s.Str("key")}, {"secret_access_key", s.Str("secret")}, {"force_path_style", fmt.Sprint(s.Bool("use_path_style_endpoint"))}}
	case "sftp":
		if s.Blank("sftp_host_key") {
			return "", "", errors.New("The SFTP host key of this storage is not saved yet. Validate the connection in the storage settings to save it.")
		}
		port := u.Port()
		if port == "" {
			port = "22"
		}
		pairs = [][2]string{{"type", "sftp"}, {"host", u.Hostname()}, {"port", port}, {"shell_type", "none"}, {"host_keys", s.Str("sftp_host_key")}}
	case "ftps":
		port := u.Port()
		if port == "" {
			port = "21"
		}
		// vsftpd, the usual FTP server of Linux, breaks off uploads of more than a few MB over TLS 1.3.
		pairs = [][2]string{{"type", "ftp"}, {"host", u.Hostname()}, {"port", port}, {"explicit_tls", "true"}, {"disable_tls13", "true"}}
	case "webdav":
		prefix = ""
		pairs = [][2]string{{"type", "webdav"}, {"url", s.Str("endpoint")}, {"vendor", "other"}}
	default:
		return "", "", errors.New("Unsupported storage type.")
	}
	if kind != "s3" {
		pairs = append(pairs, [2]string{"user", s.Str("key")})
		if kind == "sftp" && !s.Null("private_key_id") {
			key := d.One("private_keys", "id = ? AND team_id = ? AND is_git_related = 0", s.Int("private_key_id"), s.Int("team_id"))
			if key == nil {
				return "", "", errors.New("Private key not found.")
			}
			pairs = append(pairs, [2]string{"key_pem", strings.ReplaceAll(strings.TrimSpace(strings.ReplaceAll(key.Str("private_key"), "\r\n", "\n")), "\n", `\n`)})
		} else {
			pairs = append(pairs, [2]string{"pass", obscure(s.Str("secret"))})
		}
	}
	config := "[storage]\n"
	for _, p := range pairs {
		if strings.IndexFunc(p[1], func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
			return "", "", errors.New("Invalid storage configuration.")
		}
		config += p[0] + " = " + p[1] + "\n"
	}
	return config, prefix, nil
}

func transfer(ctx context.Context, a *app.App, server, s *store.Row, op, local, file string) error {
	if server == nil && s.Str("type") != "s3" {
		return errors.New("Storage cleanup needs an available server.")
	}
	if op == "delete" && s.Str("type") == "s3" {
		return s3Object(ctx, a, s, "DELETE", strings.TrimLeft(file, "/"), "")
	}
	_, err := rclone(ctx, a, server, s, op, local, file)
	return err
}

func ObjectSize(ctx context.Context, a *app.App, server, s *store.Row, file string) int64 {
	out, err := rclone(ctx, a, server, s, "stat", "", file)
	var info struct {
		Size  int64
		IsDir bool
	}
	if err != nil || json.Unmarshal([]byte(out), &info) != nil || info.IsDir {
		return -1
	}
	return info.Size
}

const rcloneImage = "/rclone/rclone:1.75.2@sha256:2687085f718d3c628f7fdfb77c52a1d344332aed543110bb88088f2c70d43eb5"

// Provider errors can echo credentials or signed URLs. Keep only known diagnostics.
var storageReason = regexp.MustCompile(`(?i)\b(?:(?:rclone|mc): )?(?:upload rejected|access denied|accessdenied|invalidaccesskeyid|signaturedoesnotmatch|nosuchbucket|permission denied|no space left on device|connection refused|connection timed out|certificate signed by unknown authority)\b`)

func rclone(ctx context.Context, a *app.App, server, s *store.Row, op, local, file string) (string, error) {
	return runRclone(ctx, a, server, s, op, local, file, nil)
}

func runRclone(ctx context.Context, a *app.App, server, s *store.Row, op, local, file string, output func(bool, string)) (string, error) {
	config, prefix, err := rcloneConfig(a.DB, s)
	if err != nil {
		return "", err
	}
	u, _ := url.Parse(s.Str("endpoint"))
	if strings.IndexFunc(file, unicode.IsControl) >= 0 || strings.IndexFunc(prefix, unicode.IsControl) >= 0 {
		return "", errors.New("Invalid storage path.")
	}
	var pin string
	if s.Str("type") == "ftps" {
		ip, err := notify.CheckedAddress(ctx, a, u.Hostname())
		if err != nil {
			return "", err
		}
		if _, err := netip.ParseAddr(u.Hostname()); err != nil {
			pin = " --add-host " + remote.Quote(u.Hostname()+"="+ip.String())
		}
	} else if why := notify.Validate(a, "endpoint", "https://"+u.Host); why != "" {
		return "", errors.New(why)
	}
	object := "storage:" + strings.Trim(prefix+"/"+strings.TrimLeft(file, "/"), "/")
	image := os.Getenv("RCLONE_IMAGE")
	if image == "" {
		registry := strings.TrimSuffix(a.RegistryURL, "/")
		if registry == "" || registry == "docker.io" {
			registry = a.Settings().Str("docker_registry_url")
		}
		if registry == "" {
			registry = "docker.io"
		}
		image = registry + rcloneImage
	}
	lifetime := int64(86400)
	if until, ok := ctx.Deadline(); ok {
		lifetime = max(1, int64(time.Until(until).Round(time.Second)/time.Second)) + 300
	}
	cmd := "docker run --rm -i --label coolify.type=rclone --entrypoint timeout --tmpfs /cfg:mode=0700" + pin
	if server.Str("user") != "" && server.Str("user") != "root" {
		cmd = "sudo " + cmd
	}
	if op == "stream" {
		cmd += " --mount " + remote.Quote(local)
	} else if local != "" {
		mount := "type=bind,src=" + filepath.Dir(local) + ",dst=/backup"
		if op == "upload" {
			mount = "type=bind,src=" + local + ",dst=/backup/" + filepath.Base(local) + ",readonly"
		}
		cmd += " --mount " + remote.Quote(mount)
	}
	target := remote.Quote("/backup/" + filepath.Base(local))
	const configure = "umask 077; cat > /cfg/rclone.conf && "
	script := configure + "rclone --config /cfg/rclone.conf --contimeout 15s --retries 3 "
	if s.Str("type") == "ftps" {
		script += "--timeout 60s "
	}
	if s.Bool("skip_tls_verification") {
		script += "--no-check-certificate "
	}
	switch op {
	case "stream":
		// Count the compressed stream in memory, with no archive on disk.
		// Print the count only if tar, compression and tee all completed.
		upload := strings.TrimPrefix(script, configure) + "--s3-disable-checksum=false rcat " + remote.Quote(object)
		script = configure + `set -o pipefail || exit 1
mkfifo /cfg/measure || exit 1
wc -c < /cfg/measure > /cfg/size &
meter=$!
( ` + volumeTar + ` ) | gzip -3 | tee /cfg/measure | { ` + upload + ` >/dev/null || touch /cfg/failed; } || exit 1
wait "$meter" && cat /cfg/size || exit 1
test ! -f /cfg/failed`
	case "cat":
		script += "--retries 1 cat " + remote.Quote(object)
	case "stat":
		script += "lsjson --stat " + remote.Quote(object)
	case "probe":
		script = strings.Replace(script, "&& rclone", "&& printf coolify | rclone", 1) + "rcat " + remote.Quote(object)
	case "list":
		script += "lsf --max-depth 1 " + remote.Quote(object) + " >/dev/null"
	case "upload":
		// A failed rclone copy leaves <filename>.<8 hex digits>.partial.
		// Match only this upload in its own directory, even for names containing glob characters.
		dir, base := filepath.Split(strings.TrimPrefix(object, "storage:"))
		if base == "" || base == "." || base == ".." || strings.ContainsAny(base, "\r\n\x00") {
			return "", errors.New("Invalid storage path.")
		}
		filter := "/" + strings.NewReplacer("\\", "\\\\", "*", "\\*", "?", "\\?", "[", "\\[", "]", "\\]", "{", "\\{", "}", "\\}").Replace(base) + "." + strings.Repeat("[0-9a-f]", 8) + ".partial"
		command := strings.TrimPrefix(script, configure)
		script += "copyto " + target + " " + remote.Quote(object) + " || { status=$?; " + command + "delete " + remote.Quote("storage:"+dir) + " --max-depth 1 --include " + remote.Quote(filter) + " >/dev/null 2>&1; exit \"$status\"; }"
	case "download":
		script += "copyto " + remote.Quote(object) + " " + target
	case "delete":
		// Remove only empty parents of the deleted file. Never recurse into
		// siblings, or attempt to remove the remote storage root itself.
		if file == "" || filepath.Clean(file) != file || strings.HasPrefix(file, "..") || strings.HasSuffix(file, "/") {
			return "", errors.New("Invalid storage path.")
		}
		command := strings.TrimPrefix(script, configure)
		script += "deletefile " + remote.Quote(object) + " || exit 1"
		for dir := filepath.Dir(strings.TrimLeft(file, "/")); dir != "." && dir != "/"; dir = filepath.Dir(dir) {
			parent := "storage:" + strings.Trim(prefix+"/"+dir, "/")
			script += "; " + command + "rmdir " + remote.Quote(parent) + " >/dev/null 2>&1 || exit 0"
		}

	default:
		return "", errors.New("Invalid storage operation.")
	}
	res, err := a.Remote.Do(ctx, remote.Call{Server: server, Command: cmd + " " + remote.Quote(image) + fmt.Sprintf(" %d sh -c ", lifetime) + remote.Quote(script), Input: config, Stream: output != nil, Output: output})
	if err != nil || res.Code != 0 {
		sent := ""
		if op == "stream" && err == nil {
			sent = res.Stdout
		}
		if reason := storageReason.FindString(res.Stderr); reason != "" {
			return sent, fmt.Errorf("Storage %s failed: %s", op, reason)
		}
		return sent, fmt.Errorf("Storage %s failed.", op)
	}
	return res.Stdout, nil
}

func replicaTable(b *store.Row) string {
	return strings.TrimSuffix(strings.TrimPrefix(b.T.Name, "scheduled_"), "s") + "_s3_replicas"
}
func DeleteArchive(ctx context.Context, a *app.App, server, b, x *store.Row, s3 bool) error {
	if server == nil || !app.Functional(a.DB, server) || x.Blank("filename") {
		return nil
	}
	if !x.Bool("local_storage_deleted") {
		if err := removeArchive(ctx, a, server, x, false, b); err != nil {
			return err
		}
	}
	if s3 && !x.Bool("s3_storage_deleted") {
		return removeArchive(ctx, a, server, x, true, b)
	}
	return nil
}
func removeArchive(ctx context.Context, a *app.App, server, x *store.Row, s3 bool, b *store.Row) error {
	file := x.Str("filename")
	if !strings.HasPrefix(filepath.Clean(file), filepath.Clean(a.BasePath)+"/backups/") {
		return errors.New("Invalid backup file path.")
	}
	if !s3 {
		if _, err := remote.Run(ctx, a.Remote, server, "rm -f -- "+remote.Quote(file)); err != nil {
			return err
		}
		a.DB.Update(x, map[string]any{"local_storage_deleted": true})
		return nil
	}
	replicas := a.DB.All(replicaTable(b), "execution_id = ?", x.ID())
	if len(replicas) == 0 && x.Bool("s3_uploaded") {
		targets := Destinations(a.DB, b)
		if x.Has("s3_storage_id") && !x.Null("s3_storage_id") {
			targets = a.DB.All("s3_storages", "id=? AND team_id=?", x.Int("s3_storage_id"), b.Int("team_id"))
		}
		if len(targets) == 0 {
			return errors.New("Backup storage no longer exists.")
		}
		for _, s := range targets {
			if err := transfer(ctx, a, server, s, "delete", "", file); err != nil {
				return err
			}
		}
	}
	for _, rep := range replicas {
		if !rep.Bool("s3_uploaded") || rep.Bool("s3_storage_deleted") {
			continue
		}
		s := a.DB.One("s3_storages", "id = ? AND team_id = ?", rep.Get("s3_storage_id"), b.Int("team_id"))
		if s == nil {
			return errors.New("Backup storage no longer exists.")
		}
		if err := transfer(ctx, a, server, s, "delete", "", file); err != nil {
			return err
		}
		a.DB.Update(rep, map[string]any{"s3_storage_deleted": true})
	}
	a.DB.Update(x, map[string]any{"s3_storage_deleted": true})
	return nil
}

func bucketURL(s *store.Row, pathStyle bool) (*url.URL, error) {
	u, err := url.Parse(s.Str("endpoint"))
	if err != nil || u.User != nil || u.Host == "" {
		return nil, errors.New("Invalid storage endpoint.")
	}
	if pathStyle {
		u.Path = strings.TrimRight(u.Path, "/") + "/" + s.Str("bucket")
	} else {
		u.Host = s.Str("bucket") + "." + u.Host
		if u.Path == "" {
			u.Path = "/"
		}
	}

	return u, nil
}
func awsHash(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
func awsSignature(s *store.Row, date, scope, canonical string) []byte {

	sign := func(key []byte, s string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(s))
		return h.Sum(nil)
	}
	key := []byte("AWS4" + s.Str("secret"))
	for _, part := range strings.Split(scope, "/") {
		key = sign(key, part)
	}

	return sign(key, "AWS4-HMAC-SHA256\n"+date+"\n"+scope+"\n"+awsHash(canonical))
}

// Only an explicit connection test may trust the first key. rclone verifies it
// during authentication and on every subsequent transfer.
func scanHostKey(ctx context.Context, a *app.App, server, s *store.Row) (string, error) {
	u, err := url.Parse(s.Str("endpoint"))
	if err != nil || u.Hostname() == "" || notify.Validate(a, "endpoint", "https://"+u.Host) != "" {
		return "", errors.New("Invalid SFTP endpoint.")
	}
	port := u.Port()
	if port == "" {
		port = "22"
	}
	out, err := remote.Run(ctx, a.Remote, server, "ssh-keyscan -T 10 -p "+remote.Quote(port)+" "+remote.Quote(u.Hostname())+" 2>/dev/null")
	if err == nil {
		for _, line := range strings.Split(out, "\n") {
			_, _, key, _, _, err := ssh.ParseKnownHosts([]byte(line))
			if err == nil && key != nil {
				return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))), nil
			}
		}
	}
	return "", errors.New("The SFTP host key could not be read.")
}

func PictureS3(a *app.App, s *store.Row, method, path string, data []byte) ([]byte, error) {
	link, err := temporaryURL(s, method, strings.TrimLeft(path, "/"), "", 300)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(method, link, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	if method == "PUT" {
		req.Header.Set("Content-Type", http.DetectContentType(data))
	}
	res, err := notify.DoBucket(a, req, s.Str("endpoint"), s.Str("bucket"))
	if err != nil {
		return nil, errors.New("Cannot reach image storage.")
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		return nil, fmt.Errorf("Image storage returned HTTP %d.", res.StatusCode)
	}
	return io.ReadAll(io.LimitReader(res.Body, 5120<<10))
}

func signBucket(s *store.Row, req *http.Request, payload string) {
	date := store.Now().UTC().Format("20060102T150405Z")
	region := s.Str("region")
	scope := date[:8] + "/" + region + "/s3/aws4_request"
	const headers = "host;x-amz-content-sha256;x-amz-date"
	u := req.URL
	canonical := req.Method + "\n" + u.EscapedPath() + "\n" + u.RawQuery + "\nhost:" + u.Host + "\nx-amz-content-sha256:" + awsHash(payload) + "\nx-amz-date:" + date + "\n\n" + headers + "\n" + awsHash(payload)
	signature := awsSignature(s, date, scope, canonical)
	req.Header.Set("X-Amz-Date", date)
	req.Header.Set("X-Amz-Content-Sha256", awsHash(payload))
	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%x", s.Str("key"), scope, headers, signature))
}

var (
	errS3Auth   = errors.New("S3 access denied.")
	errS3Bucket = errors.New("S3 bucket not found.")
)

func s3Object(ctx context.Context, a *app.App, s *store.Row, method, key, file string) error {
	link, e := temporaryURL(s, method, key, "", 3600)
	if e != nil {
		return e
	}
	req, e := http.NewRequestWithContext(ctx, method, link, nil)
	if e != nil {
		return errors.New("Invalid S3 endpoint.")
	}
	if method == "PUT" {
		f, e := os.Open(file)
		if e != nil {
			return e
		}
		defer f.Close()
		info, e := f.Stat()
		if e != nil {
			return e
		}
		req.Body = f
		req.ContentLength = info.Size()
	}
	res, e := notify.DoBucket(a, req, s.Str("endpoint"), s.Str("bucket"))
	if e != nil {
		return errors.New("Cannot reach backup storage.")
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		var detail struct{ Code string }
		if xml.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&detail) == nil {
			switch detail.Code {
			case "InvalidAccessKeyId", "SignatureDoesNotMatch", "AccessDenied":
				return errS3Auth
			case "NoSuchBucket":
				return errS3Bucket
			}
		}
		return errors.New("S3 backup " + method + " failed.")
	}
	return nil
}

const liveReplica = "execution_id=? AND s3_uploaded=1 AND s3_storage_deleted=0"

func HasReplica(db *store.DB, b, x *store.Row) bool {
	return db.Exists(replicaTable(b), liveReplica, x.ID())
}

// StreamReplica tries the next copy only before sending the first byte.
// Rclone uses the same pinned host key for SFTP reads as for uploads.
func StreamReplica(ctx context.Context, a *app.App, server, b, x *store.Row, begin func(int64), out io.Writer) (bool, error) {
	file := x.Str("filename")
	for _, rep := range a.DB.All(replicaTable(b), liveReplica+" ORDER BY id", x.ID()) {
		s := a.DB.One("s3_storages", "id=? AND team_id=?", rep.Int("s3_storage_id"), b.Int("team_id"))
		if s == nil {
			continue
		}
		size := ObjectSize(ctx, a, server, s, file)
		if size < 0 {
			continue
		}
		if size == 0 {
			begin(0)
			return true, nil
		}
		stream, cancel := context.WithCancel(ctx)
		var sent int64
		var writeErr error
		ftps := s.Str("type") == "ftps"
		_, readErr := runRclone(stream, a, server, s, "cat", "", file, func(stderr bool, chunk string) {
			if stderr || writeErr != nil || chunk == "" || !ftps && sent >= size {
				return
			}
			if sent == 0 {
				begin(size)
			}
			remaining := size - sent
			n, e := io.WriteString(out, chunk[:min(int64(len(chunk)), remaining)])
			sent += int64(n)
			if ftps && int64(len(chunk)) > remaining && e == nil {
				e = errors.New("The FTPS download exceeded the expected size.")
			}
			if sent == size && !ftps {
				cancel()
			}
			if e != nil {
				writeErr = e
				cancel()
			}
		})
		cancel()
		if writeErr != nil {
			return true, writeErr
		}
		if sent == size {
			if ftps {
				return true, readErr
			}
			return true, nil
		}
		if sent > 0 {
			return true, io.ErrUnexpectedEOF
		}
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
	}
	return false, nil
}

// The storage deletion transaction owns both the destination list and the
// execution summaries. A failed update must leave all of them in place.
func detachStorage(d *store.DB, e store.Event, s *store.Row) {
	if e != store.Deleting {
		return
	}
	for _, table := range []string{schedules, volumes} {
		key := strings.TrimSuffix(table, "s")
		links := key + "_s3_storage"
		for _, b := range d.All(table, "team_id=? AND s3_storage_id=?", s.Int("team_id"), s.ID()) {
			changes := map[string]any{"s3_storage_id": nil}
			for _, other := range Destinations(d, b) {
				if other.ID() != s.ID() {
					changes["s3_storage_id"] = other.ID()
					break
				}
			}
			if changes["s3_storage_id"] == nil {
				changes["save_s3"] = false
				changes["disable_local_backup"] = false
			}
			d.Update(b, changes)
		}
		d.Exec("DELETE FROM "+links+" WHERE s3_storage_id=?", s.ID())
		reps := strings.TrimPrefix(key, "scheduled_") + "_s3_replicas"
		ids := d.Ints("SELECT DISTINCT execution_id FROM "+reps+" WHERE s3_storage_id=? AND s3_storage_deleted=0", s.ID())
		d.Exec("UPDATE "+reps+" SET s3_storage_deleted=1 WHERE s3_storage_id=?", s.ID())
		for _, id := range ids {
			x := d.Find(key+"_executions", id)
			if x == nil {
				continue
			}
			uploaded, live, pending, complete := false, false, false, true
			for _, rep := range d.All(reps, "execution_id=?", id) {
				if rep.Bool("s3_uploaded") {
					uploaded = true
					live = live || !rep.Bool("s3_storage_deleted")
				} else {
					complete = false
					pending = pending || !rep.Bool("s3_storage_deleted")
				}
			}
			changes := map[string]any{"s3_uploaded": complete, "s3_storage_deleted": uploaded && !live}
			if table == volumes && !pending {
				changes["s3_cleanup_pending"] = false
			}
			d.Update(x, changes)
		}
	}
}
