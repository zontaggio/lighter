package database

import (
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/notify"
	"github.com/zontaggio/lighter/internal/store"
)

// ConfigureDownloads rejects public listings and retains every unrelated lifecycle rule.
func ConfigureDownloads(ctx context.Context, a *app.App, s *store.Row) error {
	u, err := bucketURL(s, s.Bool("use_path_style_endpoint"))
	if err != nil {
		return err
	}
	if u.Hostname() == "coolify-minio" || strings.HasSuffix(u.Hostname(), ".coolify-minio") {
		return errors.New("Download storage uses an internal Docker host name. Use an endpoint reachable from servers and browsers.")
	}
	if u.Scheme != "https" {
		return errors.New("Use HTTPS for download storage.")
	}
	u.RawQuery = "list-type=2&max-keys=1&prefix=coolify-file-downloads%2F"
	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return err
	}
	res, err := notify.DoBucket(a, req, s.Str("endpoint"), s.Str("bucket"))
	if err != nil {
		return errors.New("Cannot reach download storage.")
	}
	res.Body.Close()
	if res.StatusCode != 403 && res.StatusCode != 401 {
		return errors.New("The bucket must deny anonymous listing before it can serve downloads.")
	}
	u.RawQuery = "lifecycle="
	req.URL = u
	signBucket(s, req, "")
	res, err = notify.DoBucket(a, req, s.Str("endpoint"), s.Str("bucket"))
	if err != nil {
		return errors.New("Cannot read the bucket lifecycle configuration.")
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return err
	}
	var rules struct {
		XMLName xml.Name `xml:"LifecycleConfiguration"`
		Rules   []struct {
			ID      string `xml:"ID"`
			Content string `xml:",innerxml"`
		} `xml:"Rule"`
	}
	if res.StatusCode == 200 {
		if err = xml.Unmarshal(raw, &rules); err != nil {
			return errors.New("Invalid bucket lifecycle configuration.")
		}
	} else if res.StatusCode != 404 || !strings.Contains(string(raw), "<Code>NoSuchLifecycleConfiguration</Code>") {
		return errors.New("Cannot read bucket lifecycle rules.")
	}
	var buf strings.Builder
	buf.WriteString(`<LifecycleConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">`)
	for _, r := range rules.Rules {
		if r.ID != "coolify-file-downloads" {
			buf.WriteString("<Rule>" + r.Content + "</Rule>")
		}
	}
	buf.WriteString("<Rule><ID>coolify-file-downloads</ID><Filter><Prefix>" + downloadPrefix + "</Prefix></Filter><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>")
	payload := buf.String()
	req, err = http.NewRequestWithContext(ctx, "PUT", u.String(), strings.NewReader(payload))
	if err != nil {
		return err
	}
	checksum := md5.Sum([]byte(payload))
	req.Header.Set("Content-MD5", base64.StdEncoding.EncodeToString(checksum[:]))
	signBucket(s, req, payload)
	res, err = notify.DoBucket(a, req, s.Str("endpoint"), s.Str("bucket"))
	if err != nil {
		return errors.New("Cannot write bucket lifecycle rules.")
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		return errors.New("The bucket must allow a one-day expiration rule for temporary downloads.")
	}
	return nil
}
