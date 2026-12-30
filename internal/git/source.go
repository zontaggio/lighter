// Package git talks to Git providers and builds the commands run on deployment servers.
package git

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
	"golang.org/x/crypto/ssh"
)

func JWT(key, id string) (string, error) {
	raw, err := ssh.ParseRawPrivateKey([]byte(key))
	if err != nil {
		return "", err
	}
	k, ok := raw.(*rsa.PrivateKey)
	if !ok {
		return "", errors.New("GitHub Apps require an RSA private key.")
	}
	now := store.Now().Unix()
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	body := enc(map[string]string{"alg": "RS256", "typ": "JWT"}) + "." + enc(map[string]any{"iat": now - 60, "exp": now + 480, "iss": id})
	digest := sha256.Sum256([]byte(body))
	sig, err := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return body + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func githubCloud(host string) bool {
	return host == "github.com" || strings.HasSuffix(host, ".ghe.com") && !strings.HasPrefix(host, "api.")
}

func Connected(source *store.Row) bool {
	return !source.Blank("access_token") && !source.Blank("refresh_token")
}

func GitHubPaths(source *store.Row) (install, permissions string) {
	base := strings.TrimRight(source.Str("html_url"), "/")
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		return "", ""
	}
	host := strings.ToLower(u.Hostname())
	org := url.QueryEscape(strings.Trim(source.Str("organization"), " /\t\n\r"))
	name := url.QueryEscape(strings.ToLower(strings.Join(strings.Fields(source.Str("name")), "-")))
	path := "/apps/"
	if !githubCloud(host) {
		path = "/github-apps/"
	} else if host != "github.com" && org != "" {
		path += org + "/"
	}
	settings := base
	if org != "" {
		settings += "/organizations/" + org
	}
	return base + path + name + "/installations/new", settings + "/settings/apps/" + name + "/permissions"
}

func GitHubAPI(html string) string {
	u, err := url.Parse(html)
	if err != nil || u.Host == "" || u.Scheme == "" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if githubCloud(host) {
		return "https://api." + host
	}
	return u.Scheme + "://" + u.Host + "/api/v3"
}

func Base(s *store.Row) string {
	base := strings.TrimRight(s.Str("api_url"), "/")
	suffix := map[string]string{"gitlab_apps": "/api/v4", "gitea_apps": "/api/v1"}[s.T.Name]
	if !strings.Contains(base, suffix) {
		base += suffix
	}
	return base
}

type Response struct {
	Status int
	Header http.Header
	Data   any
}

func (r Response) Get(path string) any { v, _ := valid.Get(r.Data, path); return v }

func rateLimit(h http.Header, message string) string {
	retry, err := strconv.Atoi(h.Get("Retry-After"))
	if err != nil && h.Get("X-RateLimit-Remaining") != "0" && !strings.Contains(strings.ToLower(message), "rate limit") {
		return message
	}
	at := store.Now().Add(time.Minute)
	if err == nil {
		at = store.Now().Add(time.Duration(retry) * time.Second)
	} else if reset, e := strconv.ParseInt(h.Get("X-RateLimit-Reset"), 10, 64); e == nil {
		at = time.Unix(reset, 0)
	}
	message = "GitHub API rate limit exceeded. Try again after " + at.UTC().Format(time.DateTime) + " UTC. See https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api."
	if id := h.Get("X-GitHub-Request-Id"); id != "" {
		message += " GitHub request ID: " + id + "."
	}
	return message
}

var metadataNetworks = func() []netip.Prefix {
	var blocked []netip.Prefix
	for _, cidr := range strings.Fields("100.100.100.200/32 168.63.129.16/32 fd00:ec2::/32 fd20:ce::254/128 fd00:c1::a9fe:a9fe/128 fd00:42::42/128 fd00:a9fe:a9fe::1/128") {
		blocked = append(blocked, netip.MustParsePrefix(cidr))
	}
	return blocked
}()

// SourceIP permits private networks for self-hosted Git, excluding cloud metadata services.
func SourceIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() {
		return false
	}
	for _, p := range metadataNetworks {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// Check the address actually selected by the dialer, including after DNS changes.
var sourceTransport = func() *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	d := net.Dialer{Timeout: 20 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		addr, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		if !SourceIP(addr.Addr()) {
			return errors.New("Invalid Git source address.")
		}
		return nil
	}}
	tr.DialContext = d.DialContext
	return tr
}()

// Request follows same-origin redirects, preserving the method and credentials.
func Request(ctx context.Context, a *app.App, method, address, token string, data any) (Response, error) {
	var out Response
	body, content := "", "application/json"
	if form, ok := data.(url.Values); ok {
		body, content = form.Encode(), "application/x-www-form-urlencoded"
	} else if data != nil {
		b, err := json.Marshal(data)
		if err != nil {
			return out, err
		}
		body = string(b)
	}
	client := *a.HTTP
	if client.Transport == nil {
		client.Transport = sourceTransport
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	redirects := 0
	for i := 1; ; i++ {
		req, err := http.NewRequestWithContext(ctx, method, address, strings.NewReader(body))
		if err != nil {
			return out, err
		}
		host := strings.ToLower(strings.TrimSuffix(req.URL.Hostname(), "."))
		ip, _ := netip.ParseAddr(host)
		if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "metadata.google.internal" || ip.IsValid() && !SourceIP(ip) || req.URL.User != nil || req.URL.Scheme != "https" && req.URL.Scheme != "http" {
			return out, errors.New("Invalid Git source address.")
		}
		req.Header.Set("Accept", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if data != nil {
			req.Header.Set("Content-Type", content)
		}
		res, err := app.Do(&client, req)
		if err == nil {
			out = Response{Status: res.StatusCode, Header: res.Header}
			switch res.StatusCode {
			case 301, 302, 303, 307, 308:
				res.Body.Close()
				next, err := res.Location()
				if err != nil || redirects >= 5 || next.Scheme != req.URL.Scheme || !strings.EqualFold(next.Host, req.URL.Host) || next.User != nil {
					return out, errors.New("Invalid Git source redirect.")
				}
				redirects++
				address = next.String()
				i--
				continue
			}
			d := json.NewDecoder(io.LimitReader(res.Body, 32<<20))
			d.UseNumber()
			err = d.Decode(&out.Data)
			res.Body.Close()
			if err == io.EOF {
				err = nil
			}
			out.Data = store.Normalize(out.Data)
			if res.StatusCode/100 == 2 {
				return out, err
			}
			message := store.String(out.Get("message"))
			if message == "" {
				message = fmt.Sprintf("HTTP %d", res.StatusCode)
			}
			if res.StatusCode == 403 || res.StatusCode == 429 {
				message = rateLimit(res.Header, message)
			}
			err = errors.New(message)
			if res.StatusCode < 500 {
				return out, err
			}
		}
		if ctx.Err() != nil || i == 3 || method != "GET" && !strings.HasSuffix(address, "/access_tokens") {
			return out, err
		}
		a.Remote.Sleep(time.Duration(i) * time.Second)
	}
}

// Serialize refreshes of rotating OAuth credentials, and re-read after taking the lock.
var refresh [64]sync.Mutex

type installation struct {
	base, app, installation, key, team string
	clone                              bool
}
type cachedToken struct {
	value   string
	expires time.Time
}
type installationTokens map[installation]cachedToken

func Token(ctx context.Context, a *app.App, s *store.Row, clone bool) (string, error) {
	if s.T.Name == "github_apps" {
		if s.Bool("is_public") {
			return "", nil
		}
		scope := installation{Base(s), s.Str("app_id"), s.Str("installation_id"), s.Str("private_key_id"), s.Str("team_id"), clone}
		tokens, _ := s.Local.(installationTokens)
		if cached := tokens[scope]; cached.expires.After(store.Now()) {
			return cached.value, nil
		}
		key := a.DB.One("private_keys", "id = ? AND team_id = ?", s.Get("private_key_id"), s.Int("team_id"))
		if key == nil {
			return "", errors.New("Private key not found for this GitHub App.")
		}
		jwt, err := JWT(key.Str("private_key"), s.Str("app_id"))
		if err != nil {
			return "", err
		}
		body := map[string]any{}
		if clone {
			body["permissions"] = map[string]string{"contents": "read"}
		}
		r, err := Request(ctx, a, "POST", Base(s)+"/app/installations/"+url.PathEscape(s.Str("installation_id"))+"/access_tokens", jwt, body)
		if err != nil {
			if date, e := http.ParseTime(r.Header.Get("Date")); e == nil {
				now := store.Now().UTC()
				if delta := now.Sub(date).Abs(); delta > 50*time.Second {
					return "", fmt.Errorf("System time is out of sync with GitHub API time:<br>- System time: %s UTC<br>- GitHub time: %s UTC<br>- Difference: %d seconds<br>Please synchronize your system clock.", now.Format(time.DateTime), date.UTC().Format(time.DateTime), int64(delta.Seconds()))
				}
			}
			if err.Error() == "Not Found" {
				err = fmt.Errorf("GitHub App installation %s was not found. Install the GitHub App again or update its installation ID.", scope.installation)
			}
			return "", fmt.Errorf("Failed to get installation token for %s with error: %w", s.Str("name"), err)
		}
		token := store.String(r.Get("token"))
		if token == "" {
			return "", errors.New("Missing installation token.")
		}
		if tokens == nil {
			tokens = installationTokens{}
			s.Local = tokens
		}
		tokens[scope] = cachedToken{token, store.Now().Add(50 * time.Minute)}
		return token, nil
	}
	lock := &refresh[uint64(s.ID())%64]
	lock.Lock()
	defer lock.Unlock()
	if s.Stored {
		s = a.DB.Find(s.T.Name, s.ID())
	}
	if s == nil || s.Blank("refresh_token") {
		return "", errors.New("Missing refresh token. Please reconnect the Git source.")
	}
	if s.Int("expires_at") > store.Now().Unix()+60 {
		return s.Str("access_token"), nil
	}
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {s.Str("refresh_token")}, "client_id": {s.Str("client_id")}, "client_secret": {s.Str("client_secret")}}
	path, expiry := "/login/oauth/access_token", int64(3600)
	if s.T.Name == "gitlab_apps" {
		path, expiry = "/oauth/token", 7200
		form.Set("redirect_uri", s.Str("redirect_uri"))
	}
	r, err := Request(ctx, a, "POST", strings.TrimRight(s.Str("html_url"), "/")+path, "", form)
	if err != nil {
		return "", err
	}
	token := store.String(r.Get("access_token"))
	if token == "" {
		return "", errors.New("Missing access token.")
	}
	if n := store.ToInt(r.Get("expires_in")); n > 0 {
		expiry = n
	}
	next := r.Get("refresh_token")
	if next == nil && s.T.Name == "gitea_apps" {
		next = s.Get("refresh_token")
	}
	a.DB.Update(s, map[string]any{"access_token": token, "refresh_token": next, "expires_at": store.Now().Unix() + expiry})
	return token, nil
}

func API(ctx context.Context, a *app.App, s *store.Row, method, path string, data any) (Response, error) {
	token, err := Token(ctx, a, s, false)
	if err != nil {
		return Response{}, err
	}
	return Request(ctx, a, method, Base(s)+"/"+strings.TrimLeft(path, "/"), token, data)
}

func Allows(s *store.Row, owner string) bool {
	field := "organization"
	lab := s.T.Name == "gitlab_apps"
	if lab {
		field = "group_name"
	}
	anyOwner := true
	for _, group := range strings.Split(strings.ToLower(s.Str(field)), ",") {
		group = strings.TrimSpace(group)
		if group == "" {
			continue
		}
		anyOwner = false
		if strings.EqualFold(owner, group) || lab && strings.HasPrefix(strings.ToLower(owner), group+"/") {
			return true
		}
	}
	return anyOwner
}

func PickerPages(s *store.Row) int {
	if s.T.Name == "github_apps" {
		return 100
	}
	return 50
}

func Repositories(ctx context.Context, a *app.App, s *store.Row, page int) ([]any, int64, bool, error) {
	path, size := "/installation/repositories?per_page=100", 100
	switch s.T.Name {
	case "gitlab_apps":
		path = "/projects?membership=true&per_page=100&order_by=name&sort=asc"
	case "gitea_apps":
		path, size = "/user/repos?limit=50", 50
	}
	r, err := API(ctx, a, s, "GET", path+"&page="+strconv.Itoa(page), nil)
	if err != nil {
		return nil, 0, false, err
	}
	if s.T.Name == "github_apps" {
		items, _ := r.Get("repositories").([]any)
		total := store.ToInt(r.Get("total_count"))
		return items, total, len(items) > 0 && page < PickerPages(s) && int64(page*size) < total, nil
	}
	items, _ := r.Data.([]any)
	out := []any{}
	for _, v := range items {
		m, _ := v.(map[string]any)
		entry := map[string]any{"id": m["id"], "name": m["name"], "default_branch": "main"}
		if b, ok := m["default_branch"]; ok {
			entry["default_branch"] = b
		}
		owner, _ := valid.Get(m, "owner.login")
		if s.T.Name == "gitlab_apps" {
			owner, _ = valid.Get(m, "namespace.full_path")
			kind, _ := valid.Get(m, "namespace.kind")
			entry["namespace"] = map[string]any{"full_path": owner, "kind": kind}
			entry["path_with_namespace"], entry["web_url"] = m["path_with_namespace"], m["web_url"]
		} else {
			entry["owner"], entry["full_name"], entry["html_url"] = owner, m["full_name"], m["html_url"]
		}
		if Allows(s, store.String(owner)) {
			out = append(out, entry)
		}
	}
	return out, int64(len(out)), page < PickerPages(s) && len(items) == size, nil
}

func Branches(ctx context.Context, a *app.App, s *store.Row, repo string) ([]any, error) {
	owner, name, _ := strings.Cut(repo, "/")
	path := "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(name) + "/branches?"
	limit, size := "per_page=100", 100
	switch s.T.Name {
	case "gitlab_apps":
		path = "/projects/" + url.PathEscape(repo) + "/repository/branches?"
	case "gitea_apps":
		limit, size = "limit=50", 50
	}
	var out []any
	for page := 1; page <= PickerPages(s); page++ {
		r, err := API(ctx, a, s, "GET", path+limit+"&page="+strconv.Itoa(page), nil)
		if err != nil {
			return nil, err
		}
		items, _ := r.Data.([]any)
		out = append(out, items...)
		if len(items) < size {
			break
		}
	}
	return out, nil
}
