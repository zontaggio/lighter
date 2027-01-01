package git

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
	"golang.org/x/crypto/ssh"
)

const githubHosts = "github.com,ssh.github.com,[ssh.github.com]:443"
const bitbucketHosts = "bitbucket.org,[altssh.bitbucket.org]:443"

func ProviderKeys(db *store.DB) []string {
	keys := strings.Split(strings.TrimSpace(pinned), "\n")
	for _, hosts := range []string{githubHosts, bitbucketHosts} {
		saved := store.String(db.Value("SELECT lines FROM git_provider_keys WHERE hosts=?", hosts))
		if saved == "" {
			continue
		}
		keys = slices.DeleteFunc(keys, func(line string) bool { return strings.HasPrefix(line, hosts+" ") })
		keys = append(keys, strings.Split(saved, "\n")...)
	}
	return keys
}

func providerHosts(host string) string {
	switch strings.ToLower(host) {
	case "github.com", "ssh.github.com":
		return githubHosts
	case "bitbucket.org", "altssh.bitbucket.org":
		return bitbucketHosts
	}
	return ""
}

// Replace the entire published set only after validating every key, including
// its algorithm. A provider may have withdrawn one of the previous keys.
func refreshKeys(ctx context.Context, a *app.App, hosts string) error {
	address := "https://api.github.com/meta"
	if hosts == bitbucketHosts {
		address = "https://bitbucket.org/site/ssh"
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", address, nil)
	if err != nil {
		return err
	}
	client := *a.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := app.Do(&client, req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		return fmt.Errorf("could not read published host keys from %s (HTTP %d)", address, res.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil || len(raw) >= 1<<20 {
		return errors.New("invalid provider host key response")
	}
	var response struct {
		Keys []string `json:"ssh_keys"`
	}
	if hosts == githubHosts {
		if err := json.Unmarshal(raw, &response); err != nil {
			return err
		}
	} else {
		for line := range strings.SplitSeq(string(raw), "\n") {
			parts := strings.Fields(line)
			if len(parts) >= 3 && parts[0] == "bitbucket.org" {
				response.Keys = append(response.Keys, strings.Join(parts[1:3], " "))
			}
		}
	}
	var keys []string
	for _, key := range response.Keys {
		line := hosts + " " + strings.TrimSpace(key)
		if !validHostLine(line) {
			return errors.New("invalid published SSH host key")
		}
		if !slices.Contains(keys, line) {
			keys = append(keys, line)
		}
	}
	if len(keys) == 0 {
		return errors.New("no published SSH host keys")
	}
	a.DB.Exec("INSERT OR REPLACE INTO git_provider_keys(hosts,lines) VALUES(?,?)", hosts, strings.Join(keys, "\n"))
	return nil
}

type endpoint struct {
	host string
	port int
}

var hostPattern = regexp.MustCompile(`^[a-zA-Z0-9._:][a-zA-Z0-9._:-]*$`)

func endpoints(line string) []endpoint {
	raw, _, _ := strings.Cut(line, " ")
	var hosts []endpoint
	for item := range strings.SplitSeq(strings.ToLower(raw), ",") {
		h := endpoint{item, 22}
		if strings.HasPrefix(item, "[") {
			host, port, err := net.SplitHostPort(item)
			if err != nil {
				return nil
			}
			h.host = host
			h.port, _ = strconv.Atoi(port)
		}
		if !hostPattern.MatchString(h.host) || h.port < 1 || h.port > 65535 {
			return nil
		}
		hosts = append(hosts, h)
	}
	return hosts
}

func validHostLine(line string) bool {
	if !hostLine.MatchString(line) || len(endpoints(line)) == 0 {
		return false
	}
	_, _, key, _, _, err := ssh.ParseKnownHosts([]byte(line))
	return err == nil && key.Type() == strings.Fields(line)[1]
}

func KnownHosts(raw string) []string {
	var keys []string
	for line := range strings.SplitSeq(raw, "\n") {
		line = strings.Join(strings.Fields(line), " ")
		if !validHostLine(line) || slices.Contains(keys, line) || slices.ContainsFunc(endpoints(line), func(h endpoint) bool { return providerHosts(h.host) != "" }) {
			continue
		}
		keys = append(keys, line)
	}
	return keys
}

func Fingerprint(line string) string {
	_, _, key, _, _, err := ssh.ParseKnownHosts([]byte(line))
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(key)
}

// FetchKeys returns proposed known_hosts content. Only HTTPS-published keys
// become trusted immediately. Scanned keys require the user's confirmation.
func FetchKeys(ctx context.Context, a *app.App, r *store.Row, servers []*store.Row) (string, error) {
	raw, port := Convert(r.Str("git_repository"))
	host := ""
	if u, err := url.Parse(raw); err == nil && u.Scheme == "ssh" {
		host = u.Hostname()
	} else if m := scp.FindStringSubmatch(raw); m != nil {
		host = strings.Trim(m[2], "[]")
	}
	if source := app.Morph(a.DB, r, "source"); source != nil && source.Int("custom_port") > 0 {
		port = int(source.Int("custom_port"))
	}
	var scan []endpoint
	published := providerHosts(host)
	if published != "" {
		if err := refreshKeys(ctx, a, published); err != nil {
			return "", err
		}
	} else if hostPattern.MatchString(host) && port > 0 && port <= 65535 {
		scan = append(scan, endpoint{strings.ToLower(host), port})
	}
	saved := KnownHosts(r.Str("git_ssh_known_hosts"))
	for _, line := range saved {
		h := endpoints(line)[0]
		if !slices.Contains(scan, h) {
			scan = append(scan, h)
		}
	}
	if len(scan) == 0 {
		if published != "" {
			return "", nil
		}
		return "", errors.New("the repository does not use SSH")
	}
	builtin := map[string]bool{}
	for _, key := range ProviderKeys(a.DB) {
		hosts, rest, _ := strings.Cut(key, " ")
		for item := range strings.SplitSeq(hosts, ",") {
			builtin[item+" "+rest] = true
		}
	}
	for _, server := range servers {
		network := ""
		if dest := app.Morph(a.DB, r, "destination"); dest != nil && dest.Int("server_id") == server.ID() {
			network = "--network " + remote.Quote(dest.Str("network")) + " "
		}
		var commands []string
		for _, h := range scan {
			commands = append(commands, fmt.Sprintf("docker run --rm %s--entrypoint ssh-keyscan %s -T 10 -p %d -- %s 2>/dev/null || true", network, remote.Quote(a.HelperImage+":"+a.HelperTag()), h.port, remote.Quote(h.host)))
		}
		output, err := remote.Run(ctx, a.Remote, server, commands...)
		if err != nil {
			continue
		}
		var fetched []string
		for _, line := range KnownHosts(output) {
			hosts := endpoints(line)
			if len(hosts) != 1 || !slices.Contains(scan, hosts[0]) {
				continue
			}
			if !builtin[line] {
				fetched = append(fetched, line)
			}
		}
		if len(fetched) == 0 {
			if slices.ContainsFunc(KnownHosts(output), func(line string) bool { return builtin[line] }) {
				return "", nil
			}
			continue
		}
		for _, line := range fetched {
			h := endpoints(line)[0]
			saved = slices.DeleteFunc(saved, func(old string) bool { return slices.Contains(endpoints(old), h) })
		}
		return strings.Join(append(saved, fetched...), "\n"), nil
	}
	return "", errors.New("could not read SSH host keys, add the key manually")
}
