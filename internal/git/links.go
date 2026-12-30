package git

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/zontaggio/jangada/internal/store"
)

var commitID = regexp.MustCompile("^[0-9a-fA-F]{4,64}$")

// Links builds browser URLs from a clone address without credentials or SSH ports.
type Links struct{ Branch, Commits, Hooks, Commit string }

func RepositoryLinks(r, source *store.Row, commit string) Links {
	raw := r.Str("git_repository")
	var links Links
	ssh := false
	if m := scp.FindStringSubmatch(raw); m != nil && !strings.Contains(raw, "://") {
		raw = "ssh://" + m[2] + "/" + strings.TrimLeft(m[4], "/")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return links
	}
	if u.Scheme == "" && source != nil && !strings.HasPrefix(raw, "/") {
		u, err = url.Parse(strings.TrimRight(source.Str("html_url"), "/") + "/" + raw)
		if err != nil {
			return links
		}
	}
	if u.Hostname() == "" || u.Path == "" || strings.Trim(u.Path, "/") == "" {
		return links
	}
	switch u.Scheme {
	case "ssh":
		ssh = true
		u.Scheme = "https"
		u.Host = u.Hostname()
		if strings.Contains(u.Host, ":") {
			u.Host = "[" + u.Host + "]"
		}
	case "http", "https":
	default:
		return links
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	direct := u.String()
	u.Path = strings.TrimSuffix(strings.TrimRight(u.Path, "/"), ".git")
	base := u.String()
	bitbucket := strings.Contains(u.Hostname(), "bitbucket")
	if commitID.MatchString(commit) {
		segment := "/commit/"
		if bitbucket {
			segment = "/commits/"
		}
		links.Commit = base + segment + commit
	}
	if !ssh && source == nil {
		links.Branch, links.Commits, links.Hooks = direct, direct, direct
		return links
	}
	branch, history := "/tree/", "/commits/"
	if source != nil && source.T.Name == "gitea_apps" {
		branch, history = "/src/branch/", "/commits/branch/"
	} else if bitbucket {
		branch = "/src/"
	}
	ref := r.Str("git_branch")
	links.Branch = base + branch + ref + "/" + strings.TrimPrefix(r.Str("base_directory"), "/")
	links.Commits = base + history + ref
	links.Hooks = base + "/settings/hooks"
	return links
}
