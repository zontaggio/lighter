package git

import (
	"context"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

//go:embed known_hosts
var pinned string

var scp = regexp.MustCompile(`^([A-Za-z0-9._-]+)@(\[[0-9A-Fa-f:.]+\]|[^:\[\]]+):(?:(\d+)/)?(.+)$`)
var shortSHA = regexp.MustCompile(`^[0-9a-fA-F]{7,39}$`)

func Convert(raw string) (string, int) {
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Port() != "" {
			return raw, int(store.ToInt(u.Port()))
		}
	} else if m := scp.FindStringSubmatch(raw); m != nil && m[3] != "" {
		return m[1] + "@" + m[2] + ":" + strings.TrimLeft(m[4], "/"), int(store.ToInt(m[3]))
	}
	return raw, 22
}

func RepositoryPath(raw string) string {
	if m := scp.FindStringSubmatch(raw); m != nil && !strings.Contains(raw, "://") {
		raw = m[4]
	} else if u, err := url.Parse(raw); err == nil {
		raw = u.Path
	}
	return strings.TrimSuffix(strings.Trim(raw, "/"), ".git")
}

func encoded(text string) string { return base64.StdEncoding.EncodeToString([]byte(text)) }
func write(text, file string) string {
	return "echo '" + encoded(text) + "' | base64 -d | tee " + file + " > /dev/null"
}
func config(id string) string { return "/root/.ssh/coolify_git_" + id }

var hostLine = regexp.MustCompile(`^[a-zA-Z0-9._:,\[\]-]+ (ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh.com|sk-ecdsa-sha2-nistp256@openssh.com) [A-Za-z0-9+/]+={0,2}$`)

func SSHSetup(db *store.DB, id, known string, onServer bool) string {
	if !valid.ContainerPattern.MatchString(id) {
		panic("invalid deployment id")
	}
	file := config(id) + ".known_hosts"
	hosts := "github.com ssh.github.com gitlab.com altssh.gitlab.com bitbucket.org altssh.bitbucket.org"
	cfg := "Host " + hosts + "\n    StrictHostKeyChecking yes\nHost *\n    StrictHostKeyChecking accept-new\n    UserKnownHostsFile " + file + "\n    HashKnownHosts no\n    Include ~/.ssh/config /etc/ssh/ssh_config\n"
	lines := append(ProviderKeys(db), KnownHosts(known)...)
	setup := "mkdir -p /root/.ssh && " + write(strings.Join(lines, "\n")+"\n", file) + " && "
	normal := write(cfg, config(id)+".config")
	if !onServer {
		return setup + normal
	}
	strict := "Host *\n    StrictHostKeyChecking yes\n    UserKnownHostsFile " + file + "\n    HashKnownHosts no\n"
	return setup + "if ssh -F /dev/null -G -o StrictHostKeyChecking=accept-new localhost > /dev/null 2>&1; then " + normal + "; else { echo '" + encoded(strict) + "' | base64 -d; cat /root/.ssh/config /etc/ssh/ssh_config 2> /dev/null; } | tee " + config(id) + ".config > /dev/null; fi"
}

func sshCommand(id string, port int, key string) string {
	cmd := "ssh -F " + config(id) + ".config -o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=4"
	if port != 0 {
		cmd += fmt.Sprintf(" -p %d -o Port=%d", port, port)
	}
	cmd += " -o LogLevel=ERROR"
	if key != "" {
		cmd += " -i " + key
		if key != "/root/.ssh/id_rsa" {
			cmd += " -o IdentitiesOnly=yes"
		}
	}
	return cmd
}

type Options struct {
	UUID, BaseDir, Commit, GitType    string
	PullRequestID                     int64
	OnServer, OnlyCheckout, Untrusted bool
}

// Commands contains credentials. Never log it.
type Commands struct{ Commands, Branch, FullRepoURL, Git string }

func Import(ctx context.Context, a *app.App, r *store.Row, o Options) (Commands, error) {
	return build(ctx, a, r, o, false)
}
func LsRemote(ctx context.Context, a *app.App, r *store.Row, o Options) (Commands, error) {
	return build(ctx, a, r, o, true)
}

func usesDeployKey(r, source *store.Row) bool {
	return r.Int("private_key_id") > 0 || !r.Null("private_key_id") && source == nil
}

func build(ctx context.Context, a *app.App, r *store.Row, o Options, ls bool) (Commands, error) {
	id := o.UUID
	if !valid.ContainerPattern.MatchString(id) {
		return Commands{}, errors.New("invalid deployment id")
	}
	if o.BaseDir == "" {
		o.BaseDir = "/artifacts/" + id
	}
	q := remote.Quote
	dir := q(o.BaseDir)
	repo, port := Convert(r.Str("git_repository"))
	result := Commands{Branch: r.Str("git_branch"), Git: "git"}
	var lines []string
	add := func(cmd string) {
		if !o.OnServer {
			cmd = "docker exec " + id + " bash -c " + q(cmd)
		}
		lines = append(lines, cmd)
	}
	source := app.Morph(a.DB, r, "source")
	keyID := r.Get("private_key_id")
	deployKey := usesDeployKey(r, source)
	if !deployKey && source == nil && !r.Null("source_id") && !r.Blank("source_type") {
		return result, errors.New("The Git source of this application does not exist. Select a Git source on the Source page of the application, then deploy again.")
	}
	user, pass := "", ""
	ssh := sshCommand(id, 0, "")
	sshEnv := func(cmd string) string { return "GIT_SSH_COMMAND=\"" + cmd + "\" " }
	prefix := ""
	public := true
	if source != nil {
		u, err := url.Parse(source.Str("html_url"))
		if err != nil || u.Host == "" {
			return result, errors.New("Invalid Git source URL.")
		}
		if deployKey {
			if !strings.Contains(repo, "@") {
				port = int(source.Int("custom_port"))
				if port == 0 {
					port = 22
				}
				repo = source.Str("custom_user") + "@" + u.Hostname() + ":" + repo
				if port != 22 {
					repo = fmt.Sprintf("ssh://%s@%s:%d/%s", source.Str("custom_user"), u.Hostname(), port, r.Str("git_repository"))
				}
			}
		} else {
			o.GitType = strings.TrimSuffix(source.T.Name, "_apps")
			github := o.GitType == "github"
			switch {
			case github && source.Bool("is_public"):
				repo = strings.TrimRight(source.Str("html_url"), "/") + "/" + repo
			case github || Connected(source):
				public = false
				user = "oauth2"
				if github {
					user = "x-access-token"
				}
				pass, err = Token(ctx, a, source, true)
				if err != nil {
					return result, err
				}
				u.User = nil
				base := strings.TrimRight(u.String(), "/") + "/"
				repo = base + strings.TrimSuffix(repo, ".git") + ".git"
				if !o.Untrusted {
					tokenBase := strings.Replace(base, "://", "://"+user+":"+strings.ReplaceAll(url.QueryEscape(pass), "+", "%20")+"@", 1)
					repo = tokenBase + strings.TrimPrefix(repo, base)
					if github && o.OnServer {
						repo = strings.TrimSuffix(repo, ".git")
					}
					sshUser := source.Str("custom_user")
					if sshUser == "" {
						sshUser = "git"
					}
					if !ls {
						for _, p := range []string{base, sshUser + "@" + u.Hostname() + ":", "ssh://" + sshUser + "@" + u.Hostname() + "/"} {
							result.Git += " -c " + q("url."+tokenBase+".insteadOf="+p)
						}
					}
				}
			case !source.Null("private_key_id"):
				deployKey = true
				keyID = source.Get("private_key_id")
				// An OAuth source with a key stores the SSH remote itself.
				if !source.Null("custom_port") {
					port = int(source.Int("custom_port"))
				}
			}
		}
	}
	needsSSH := deployKey || source == nil && !strings.HasPrefix(strings.ToLower(repo), "https://") && !strings.HasPrefix(strings.ToLower(repo), "http://")
	if needsSSH {
		cleanup := config(id) + ".config " + config(id) + ".known_hosts"
		key := "/root/.ssh/id_rsa"
		if deployKey {
			key += "_coolify_" + id
			cleanup = key + " " + cleanup
		}
		if o.OnServer {
			add("trap 'rm -f " + cleanup + "' EXIT")
			add(SSHSetup(a.DB, id, r.Str("git_ssh_known_hosts"), true))
		}
		if deployKey {
			k := a.DB.Find("private_keys", keyID)
			if k == nil || source != nil && source.Get("private_key_id") == keyID && source.Int("team_id") != k.Int("team_id") {
				return result, errors.New("Private key not found. Please add a private key to the application and try again.")
			}
			public = false
			add("mkdir -p /root/.ssh")
			add(write(k.Str("private_key"), key))
			add("chmod 600 " + key)
		} else if !ls && repo == r.Str("git_repository") {
			port = 0
		}
		ssh = sshCommand(id, port, key)
		prefix = sshEnv(ssh)
	} else if source == nil {
		u, err := url.Parse(repo)
		if err != nil {
			return result, err
		}
		user, pass = r.Str("git_https_username"), r.Str("git_https_password")
		if o.Untrusted {
			if pass == "" {
				user = u.User.Username()
				pass, _ = u.User.Password()
			}
			u.User = nil
			repo = u.String()
		} else if pass != "" {
			result.Git += " -c " + q("http."+u.Scheme+"://"+u.Host+"/.extraHeader=Authorization: Basic "+app.GitBasic(r))
		}
	}
	if o.Untrusted && (user != "" || pass != "") {
		path := strings.TrimSuffix(strings.TrimRight(repo, "/"), ".git")
		for _, p := range []string{path, path + ".git"} {
			result.Git += " -c " + q("http."+p+".extraHeader=Authorization: Basic "+encoded(user+":"+pass))
		}
	}
	result.FullRepoURL = repo
	git := result.Git
	result.Git = prefix + git
	if ls {
		add(result.Git + " ls-remote -- " + q(repo))
		result.Commands = strings.Join(lines, " && ")
		return result, nil
	}
	settings := a.DB.One("application_settings", "application_id = ?", r.ID())
	enabled := func(k string) bool { return settings != nil && settings.Bool("is_git_"+k+"_enabled") }
	shallow, sub, lfs := enabled("shallow_clone"), enabled("submodules"), enabled("lfs") && !o.OnlyCheckout
	cmd := ""
	if !lfs {
		cmd = "export GIT_LFS_SKIP_SMUDGE=1 && "
	}
	cmd += result.Git + " clone"
	if shallow {
		cmd += " --depth=1"
	}
	if sub && !o.Untrusted {
		cmd += " --recurse-submodules"
		if shallow {
			cmd += " --shallow-submodules"
		}
	}
	if o.OnlyCheckout {
		cmd += " --no-checkout"
	}
	cmd += " -b " + q(result.Branch) + " -- " + q(repo) + " " + dir
	cd := " && cd " + dir + " && "
	content := sshEnv(ssh)
	if o.Untrusted {
		content = sshEnv(sshCommand(id, 0, "") + " -o IdentityFile=none -o IdentitiesOnly=yes")
	}
	commit := o.Commit
	if commit == "" {
		commit = r.Str("git_commit_sha")
	}
	commit = strings.TrimSpace(commit)
	if commit != "" && !valid.GitRefPattern.MatchString(commit) {
		return Commands{}, errors.New("invalid git ref")
	}
	if commit != "" && commit != "HEAD" {
		checkout := git + " -c advice.detachedHead=false checkout " + q(commit) + " >/dev/null 2>&1"
		if !shallow || o.Untrusted {
			checkout = content + checkout
		}
		cmd += cd
		if shallow {
			fetch := sshEnv(ssh) + git + " fetch "
			cmd += "echo 'Fetching the commit.' && " + fetch + "--depth=1 origin "
			if shortSHA.MatchString(commit) {
				refs := "'+refs/heads/*:refs/remotes/origin/*'"
				checkout = refs + " && (" + checkout + " || (echo 'The commit is not a branch tip. Fetching the full history.' && " + fetch + "--unshallow origin " + refs + " && " + checkout + "))"
			} else {
				cmd += q(commit) + " && "
			}
		}
		cmd += checkout
	}
	if sub && !o.OnlyCheckout && !o.Untrusted {
		cmd += cd + "if [ -f .gitmodules ]; then "
		if public {
			cmd += `sed -i "s#[A-Za-z0-9._-]*@\(.*\):#https://\1/#g" ` + dir + "/.gitmodules || true && "
		}
		cmd += "echo 'Updating submodules.' && " + git + " submodule sync && " + content + git + " submodule update --init --recursive "
		if shallow {
			cmd += "--depth=1"
		}
		cmd += "; fi"
	}
	if lfs {
		cmd += cd + "if " + git + " lfs ls-files -n | grep -q .; then echo 'Downloading Git LFS objects.' && " + content + git + " lfs pull; fi"
	}
	if o.PullRequestID > 0 {
		n := strconv.FormatInt(o.PullRequestID, 10)
		target := "pr-" + n + "-coolify"
		ref := "pull/"
		if o.GitType == "gitlab" {
			ref = "merge-requests/"
		}
		if o.GitType == "bitbucket" {
			target = commit
			if target == "" {
				target = "HEAD"
			}
			cmd += cd
		} else {
			result.Branch = ref + n + "/head:" + target
			if source != nil && source.T.Name == "github_apps" && !deployKey {
				add(cmd)
				cmd = ""
				if !lfs {
					cmd = "export GIT_LFS_SKIP_SMUDGE=1 && "
				}
				fetch := "git"
				if o.Untrusted {
					fetch = git
				}
				cmd += "cd " + dir + " && " + fetch + " fetch origin " + q(result.Branch) + " && "
			} else {
				add("echo " + q("Checking out "+result.Branch))
				fetch := result.Git
				branch := q(result.Branch)
				if deployKey || source == nil {
					branch = result.Branch // Built exclusively from a numeric PR id and constant prefixes.
					if !deployKey {
						fetch = sshEnv(sshCommand(id, port, "/root/.ssh/id_rsa")) + git
					}
				}
				cmd += cd + fetch + " fetch origin " + branch + " && "
			}
		}
		if o.Untrusted {
			cmd += content
		}
		cmd += git + " checkout " + q(target)
		if sub && !o.OnlyCheckout {
			cmd += " && " + content + git + " submodule update --init --recursive"
		}
	}
	add(cmd)
	result.Commands = strings.Join(lines, " && ")
	return result, nil
}
