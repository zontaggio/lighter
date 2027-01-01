package git

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/zontaggio/lighter/internal/sshkey"
	"github.com/zontaggio/lighter/internal/store"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/remote"
)

func TestURLs(t *testing.T) {
	a := apptest.New(t)
	for _, tc := range []struct{ host, org, api, path string }{
		{"github.com", "", "https://api.github.com", "/apps/"},
		{"octocorp.ghe.com", "octo+corp", "https://api.octocorp.ghe.com", "/apps/octo%2Bcorp/"},
		{"octocorp.ghe.com", "", "https://api.octocorp.ghe.com", "/apps/"},
		{"github.company.internal", "octo+corp", "https://github.company.internal/api/v3", "/github-apps/"},
	} {
		base := "https://" + tc.host
		s := a.DB.New("github_apps", map[string]any{"name": "Coolify Test App", "html_url": base, "organization": tc.org})
		install, settings := GitHubPaths(s)
		org := ""
		if tc.org != "" {
			org = "/organizations/octo%2Bcorp"
		}
		if GitHubAPI(base) != tc.api || install != base+tc.path+"coolify-test-app/installations/new" || settings != base+org+"/settings/apps/coolify-test-app/permissions" {
			t.Error(tc, install, settings)
		}
	}
	for _, bad := range []string{"", "github.company.internal", "not-a-url"} {
		if GitHubAPI(bad) != "" {
			t.Error(bad)
		}
	}
	for _, c := range []struct {
		input, repo string
		port        int
	}{
		{"user.name@host:2200/org/project.git", "user.name@host:org/project.git", 2200},
		{"git@host:2200/org/project.git", "git@host:org/project.git", 2200},
		{"git@[::1]:222/a/b", "git@[::1]:a/b", 222},
		{"git@host:a/b", "git@host:a/b", 22},
		{"ssh://git@host:44/a/b", "ssh://git@host:44/a/b", 44},
		{"https://host:443/a/b", "https://host:443/a/b", 443},
	} {
		if got, p := Convert(c.input); got != c.repo || p != c.port {
			t.Error(got, p)
		}
	}
	for _, source := range []string{"deploy@host:2222/org/project.git", "ssh://deploy@host:22/org/project.git", "git@host:org/project", "https://host/org/project.git"} {
		if RepositoryPath(source) != "org/project" {
			t.Error(source)
		}
	}
	for html, want := range map[string]string{"https://github.com": "https://api.github.com", "https://org.ghe.com": "https://api.org.ghe.com", "https://self:44/path": "https://self:44/api/v3"} {
		if GitHubAPI(html) != want {
			t.Error(html)
		}
	}
}

func TestJWT(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwt, err := JWT(string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})), "123")
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := base64.RawURLEncoding.DecodeString(strings.Split(jwt, ".")[1])
	if !strings.Contains(string(payload), `"iss":"123"`) {
		t.Error(string(payload))
	}
}

func TestRefreshAndFilter(t *testing.T) {
	a := apptest.New(t)
	for _, table := range []string{"gitlab_apps", "gitea_apps"} {
		for _, pair := range [][2]string{{"", ""}, {"token", ""}, {"", "refresh"}, {"token", "refresh"}} {
			if Connected(a.DB.New(table, map[string]any{"access_token": pair[0], "refresh_token": pair[1]})) != (pair[0] != "" && pair[1] != "") {
				t.Error(table, pair)
			}
		}
		s := a.DB.Create(table, map[string]any{"name": "source", "team_id": 0, "api_url": "https://git.example", "html_url": "https://git.example", "refresh_token": "old", "organization": "Org"})
		if table == "gitlab_apps" {
			a.DB.Update(s, map[string]any{"group_name": "Org"})
			for _, suffix := range []string{"", "/", "/api/v4", "/api/v4/"} {
				s.Set("api_url", "https://git.example"+suffix)
				if Base(s) != "https://git.example/api/v4" {
					t.Error(Base(s))
				}
			}
		}
		count := 0
		a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
			if r.Method == "POST" {
				count++
				return 200, `{"access_token":"test","refresh_token":"next"}`
			}
			if r.Header.Get("Authorization") != "Bearer test" {
				t.Error("wrong authorization")
			}
			return 200, `[{"owner":{"login":"org"},"namespace":{"full_path":"org/sub"}},{"owner":{"login":"other"},"namespace":{"full_path":"org-secret"}}]`
		})
		for range 2 {
			items, n, _, err := Repositories(t.Context(), a, s, 1)
			if err != nil || len(items) != 1 || n != 1 {
				t.Fatal(items, n, err)
			}
		}
		a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) { return 403, "{}" })
		if rows, total, more, err := Repositories(t.Context(), a, s, 1); err == nil || total != 0 || len(rows) != 0 || more {
			t.Error("repository failure", rows, total, more)
		}
		if count != 1 {
			t.Error(count)
		}
	}
}

func TestImport(t *testing.T) {
	a := apptest.New(t)
	r := a.DB.New("applications", map[string]any{"git_repository": "https://host/a/b.git", "git_branch": "main", "git_https_username": "me", "git_https_password": "test"})
	o := Options{UUID: "abc", OnServer: true, Untrusted: true, PullRequestID: 3}
	cmd, err := Import(t.Context(), a, r, o)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"http.https://host/a/b.git.extraHeader", "http.https://host/a/b.extraHeader", "IdentityFile=none", "pull/3/head:pr-3-coolify", "GIT_LFS_SKIP_SMUDGE=1"} {
		if !strings.Contains(cmd.Commands, want) {
			t.Error(cmd.Commands, want)
		}
	}
	if strings.Contains(cmd.Commands, "host/.extraHeader") {
		t.Fatal("credential sent to entire host")
	}
	for _, tc := range []struct{ configured, explicit, want string }{{"abc1234", "", "abc1234"}, {"", "", "HEAD"}, {"abc1234", "def5678", "def5678"}} {
		r.Set("git_commit_sha", tc.configured)
		options := o
		options.GitType = "bitbucket"
		options.Commit = tc.explicit
		result, err := Import(t.Context(), a, r, options)
		if err != nil || !strings.Contains(result.Commands, " checkout '"+tc.want+"'") {
			t.Error(tc, err)
		}
	}
	r.Set("source_id", 9876)
	r.Set("source_type", "App\\Models\\GithubApp")
	if _, err := Import(t.Context(), a, r, o); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatal(err)
	}
	r.Set("source_id", nil)
	r.Set("source_type", nil)
	r.Set("git_repository", "-foo'bar")
	cmd, err = LsRemote(t.Context(), a, r, o)
	if err != nil || !strings.Contains(cmd.Commands, `ls-remote -- '-foo'\''bar'`) {
		t.Fatal(cmd.Commands, err)
	}
}

func TestDetection(t *testing.T) {
	d := ParseDetection(`progress
{"dockerfiles":["a/Dockerfile","Dockerfile.dev","Dockerfile",5],"dockerComposeFiles":["examples/compose.yml"],"dockerfilePorts":{"valid":"80","invalid":65536},"envFiles":{"a":null,"b":false}}`)
	if d.BuildPack() != "dockerfile" || strings.Join(d.Dockerfiles, ",") != "Dockerfile,Dockerfile.dev,a/Dockerfile" || *d.DockerfilePorts["valid"] != 80 || d.DockerfilePorts["invalid"] != nil || len(d.EnvFiles) != 1 {
		t.Fatal(d)
	}
	if ParseDetection(`{"dockerfiles":["Dockerfile"],"envFiles":1}`).BuildPack() != "" {
		t.Fatal("invalid output")
	}
}

func TestInstallationTokens(t *testing.T) {
	a := apptest.New(t)
	a.Remote = &apptest.Remote{}
	key, _, err := sshkey.Generate(2048)
	if err != nil {
		t.Fatal(err)
	}
	k := a.DB.Create("private_keys", map[string]any{"name": "test", "team_id": 0, "private_key": key})
	s := a.DB.Create("github_apps", map[string]any{"name": "test", "team_id": 0, "app_id": 1, "installation_id": 2, "api_url": "https://api.github.com", "html_url": "https://github.com", "private_key_id": k.ID()})
	requests := 0
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		requests++
		if requests == 1 {
			return 503, ""
		}
		return 201, fmt.Sprintf(`{"token":"fixture-%d"}`, requests)
	})
	check := func(src *store.Row, clone bool, want int) {
		t.Helper()
		token, err := Token(t.Context(), a, src, clone)
		if err != nil || token != fmt.Sprintf("fixture-%d", want) {
			t.Fatal(requests, want, err)
		}
	}
	check(s, false, 2)
	check(s, true, 3)
	project := a.DB.Create("projects", map[string]any{"name": "project", "team_id": 0})
	r := a.DB.Create("applications", map[string]any{"name": "test", "build_pack": "nixpacks", "environment_id": a.DB.One("environments", "project_id=?", project.ID()).ID(), "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "git_repository": "org/demo", "git_branch": "main", "source_type": app.Class("github_apps"), "source_id": s.ID()})
	a.DB.Update(a.DB.One("application_settings", "application_id=?", r.ID()), map[string]any{"is_git_submodules_enabled": true, "is_git_lfs_enabled": true})
	for _, fork := range []bool{false, true} {
		x, err := Import(t.Context(), a, r, Options{UUID: "build", OnServer: true, PullRequestID: 3, Untrusted: fork})
		for _, step := range []string{"submodule update --init --recursive", "lfs pull"} {
			if !strings.Contains(x.Commands, x.Git+" "+step) {
				t.Error("missing per-command credentials", step)
			}
		}
		if fork && (strings.Contains(x.Commands, "--recurse-submodules") || strings.Contains(x.Commands, "github.com/.extraHeader") || strings.Contains(x.Commands, "x-access-token:")) {
			t.Error("unscoped fork credentials")
		}
		if err != nil || strings.Contains(x.Commands, "git config") || strings.Contains(x.Commands, ".insteadOf=git@github.com:") == fork || strings.Contains(x.Commands, ".insteadOf=ssh://git@github.com/") == fork || strings.Contains(x.Commands, "http.https://github.com/org/demo.git.extraHeader") != fork {
			t.Error(fork, err)
		}
	}
	r.Set("source_id", nil).Set("source_type", nil).Set("private_key_id", k.ID()).Set("git_repository", "git@github.com:org/demo.git")
	fork, err := Import(t.Context(), a, r, Options{UUID: "build", OnServer: true, PullRequestID: 3, Untrusted: true})
	_, contents, found := strings.Cut(fork.Commands, "fetch origin pull/3/head:pr-3-coolify")
	if err != nil || !found || strings.Contains(contents, "-i /root/.ssh/id_rsa") || !strings.Contains(contents, `IdentityFile=none -o IdentitiesOnly=yes" git submodule update`) {
		t.Error("fork deploy key scope", err)
	}
	check(s, false, 2)
	check(a.DB.Find("github_apps", s.ID()), false, 6)
	s.Set("installation_id", 3)
	check(s, false, 7)
	for k, v := range s.Local.(installationTokens) {
		v.expires = time.Time{}
		s.Local.(installationTokens)[k] = v
	}
	check(s, false, 8)
	if strings.Contains(string(store.AppendJSON(nil, s)), "fixture-") {
		t.Fatal("cached token serialized")
	}
	s.Set("installation_id", 4)
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) { requests++; return 404, `{"message":"Not Found"}` })
	if _, err := Token(t.Context(), a, s, false); err == nil || !strings.Contains(err.Error(), "installation 4 was not found") || requests != 9 {
		t.Fatal(requests, err)
	}
}

func TestProviderHostKeys(t *testing.T) {
	a := apptest.New(t)
	_, pub, err := sshkey.Generate(0)
	if err != nil {
		t.Fatal(err)
	}
	pub = strings.Join(strings.Fields(pub)[:2], " ")
	if lines := KnownHosts("my_host " + pub + "\n[ssh.github.com]:443 " + pub + "\ngithub.com " + pub); len(lines) != 1 || lines[0] != "my_host "+pub {
		t.Fatal(lines)
	}
	for _, tc := range []struct{ hosts, repo, wire string }{
		{githubHosts, "git@github.com:owner/repo", `{"ssh_keys":["` + pub + `"]}`},
		{bitbucketHosts, "ssh://git@altssh.bitbucket.org:443/org/repo", "bitbucket.org " + pub + "\nother " + pub},
	} {
		r := a.DB.New("applications", map[string]any{"git_repository": tc.repo})
		a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) { return 200, tc.wire })
		if _, err := FetchKeys(t.Context(), a, r, nil); err != nil {
			t.Fatal(err)
		}
		a.HTTP = apptest.HTTP(func(req *http.Request) (int, string) { return 200, "invalid" })
		if _, err := FetchKeys(t.Context(), a, r, nil); err == nil {
			t.Fatal("accepted invalid response")
		}
		count := 0
		for _, line := range ProviderKeys(a.DB) {
			if strings.HasPrefix(line, tc.hosts+" ") {
				count++
				if line != tc.hosts+" "+pub {
					t.Fatal("stale key")
				}
			}
		}
		if count != 1 {
			t.Fatal("failed refresh changed the cache")
		}
	}
	if got := KnownHosts("host.github.com " + pub + "\n[GitHub.com]:22 " + pub + "\nhost,[ssh.github.com]:443 " + pub + "\nhost.github.com " + pub); len(got) != 1 {
		t.Fatal(got)
	}
	if !strings.Contains(SSHSetup(a.DB, "demo", "", false), encoded(strings.Join(ProviderKeys(a.DB), "\n")+"\n")) {
		t.Error("setup did not use refreshed keys")
	}
}

func TestGitRef(t *testing.T) {
	a := apptest.New(t)
	r := a.DB.New("applications", map[string]any{"git_repository": "https://host/org/demo", "git_branch": "main"})
	run := func(ref string) (Commands, error) {
		return build(t.Context(), a, r, Options{UUID: "test", Commit: ref, OnServer: true}, false)
	}
	for _, ref := range []string{"", "HEAD", "  abc123  ", "abc123def456", "main", "feature/my-branch", "v1.2.3", "release-2.0", "my_branch"} {
		got, err := run(ref)
		if err != nil || ref != "" && ref != "HEAD" && !strings.Contains(got.Commands, "checkout '"+strings.TrimSpace(ref)+"'") {
			t.Error(ref, got.Commands, err)
		}
	}
	for _, ref := range []string{"-abc", "--option=value", "a;b", "a'b", "$(x)", "a`b", "a|b", "a&b", "a#b", "a\nb", "a>b", "a b"} {
		if _, err := run(ref); err == nil {
			t.Error(ref)
		}
	}
}

func TestPlainGitCommands(t *testing.T) {
	a := apptest.New(t)
	r := a.DB.New("applications", map[string]any{"git_repository": "https://host/a/b", "git_branch": "main"})
	o := Options{UUID: "test", OnServer: true}
	for _, tc := range []struct {
		only, ls bool
		want     string
	}{
		{false, true, "git ls-remote -- 'https://host/a/b'"},
		{false, false, "export GIT_LFS_SKIP_SMUDGE=1 && git clone -b 'main' -- 'https://host/a/b' '/artifacts/test'"},
		{true, false, "export GIT_LFS_SKIP_SMUDGE=1 && git clone --no-checkout -b 'main' -- 'https://host/a/b' '/artifacts/test'"},
	} {
		o.OnlyCheckout = tc.only
		got, err := build(t.Context(), a, r, o, tc.ls)
		if err != nil || got.Commands != tc.want {
			t.Errorf("%s: %v", got.Commands, err)
		}
	}
}

func TestSourceKeyCommands(t *testing.T) {
	a := apptest.New(t)
	for _, tc := range []struct{ table, ref string }{{"gitlab_apps", "merge-requests"}, {"gitea_apps", "pull"}} {
		src := a.DB.Create(tc.table, map[string]any{"name": "source", "team_id": 0, "api_url": "https://git.example", "html_url": "https://git.example", "private_key_id": 0, "custom_port": 2222})
		const repo = "git@git.example:group/project.git"
		r := a.DB.New("applications", map[string]any{"source_id": src.ID(), "source_type": app.Class(tc.table), "git_repository": repo, "git_branch": "main"})
		options := Options{UUID: "build", OnServer: true, PullRequestID: 7}
		ls, err := LsRemote(t.Context(), a, r, options)
		if err != nil || ls.FullRepoURL != repo || !strings.HasSuffix(ls.Commands, "git ls-remote -- '"+repo+"'") {
			t.Fatalf("%s ls-remote: %v", tc.table, err)
		}
		clone, err := Import(t.Context(), a, r, options)
		branch := tc.ref + "/7/head:pr-7-coolify"
		if err != nil || clone.FullRepoURL != repo || clone.Branch != branch {
			t.Fatalf("%s import: %v", tc.table, err)
		}
		for _, s := range []string{" -p 2222 -o Port=2222 ", "echo 'Checking out " + branch + "'", "git fetch origin " + branch + " && git checkout 'pr-7-coolify'", "-o IdentitiesOnly=yes"} {
			if !strings.Contains(clone.Commands, s) {
				t.Errorf("%s missing %q", tc.table, s)
			}
		}
	}
}

func TestRateLimit(t *testing.T) {
	h := http.Header{}
	h.Set("X-RateLimit-Remaining", "0")
	h.Set("X-RateLimit-Reset", "1753909958")
	h.Set("X-Github-Request-Id", "ABC123")
	if got := rateLimit(h, ""); !strings.Contains(got, "2025-07-30 21:12:38 UTC") || !strings.Contains(got, "ABC123") {
		t.Error(got)
	}
	h.Set("Retry-After", "120")
	before := store.Now().Add(120 * time.Second).UTC()
	if got := rateLimit(h, ""); !strings.Contains(got, before.Format(time.DateTime)) && !strings.Contains(got, before.Add(time.Second).Format(time.DateTime)) {
		t.Error(got)
	}
	if rateLimit(nil, "denied") != "denied" || !strings.HasPrefix(rateLimit(nil, "Rate Limit Exceeded"), "GitHub API") {
		t.Error("wrong rate limit classification")
	}
}

func TestImportSteps(t *testing.T) {
	a := apptest.New(t)
	d := a.DB
	project := d.Create("projects", map[string]any{"name": "p", "team_id": 0})
	environment := d.One("environments", "project_id=?", project.ID())
	r := d.Create("applications", map[string]any{"name": "test", "environment_id": environment.ID(), "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "git_repository": "https://git.example/org/demo.git", "git_branch": "main", "build_pack": "nixpacks"})
	settings := d.One("application_settings", "application_id=?", r.ID())
	d.Update(settings, map[string]any{"is_git_shallow_clone_enabled": true, "is_git_submodules_enabled": true, "is_git_lfs_enabled": true})
	o := Options{UUID: "git", OnServer: true, Commit: "0123456789abcdef0123456789abcdef01234567"}
	check := func(want []string, avoid ...string) {
		t.Helper()
		x, err := Import(t.Context(), a, r, o)
		if err != nil {
			t.Fatal(err)
		}
		for _, part := range want {
			if !strings.Contains(x.Commands, part) {
				t.Errorf("missing %q in %s", part, x.Commands)
			}
		}
		for _, part := range avoid {
			if strings.Contains(x.Commands, part) {
				t.Error("unexpected", part)
			}
		}
	}
	check([]string{"echo 'Fetching the commit.'", " --depth=1", "echo 'Updating submodules.'", `sed -i "s#[A-Za-z0-9._-]*@\(.*\):#https://\1/#g"`, "git lfs ls-files -n | grep -q .", "Downloading Git LFS objects.", "git lfs pull"}, "SKIP_SMUDGE")
	r.Set("git_https_username", "fixture")
	r.Set("git_https_password", "value")
	h := "http.https://git.example/.extraHeader=Authorization: Basic " + app.GitBasic(r) + "'"
	check([]string{h + " clone", h + " fetch", h + " submodule update", h + " lfs pull"}, "git config", "fixture:value")
	o.OnlyCheckout = true
	check([]string{"GIT_LFS_SKIP_SMUDGE=1", "--no-checkout"}, "lfs pull", "submodule update")
	o.OnlyCheckout = false
	r.Set("git_repository", "org/demo")
	for _, kind := range []string{"gitlab", "gitea"} {
		src := d.Create(kind+"_apps", map[string]any{"name": "fixture", "team_id": 0, "html_url": "https://git.example:8443", "api_url": "https://git.example:8443", "access_token": "fixture", "refresh_token": "next", "expires_at": store.Now().Unix() + 3600})
		r.Set("source_type", app.Class(src.T.Name))
		r.Set("source_id", src.ID())
		o.PullRequestID = 7
		o.Untrusted = false
		ref := map[string]string{"gitlab": "merge-requests", "gitea": "pull"}[kind] + "/7/head:pr-7-coolify"
		check([]string{"https://oauth2:fixture@git.example:8443/org/demo.git", ".insteadOf=git@git.example:", ".insteadOf=ssh://git@git.example/", ref, "submodule update --init --recursive"}, "git config")
		o.Untrusted = true
		check([]string{"http.https://git.example:8443/org/demo.git.extraHeader", ref, "IdentityFile=none"}, ".insteadOf=", "oauth2:fixture", "--recurse-submodules")
	}
}

func TestRepositoryLinks(t *testing.T) {
	db := apptest.New(t).DB
	src := db.Find("github_apps", 0)
	r := db.New("applications", map[string]any{"git_branch": "main", "base_directory": "/"})
	for _, tc := range []struct {
		key    any
		source *store.Row
		deploy bool
	}{
		{1, nil, true}, {1, src, true}, {nil, src, false}, {0, src, false}, {0, nil, true}, {nil, nil, false},
	} {
		r.Set("private_key_id", tc.key)
		if usesDeployKey(r, tc.source) != tc.deploy {
			t.Error(tc)
		}
	}
	const base = "https://git.example.com/org/repo"
	for _, tc := range []struct {
		raw    string
		source *store.Row
		url    string
	}{
		{"org/repo", src, "https://github.com/org/repo"},
		{"git@git.example.com:org/repo.git", nil, base},
		{"custom-user@git.example.com:2222/org/repo.git", nil, base},
		{"custom-user@git.example.com:org/repo.git", src, base},
		{"ssh://git@git.example.com:2222/org/repo.git", nil, base},
		{"https://user:fixture@git.example.com/org/repo.git", src, base},
	} {
		r.Set("git_repository", tc.raw)
		want := Links{tc.url + "/tree/main/", tc.url + "/commits/main", tc.url + "/settings/hooks", tc.url + "/commit/abc1234"}
		if got := RepositoryLinks(r, tc.source, "abc1234"); got != want {
			t.Error(got, want)
		}
	}
	for _, raw := range []string{"https://", "example.org/a/b", "git://example.org/a/b", "ftp://example.org/a/b", "org/repo"} {
		r.Set("git_repository", raw)
		if got := RepositoryLinks(r, nil, "abcd"); got != (Links{}) {
			t.Error(raw, got)
		}
	}
	for _, host := range []string{"bitbucket.org", "github.com"} {
		raw := "https://" + host + "/org/repo.git"
		r.Set("git_repository", raw)
		segment := "/commit/"
		if host == "bitbucket.org" {
			segment = "/commits/"
		}
		if got := RepositoryLinks(r, nil, "abc1234"); got != (Links{raw, raw, raw, strings.TrimSuffix(raw, ".git") + segment + "abc1234"}) {
			t.Error(got)
		}
		for _, bad := range []string{"main", "HEAD", "123", "abc1234?", "a/b", strings.Repeat("a", 65)} {
			if RepositoryLinks(r, nil, bad).Commit != "" {
				t.Error(bad)
			}
		}
	}
}

func TestRollbackCheckout(t *testing.T) {
	a := apptest.New(t)
	db := a.DB
	project := db.Create("projects", map[string]any{"team_id": 0, "name": "test"})
	r := db.Create("applications", map[string]any{"name": "demo", "environment_id": db.One("environments", "project_id=?", project.ID()).ID(), "destination_id": 0, "destination_type": app.Class("standalone_dockers"), "git_repository": "https://example.org/org/repo", "git_branch": "main", "git_commit_sha": "pinned", "build_pack": "dockerfile"})
	settings := db.One("application_settings", "application_id=?", r.ID())
	for _, shallow := range []bool{true, false} {
		db.Update(settings, map[string]any{"is_git_shallow_clone_enabled": shallow, "is_git_lfs_enabled": true, "is_git_submodules_enabled": true})
		for _, commit := range []string{"", strings.Repeat("a", 40), "HEAD", "test' value"} {
			c, err := Import(t.Context(), a, r, Options{UUID: "demo", OnServer: true, Commit: commit})
			if commit == "test' value" {
				if err == nil {
					t.Fatal("invalid checkout accepted")
				}
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			want := commit
			if want == "" {
				want = "pinned"
			}
			if strings.Contains(c.Commands, "checkout "+remote.Quote(want)) != (want != "HEAD") || strings.Contains(c.Commands, "fetch --depth=1 origin") != (shallow && want != "HEAD") {
				t.Error(shallow, commit)
			}
			for _, cmd := range []string{"git submodule update", "git lfs pull"} {
				if !strings.Contains(c.Commands, cmd) || !strings.Contains(c.Commands, "GIT_SSH_COMMAND=") {
					t.Error(cmd)
				}
			}
		}
	}
}

func TestPartialScan(t *testing.T) {
	a := apptest.New(t)
	r := a.DB.New("applications", map[string]any{"git_repository": "https://example.org/org/app", "git_branch": "main"})
	for _, failed := range []bool{false, true} {
		fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
			if strings.Contains(cmd, "cat-file blob") && failed {
				return remote.Result{Code: 1}
			}
			return remote.Result{Stdout: `{"dockerfiles":["Dockerfile"]}`}
		}}
		a.Remote = fake
		d, err := Detect(t.Context(), a, r, a.DB.Find("servers", 0), "/")
		calls := strings.Join(fake.Calls(), " ")
		if (err != nil) != failed || !failed && d.BuildPack() != "dockerfile" || !strings.Contains(calls, "--filter=blob:none") || !strings.Contains(calls, "--no-checkout") || !strings.Contains(calls, "rm -rf /tmp/") {
			t.Error(failed, d, err)
		}
	}
}

func TestPickerLimits(t *testing.T) {
	a := apptest.New(t)
	for _, tc := range []struct {
		table string
		pages int
	}{{"github_apps", 100}, {"gitlab_apps", 50}} {
		s := a.DB.New(tc.table, map[string]any{"api_url": "https://example.org"})
		if tc.table == "github_apps" {
			s.Set("is_public", true)
		} else {
			s.Set("refresh_token", "fixture")
			s.Set("expires_at", time.Now().Add(time.Hour).Unix())
		}
		for _, end := range []int{3, tc.pages} {
			requests := 0
			a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
				requests++
				if r.URL.Query().Get("page") != fmt.Sprint(requests) {
					t.Error(r.URL)
				}
				if requests == end && end == 3 {
					return 200, `[{"name":"last"}]`
				}
				return 200, "[" + strings.Repeat(`{"name":"main"},`, 99) + `{"name":"main"}]`
			})
			rows, err := Branches(t.Context(), a, s, "owner/repo")
			want := end * 100
			if end == 3 {
				want = 201
			}
			if err != nil || requests != end || len(rows) != want {
				t.Fatal(tc, requests, len(rows), err)
			}
		}
		if tc.table == "github_apps" {
			for _, tc := range []struct {
				items string
				page  int
				more  bool
			}{{"[]", 1, false}, {"[{}]", 1, true}, {"[{}]", 100, false}} {
				a.HTTP = apptest.HTTP(func(*http.Request) (int, string) {
					return 200, `{"total_count":1000000,"repositories":` + tc.items + "}"
				})
				if _, _, more, err := Repositories(t.Context(), a, s, tc.page); err != nil || more != tc.more {
					t.Fatal(tc, err)
				}
			}
		}
	}
}

func TestDetectionResults(t *testing.T) {
	for raw, pack := range map[string]string{"bad": "", "{}": "", "{\"dockerfiles\":\"Dockerfile\"}": "", `{"dockerfiles":["api/Dockerfile"]}`: "", `{"dockerfiles":["Dockerfile"]}`: "dockerfile", `{"dockerfiles":["Dockerfile"],"dockerComposeFiles":["deep/compose.yml","compose.yml"]}`: "dockercompose"} {
		if got := ParseDetection(raw).BuildPack(); got != pack {
			t.Error(raw, got)
		}
	}
	d := ParseDetection(`{"envFiles":{".env.example":"A=1",".env.template":null},"dockerfilePorts":{"Dockerfile":"3000","alt":null}}`)
	if len(d.EnvFiles) != 2 || *d.EnvFiles[".env.example"] != "A=1" || d.EnvFiles[".env.template"] != nil || *d.DockerfilePorts["Dockerfile"] != 3000 || d.DockerfilePorts["alt"] != nil {
		t.Fatal(d)
	}
	for _, bad := range []string{"0", "-1", "65536", `"3.5"`, `"3e3"`, "true"} {
		if ParseDetection(`{"dockerfilePorts":{"Dockerfile":` + bad + "}}").DockerfilePorts["Dockerfile"] != nil {
			t.Error(bad)
		}
	}
	a := apptest.New(t)
	fake := &apptest.Remote{}
	a.Remote = fake
	for _, base := range []string{"..", "./app", "ops/../api", "api;exit"} {
		if _, err := Detect(t.Context(), a, nil, nil, base); err == nil || len(fake.Calls()) > 0 {
			t.Error(base)
		}
	}
}

func TestScanBuildDirectory(t *testing.T) {
	for _, cmd := range []string{"git", "jq", "sh"} {
		if _, err := exec.LookPath(cmd); err != nil {
			t.Skip(cmd)
		}
	}
	dir := t.TempDir()
	run := func(script string, ok bool) string {
		cmd := exec.Command("sh", "-ec", script)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if (err == nil) != ok {
			t.Fatal(string(out), err)
		}
		return string(out)
	}
	run(`mkdir -p checkout/app/services
cd checkout
git init -q
echo 'EXPOSE 9000' >Dockerfile
printf 'FROM scratch\r\n  expose 8080/tcp\r\n' >app/Dockerfile
echo 'EXPOSE ${PORT}' >app/services/Dockerfile.worker
echo 'services: {}' >app/compose.yaml
echo 'SAFE=value' >app/.env.sample
echo 'NESTED=ignored' >app/services/.env.example
ln -s ../Dockerfile app/.env.example
git add .
git -c user.name=Test -c user.email=test@example.test -c commit.gpgsign=false commit -qm fixture`, true)
	scan := func(tree string) string {
		return "cd checkout; " + strings.NewReplacer("@GIT@", "git", "@TREE@", tree).Replace(scanFiles)
	}
	d := ParseDetection(run(scan("HEAD:app"), true))
	if strings.Join(d.Dockerfiles, ",") != "Dockerfile,services/Dockerfile.worker" || strings.Join(d.DockerComposeFiles, ",") != "compose.yaml" || len(d.EnvFiles) != 1 || *d.EnvFiles[".env.sample"] != "SAFE=value\n" || *d.DockerfilePorts["Dockerfile"] != 8080 || d.DockerfilePorts["services/Dockerfile.worker"] != nil {
		t.Fatal(d)
	}
	run(scan("HEAD:missing"), false)
}

func TestDeploymentKeyPaths(t *testing.T) {
	a := apptest.New(t)
	r := a.DB.New("applications", map[string]any{"git_repository": "git@example.org:team/repo", "git_branch": "main"})
	for _, key := range []any{nil, 0} {
		r.Set("private_key_id", key)
		for _, host := range []bool{true, false} {
			for _, ls := range []bool{true, false} {
				c, err := build(t.Context(), a, r, Options{UUID: "job", OnServer: host, PullRequestID: 3}, ls)
				const path = "/root/.ssh/id_rsa_coolify_job"
				if err != nil || strings.Contains(c.Commands, path) != (key != nil) || strings.Contains(c.Commands, "trap ") != host || key != nil && (!strings.Contains(c.Commands, "chmod 600 "+path) || host && !strings.Contains(c.Commands, "rm -f "+path) || !ls && strings.Count(c.Commands, "-i "+path) < 2) {
					t.Errorf("host=%t ls=%t key=%v err=%v", host, ls, key, err)
				}
			}
		}
	}
}

// The setup runs here in a temporary home, with an ssh that knows accept-new or not.
func TestSSHSetupOnServer(t *testing.T) {
	db := apptest.New(t).DB
	for _, current := range []bool{true, false} {
		dir := t.TempDir()
		code := "#!/bin/sh\nexit 1\n"
		if current {
			code = "#!/bin/sh\n"
		}
		for name, body := range map[string]string{"ssh": code, "root/.ssh/config": "Host internal-git\n    ProxyCommand nc proxy 22\n", "ssh_config": "Host *\n    SendEnv LANG\n"} {
			file := filepath.Join(dir, name)
			if err := errors.Join(os.MkdirAll(filepath.Dir(file), 0o700), os.WriteFile(file, []byte(body), 0o700)); err != nil {
				t.Fatal(err)
			}
		}
		script := SSHSetup(db, "test-uuid", "", true)
		if strings.Contains(script, "\n") {
			t.Error("the setup is not one shell line")
		}
		cmd := exec.Command("/bin/sh", "-c", strings.NewReplacer("/root/", dir+"/root/", "/etc/ssh/", dir+"/").Replace(script))
		cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatal(string(out), err)
		}
		raw, err := os.ReadFile(filepath.Join(dir, "root/.ssh/coolify_git_test-uuid.config"))
		if err != nil {
			t.Fatal(err)
		}
		got := string(raw)
		if current {
			if !strings.Contains(SSHSetup(db, "test-uuid", "", false), encoded(got)) || !strings.Contains(got, "StrictHostKeyChecking accept-new") {
				t.Error("not the config of the helper", got)
			}
			continue
		}
		if !strings.HasPrefix(got, "Host *\n    StrictHostKeyChecking yes\n    UserKnownHostsFile /root/.ssh/coolify_git_test-uuid.known_hosts\n    HashKnownHosts no\n") || strings.Contains(got, "accept-new") || strings.Contains(got, "Include") {
			t.Error(got)
		}
		if own, system := strings.Index(got, "Host internal-git"), strings.Index(got, "SendEnv LANG"); own < 0 || system < own {
			t.Error("the settings of the server are missing or in the wrong order", got)
		}
	}
}
