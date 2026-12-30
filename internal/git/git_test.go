package git

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"jangada/internal/sshkey"
	"jangada/internal/store"
	"net/http"
	"strings"
	"testing"
	"time"

	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/remote"
)

func TestURLs(t *testing.T) {
	for _, c := range []struct {
		input, repo string
		port        int
	}{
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
		s := a.DB.Create(table, map[string]any{"name": "source", "team_id": 0, "api_url": "https://git.example", "html_url": "https://git.example", "refresh_token": "old", "organization": "Org"})
		if table == "gitlab_apps" {
			a.DB.Update(s, map[string]any{"group_name": "Org"})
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
			return 200, `[{"owner":{"login":"org"},"namespace":{"full_path":"org/sub"}},{"owner":{"login":"other"}}]`
		})
		for range 2 {
			items, n, _, err := Repositories(t.Context(), a, s, 1)
			if err != nil || len(items) != 1 || n != 1 {
				t.Fatal(items, n, err)
			}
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
	check(s, false, 2)
	check(a.DB.Find("github_apps", s.ID()), false, 4)
	s.Set("installation_id", 3)
	check(s, false, 5)
	for k, v := range s.Local.(installationTokens) {
		v.expires = time.Time{}
		s.Local.(installationTokens)[k] = v
	}
	check(s, false, 6)
	if strings.Contains(string(store.AppendJSON(nil, s)), "fixture-") {
		t.Fatal("cached token serialized")
	}
	s.Set("installation_id", 4)
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) { requests++; return 404, `{"message":"Not Found"}` })
	if _, err := Token(t.Context(), a, s, false); err == nil || !strings.Contains(err.Error(), "installation 4 was not found") || requests != 7 {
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
