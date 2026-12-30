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

	"jangada/internal/apptest"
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
