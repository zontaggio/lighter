package web

import (
	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/remote"
	"jangada/internal/sshkey"
	"jangada/internal/store"
	"net/http"
	"strings"
	"testing"
)

func TestGitSources(t *testing.T) {
	x := start(t)
	root := x.root()
	root.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	other := x.login(x.user("outside@example.com").Str("email"), rootPassword)
	root.sees("/sources", "Add GitHub App", "Manual setup", "GitLab", "Gitea", "Bitbucket", "https://gitea.com")
	pages := x.resources()
	for _, kind := range []string{"application", "database", "service"} {
		root.sees(pages[kind]+"/webhooks", "/deploy?uuid=")
	}
	d := x.app.DB
	a := d.One("applications", "")
	d.Update(a, body{"build_pack": "nixpacks", "git_repository": "org/demo"})
	root.sees(pages["application"]+"/webhooks", "github/events/manual", "bitbucket/events/manual")
	action := "/ui/applications/" + a.UUID() + "/webhooks/"
	root.refused(422, "Unknown webhook provider", "POST", action+"unknown", nil)
	u := x.user("viewer@example.com")
	d.Exec("INSERT INTO team_user (team_id,user_id,role) VALUES (0,?,'member')", u.ID())
	member := x.login(u.Str("email"), rootPassword)
	member.must("POST", "/ui/team/switch", body{"team": 0})
	member.refused(403, "", "POST", action+"github", nil)
	if _, html := member.open(pages["application"] + "/webhooks"); strings.Contains(html, action) {
		t.Fatal("member can generate secrets")
	}
	previous := map[string]string{}
	for _, provider := range []string{"github", "gitlab", "gitea", "bitbucket"} {
		field := "manual_webhook_secret_" + provider
		root.must("POST", "/ui/applications/"+a.UUID()+"/webhooks/"+provider, nil)
		secret := d.Find("applications", a.ID()).Str(field)
		if len(secret) != 40 {
			t.Fatal("secret not saved")
		}
		for key, value := range previous {
			if d.Find("applications", a.ID()).Str(key) != value {
				t.Fatal("changed unrelated secret")
			}
		}
		root.sees(pages["application"]+"/webhooks", secret)
		if status, html := other.open(pages["application"] + "/webhooks"); status != 404 || strings.Contains(html, secret) {
			t.Fatal("foreign user sees secret")
		}
		root.must("PATCH", "/v1/applications/"+a.UUID(), body{field: "updated-fixture-1234"})
		previous[field] = "updated-fixture-1234"
	}
	otherProject := other.must("POST", "/v1/projects", body{"name": "other-project"})["uuid"].(string)
	otherEnv := d.One("environments", "project_id=?", d.ByUUID("projects", otherProject).ID())
	for _, provider := range gitProviders {
		data := body{"name": "Demo", "html_url": "https://git.example.com"}
		if provider != "github" {
			data["client_id"] = "client"
			data["client_secret"] = "fixture-hidden"
		}
		if provider == "gitea" {
			data["organization"] = "acme"
		}
		result := root.must("POST", "/ui/sources/"+provider, data)
		id := store.String(result["uuid"])
		path := "/source/" + provider + "/" + id
		if id == "" {
			t.Fatal("missing uuid")
		}
		url := "/ui/sources/" + provider + "/" + id
		if provider == "gitea" {
			root.sees("/sources", "Gitea · acme", path)
		}
		src := d.ByUUID(provider+"_apps", id)
		d.Update(a, body{"source_id": src.ID(), "source_type": app.Class(src.T.Name)})
		for _, tab := range []string{"", "/resources", "/permissions", "/danger"} {
			root.sees(path+tab, "Demo")
			if status, html := other.open(path + tab); status != 404 || strings.Contains(html, "fixture-hidden") {
				t.Fatal("foreign source", status)
			}
		}
		root.sees(path+"/resources", "web")
		if provider == "github" {
			root.sees(pages["application"]+"/webhooks", "Managed by your Git App", path)
		} else {
			root.sees(pages["application"]+"/webhooks", "/webhooks/source/"+provider+"/events", path)
			d.Update(src, body{"access_token": "stored", "refresh_token": "renew"})
			root.must("PATCH", url, body{"client_id": "client", "client_secret": ""})
			saved := d.ByUUID(provider+"_apps", id)
			if saved.Str("access_token") != "stored" || saved.Str("client_secret") != "fixture-hidden" {
				t.Error("ordinary save lost credentials")
			}
			if saved.Int("custom_port") != 22 || saved.Str("custom_user") != "git" || provider == "gitea" && len(saved.Str("webhook_secret")) != 32 {
				t.Error("source defaults")
			}
		}
		d.Update(src, body{"is_system_wide": true})
		if provider != "github" {
			calls := 0
			x.app.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
				calls++
				if strings.HasSuffix(req.URL.Path, "/user") {
					return 200, `{"login":"provider-owner","username":"provider-owner"}`
				}
				return 200, `{"access_token":"fresh","refresh_token":"new"}`
			})
			other.refused(404, "", "POST", url+"/test", nil)
			d.Update(src, body{"is_system_wide": false})
			member.refused(403, "", "POST", url+"/test", nil)
			if calls != 0 || d.Find(src.T.Name, src.ID()).Str("access_token") != "stored" {
				t.Fatal("unauthorized token refresh")
			}
			root.sees(path, "Test connection")
			if result := root.must("POST", url+"/test", nil); result["toast"] != "Connection successful! Authenticated as: provider-owner" || calls != 2 || d.Find(src.T.Name, src.ID()).Str("access_token") != "fresh" {
				t.Fatal(result, calls)
			}
			d.Update(src, body{"is_system_wide": true})
		}
		foreignApp := d.Create("applications", body{"name": "other-app", "source_id": src.ID(), "source_type": app.Class(src.T.Name), "environment_id": otherEnv.ID(), "destination_id": 0, "destination_type": a.Get("destination_type"), "build_pack": "dockerimage", "git_repository": "", "git_branch": ""})
		other.sees(path+"/resources", "other-app")
		if _, html := other.open(path + "/resources"); strings.Contains(html, a.UUID()) || strings.Contains(html, "fixture-hidden") {
			t.Fatal("foreign application or secret")
		}
		if _, html := root.open(path + "/resources"); strings.Contains(html, "other-app") {
			t.Fatal("foreign application")
		}
		d.Update(foreignApp, body{"source_id": nil, "source_type": nil})
		d.Update(src, body{"is_system_wide": false})
		if status, _ := other.send("PATCH", url, body{"name": "other"}); status != 404 {
			t.Fatal(status)
		}
		if provider != "github" && src.Str("api_url") != "https://git.example.com"+map[string]string{"gitlab": "/api/v4", "gitea": "/api/v1"}[provider] {
			t.Fatal(src.Str("api_url"))
		}
		data["is_system_wide"] = true
		other.refused(403, "instance administrators", "POST", "/ui/sources/"+provider, data)
		delete(data, "is_system_wide")
		own := other.must("POST", "/ui/sources/"+provider, data)
		other.refused(403, "instance administrators", "PATCH", "/ui/sources/"+provider+"/"+store.String(own["uuid"]), body{"is_system_wide": true})
		root.must("PATCH", url, body{"is_system_wide": true})
		if !d.ByUUID(provider+"_apps", id).Bool("is_system_wide") {
			t.Fatal("system-wide flag not saved")
		}
		if status, html := other.open(path); status != 200 || strings.Contains(html, "fixture-hidden") {
			t.Fatal("shared source", status)
		}
		root.must("PATCH", url, body{"name": "Updated", "is_system_wide": false})
		root.sees(path, "Updated")
		if status, _ := root.send("DELETE", url, nil); status != 409 {
			t.Fatal(status)
		}
		d.Update(a, body{"source_id": nil, "source_type": nil})
		root.must("DELETE", url, nil)
	}
}

func TestGitHostReview(t *testing.T) {
	x := start(t)
	b := x.root()
	page := x.resources()["application"] + "/git-host-keys"
	d := x.app.DB
	a := d.One("applications", "")
	d.Update(a, body{"build_pack": "nixpacks", "git_repository": "git@self.example.com:2222/team/project"})
	path := "/ui/applications/" + a.UUID() + "/git-host-keys"
	b.sees(page, "Fetch current host key")
	_, pub, err := sshkey.Generate(0)
	if err != nil {
		t.Fatal(err)
	}
	line := "[self.example.com]:2222 " + strings.Join(strings.Fields(pub)[:2], " ")
	x.app.Remote = &apptest.Remote{Reply: func(text string) remote.Result {
		if !strings.Contains(text, "-p 2222 -- 'self.example.com'") || !strings.Contains(text, "--network ") {
			t.Error(text)
		}
		return remote.Result{Stdout: line + "\nother.example.com " + pub}
	}}
	result := b.must("POST", path+"/fetch", nil)
	if result["knownHosts"] != line || !d.Find("applications", a.ID()).Blank("git_ssh_known_hosts") {
		t.Fatal("scan accepted without confirmation", result)
	}
	b.must("PATCH", path, body{"git_ssh_known_hosts": line})
	b.sees(page, "[self.example.com]:2222")
	b.refused(422, "Invalid SSH", "PATCH", path, body{"git_ssh_known_hosts": "invalid"})
	b.must("PATCH", path, body{"git_ssh_known_hosts": ""})
	if !d.Find("applications", a.ID()).Blank("git_ssh_known_hosts") {
		t.Fatal("host key not removed")
	}
}

func TestPublicWebhook(t *testing.T) {
	a := apptest.New(t)
	for origin, want := range map[string]bool{"": false, "http://localhost": false, "http://localhost:8000": false, "http://coolify.localhost": false, "http://127.0.0.1:8000": false, "http://192.168.1.10:8000": false, "http://[::1]:8000": false, "https://coolify.example.org": true, "http://8.8.8.8:8000": true} {
		a.URL = origin
		if publicWebhook(a) != want {
			t.Error(origin)
		}
	}
	a.URL = "http://localhost"
	for key, value := range map[string]string{"fqdn": "https://example.org", "public_ipv4": "203.0.113.10", "public_ipv6": "2001:db8::1"} {
		a.UpdateSettings(body{key: value})
		if !publicWebhook(a) {
			t.Error(key)
		}
		a.UpdateSettings(body{key: nil})
	}
}

func TestSourceEdits(t *testing.T) {
	x := start(t)
	b := x.root()
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	d := x.app.DB
	for provider, suffix := range map[string]string{"github": "", "gitea": "/api/v1", "gitlab": "/api/v4"} {
		path := "/ui/sources/" + provider
		out := b.must("POST", path, body{"name": "Example", "html_url": "https://" + provider + ".com"})
		r := d.ByUUID(provider+"_apps", store.String(out["uuid"]))
		path += "/" + r.UUID()
		if out["redirect"] != "/source/"+provider+"/"+r.UUID() || r.Bool("is_system_wide") || r.Int("team_id") != 0 {
			t.Fatal(out)
		}
		if provider == "github" {
			if r.Str("api_url") != "https://api.github.com" || r.Str("custom_user") != "git" || r.Int("custom_port") != 22 {
				t.Fatal("GitHub defaults")
			}
			b.must("PATCH", path, body{"organization": "example", "custom_user": "deploy", "custom_port": 2222})
			r = d.Find("github_apps", r.ID())
			if r.Str("organization") != "example" || r.Int("custom_port") != 2222 || r.Str("custom_user") != "deploy" {
				t.Fatal("SSH settings")
			}
		} else {
			b.sees(store.String(out["redirect"]), "Git host URL")
			d.Update(r, body{"client_secret": "old", "access_token": "old", "refresh_token": "old"})
			patch := body{"html_url": "https://git.example.org/"}
			b.refused(422, "new client secret", "PATCH", path, patch)
			patch["client_secret"] = "replacement"
			b.must("PATCH", path, patch)
			r = d.Find(provider+"_apps", r.ID())
			if r.Str("api_url") != "https://git.example.org"+suffix || r.Str("client_secret") != "replacement" || !r.Blank("access_token") || !r.Blank("refresh_token") {
				t.Fatal(provider)
			}
		}
		if b.must("DELETE", path, nil)["redirect"] != "/sources" || d.Find(provider+"_apps", r.ID()) != nil {
			t.Fatal("incomplete source retained")
		}
	}
}

func TestPrivateBranchForm(t *testing.T) {
	x := start(t)
	b := x.root()
	d := x.app.DB
	page := strings.Split(x.resources()["application"], "/application/")[0] + "/new?type=private-"
	d.Exec("UPDATE server_settings SET is_usable=1,is_reachable=1")
	key, _, err := sshkey.Generate(2048)
	if err != nil {
		t.Fatal(err)
	}
	k := d.Create("private_keys", body{"name": "test", "team_id": 0, "private_key": key})
	const repos = `[{"id":777,"owner":{"login":"org"},"name":"demo","full_name":"org/demo","default_branch":"stable"}]`
	x.app.HTTP = apptest.HTTP(func(r *http.Request) (int, string) {
		switch r.URL.Path {
		case "/app/installations/123/access_tokens":
			return 201, `{"token":"fixture"}`
		case "/installation/repositories":
			return 200, `{"repositories":` + repos + "}"
		case "/api/v1/user/repos":
			return 200, repos
		case "/repos/org/demo/branches", "/api/v1/repos/org/demo/branches":
			return 200, `[{"name":"stable"},{"name":"feature/x"}]`
		case "/repos/org/demo", "/api/v1/repos/org/demo":
			return 200, `{"id":777,"owner":{"login":"org"}}`
		}
		t.Error(r.URL.Path)
		return 404, "{}"
	})
	for _, p := range []string{"github", "gitea"} {
		attrs := body{"team_id": 0, "name": "source", "is_public": false, "html_url": "https://github.com", "api_url": "https://api.github.com"}
		if p == "github" {
			attrs["app_id"] = 5
			attrs["installation_id"] = 123
			attrs["private_key_id"] = k.ID()
		} else {
			attrs["html_url"] = "https://git.example.com"
			attrs["api_url"] = "https://git.example.com/api/v1"
			attrs["access_token"] = "fixture"
			attrs["refresh_token"] = "fixture"
			attrs["expires_at"] = store.Now().Unix() + 3600
		}
		src := d.Create(p+"_apps", attrs)
		path := page + p + "-app&source=" + src.UUID()
		b.sees(path, "org/demo")
		b.sees(path+"&repository=org/demo", "stable", "feature/x", "Base Directory")
		in := body{"project_uuid": d.One("projects", "name='sea'").UUID(), "environment_name": "production", "server_uuid": d.Find("servers", 0).UUID(), p + "_app_uuid": src.UUID(), "git_repository": "org/demo", "git_branch": "feature/x", "base_directory": "/web", "build_pack": "nixpacks", "ports_exposes": "3000", "autogenerate_domain": false}
		out := b.must("POST", "/v1/applications/private-"+p+"-app", in)
		r := d.ByUUID("applications", store.String(out["uuid"]))
		if r.Str("git_branch") != "feature/x" || r.Str("base_directory") != "/web" || r.Int("repository_project_id") != 777 || r.Int("source_id") != src.ID() || r.Str("source_type") != app.Class(p+"_apps") {
			t.Fatal(p)
		}
	}
}

func TestGitHubConnection(t *testing.T) {
	x := start(t)
	b := x.root()
	d := x.app.DB
	r := d.Create("github_apps", body{"name": "local", "team_id": 0, "html_url": "https://github.com", "api_url": "https://api.github.com", "is_public": false})
	path := "/ui/sources/github/" + r.UUID()
	b.refused(422, "App ID", "POST", path+"/test", nil)
	key, _, err := sshkey.Generate(2048)
	if err != nil {
		t.Fatal(err)
	}
	k := d.Create("private_keys", body{"team_id": 0, "name": "signing", "private_key": key})
	creds := "/v1/github-apps/" + r.Str("id")
	b.must("PATCH", creds, body{"app_id": 5, "private_key_uuid": k.UUID()})
	b.refused(422, "Install", "POST", path+"/test", nil)
	b.must("PATCH", creds, body{"installation_id": 123})
	b.sees("/sources", "Connected")
	b.sees("/source/github/"+r.UUID(), "Installation credentials", "Test connection", "Sync GitHub App name", k.UUID())
	x.app.HTTP = apptest.HTTP(func(req *http.Request) (int, string) {
		switch req.URL.Path {
		case "/app":
			return 200, `{"slug":"synced"}`
		case "/app/installations/123/access_tokens":
			return 201, `{"token":"fixture"}`
		}
		t.Error(req.URL.Path)
		return 404, "{}"
	})
	b.must("POST", path+"/test", nil)
	b.must("POST", path+"/sync-name", nil)
	if d.Find("github_apps", r.ID()).Str("name") != "synced" || d.Find("private_keys", k.ID()).Str("name") != "github-app-synced" {
		t.Fatal("name sync failed")
	}
	d.Update(k, body{"team_id": d.Create("teams", body{"name": "other"}).ID()})
	b.refused(404, "Private key", "PATCH", creds, body{"private_key_uuid": k.UUID()})
	b.refused(422, "private key", "POST", path+"/sync-name", nil)
}
