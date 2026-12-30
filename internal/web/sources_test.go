package web

import (
	"jangada/internal/app"
	"jangada/internal/apptest"
	"jangada/internal/remote"
	"jangada/internal/sshkey"
	"jangada/internal/store"
	"strings"
	"testing"
)

func TestGitSources(t *testing.T) {
	x := start(t)
	root := x.root()
	root.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	other := x.login(x.user("outside@example.com").Str("email"), rootPassword)
	root.sees("/sources", "Add GitHub App", "Manual setup", "GitLab", "Gitea", "Bitbucket")
	pages := x.resources()
	for _, kind := range []string{"application", "database", "service"} {
		root.sees(pages[kind]+"/webhooks", "/deploy?uuid=")
	}
	d := x.app.DB
	a := d.One("applications", "")
	d.Update(a, body{"build_pack": "nixpacks", "git_repository": "org/demo"})
	root.sees(pages["application"]+"/webhooks", "github/events/manual", "bitbucket/events/manual")
	for _, provider := range []string{"github", "gitlab", "gitea", "bitbucket"} {
		field := "manual_webhook_secret_" + provider
		root.must("POST", "/ui/applications/"+a.UUID()+"/webhooks/"+provider, nil)
		secret := d.Find("applications", a.ID()).Str(field)
		if len(secret) != 40 {
			t.Fatal("secret not saved")
		}
		root.sees(pages["application"]+"/webhooks", secret)
		if status, html := other.open(pages["application"] + "/webhooks"); status != 404 || strings.Contains(html, secret) {
			t.Fatal("foreign user sees secret")
		}
		root.must("PATCH", "/v1/applications/"+a.UUID(), body{field: "updated-fixture-1234"})
	}
	otherProject := other.must("POST", "/v1/projects", body{"name": "other-project"})["uuid"].(string)
	otherEnv := d.One("environments", "project_id=?", d.ByUUID("projects", otherProject).ID())
	for _, provider := range gitProviders {
		data := body{"name": "Demo", "html_url": "https://git.example.com"}
		if provider != "github" {
			data["client_id"] = "client"
			data["client_secret"] = "fixture-hidden"
		}
		result := root.must("POST", "/ui/sources/"+provider, data)
		id := store.String(result["uuid"])
		path := "/source/" + provider + "/" + id
		if id == "" {
			t.Fatal("missing uuid")
		}
		url := "/ui/sources/" + provider + "/" + id
		src := d.ByUUID(provider+"_apps", id)
		d.Update(a, body{"source_id": src.ID(), "source_type": app.Class(src.T.Name)})
		for _, tab := range []string{"", "/resources", "/permissions", "/danger"} {
			root.sees(path+tab, "Demo")
			if status, html := other.open(path + tab); status != 404 || strings.Contains(html, "fixture-hidden") {
				t.Fatal("foreign source", status)
			}
		}
		root.sees(path+"/resources", "web")
		d.Update(src, body{"is_system_wide": true})
		own := d.Create("applications", body{"name": "other-app", "source_id": src.ID(), "source_type": app.Class(src.T.Name), "environment_id": otherEnv.ID(), "destination_id": 0, "destination_type": a.Get("destination_type"), "build_pack": "dockerimage", "git_repository": "", "git_branch": ""})
		other.sees(path+"/resources", "other-app")
		if _, html := other.open(path + "/resources"); strings.Contains(html, a.UUID()) || strings.Contains(html, "fixture-hidden") {
			t.Fatal("foreign application or secret")
		}
		if _, html := root.open(path + "/resources"); strings.Contains(html, "other-app") {
			t.Fatal("foreign application")
		}
		d.Update(own, body{"source_id": nil, "source_type": nil})
		d.Update(src, body{"is_system_wide": false})
		if status, _ := other.send("PATCH", url, body{"name": "other"}); status != 404 {
			t.Fatal(status)
		}
		root.must("PATCH", url, body{"name": "Updated"})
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
