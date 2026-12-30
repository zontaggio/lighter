package web

import (
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/apptest"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/service"
)

func TestServicePages(t *testing.T) {
	x := start(t)
	x.app.Remote = &apptest.Remote{}
	url := x.resources()["service"]
	b := x.root()
	db := x.app.DB
	r := db.One("services", "name='blog'")
	path := "/v1/services/" + r.UUID()
	b.sees(strings.Split(url, "/service/")[0]+"/new", "One-click Services", "Docker Compose Empty")
	b.sees(url+"/compose", "Docker Compose", "nginx")
	b.refused(422, "services section", "POST", "/ui/compose/check", body{"docker_compose_raw": "name: blog"})
	raw := "services:\n  site:\n    image: nginx\n    expose: [8080]\n  data:\n    image: redis:7\n"
	b.must("POST", "/ui/compose/check", body{"docker_compose_raw": raw})
	b.must("PATCH", path, body{"docker_compose_raw": base64.StdEncoding.EncodeToString([]byte(raw)), "connect_to_docker_network": true})
	b.sees(url, "Containers", "nginx", "redis:7")
	b.sees(url+"/domains", "Required port: 8080", "Generate Domain for site")
	site := db.One("service_applications", "service_id=? AND name='site'", r.ID())
	data := db.One("service_databases", "service_id=?", r.ID())
	for _, id := range []string{site.UUID(), data.UUID()} {
		for _, suffix := range []string{"", "/advanced"} {
			b.redirects(url+"/"+id+suffix, url)
		}
	}
	b.redirects(url+"/import-backup/"+data.UUID(), url+"/database-backups")
	b.redirects(url+"/"+data.UUID()+"/import", url+"/database-backups")
	b.sees(url+"/container/"+site.UUID(), "Restart site", "nginx", "max_restart_count", "traefik_certificate_resolver")
	b.sees(url+"/container/"+data.UUID(), "Restart data", "public_port")
	b.refused(422, "public_port_timeout", "PATCH", path+"/databases/"+data.UUID(), body{"public_port_timeout": 0})
	b.must("PATCH", path+"/databases/"+data.UUID(), body{"public_port": 23456, "public_port_timeout": 1})
	b.sees(url+"/container/"+data.UUID(), "23456")
	db.Update(data, body{"is_public": true, "public_port": 23456})
	host := db.Find("servers", r.Int("server_id"))
	old := host.Str("ip")
	for ip, want := range map[string]string{"203.0.113.10": "203.0.113.10", "2a01:4f8::1": "[2a01:4f8::1]", "[2a01:4f8::1]": "[2a01:4f8::1]"} {
		db.Update(host, body{"ip": ip})
		b.sees(url+"/container/"+data.UUID(), want+":23456")
	}
	db.Update(host, body{"ip": old})
	db.Update(data, body{"is_public": false})
	edit := path + "/applications/" + site.UUID()
	db.Update(site, body{"restart_limit_reached": true, "restart_count": 10})
	for _, bad := range []any{-1, 1.5, "unlimited"} {
		b.refused(422, "max_restart_count", "PATCH", edit, body{"max_restart_count": bad})
	}
	b.refused(422, "traefik_certificate_resolver", "PATCH", edit, body{"traefik_certificate_resolver": "bad resolver"})
	b.refused(422, "image", "PATCH", edit, body{"image": ""})
	for _, v := range []any{"letsencrypt", "custom-name", nil} {
		b.must("PATCH", edit, body{"traefik_certificate_resolver": v, "max_restart_count": 0})
		saved := db.Find("service_applications", site.ID())
		if saved.Int("max_restart_count") != 0 || saved.Bool("restart_limit_reached") || saved.Int("restart_count") != 0 || saved.Get("traefik_certificate_resolver") != v {
			t.Fatal("service settings", v)
		}
	}
	for _, key := range []string{"domainRows", "dnsValidationEnabled"} {
		b.refused(422, key, "PATCH", edit, body{key: false})
	}
	b.refused(422, "Required port", "PATCH", edit, body{"url": "https://blog.example.org:9000"})
	b.must("PATCH", edit, body{"url": "https://blog.example.org"})
	b.refused(409, "conflicts", "PATCH", edit, body{"url": "http://web.example.com:8080"})
	b.must("PATCH", edit, body{"url": "https://blog.example.org:8080", "human_name": "Reader"})
	b.sees(url+"/domains", "https://blog.example.org:8080")
	const domain = "https://blog.example.org"
	// Seed an older row without invoking today's URL normalization hook.
	db.Exec("UPDATE service_applications SET fqdn=? WHERE id=?", domain+":3000", site.ID())
	b.sees(url+"/domains", domain+":8080")
	db.Exec("UPDATE service_applications SET domain_port_overrides=NULL WHERE id=?", site.ID())
	b.must("PATCH", edit, body{"description": "New description"})
	saved := db.Find(site.T.Name, site.ID())
	if saved.Str("fqdn") != domain || service.URL(saved) != domain+":3000" {
		t.Fatal("lost legacy service port")
	}
	service.ConfigurationChanged(x.app, r, true)
	b.must("PATCH", edit, body{"noindex_domains": []string{domain + ":3000"}})
	if !service.ConfigurationChanged(x.app, db.Find("services", r.ID()), false) {
		t.Fatal("noindex was not marked pending")
	}
	b.sees(url+"/domains", domain+":3000")
	b.sees(url+"/container/"+site.UUID(), "Reader")
	u := x.user("service-member@example.org")
	db.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", u.ID())
	member := x.login(u.Str("email"), rootPassword)
	member.must("POST", "/ui/team/switch", body{"team": 0})
	member.refused(403, "", "PATCH", edit, body{"max_restart_count": 12, "traefik_certificate_resolver": "other"})
	member.refused(403, "", "PATCH", path, body{"connect_to_docker_network": false})
	action := "/ui/services/" + r.UUID() + "/container/"
	b.must("POST", action+site.UUID()+"/convert", nil)
	moved := db.One("service_databases", "service_id=? AND name='site'", r.ID())
	b.sees(url+"/container/"+moved.UUID(), "Convert to application")
	b.must("POST", action+moved.UUID()+"/convert", nil)
	site = db.One("service_applications", "service_id=? AND name='site'", r.ID())
	b.sees(url+"/container/"+site.UUID(), "Reader", "Delete container")
	b.refused(423, "Confirm your password", "DELETE", action+data.UUID(), nil)
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	b.must("DELETE", action+data.UUID(), nil)
	if db.Find("service_databases", data.ID()) != nil {
		t.Fatal("database remains")
	}
	other := x.login(x.user("outsider@example.org").Str("email"), rootPassword)
	if status, _ := other.open(url + "/container/" + site.UUID()); status != 404 {
		t.Fatal(status)
	}
}

func TestServiceCreation(t *testing.T) {
	x := start(t)
	x.app.Remote = &apptest.Remote{}
	env := strings.Split(x.resources()["service"], "/service/")[0]
	b := x.root()
	db := x.app.DB
	project := db.One("projects", "name='sea'")
	e := db.One("environments", "project_id=?", project.ID())
	db.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1")
	b.sees(env, "New resource")
	b.sees(env+"/new?type=compose", "Docker Compose")
	b.sees(env+"/new?type=service&template=grafana", "Grafana")
	fields := body{"server_uuid": db.Find("servers", 0).UUID(), "project_uuid": project.UUID(), "environment_uuid": e.UUID(), "type": "grafana"}
	fields["connect_to_docker_network"] = "not a boolean"
	b.refused(422, "connect_to_docker_network", "POST", "/v1/services", fields)
	fields["connect_to_docker_network"] = true
	id := b.must("POST", "/v1/services", fields)["uuid"].(string)
	if !db.ByUUID("services", id).Bool("connect_to_docker_network") {
		t.Error("missing template network")
	}
	url := env + "/service/" + id
	b.sees(url, "Admin Password")
	b.must("PATCH", "/ui/services/"+id+"/fields", body{"group": "Grafana", "SERVICE_PASSWORD_GRAFANA": "savedsecret", "OTHER_KEY": "forged", "rules": "declined", "isLocked": true})
	b.refused(422, "SERVICE_PASSWORD_GRAFANA", "PATCH", "/ui/services/"+id+"/fields", body{"group": "Grafana", "SERVICE_PASSWORD_GRAFANA": "", "isLocked": true, "rules": "nullable"})
	if db.One("environment_variables", "key='SERVICE_PASSWORD_GRAFANA'").Str("value") != "savedsecret" || db.Exists("environment_variables", "key='OTHER_KEY'") {
		t.Fatal("extra fields")
	}
	delete(fields, "type")
	bad := base64.StdEncoding.EncodeToString([]byte("services: ["))
	fields["docker_compose_raw"] = bad
	b.refused(422, "", "POST", "/v1/services", fields)
	b.refused(422, "", "PATCH", "/v1/services/"+id, body{"docker_compose_raw": bad})
	if db.ByUUID("services", id).Str("docker_compose_raw") == "services: [" {
		t.Error("invalid change persisted")
	}
	fields["docker_compose_raw"] = base64.StdEncoding.EncodeToString([]byte("# source comment\nservices:\n  web:\n    image: nginx\n"))
	id = b.must("POST", "/v1/services", fields)["uuid"].(string)
	r := db.ByUUID("services", id)
	if !strings.Contains(r.Str("docker_compose_raw"), "# source comment") || !r.Bool("connect_to_docker_network") {
		t.Error("missing compose network")
	}
	p := db.One("service_applications", "service_id=?", r.ID())
	url = env + "/service/" + id
	at := url + "/container/" + p.UUID()
	path := "/v1/services/" + id
	b.sees(at, "Persistent Storage", "Restart web")
	b.sees(url+"/storages", "Add File")
	b.must("POST", path+"/storages", body{"resource_uuid": p.UUID(), "type": "file", "mount_path": "/config.txt", "content": "hello"})
	b.sees(at, "/config.txt", "View file content")
	file := db.One("local_file_volumes", "mount_path='/config.txt'")
	at += "?file=" + file.UUID()
	b.sees(at, "hello")
	x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		switch {
		case strings.Contains(cmd, "base=$(resolve"):
			return remote.Result{Stdout: "OK"}
		case strings.Contains(cmd, "state=missing"):
			return remote.Result{Stdout: "1:file"}
		}
		return remote.Result{}
	}}
	b.must("PATCH", path+"/storages", body{"uuid": file.UUID(), "type": "file", "content": "updated"})
	b.sees(at, "updated")
	db.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1")
	b.must("POST", path+"/applications/"+p.UUID()+"/restart", body{"latest": true})
	b.must("POST", path+"/start", body{})
	b.sees(url+"/danger", "Permanently delete all volumes")
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	b.must("DELETE", path, body{"delete_volumes": false})
	if db.ByUUID("services", id) != nil {
		t.Fatal("service remains")
	}
}

func TestServiceAnalytics(t *testing.T) {
	x := start(t)
	x.app.Remote = &apptest.Remote{}
	page := x.resources()["service"] + "/analytics"
	b := x.root()
	b.sees(page, "disabled")
	d := x.app.DB
	d.Exec("UPDATE server_settings SET is_reachable=1,is_traffic_analytics_enabled=1, traffic_ip_mode='off'")
	req, err := http.NewRequest("GET", b.url+page, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	res, err := b.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil || !strings.Contains(string(raw), "data-load-traffic") || len(x.app.Remote.(*apptest.Remote).Calls()) != 0 {
		t.Fatal("eager analytics", err)
	}
	id := d.One("services", "name='blog'").UUID()
	x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		if !strings.Contains(cmd, "/resource/"+id+"/traffic/dashboard?") || !strings.Contains(cmd, "range=7d") {
			t.Error("wrong service or range")
		}
		return remote.Result{Stdout: `{"overview":{"requests":20,"status":{"s4xx":1,"s5xx":2}},"paths":[{"path":"/blog"}],"series":[{"bucket":1700000000,"requests":20}],"breakdowns":{"ip":[{"value":"private-address"}],"country":[{"value":"Brazil"}]}}`}
	}}
	status, html := b.open(page + "?range=7d")
	if status != 200 || !strings.Contains(html, "15.00%") || !strings.Contains(html, "Brazil") || !strings.Contains(html, "/blog") || strings.Contains(html, "private-address") {
		t.Fatal("traffic summary or privacy filter", status)
	}
}

func TestServiceChanges(t *testing.T) {
	x := start(t)
	x.app.Remote = &apptest.Remote{}
	x.resources()
	b := x.root()
	d := x.app.DB
	s := d.One("services", "name='blog'")
	path := "/v1/services/" + s.UUID()
	compose := func(contents string) body {
		return body{"docker_compose_raw": base64.StdEncoding.EncodeToString([]byte("services:\n" + contents))}
	}
	first := "  web: {image: nginx} # source comment\n"
	both := first + "  api: {image: nginx}\n"
	b.must("PATCH", path, compose(both))
	b.refused(422, "is_container_label_escape_enabled", "PATCH", path, body{"is_container_label_escape_enabled": "invalid"})
	b.must("PATCH", path, body{"is_container_label_escape_enabled": false, "connect_to_docker_network": true})
	savedStack := d.Find("services", s.ID())
	if savedStack.Bool("is_container_label_escape_enabled") || !savedStack.Bool("connect_to_docker_network") || savedStack.Str("docker_compose_raw") != "services:\n"+both {
		t.Fatal("switch changed compose")
	}
	b.must("PATCH", path, body{"urls": []body{{"name": "web", "url": "https://example.org/Route"}, {"name": "api", "url": "https://example.org/route"}}})
	api := d.One("service_applications", "service_id=? AND name='api'", s.ID())
	if !d.Exists("audit_events", "event='ui.service_application.updated' AND resource_uuid=? AND team_id=0 AND metadata LIKE '%fqdn%'", api.UUID()) {
		t.Error("missing service domain audit")
	}
	if api.Str("fqdn") != "https://example.org/route" {
		t.Error("url lost")
	}
	b.must("PATCH", path, compose(first))
	if !d.Find(api.T.Name, api.ID()).Bool("is_removed_from_compose") {
		t.Fatal("not removed")
	}
	b.must("PATCH", path, compose(both))
	saved := d.Find(api.T.Name, api.ID())
	if saved.Bool("is_removed_from_compose") || saved.Str("fqdn") != api.Str("fqdn") {
		t.Error("lost settings")
	}
	b.must("PATCH", path, compose(first+"  api: {image: postgres:16}\n"))
	if d.Exists("service_databases", "service_id=? AND name='api'", s.ID()) {
		t.Fatal("old application duplicated")
	}
	duplicate := d.Create("service_databases", body{"service_id": s.ID(), "name": "api", "image": "postgres:16"})
	b.must("PATCH", path, compose(first+"  api: {image: postgres:16}\n"))
	if !d.Find(api.T.Name, api.ID()).Bool("is_removed_from_compose") || d.Find(duplicate.T.Name, duplicate.ID()).Bool("is_removed_from_compose") {
		t.Fatal("duplicate part selection")
	}
	d.Delete(duplicate)
	b.must("PATCH", path, compose("  web: {build: .}\n  api: {image: nginx, environment: [SERVICE_URL_API_80]}\n"))
	built := d.One("service_applications", "service_id=? AND name='web'", s.ID())
	b.must("PATCH", path+"/applications/"+built.UUID(), body{"url": "https://built.example.org"})
	if !d.Find("service_applications", built.ID()).Blank("image") {
		t.Fatal("added image")
	}
	urls := func(v any) body { return body{"urls": []body{{"name": "api", "url": v}}} }
	b.refused(422, "", "PATCH", path, urls("https://api.example.org/{{team.KEY}}"))
	b.must("PATCH", path, urls("https://api.example.org"))
	for key, want := range map[string]string{"SERVICE_URL_API": "https://api.example.org", "SERVICE_FQDN_API": "api.example.org", "SERVICE_FQDN_API_80": "api.example.org:80", "SERVICE_URL_API_80": "https://api.example.org:80"} {
		v := d.One("environment_variables", "key=?", key)
		if v == nil || v.Str("value") != want {
			t.Fatal(key)
		}
	}
	b.must("PATCH", path, urls(nil))
	if !d.Find(api.T.Name, api.ID()).Blank("fqdn") {
		t.Fatal("removed domain returned")
	}
	b.must("PATCH", path, compose(both))
	x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result { return remote.Result{Code: 1, Stderr: "invalid compose"} }}
	b.refused(422, "Docker Compose rejected", "PATCH", path, compose(first))
	if d.Find("services", s.ID()).Str("docker_compose_raw") != "services:\n"+both {
		t.Fatal("rejected compose persisted")
	}
	b.refused(422, "", "PATCH", path, compose("   ["))
	if d.Find(api.T.Name, api.ID()).Bool("is_removed_from_compose") {
		t.Error("bad compose removed a part")
	}
}

func TestDomainFavicon(t *testing.T) {
	for _, host := range []string{"8.8.8.8", "app.1.2.3.4.sslip.io", "[2a01:4f8::1]:8080", "app.2a01-4f8-c016-bd23--1.sslip.io", "my-app.sslip.io"} {
		if favicon("http://"+host, nil) != "http://"+host+"/favicon.ico" {
			t.Error(host)
		}
	}
	for _, host := range []string{"100.101.102.103", "[fd00::1]", "fe80--1.sslip.io", "0--1.sslip.io", "app.fd00-221-1--20.sslip.io"} {
		if favicon("http://"+host, nil) != "" {
			t.Error(host)
		}
	}
	if favicon("https://app.example.org", body{"status": "failed", "expected_ip": "10.0.0.1"}) == "" {
		t.Fatal("mismatched IP")
	}

	for _, host := range []string{"*.example.com", "localhost", "app.local", "dev.test", "127.0.0.1", "192-168-1-1.sslip.io", "app.10.0.0.2.nip.io", "fd00--1.sslip.io", "[::1]"} {
		if favicon("https://"+host, nil) != "" {
			t.Error(host)
		}
	}
	if favicon("https://app.example.org:8080/path", nil) != "https://app.example.org:8080/favicon.ico" || favicon("https://app.example.org", body{"status": "ok", "expected_ip": "10.0.0.1"}) != "" {
		t.Fatal("public domain")
	}
	if favicon("https://app.example.org", body{"status": "failed", "expected_ip": "10.0.0.1"}) == "" {
		t.Error("unconfirmed private address")
	}
}

func TestResourceLogos(t *testing.T) {
	x := start(t)
	pages := x.resources()
	b := x.root()
	db := x.app.DB
	for _, kind := range []string{"application", "database", "server"} {
		b.sees(pages[kind], `<a href="/projects"`, `<a href="/servers"`, `class="side"`, `class="tile big"`)
	}
	if _, page := b.open("/projects"); strings.Contains(page, `class="side"`) {
		t.Fatal("ordinary page has a resource menu")
	}
	for _, table := range []string{"standalone_postgresqls", "standalone_keydbs", "standalone_redis"} {
		if resourceLogo(db.New(table, body{})) == "" {
			t.Error(table)
		}
	}
	for _, name := range []string{"n8n-demo", "livekit-demo", "custom-compose"} {
		logo := resourceLogo(db.New("services", body{"name": name}))
		if strings.Contains(string(logo), "resource-logo") != (name != "custom-compose") || logo == "" {
			t.Error(name)
		}
	}
	for source, want := range map[string]string{"github_apps": "github-app", "gitlab_apps": "gitlab-app"} {
		r := db.New("applications", body{"build_pack": "railpack", "source_type": app.Class(source)})
		if got := resourceLogo(r); got != tile("svgs/resources/"+want+".svg", "") || !strings.Contains(string(got), "logos.webp?"+assets()["logos.webp"]) {
			t.Error(source, got)
		}
	}
	if got := resourceLogo(db.New("services", body{"name": "renamed", "service_type": "n8n"})); got == "" || got != resourceLogo(db.New("services", body{"name": "n8n-demo"})) {
		t.Error(got)
	}
	for pack, want := range map[string]string{"railpack": "public-repo", "dockerfile": "dockerfile", "dockerimage": "docker-image", "dockercompose": "docker-compose"} {
		r := db.New("applications", body{"build_pack": pack, "fqdn": " https://app.example.org/a,https://other.example.org"})
		if got := resourceLogo(r); got == "" || got != tile("svgs/resources/"+want+".svg", "https://app.example.org/favicon.ico") {
			t.Error(pack, got)
		}
		r.Set("is_http_basic_auth_enabled", true)
		if strings.Contains(string(resourceLogo(r)), "favicon") {
			t.Fatal("protected domain fetched")
		}
	}
}

func TestServicePartCleanup(t *testing.T) {
	x := start(t)
	x.resources()
	b := x.root()
	b.must("POST", "/ui/confirm-password", body{"password": rootPassword})
	d := x.app.DB
	stack := d.One("services", "name='blog'")
	base := "/ui/services/" + stack.UUID() + "/container/"
	settings := d.One("server_settings", "server_id=0")
	d.Update(d.Find("servers", 0), body{"user": "deploy"})
	for _, mode := range []string{"offline", "lost", "online", "convert"} {
		d.Update(settings, body{"is_reachable": mode != "offline", "is_usable": true})
		fake := &apptest.Remote{}
		if mode == "lost" {
			fake.Reply = func(string) remote.Result { return remote.Result{Code: 255} }
		}
		x.app.Remote = fake
		part := d.Create("service_databases", body{"name": mode, "image": "postgres", "service_id": stack.ID(), "is_public": true, "public_port": 15433})
		path := base + part.UUID()
		if mode == "convert" {
			b.must("POST", path+"/convert", nil)
		} else {
			reply := b.must("DELETE", path, nil)
			if strings.Contains(reply["toast"].(string), "does not respond") != (mode != "online") {
				t.Error(mode, reply)
			}
		}
		calls := strings.Join(fake.Calls(), "\n")
		if d.Find(part.T.Name, part.ID()) != nil || mode == "offline" && calls != "" || mode != "offline" && !strings.Contains(calls, part.UUID()+"-proxy") {
			t.Error(mode, calls)
		}
		if mode == "online" && (!strings.Contains(calls, "sudo sh -c ") || strings.Contains(calls, "sudo container_ids=") || !strings.Contains(calls, "docker rm -f $container_ids") || !strings.Contains(calls, "coolify.serviceUuid="+stack.UUID()) || !strings.Contains(calls, "coolify.service.subUuid="+part.UUID())) {
			t.Error("missing service labels", calls)
		}
	}
}

func TestServiceRequiredVariables(t *testing.T) {
	x := start(t)
	path := x.resources()["service"]
	b := x.root()
	d := x.app.DB
	r := d.One("services", "1")
	v := d.Create("environment_variables", body{"resourceable_id": r.ID(), "resourceable_type": app.Class("services"), "key": "REQUIRED_NAME", "is_required": true, "value": ""})
	b.sees(path, "Missing required variables: REQUIRED_NAME")
	d.Update(v, body{"value": "configured"})
	if _, html := b.open(path); strings.Contains(html, "Missing required variables") {
		t.Error("stale required variable warning")
	}
}

func TestComposeServiceSubmission(t *testing.T) {
	x := start(t)
	x.app.UpdateSettings(body{"public_ipv4": "8.8.8.8"})
	x.resources()
	b := x.root()
	d := x.app.DB
	x.app.Remote = &apptest.Remote{}
	d.Exec("UPDATE server_settings SET is_reachable=1,is_usable=1,wildcard_domain='https://example.test'")
	token := d.Create("integration_tokens", body{"team_id": 0, "name": "test", "token": "fixture", "capabilities": []string{"dns"}, "provider": "cloudflare"})
	d.Create("dns_provider_zones", body{"integration_token_id": token.ID(), "provider_zone_id": "zone", "name": "example.test"})
	p := d.One("projects", "name='sea'")
	input := body{"server_uuid": d.Find("servers", 0).UUID(), "project_uuid": p.UUID(), "environment_uuid": d.One("environments", "project_id=?", p.ID()).UUID(), "submission": "123456789012345678901234"}
	before := d.Count("services", "")
	for _, raw := range []string{"services: {}", "networks: {}"} {
		input["docker_compose_raw"] = base64.StdEncoding.EncodeToString([]byte(raw))
		b.refused(422, "", "POST", "/v1/services", input)
	}
	input["docker_compose_raw"] = base64.StdEncoding.EncodeToString([]byte("services:\n  web:\n    image: nginx\n    environment: [SERVICE_URL_WEB_80]"))
	first := b.must("POST", "/v1/services", input)
	next := b.must("POST", "/v1/services", input)
	if first["uuid"] != next["uuid"] || d.Count("services", "") != before+1 || d.Value("SELECT count(*) FROM jobs WHERE kind='configure_dns_record'") != int64(1) {
		t.Fatal(first, next, d.Value("SELECT count(*) FROM jobs WHERE kind='configure_dns_record'"))
	}
}

func TestComposeValidationOffline(t *testing.T) {
	x := start(t)
	x.resources()
	b := x.root()
	d := x.app.DB
	s := d.One("services", "name='blog'")
	path := "/v1/services/" + s.UUID()
	fake := &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Code: 255, Stderr: "SSH failed"} }}
	x.app.Remote = fake
	for _, reachable := range []bool{true, false} {
		d.Exec("UPDATE server_settings SET is_reachable=?,is_usable=1", reachable)
		raw := "services:\n  web: {image: nginx:1}\n"
		if !reachable {
			raw = strings.Replace(raw, "nginx:1", "nginx:2", 1)
		}
		data := body{"docker_compose_raw": base64.StdEncoding.EncodeToString([]byte(raw))}
		b.must("PATCH", path, data)
		if (len(fake.Calls()) > 0) != reachable || d.Find("services", s.ID()).Str("docker_compose_raw") != raw {
			t.Fatal("offline save", reachable)
		}
		b.must("PATCH", path, data)
		if len(fake.Calls()) != 0 {
			t.Fatal("checked unchanged file")
		}
	}
}

func TestServiceDomainEdits(t *testing.T) {
	x := start(t)
	x.app.Remote = &apptest.Remote{}
	page := x.resources()["service"] + "/domains"
	b := x.root()
	d := x.app.DB
	r := d.One("services", "name='blog'")
	path := "/v1/services/" + r.UUID()
	raw := "services:\n  site: {image: nginx, environment: {}, expose: [8080]}\n  other: {image: nginx}\n"
	b.must("PATCH", path, body{"docker_compose_raw": base64.StdEncoding.EncodeToString([]byte(raw))})
	p := d.One("service_applications", "service_id=? AND name='site'", r.ID())
	edit := path + "/applications/" + p.UUID()
	const host = "https://site.example.org"
	const www = "https://www.site.example.org"
	saved := func() any { return service.URL(d.Find(p.T.Name, p.ID())) }
	jobs := func() int64 { return d.Value("SELECT count(*) FROM jobs WHERE kind='check_domain_dns'").(int64) }
	b.refused(422, "fully qualified", "PATCH", edit, body{"url": "https://site:8080"})
	b.refused(422, "Required port", "PATCH", edit, body{"url": host + ":8888"})
	b.must("PATCH", edit, body{"url": host + ":8888", "override_port": true, "redirect": "both"})
	if saved() != host+":8888" || jobs() != 1 {
		t.Fatal(saved(), jobs())
	}
	b.must("PATCH", edit, body{"url": host + ":8888"})
	b.sees(page, "checking", "Internal port 8888", "Check DNS", "is_force_https_enabled", "is_permanent_redirect_enabled", host+":8888")
	b.must("PATCH", edit, body{"redirect": "www"})
	if saved() != host+":8888,"+www+":8888" || jobs() != 2 {
		t.Fatal(saved(), jobs())
	}
	if !d.One(p.T.Name, "service_id=? AND name='other'", r.ID()).Blank("fqdn") {
		t.Fatal("sibling updated")
	}
	b.must("PATCH", edit, body{"redirect": "non-www", "is_force_https_enabled": true, "is_permanent_redirect_enabled": true, "noindex_domains": []string{host + ":8888"}})
	row := d.Find(p.T.Name, p.ID())
	if jobs() != 2 || row.Str("redirect") != "non-www" || !row.Bool("is_force_https_enabled") || !row.Bool("is_permanent_redirect_enabled") || len(row.List("noindex_domains")) != 1 || row.List("noindex_domains")[0] != host {
		t.Fatal(row.List("noindex_domains"))
	}
	service.ConfigurationChanged(x.app, r, true)
	b.must("PATCH", edit, body{"url": host + ":8080," + www + ":8080"})
	if !service.ConfigurationChanged(x.app, d.Find("services", r.ID()), false) {
		t.Fatal("port change")
	}
	d.Update(d.Find(p.T.Name, p.ID()), body{"domain_dns_statuses": body{host: body{"status": "ok", "message": "hidden success"}, www: body{"status": "failed", "message": "wrong address"}}})
	_, html := b.open(page)
	_, html, _ = strings.Cut(html, "<main")
	if strings.Contains(html, "hidden success") || !strings.Contains(html, "wrong address") || strings.LastIndex(html, "href=\""+www+"\"") > strings.LastIndex(html, "href=\""+host+"\"") {
		t.Fatal("DNS status order", strings.Contains(html, "hidden success"), strings.Contains(html, "wrong address"))
	}
	b.must("PATCH", edit, body{"url": host, "override_port": true, "redirect": "both"})
	if saved() != host || len(d.Find(p.T.Name, p.ID()).Map("domain_dns_statuses")) != 1 {
		t.Fatal(saved())
	}
	b.must("PATCH", edit, body{"url": www + ":8080"})
	if states := d.Find(p.T.Name, p.ID()).Map("domain_dns_statuses"); states[host] != nil || states[www].(body)["status"] != "checking" {
		t.Fatal(states)
	}
	b.refused(409, "conflicts", "PATCH", edit, body{"url": "http://web.example.com:8888", "override_port": true})
	b.must("PATCH", edit, body{"url": "http://web.example.com:8888", "override_port": true, "force_domain_override": true})
	if _, html = b.open(page); strings.Contains(html, "is_force_https_enabled") {
		t.Fatal("HTTP-only")
	}
	user := x.user("dns-member@example.org")
	d.Exec("INSERT INTO team_user(team_id,user_id,role) VALUES(0,?,'member')", user.ID())
	member := x.login(user.Str("email"), rootPassword)
	member.must("POST", "/ui/team/switch", body{"team": 0})
	check := "/ui/dns/service/" + r.UUID() + "/check"
	member.refused(403, "", "POST", check, body{"hostname": "web.example.com"})
	if _, html = member.open(page); strings.Contains(html, "Check DNS") {
		t.Fatal("member controls")
	}
	b.must("POST", check, body{"hostname": "web.example.com"})
	d.Update(r, body{"docker_compose_raw": "services: ["})
	for _, change := range []body{{"redirect": "non-www", "force_domain_override": true}, {"url": host}} {
		b.refused(422, "docker_compose_raw", "PATCH", edit, change)
		if saved() != "http://web.example.com:8888" || d.Find(p.T.Name, p.ID()).Str("redirect") != "both" {
			t.Fatal("rollback")
		}
	}
}
