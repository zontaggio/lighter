package web

import (
	"strings"
	"testing"

	"jangada/internal/apptest"
	"jangada/internal/remote"
)

func TestCanvasPages(t *testing.T) {
	x := start(t)
	b := x.root()
	pages := x.resources()
	env, _, _ := strings.Cut(pages["application"], "/application/")
	project, _, _ := strings.Cut(env, "/environment/")
	b.sees("/canvas", "New project", "New environment", "/canvas"+env)
	b.sees("/canvas"+env, "One-click Services", "Configure Docker Image", "data-canvas")
	b.sees("/canvas"+env+"?type=dockerimage", "/api/v1/applications/dockerimage", "data-canvas")
	for _, prefix := range []string{project, pages["server"], "/environments" + env} {
		b.sees("/shared-variables"+prefix+"/canvas", "data-canvas", "shared variables")
	}
	for _, path := range []string{env, project, pages["server"], "/projects", "/dashboard", "/servers", "/canvas/tags", "/shared-variables/team"} {
		if path != "/canvas/tags" {
			path += "/canvas"
		}
		b.sees(path, "data-canvas=\"/canvas/api/", "data-team=\"0\"")
	}
}

func TestDeploymentIndicator(t *testing.T) {
	x := start(t)
	b := x.root()
	path := x.resources()["application"]
	d := x.app.DB
	r := d.One("applications", "name='web'")
	q := d.Create("application_deployment_queues", body{"application_id": r.ID(), "application_name": "web", "deployment_uuid": "build-example"})
	b.sees("/projects", "Deployments (1)", path+"/deployment/build-example")
	_, page := b.open(path)
	if strings.Contains(page, "Deployments (1)") {
		t.Fatal("duplicate deployment indicator")
	}
	other := x.login(x.user("other@example.com").Str("email"), rootPassword)
	_, page = other.open("/projects")
	if strings.Contains(page, "build-example") {
		t.Fatal("wrong team")
	}
	b.sees("/", "Deployments in progress", "build-example", " / production")
	if _, page = other.open("/"); strings.Contains(page, "build-example") {
		t.Fatal("the dashboard shows a deployment of another team")
	}
	force := "/ui/applications/" + r.UUID() + "/deployment/build-example/start"
	b.sees(path+"/deployment/build-example", "Force start", "Cancel")
	other.refused(404, "", "POST", force, nil)
	x.app.Remote = &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Code: 1} }}
	if out := b.must("POST", force, nil); out["toast"] != "Deployment started." {
		t.Fatal(out)
	}
	if out := b.must("POST", force, nil); !strings.Contains(text(out["toast"]), "no longer queued") {
		t.Fatal(out)
	}
	x.app.Jobs.Drain()
	d.Update(q, body{"status": "finished"})
	_, page = b.open("/projects")
	if strings.Contains(page, "build-example") {
		t.Fatal("finished deployment")
	}
	b.sees("/", "Recent deployments", "build-example")
	if _, page = b.open(path + "/deployment/build-example"); strings.Contains(page, "Force start") {
		t.Fatal("a finished deployment can start")
	}
}

func TestCanvasPreference(t *testing.T) {
	x := start(t)
	root := x.root()
	for _, pair := range [][2]string{{"/projects", "/projects/canvas"}, {"/servers", "/servers/canvas"}, {"/", "/dashboard/canvas"}, {"/tags", "/canvas/tags"}, {"/shared-variables/team", "/shared-variables/team/canvas"}} {
		root.sees(pair[1], "List view", pair[0]+"?view=list")
		root.redirects(pair[0], pair[1])
		root.sees(pair[0]+"?view=list", "Canvas")
		root.sees(pair[0], "Canvas")
	}
}
