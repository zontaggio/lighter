package server

import (
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/apptest"
	"strings"
	"testing"
)

func TestFluentBit(t *testing.T) {
	for _, v := range []struct {
		config        string
		parser, valid bool
	}{
		{"[INPUT]\r\n Name Forward", false, true}, {"[INPUT]\nName forward\n[OUTPUT]\n Name http://example.test", false, true}, {"[INPUT]\nName forward\n[OUTPUT]\n Name file", false, false}, {"[OUTPUT]\nName http", false, false}, {"[INPUT]\n Name forward\n@INCLUDE x", false, false}, {"[INPUT]\nName forward\n[SERVICE]\nPlugins_File foo", false, false}, {"[PARSER]\nName demo", true, true}, {"[FILTER]\nName modify", true, false}, {"[INPUT]\n Name forward\n[OUTPUT]\nName ${plugin}", false, false},
	} {
		if (FluentBitError(v.config, v.parser) == "") != v.valid {
			t.Error(v)
		}
	}
	a := apptest.New(t)
	h := a.DB.Find("servers", 0)
	st := app.SettingsOf(a.DB, h)
	fake := &apptest.Remote{}
	a.Remote = fake
	if st.Str("logdrain_axiom_domain") != "us-east-1.aws.edge.axiom.co" {
		t.Fatal("Axiom default")
	}
	a.DB.Update(st, map[string]any{"logdrain_axiom_domain": nil, "is_logdrain_axiom_enabled": true, "logdrain_axiom_dataset_name": "test", "logdrain_axiom_api_key": "simulated-value"})
	if e := syncDrain(t.Context(), a, h); e != nil {
		t.Fatal(e)
	}
	calls := strings.Join(fake.Calls(), "\n")
	if !strings.Contains(calls, "pull --quiet") || !strings.Contains(calls, "<<< AXIOM_DOMAIN=us-east-1.aws.edge.axiom.co") || strings.Index(calls, "docker rm") < strings.Index(calls, "pull --quiet") {
		t.Fatal("drain startup")
	}
	a.DB.Update(st, map[string]any{"logdrain_axiom_domain": "eu-central-1.aws.edge.axiom.co"})
	if e := syncDrain(t.Context(), a, h); e != nil || !strings.Contains(strings.Join(fake.Calls(), "\n"), "AXIOM_DOMAIN=eu-central-1.aws.edge.axiom.co") {
		t.Fatal("Axiom region", e)
	}
}

func TestDrainRefresh(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	d := a.DB
	h := d.Find("servers", 0)
	st := app.SettingsOf(d, h)
	d.Update(st, payload{"is_reachable": true, "is_usable": true, "is_logdrain_axiom_enabled": true, "logdrain_axiom_dataset_name": "logs", "logdrain_axiom_api_key": "sample"})
	check := func(version string, want int64) {
		c := Container{Name: "/coolify-log-drain"}
		c.State.Status = "running"
		c.Config.Labels = map[string]string{"coolify.logDrainConfigVersion": version}
		if err := applyContainers(t.Context(), a, h, []Container{c}, true); err != nil {
			t.Fatal(err)
		}
		if d.Value("SELECT count(*) FROM jobs WHERE kind='start_log_drain'") != want {
			t.Fatal(version)
		}
	}
	check(drainVersion, 0)
	check("", 1)
	check("0", 1)
	if !strings.Contains(drainCompose, "coolify.logDrainConfigVersion="+drainVersion) || !strings.Contains(drainCompose, "./files:/files:ro") {
		t.Fatal("missing drain metadata")
	}
	p := d.Create("projects", payload{"team_id": 0, "name": "project"})
	for _, name := range []string{"one", "two", "off"} {
		network := d.Create("standalone_dockers", payload{"name": name, "network": name, "server_id": 0})
		d.Create("services", payload{"name": name, "docker_compose_raw": "services: {}", "server_id": 0, "destination_id": network.ID(), "destination_type": app.Class("standalone_dockers"), "environment_id": d.One("environments", "project_id=?", p.ID()).ID(), "connect_to_docker_network": name != "off"})
	}
	for _, tc := range []struct{ name, safe string }{{"Test Server #1", "Test-Server-#1"}, {"prod\n[OUTPUT]\n Name stdout\n Match *", "prod-[OUTPUT]-Name-stdout-Match-*"}} {
		h.Set("name", tc.name)
		fake := &apptest.Remote{}
		a.Remote = fake
		if err := syncDrain(t.Context(), a, h); err != nil {
			t.Fatal(err)
		}
		calls := strings.Join(fake.Calls(), "\n")
		for _, want := range []string{"coolify.server_name " + tc.safe + "\n", "COOLIFY_PROJECT_NAME coolify.project_name", "coolify.projectName coolify.project_name", "coolify.serviceName coolify.service_name", "network connect 'one'", "network connect 'two'"} {
			if !strings.Contains(calls, want) {
				t.Error(want)
			}
		}
		if strings.Contains(calls, "network connect 'off'") || strings.Count(calls, "\n[OUTPUT]") != 1 {
			t.Fatal("unexpected network or output section")
		}
	}
}
