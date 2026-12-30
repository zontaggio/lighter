package server

import (
	"jangada/internal/app"
	"jangada/internal/apptest"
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
	db := a.DB
	h := db.Find("servers", 0)
	db.Update(app.SettingsOf(db, h), map[string]any{"is_logdrain_axiom_enabled": true, "logdrain_axiom_dataset_name": "test", "logdrain_axiom_api_key": "sample"})
	db.Update(h, map[string]any{"name": "test\n[OUTPUT]"})
	f := &apptest.Remote{}
	a.Remote = f
	c := Container{Name: "/coolify-log-drain"}
	c.State.Status = "running"
	for i, version := range []string{"4", "0", ""} {
		c.Config.Labels = map[string]string{"coolify.logDrainConfigVersion": version}
		if err := applyContainers(t.Context(), a, h, []Container{c}, false); err != nil {
			t.Fatal(err)
		}
		a.Jobs.Drain()
		calls := strings.Join(f.Calls(), " ")
		if strings.Contains(calls, "pull --quiet") != (i == 1) || strings.Contains(calls, "test\n[OUTPUT]") {
			t.Error(version)
		}
	}
}
