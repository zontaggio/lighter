package server

import (
	"encoding/json"
	"strings"
	"testing"

	"jangada/internal/apptest"
	"jangada/internal/remote"
)

func TestSysboxNetwork(t *testing.T) {
	for _, v := range []struct {
		raw, bridge string
		fail, skip  bool
	}{
		{"[]", "", true, false}, {"null", "", true, false}, {"{}", "bad", true, false}, {`{"bip":"172.18.0.1/16","default-address-pools":[{}]}`, "", false, true}, {`{"log-driver":"json-file"}`, "172.17.0.1 172.17.0.0/16", false, false},
	} {
		out, e := daemonConfig(v.raw, v.bridge)
		if (e != nil) != v.fail || e == nil && (out == "") != v.skip {
			t.Error(v, e)
		}
		if out != "" {
			var m map[string]any
			json.Unmarshal([]byte(out), &m)
			if m["bip"] != "172.17.0.1/16" || m["log-driver"] != "json-file" || len(list(m["default-address-pools"])) != 16 {
				t.Fatal(m)
			}
		}
	}
}
func TestAutomaticUpdates(t *testing.T) {
	a := apptest.New(t)
	h := a.DB.Find("servers", 0)
	fake := &apptest.Remote{}
	a.Remote = fake
	for _, manager := range []string{"", "yum", "apk", "pacman"} {
		if ConfigureAutomaticSecurityUpdates(t.Context(), a, h, manager, true, "12:00") == nil {
			t.Error(manager)
		}
	}
	for _, at := range []string{"25:00", "1:01", "23:60", "00:00;true"} {
		if ConfigureAutomaticSecurityUpdates(t.Context(), a, h, "apt", true, at) == nil {
			t.Error(at)
		}
	}
	if len(fake.Calls()) != 0 {
		t.Error("invalid time sent")
	}
	h.Set("user", "deploy")
	for _, kind := range []string{"apt", "dnf"} {
		for _, enable := range []bool{true, false} {
			if e := ConfigureAutomaticSecurityUpdates(t.Context(), a, h, kind, enable, "23:59"); e != nil {
				t.Error(e)
			}
		}
	}
	calls := fake.Calls()
	for _, cmd := range calls {
		if !strings.HasPrefix(cmd, "sudo sh -c ") {
			t.Error("expected privileged shell", cmd)
		}
	}
	cmds := strings.Join(calls, "\n")
	for _, word := range []string{"apt-daily-upgrade.timer", "dnf5-automatic.timer", "upgrade_type = security", "systemctl disable", "unattended-upgrades"} {
		if !strings.Contains(cmds, word) {
			t.Error(word)
		}
	}
	n := len(fake.Calls())
	fake.Reply = func(string) remote.Result { return remote.Result{Stdout: "CONFIGURED=yes"} }
	if ConfigureAutomaticSecurityUpdates(t.Context(), a, h, "apt", true, "00:00") != nil || len(fake.Calls()) != n+1 {
		t.Error("reconfigured")
	}
}
