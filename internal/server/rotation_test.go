package server

import (
	"jangada/internal/apptest"
	"jangada/internal/remote"
	"jangada/internal/sshkey"
	"strings"
	"testing"
)

func TestRotate(t *testing.T) {
	a := apptest.New(t)
	Register(a)
	h := a.DB.Find("servers", 0)
	old := a.DB.Find("private_keys", 0)
	key, _, err := sshkey.Generate(0)
	if err != nil {
		t.Fatal(err)
	}
	next := a.DB.Create("private_keys", map[string]any{"team_id": 0, "name": "Next", "private_key": key})
	f := &apptest.Remote{}
	a.Remote = f
	if rotateKey(t.Context(), a, h, old, next) == nil || a.DB.Find("servers", 0).Int("private_key_id") != old.ID() || len(f.Calls()) != 3 {
		t.Fatal("rollback")
	}
	f.Reply = func(string) remote.Result { return remote.Result{Stdout: "up"} }
	if e := rotateKey(t.Context(), a, h, old, next); e != nil {
		t.Fatal(e)
	}
	if a.DB.Find("servers", 0).Int("private_key_id") != next.ID() || a.DB.Value("SELECT 1 FROM jobs WHERE kind='remove_rotated_authorized_key'") == nil {
		t.Fatal("delayed removal")
	}
	f.Calls()
	a.DB.Exec("UPDATE jobs SET run_at=0 WHERE kind='remove_rotated_authorized_key'")
	a.Jobs.Drain()
	if !strings.Contains(strings.Join(f.Calls(), " "), "grep -vF") {
		t.Error("missing removal")
	}
	if v, _ := a.ServerProgress.Load("rotation:" + h.UUID()); v != "Old key removed" {
		t.Error(v)
	}
}
