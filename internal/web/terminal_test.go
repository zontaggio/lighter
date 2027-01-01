package web

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zontaggio/lighter/internal/apptest"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/terminal"
)

// echo is a shell that answers with its input. "exit" ends it.
type echo struct {
	*io.PipeReader
	out     *io.PipeWriter
	command string
	size    atomic.Int64
	input   strings.Builder
}

func (e *echo) Write(b []byte) (int, error) {
	e.input.Write(b)
	if string(b) == "exit" {
		return len(b), e.out.Close()
	}
	return e.out.Write(b)
}
func (e *echo) Close() error                { e.out.Close(); return e.PipeReader.Close() }
func (e *echo) Resize(columns, _ int) error { e.size.Store(int64(columns)); return nil }

func (x *site) shells(inspect string) (server string, last func() *echo) {
	var shell *echo
	x.app.OpenShell = func(_ context.Context, _ *store.Row, command string, columns, _ int) (remote.Shell, error) {
		r, w := io.Pipe()
		shell = &echo{PipeReader: r, out: w, command: command}
		return shell, nil
	}
	x.app.Remote = &apptest.Remote{Reply: func(text string) remote.Result {
		switch {
		case strings.Contains(text, "docker inspect"):
			return remote.Result{Stdout: inspect}
		case strings.Contains(text, "docker ps"):
			return remote.Result{Stdout: "\"web-1\"\n\"db-1\"\n"}
		}
		return remote.Result{Stdout: "sh"}
	}}
	x.app.DB.Exec("UPDATE server_settings SET is_reachable = 1, is_usable = 1")
	x.app.DB.Exec("UPDATE servers SET ip = '10.0.0.9'")
	return x.app.DB.One("servers", "1").UUID(), func() *echo { return shell }
}

// watch returns the events of a terminal as "output" or "end:reason".
func (b *browser) watch(id string) <-chan string {
	res, err := b.http.Get(b.url + "/terminal/" + id)
	if err != nil || res.StatusCode != 200 {
		b.Fatalf("GET /terminal/%s = %v %v", id, res, err)
	}
	b.Cleanup(func() { res.Body.Close() })
	out := make(chan string, 9)
	go func() {
		defer close(out)
		event := ""
		for lines := bufio.NewScanner(res.Body); lines.Scan(); {
			if name, ok := strings.CutPrefix(lines.Text(), "event: "); ok {
				event = name
			}
			data, ok := strings.CutPrefix(lines.Text(), "data: ")
			switch {
			case ok && event == "end":
				var end struct{ Reason string }
				json.Unmarshal([]byte(data), &end)
				out <- "end:" + end.Reason
			case ok && event == "":
				var raw []byte
				json.Unmarshal([]byte(data), &raw)
				out <- string(raw)
			}
			if ok {
				event = ""
			}
		}
	}()
	return out
}

func (x *site) next(events <-chan string, want string) {
	x.Helper()
	select {
	case got := <-events:
		if got != want {
			x.Fatalf("the terminal sent %q, want %q", got, want)
		}
	case <-time.After(5 * time.Second):
		x.Fatalf("the terminal did not send %q", want)
	}
}

func TestTerminal(t *testing.T) {
	x := start(t)
	server, shell := x.shells("running false\n")
	b := x.root()
	b.sees("/terminal", "localhost", "data-containers")
	if got := b.must("GET", "/ui/terminal/targets", nil)["targets"].([]any); len(got) != 2 || got[0].(map[string]any)["value"] != server+":db-1" {
		t.Error("targets are", got)
	}
	size := func(more body) body {
		more["server"], more["columns"], more["rows"] = server, 80, 24
		return more
	}
	for _, field := range []string{"identity", "ssh_args"} {
		b.refused(422, field, "POST", "/ui/terminal", size(body{field: "forged"}))
	}
	result := b.must("POST", "/ui/terminal", size(body{}))
	id := result["id"].(string)
	if len(id) != 48 || len(result) != 3 || result["mode"] != "host" || result["can_attach"] != false {
		t.Error("unexpected terminal session fields")
	}
	events := b.watch(id)
	b.must("POST", "/ui/terminal/"+id+"/input", body{"value": " ls\r"})
	x.next(events, " ls\r")
	b.must("POST", "/ui/terminal/"+id+"/size", body{"columns": 120, "rows": 30})
	if shell().size.Load() != 120 {
		t.Error("the new size did not reach the shell")
	}
	other := x.login(x.user("other@example.com").Str("email"), rootPassword)
	other.refused(404, "has ended", "POST", "/ui/terminal/"+id+"/input", body{"value": "x"})
	other.refused(403, terminal.NotAllowed, "POST", "/ui/terminal", size(body{}))
	b.must("POST", "/ui/terminal/"+id+"/input", body{"value": "exit"})
	x.next(events, "end:exited")
	b.refused(404, "has ended", "POST", "/ui/terminal/"+id+"/input", body{"value": "x"})

	in := b.must("POST", "/ui/terminal", size(body{"container": "web-1", "mode": "attach"}))
	if in["mode"] != "shell" || !strings.HasPrefix(shell().command, "docker exec -it 'web-1' sh -c ") {
		t.Error("a container without an open stdin gave", in, shell().command)
	}
	b.must("DELETE", "/ui/terminal/"+in["id"].(string), nil)
	for _, name := range []string{"-it", "../x", "a b", "$(id)"} {
		b.refused(422, "not valid", "POST", "/ui/terminal", size(body{"container": name}))
	}
	x.shells("exited false")
	b.refused(422, "not running", "POST", "/ui/terminal", size(body{"container": "web-1"}))

	fake := &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "docker inspect") {
			return remote.Result{Stdout: "running false"}
		}
		return remote.Result{Code: 1}
	}}
	x.app.Remote = fake
	b.refused(422, "No shell", "POST", "/ui/terminal", size(body{"container": "web-1"}))
	fake.Calls()
	x.app.DB.Update(x.app.DB.ByUUID("servers", server), body{"server_metadata": body{"transfer": body{"status": "transferred"}}})
	b.refused(403, "disabled", "POST", "/ui/terminal", size(body{"container": "web-1"}))
	if len(fake.Calls()) != 0 {
		t.Fatal("contacted transferred server")
	}
	rows := x.app.DB.All("audit_events", "event LIKE 'terminal.%' ORDER BY id")
	if len(rows) != 4 || rows[0].Blank("ip_address") || rows[1].Str("event") != "terminal.session.ended" || rows[1].Map("metadata")["reason"] != "exited" || rows[1].Str("actor_email") != "root@example.com" {
		t.Error("the audit log has", len(rows), "rows")
	}
}

// A console shows the main process of a container. Leaving it must not stop the process.
func TestTerminalConsole(t *testing.T) {
	x := start(t)
	server, shell := x.shells("running true")
	b := x.root()
	in := b.must("POST", "/ui/terminal", body{"server": server, "container": "game", "columns": 80, "rows": 24})
	if in["mode"] != "attach" || in["can_attach"] != true ||
		shell().command != "docker logs --tail 200 'game' 2>&1; exec docker attach --detach-keys=ctrl-p,ctrl-q --sig-proxy=false 'game'" {
		t.Error(in, shell().command)
	}
	events := b.watch(in["id"].(string))
	b.must("DELETE", "/ui/terminal/"+in["id"].(string), nil)
	for e := range events {
		if e != "end:disconnected" && e != "\x10\x11" {
			t.Error("the terminal sent", e)
		}
	}
	if !strings.HasSuffix(shell().input.String(), "\x10\x11") {
		t.Error("the console was not detached")
	}
}

// Whoever loses the access, or logs out, loses the open terminal too.
func TestTerminalRevoked(t *testing.T) {
	recheck, grace := terminal.Recheck, terminal.Grace
	terminal.Recheck, terminal.Grace = 20*time.Millisecond, 200*time.Millisecond
	t.Cleanup(func() { terminal.Recheck, terminal.Grace = recheck, grace })
	x := start(t)
	server, _ := x.shells("")
	shell := func(b *browser) string {
		return b.must("POST", "/ui/terminal", body{"server": server, "columns": 80, "rows": 24})["id"].(string)
	}
	for name, lose := range map[string]func(b *browser, id int64){
		"logout": func(b *browser, _ int64) { b.must("POST", "/ui/logout", nil) },
		"membership": func(_ *browser, id int64) {
			x.app.DB.Exec("DELETE FROM team_user WHERE team_id = 0 AND user_id = ?", id)
		},
		"role": func(_ *browser, id int64) {
			x.app.DB.Exec("UPDATE team_user SET role = 'member' WHERE user_id = ?", id)
		},
		"server switch": func(*browser, int64) { x.app.DB.Exec("UPDATE server_settings SET is_terminal_enabled = 0") },
		"disabled":      func(*browser, int64) { x.app.DB.Exec("UPDATE server_settings SET force_disabled = 1") },
		"second factor": func(*browser, int64) { x.app.DB.Exec("UPDATE teams SET is_two_factor_required = 1 WHERE id = 0") },
	} {
		u := x.user(strings.ReplaceAll(name, " ", "") + "@example.com")
		x.app.DB.Exec("INSERT INTO team_user (team_id, user_id, role) VALUES (0, ?, 'admin')", u.ID())
		x.app.DB.Exec("UPDATE users SET current_team_id = 0 WHERE id = ?", u.ID())
		b := x.login(u.Str("email"), rootPassword)
		b.must("POST", "/ui/team/switch", body{"team": 0})
		events := b.watch(shell(b))
		// A switch to another team keeps it open.
		b.must("POST", "/ui/team/switch", body{"team": x.app.DB.Ints("SELECT team_id FROM team_user WHERE user_id = ? AND team_id <> 0", u.ID())[0]})
		select {
		case e := <-events:
			t.Error(name, "ended early with", e)
		case <-time.After(80 * time.Millisecond):
		}
		lose(b, u.ID())
		x.next(events, "end:revoked")
		x.app.DB.Exec("UPDATE server_settings SET is_terminal_enabled = 1, force_disabled = 0")
		x.app.DB.Exec("UPDATE teams SET is_two_factor_required = 0")
	}
	b := x.root()
	// A check that fails ends the shell too: nobody would check again.
	events := b.watch(shell(b))
	x.app.DB.Exec("ALTER TABLE server_settings RENAME TO hidden_settings")
	x.next(events, "end:error")
	x.app.DB.Exec("ALTER TABLE hidden_settings RENAME TO server_settings")
	id := shell(b)
	for i := 0; ; i++ { // nobody looks at it
		if status, _ := b.send("POST", "/ui/terminal/"+id+"/size", body{"columns": 9, "rows": 9}); status == 404 {
			break
		} else if i > 40 {
			t.Fatal("a shell without a browser stays open")
		}
		time.Sleep(50 * time.Millisecond)
	}
	x.app.DB.Exec("UPDATE server_settings SET is_terminal_enabled = 0")
	b.refused(403, "Terminal access is disabled on this server.", "POST", "/ui/terminal", body{"server": server, "columns": 80, "rows": 24})
}

func TestTerminalTargets(t *testing.T) {
	x := start(t)
	pages := x.resources()
	d := x.app.DB
	other := d.Create("servers", body{"team_id": 0, "name": "second", "ip": "10.0.0.2", "private_key_id": 0})
	server, shell := x.shells("running true")
	d.Exec("UPDATE servers SET user='deploy' WHERE id=0")
	b := x.root()
	got := b.must("GET", "/ui/terminal/targets", nil)["targets"].([]any)
	targets := map[string]bool{}
	for _, v := range got {
		targets[v.(map[string]any)["value"].(string)] = true
	}
	if !targets[server+":web-1"] || !targets[other.UUID()+":web-1"] {
		t.Fatal(got)
	}
	for _, mode := range []string{"attach", "shell"} {
		fake := x.app.Remote.(*apptest.Remote)
		fake.Calls()
		out := b.must("POST", "/ui/terminal", body{"server": server, "container": "web-1", "columns": 80, "rows": 24, "mode": mode})
		calls := strings.Join(fake.Calls(), "\n")
		if !strings.Contains(calls, "sudo docker inspect") || strings.Contains(calls, "sudo sudo") || !strings.HasPrefix(shell().command, "sudo docker ") || out["mode"] != mode {
			t.Error(calls, shell().command)
		}
		b.must("DELETE", "/ui/terminal/"+out["id"].(string), nil)
	}
	x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
		if strings.Contains(cmd, "docker ps") {
			return remote.Result{Stdout: "web-1 0\nweb-2 0"}
		}
		return remote.Result{Stdout: "exited false"}
	}}
	b.sees(pages["application"]+"/terminal", server+":web-1", server+":web-2")
	b.refused(422, "not running", "POST", "/ui/terminal", body{"server": server, "container": "web-1", "columns": 80, "rows": 24})
}

func TestTerminalStartup(t *testing.T) { runScript(t, "terminal") }

func runScript(t *testing.T, name string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	if out, err := exec.Command(node, "testdata/"+name+".cjs").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

func TestContainerShell(t *testing.T) {
	x := start(t)
	b := x.root()
	server, last := x.shells("running false")
	req := body{"server": server, "container": "web-1", "columns": 80, "rows": 24}
	for _, shell := range []string{"", "unexpected", "bash"} {
		x.app.Remote = &apptest.Remote{Reply: func(cmd string) remote.Result {
			if strings.Contains(cmd, "docker inspect") {
				return remote.Result{Stdout: "running false"}
			}
			return remote.Result{Stdout: shell}
		}}
		if shell != "bash" {
			b.refused(422, "No shell", "POST", "/ui/terminal", req)
			continue
		}
		out := b.must("POST", "/ui/terminal", req)
		if !strings.Contains(last().command, "'web-1' bash -c ") {
			t.Fatal(last().command)
		}
		b.must("DELETE", "/ui/terminal/"+out["id"].(string), nil)
	}
	d := x.app.DB
	d.Update(d.Find("servers", 0), body{"server_metadata": body{"transfer": body{"status": "transferred"}}})
	b.refused(403, "disabled", "POST", "/ui/terminal", req)
}

func TestServiceTerminalTargets(t *testing.T) {
	x := start(t)
	page := x.resources()["service"] + "/terminal"
	id, _ := x.shells("running true")
	d := x.app.DB
	for name, status := range map[string]string{"web": "running:healthy", "worker": "exited"} {
		d.Create("service_applications", body{"name": name, "service_id": d.One("services", "1").ID(), "image": "nginx", "status": status})
	}
	b := x.root()
	fake := &apptest.Remote{Reply: func(string) remote.Result { return remote.Result{Stdout: "web-1 0\n"} }}
	x.app.Remote = fake
	b.sees(page, "data-terminal", `value="`+id+":web-1\"")
	fake.Calls()
	d.Exec("UPDATE server_settings SET is_terminal_enabled=0")
	b.sees(page, "Terminal access is disabled")
	if calls := fake.Calls(); len(calls) > 0 {
		t.Fatal("disabled terminal listed containers", calls)
	}
}
