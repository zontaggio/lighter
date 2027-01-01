package remote

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/zontaggio/lighter/internal/sshkey"
	"github.com/zontaggio/lighter/internal/store"
)

// serve is an SSH server that runs the commands on this machine.
func serve(t *testing.T, prompt bool, handle ...func(ssh.NewChannel)) int {
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(private)
	config := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
		return nil, &ssh.PartialSuccessError{Next: ssh.ServerAuthCallbacks{
			KeyboardInteractiveCallback: func(_ ssh.ConnMetadata, challenge ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
				if prompt {
					_, err := challenge("", "", []string{"Code:"}, []bool{false})
					return nil, err
				}
				_, err := challenge("", "Push confirmed", nil, nil)
				return nil, err
			},
		}}
	}}
	config.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(c, config)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for n := range chans {
					if len(handle) > 0 {
						handle[0](n)
						continue
					}
					ch, reqs, _ := n.Accept()
					go func() {
						for r := range reqs {
							r.Reply(true, nil)
							if r.Type != "exec" {
								continue
							}
							var p struct{ Command string }
							ssh.Unmarshal(r.Payload, &p)
							if strings.Contains(p.Command, "stdin-only-marker") {
								t.Error("batch in command line")
							}
							cmd := exec.Command("sh", "-c", p.Command)
							cmd.Stdin, cmd.Stdout, cmd.Stderr = ch, ch, ch.Stderr()
							cmd.Run()
							ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{uint32(cmd.ProcessState.ExitCode())}))
							ch.Close()
						}
					}()
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func TestSSH(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "x.db"), "base64:MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE=")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	key, _, _ := sshkey.Generate(0)
	team := db.Create("teams", map[string]any{"name": "t"})
	k := db.Create("private_keys", map[string]any{"name": "k", "team_id": team.ID(), "private_key": key})
	server := db.Create("servers", map[string]any{"name": "s", "ip": "127.0.0.1", "port": serve(t, false), "user": "root", "team_id": team.ID(), "private_key_id": k.ID()})
	db.Create("server_settings", map[string]any{"server_id": server.ID()})
	r := &SSH{DB: db, HostKeys: "enforce"}
	settings := db.One("server_settings", "1")
	for seconds, want := range map[int]int{0: 10, 45: 45, -1: 10} {
		settings.Set("connection_timeout", seconds)
		if connectionTimeout(settings) != time.Duration(want)*time.Second {
			t.Error(seconds)
		}
	}
	for _, tc := range []struct {
		mode               string
		disabled, enforced bool
		want               string
	}{{"off", false, true, "off"}, {"warn", false, true, "enforce"}, {"enforce", true, false, "off"}, {"invalid", false, false, "warn"}} {
		settings.Set("is_ssh_host_key_check_disabled", tc.disabled)
		settings.Set("is_ssh_host_key_check_enforced", tc.enforced)
		if got := (&SSH{HostKeys: tc.mode}).mode(settings); got != tc.want {
			t.Error(tc, got)
		}
	}
	ctx := context.Background()

	const warning = "WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!"
	stderr, err := r.Do(ctx, Call{Server: server, Script: "echo diagnostic >&2; echo '" + warning + "' >&2"})
	if err != nil || stderr.Stderr != "diagnostic\n"+warning+"\n" {
		t.Fatal("remote stderr", stderr, err)
	}
	large := "stdin-only-marker" + strings.Repeat("x", 150000)
	if out, err := Run(ctx, r, server, "printf %s "+Quote(large)); err != nil || out != large {
		t.Fatal("large batch", len(out), err)
	}
	if db.One("server_settings", "1").Blank("ssh_host_key") {
		t.Fatal("missing learned host key")
	}
	// A reader that panics must not take the program with it.
	if out, err := r.Do(ctx, Call{Server: server, Script: "echo one", Output: func(bool, string) { panic("store: disk I/O error") }}); err != nil || out.Stdout != "one\n" {
		t.Fatal("panic in a reader", out, err)
	}
	var chunks strings.Builder
	raw, err := r.Do(ctx, Call{Server: server, Script: `printf 'FROM alpine\nARG FIRST\n'; printf 'ARG SECOND\nRUN true\n'`, Output: func(stderr bool, data string) {
		if !stderr {
			chunks.WriteString(data)
		}
	}})
	if err != nil || raw.Stdout != "FROM alpine\nARG FIRST\nARG SECOND\nRUN true\n" || chunks.String() != raw.Stdout {
		t.Fatal(err, raw.Stdout, chunks.String())
	}
	if out, err := Run(ctx, r, server, `printf '  healthy\n'`); err != nil || out != "healthy" {
		t.Fatal(out, err)
	}
	if out, err := Run(ctx, r, server, "a=1", `echo "$a 'two'"`); err != nil || out != "1 'two'" {
		t.Error(out, err)
	}
	var failed *Error
	if _, err := Run(ctx, r, server, "echo no >&2", "exit 7"); !errors.As(err, &failed) || failed.Code != 7 || failed.Message != "no" {
		t.Error(err)
	}
	path := filepath.Join(t.TempDir(), "it's")
	if err := Write(ctx, r, server, path, strings.Repeat("x", 300_000)); err != nil {
		t.Error(err)
	}
	if err := r.Download(ctx, server, path, path+"2"); err != nil {
		t.Error(err)
	}
	if raw, _ := os.ReadFile(path + "2"); len(raw) != 300_000 {
		t.Error("downloaded", len(raw))
	}
	if n := len(r.conns[server.ID()]); n != 1 {
		t.Error("connections:", n)
	}

	// Even a stale job must not use the pooled connection after a transfer.
	db.Update(db.Find("servers", server.ID()), map[string]any{"server_metadata": map[string]any{"transfer": map[string]any{"status": "transferred"}}})
	if err := r.Download(ctx, server, path, path+"3"); err == nil || !strings.Contains(err.Error(), "transferred") {
		t.Fatal(err)
	}
	if _, err := Run(ctx, r, server, "true"); err == nil {
		t.Fatal("pooled session reused")
	}
	db.Update(db.Find("servers", server.ID()), map[string]any{"server_metadata": nil})

	// A stale key assignment must not be usable, including on a warm connection.
	other := db.Create("teams", map[string]any{"name": "other"})
	foreign := db.Create("private_keys", map[string]any{"name": "foreign", "team_id": other.ID(), "private_key": key})
	for field, id := range map[string]int64{"private_key_id": foreign.ID(), "team_id": other.ID()} {
		stale := db.Find("servers", server.ID()).Set(field, id)
		if _, err := r.acquire(ctx, stale); err == nil || !strings.Contains(err.Error(), "no private key") {
			t.Error(field, err)
		}
	}
	// Another host key on the same address is refused, and an admin can see the new key.
	db.Update(server, map[string]any{"port": serve(t, false)})
	r.Drop(server.ID())
	if _, err := Run(ctx, r, server, "true"); !errors.Is(err, ErrHostKey) {
		t.Error(err)
	}
	if db.One("server_settings", "1").Null("ssh_host_key_pending") {
		t.Error("the new key is not stored")
	}
	db.Update(server, map[string]any{"port": serve(t, true)})
	db.Exec("UPDATE server_settings SET ssh_host_key=NULL")
	if _, err := r.dial(ctx, server, db.One("server_settings", "1")); err == nil || !strings.Contains(err.Error(), "interactive input") {
		t.Error("unexpected interactive login", err)
	}
}

func TestSudo(t *testing.T) {
	for in, want := range map[string]string{
		"curl https://example.org/install | bash": "sudo bash -c 'curl https://example.org/install | bash'",
		"docker exec backup sh -c 'a && b || c'":  "sudo bash -c " + Quote("docker exec backup sh -c 'a && b || c'"),
		"docker ps":                               "sudo docker ps",
		"mkdir -p /data/coolify/x":                "sudo mkdir -p /data/coolify/x && sudo find /data/coolify/x -user root -exec chown -h bob:bob {} + && sudo chmod o-rwx /data/coolify/x",
		"if ! docker ps; then":                    "if ! sudo docker ps; then",
		"echo 'a | b' | tee /x > /dev/null":       "echo 'a | b' | sudo tee /x > /dev/null",
		"docker ps | grep x || true":              "sudo bash -c 'docker ps | grep x || true'",
		"a=$(docker ps)":                          "sudo a=$(sudo docker ps)",
		"sh -c 'x'":                               "sudo sh -c 'x'",
		"curl https://x | sh":                     "sudo bash -c 'curl https://x | sh'",
		"# docker":                                "# docker",
		"docker network create x || echo 'y'":     "sudo docker network create x || sudo echo 'y'",
	} {
		if got := Sudo([]string{in}, "bob")[0]; got != want {
			t.Errorf("%s\n got %s\nwant %s", in, got, want)
		}
	}
}

func TestCommandTimeout(t *testing.T) {
	for raw, want := range map[string]time.Duration{"": time.Hour, "0": time.Hour, "-5": time.Hour, "never": time.Hour, "7200": 2 * time.Hour} {
		t.Setenv("SSH_COMMAND_TIMEOUT", raw)
		if commandTimeout() != want {
			t.Error(raw)
		}
	}
}

func TestCommandUTF8(t *testing.T) {
	for _, text := range []string{"", "日本語", "Hello\x80\x81\x82World", "Processing image\x80\x81file.webp"} {
		got, err := output(Result{Stdout: text}, nil)
		if err != nil || !utf8.ValidString(got) || utf8.ValidString(text) && got != text {
			t.Errorf("invalid result %q", got)
		}
		if _, err := json.Marshal(got); err != nil {
			t.Fatal(err)
		}
	}
}

type attemptRunner struct {
	failures int
	delays   []time.Duration
	Runner
	calls  int
	result Result
	err    error
}

func (r *attemptRunner) Sleep(d time.Duration) { r.delays = append(r.delays, d) }
func (r *attemptRunner) Do(context.Context, Call) (Result, error) {
	r.calls++
	if r.calls <= max(1, r.failures) {
		return r.result, r.err
	}
	return Result{}, nil
}
func TestCommandRetry(t *testing.T) {
	for msg, count := range map[string]int{"ssh: handshake failed: EOF": 5, "kex_exchange_identification: read: Connection reset by peer": 5, "Broken pipe": 3, "Permission denied": 1} {
		r := &attemptRunner{failures: 4, err: errors.New(msg)}
		_, err := RunRaw(t.Context(), r, nil, "true")
		if r.calls != count || (err == nil) != (count == 5) || len(r.delays) != count-1 {
			t.Fatal(msg, r.calls, err)
		}
		for i, d := range r.delays {
			if d != time.Second<<uint(i+1) {
				t.Error(d)
			}
		}
	}
	for _, tc := range []struct {
		result Result
		err    error
		calls  int
	}{
		{Result{Code: 1, Stderr: "Connection refused"}, nil, 1}, {Result{Code: 124}, &Error{"timed out", 124}, 1}, {Result{}, &Lost{errors.New("connection closed")}, 1}, {Result{}, errors.New("connection refused"), 2},
	} {
		r := &attemptRunner{result: tc.result, err: tc.err}
		_, _ = RunRaw(t.Context(), r, nil, "echo test")
		if r.calls != tc.calls {
			t.Fatal(tc.err, r.calls)
		}
	}
}

func TestDockerRemoval(t *testing.T) {
	dir := t.TempDir()
	for file, body := range map[string]string{"timeout": `[ "$1 $2 $3" = "-k 10s 60s" ] || exit 3
shift 3
exec "$@"`, "docker": `printf "%s\n" "$@"
echo "$MESSAGE" >&2
exit "$CODE"`} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte("#!/bin/sh\n"+body), 0700); err != nil {
			t.Fatal(err)
		}
	}
	const name = "a 'b; echo c"
	bounded := RemoveContainer(name)
	if SudoCommand(bounded, "bob") != "sudo "+bounded {
		t.Fatal("lost bounded cleanup under sudo")
	}
	regular := IgnoreMissingContainer("docker rm -f " + Quote(name))
	network := RemoveNetwork(name)
	const missing = "Error response from daemon: No such container: " + name
	for _, tc := range []struct {
		command, code, message string
		want                   int
		part                   string
	}{
		{bounded, "0", "", 0, "rm\n-f\n" + name + "\n"},
		{bounded, "124", missing, 124, "__COOLIFY_CONTAINER_REMOVE_TIMEOUT__"},
		{bounded, "1", missing, 0, ""}, {regular, "1", missing, 0, ""},
		{bounded, "1", "removal already in progress", 1, "in progress"},
		{regular, "1", "permission denied", 1, "permission denied"},
		{network, "1", "network " + name + " not found", 0, ""},
		{network, "1", "network has active endpoints", 1, "active endpoints"},
	} {
		cmd := exec.Command("sh", "-c", tc.command)
		cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin", "CODE=" + tc.code, "MESSAGE=" + tc.message}
		out, _ := cmd.CombinedOutput()
		if cmd.ProcessState.ExitCode() != tc.want || !strings.Contains(string(out), tc.part) {
			t.Errorf("%+v: %s %q", tc, cmd.ProcessState, out)
		}
	}
}

func TestLoginShell(t *testing.T) {
	for _, name := range []string{"sh", "bash", "dash", "zsh", "fish", "tcsh", "csh"} {
		path, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		cmd := exec.Command(path, "-c", shell)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir()}
		cmd.Stdin = strings.NewReader("echo remote-ok\n")
		if out, err := cmd.CombinedOutput(); err != nil || string(out) != "remote-ok\n" {
			t.Error(name, string(out), err)
		}
	}
}

func TestSudoScripts(t *testing.T) {
	for _, line := range []string{"sh -c " + Quote("docker exec 'db' pg_dump 'app' > /data/backup && echo it's done | cat"), "sh -c " + Quote(RailpackPrune), "sh -c " + Quote(RailpackLocked("echo build"))} {
		if Sudo([]string{line}, "bob")[0] != "sudo "+line || SudoCommand(line, "bob") != "sudo "+line {
			t.Error("changed inner script")
		}
	}
	for line, want := range map[string]string{
		"docker ps | sudo grep app":                        "sudo docker ps | sudo grep app",
		"docker inspect --format '{{a | b}}' app | grep x": "sudo docker inspect --format '{{a | b}}' app | sudo grep x",
		`sh -c "x | y"`:                                    `sudo sh -c "x | y"`,
		`echo "a \" | b" | tee /tmp/file`:                  `sudo echo "a \" | b" | sudo tee /tmp/file`,
		"echo 'data' | base64 -d | tee /tmp/file":          "sudo echo 'data' | sudo base64 -d | sudo tee /tmp/file",
	} {
		if got := SudoCommand(line, "bob"); got != want {
			t.Error(got)
		}
	}
	for _, line := range []string{"for x in a; do", "while true; do", "until true; do", "case x in", "esac", "select x in a; do", "done", "continue", "break", "elif true; then", "else", "fi", "# comment", "cd /data", "command -v docker", "echo ok", "true"} {
		if got := Sudo([]string{line}, "bob")[0]; got != line {
			t.Error(got)
		}
	}
	for _, name := range strings.Fields("ifconfig ifup ifdown find file finger docker fortune formail") {
		if got := Sudo([]string{name}, "bob")[0]; got != "sudo "+name {
			t.Error(got)
		}
	}
}

func TestHostKeyRace(t *testing.T) {
	d, err := store.Open(filepath.Join(t.TempDir(), "race.db"), "base64:MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE=")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	team := d.Create("teams", map[string]any{"name": "team"})
	key, _, _ := sshkey.Generate(0)
	k := d.Create("private_keys", map[string]any{"name": "key", "team_id": team.ID(), "private_key": key})
	server := d.Create("servers", map[string]any{"team_id": team.ID(), "name": "s", "ip": "192.0.2.1", "port": 22, "user": "root", "private_key_id": k.ID()})
	st := d.Create("server_settings", map[string]any{"server_id": server.ID()})
	s := SSH{DB: d, HostKeys: "warn"}
	var cfg ssh.ClientConfig
	s.checkHostKey(&cfg, st)
	makeKey := func() ssh.PublicKey {
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		key, _ := ssh.NewPublicKey(pub)
		return key
	}
	first, second := makeKey(), makeKey()
	check := func(k ssh.PublicKey) error { return cfg.HostKeyCallback("alias with spaces", nil, k) }
	if err := check(first); err != nil {
		t.Fatal(err)
	}
	d.Update(st, map[string]any{"is_ssh_host_key_check_enforced": true})
	if err := check(second); !errors.Is(err, ErrHostKey) {
		t.Fatal("stale policy", err)
	}
	d.Update(st, map[string]any{"is_ssh_host_key_check_enforced": false})
	for _, key := range []ssh.PublicKey{second, first, second, first} {
		if err := check(key); err != nil {
			t.Fatal(err)
		}
	}
	got := d.Find(st.T.Name, st.ID())
	if got.Str("ssh_host_key") != strings.TrimSpace(string(ssh.MarshalAuthorizedKey(first))) || got.Str("ssh_host_key_pending") != strings.TrimSpace(string(ssh.MarshalAuthorizedKey(second))) {
		t.Fatal("pin replaced")
	}
}

func TestRefusedKey(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "key.db"), "base64:MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE=")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(private)
	config := &ssh.ServerConfig{
		PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, errors.New("no") },
		KeyboardInteractiveCallback: func(ssh.ConnMetadata, ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			return nil, errors.New("no")
		},
	}
	config.AddHostKey(signer)
	go func() {
		if c, err := l.Accept(); err == nil {
			ssh.NewServerConn(c, config)
		}
	}()
	key, _, _ := sshkey.Generate(0)
	team := db.Create("teams", map[string]any{"name": "Team"})
	k := db.Create("private_keys", map[string]any{"name": "key", "team_id": team.ID(), "private_key": key})
	h := db.Create("servers", map[string]any{"name": "test", "ip": "127.0.0.1", "port": l.Addr().(*net.TCPAddr).Port, "user": "root", "team_id": team.ID(), "private_key_id": k.ID()})
	st := db.Create("server_settings", map[string]any{"server_id": h.ID()})
	r := &SSH{DB: db, HostKeys: "off"}
	if _, err := r.dial(t.Context(), h, st); err == nil || !strings.Contains(err.Error(), "unable to authenticate") {
		t.Fatal(err)
	}
}

func TestPooledSessions(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "pool.db"), "base64:MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE=")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	key, _, _ := sshkey.Generate(0)
	team := db.Create("teams", map[string]any{"name": "Team"})
	k := db.Create("private_keys", map[string]any{"name": "key", "team_id": team.ID(), "private_key": key})
	wedge := make(chan bool, 1)
	wait := make(chan struct{})
	defer close(wait)
	port := serve(t, false, func(n ssh.NewChannel) {
		select {
		case <-wedge:
			<-wait
			return
		default:
		}
		ch, reqs, e := n.Accept()
		if e != nil {
			return
		}
		go func() {
			defer ch.Close()
			for r := range reqs {
				r.Reply(true, nil)
				if r.Type == "exec" {
					var buf [256]byte
					for {
						if _, e := ch.Read(buf[:]); e != nil {
							break
						}
					}
					_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
					return
				}
			}
		}()
	})
	h := db.Create("servers", map[string]any{"name": "test", "ip": "127.0.0.1", "port": port, "user": "root", "team_id": team.ID(), "private_key_id": k.ID()})
	db.Create("server_settings", map[string]any{"server_id": h.ID(), "connection_timeout": 1})
	r := &SSH{DB: db, HostKeys: "off"}
	defer r.Drop(h.ID())
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	opened := make(chan *conn, 4)
	for range cap(opened) {
		go func() {
			c, e := r.acquire(ctx, h)
			if e != nil {
				t.Error(e)
			}
			opened <- c
		}()
	}
	first := <-opened
	for range cap(opened) - 1 {
		c := <-opened
		if first == nil || c != first {
			t.Fatal("parallel handshakes")
		}
		r.release(c)
	}
	r.Drop(h.ID())
	session, e := first.newSession(ctx)
	if e != nil {
		t.Fatal("active connection closed", e)
	}
	session.Close()
	r.release(first)
	wedge <- true
	if _, e := r.Do(ctx, Call{Server: h, Command: "true"}); e != nil || ctx.Err() != nil {
		t.Fatal("wedged session", e)
	}
	if _, e := r.Do(ctx, Call{Server: h, Command: "true"}); e != nil {
		t.Fatal("replacement", e)
	}
	for _, name := range []string{"MUX_ENABLED", "SSH_MUX_ENABLED"} {
		t.Setenv(name, "false")
		c, err := r.acquire(ctx, h)
		if err != nil || !c.dead || c == first {
			t.Fatal("disabled pooling", name, err)
		}
		r.release(c)
		t.Setenv(name, "")
	}
	db.Update(h, map[string]any{"server_metadata": map[string]any{"transfer": map[string]any{"status": "transferred"}}})
	if err := WriteOwnership(ctx, r, h, "{}"); err != nil {
		t.Fatal(err)
	}
	if _, e := r.acquire(ctx, h); !errors.Is(e, errTransferred) {
		t.Fatal("ordinary SSH allowed", e)
	}
}
