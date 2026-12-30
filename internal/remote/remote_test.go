package remote

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"jangada/internal/sshkey"
	"jangada/internal/store"
)

// serve is an SSH server that runs the commands on this machine.
func serve(t *testing.T) int {
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(private)
	config := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil }}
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
					ch, reqs, _ := n.Accept()
					go func() {
						for r := range reqs {
							r.Reply(true, nil)
							if r.Type != "exec" {
								continue
							}
							var p struct{ Command string }
							ssh.Unmarshal(r.Payload, &p)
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
	server := db.Create("servers", map[string]any{"name": "s", "ip": "127.0.0.1", "port": serve(t), "user": "root", "team_id": team.ID(), "private_key_id": k.ID()})
	db.Create("server_settings", map[string]any{"server_id": server.ID()})
	r := &SSH{DB: db, HostKeys: "enforce"}
	ctx := context.Background()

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

	// Another host key on the same address is refused, and an admin can see the new key.
	db.Update(server, map[string]any{"port": serve(t)})
	r.Drop(server.ID())
	if _, err := Run(ctx, r, server, "true"); !errors.Is(err, ErrHostKey) {
		t.Error(err)
	}
	if db.One("server_settings", "1").Null("ssh_host_key_pending") {
		t.Error("the new key is not stored")
	}
}

func TestSudo(t *testing.T) {
	for in, want := range map[string]string{
		"docker ps":                           "sudo docker ps",
		"mkdir -p /data/coolify/x":            "sudo mkdir -p /data/coolify/x && sudo find /data/coolify/x -user root -exec chown -h bob:bob {} + && sudo chmod o-rwx /data/coolify/x",
		"if ! docker ps; then":                "if ! sudo docker ps; then",
		"echo 'a | b' | tee /x > /dev/null":   "echo 'a | b' | sudo tee /x > /dev/null",
		"docker ps | grep x || true":          "sudo bash -c 'docker ps | grep x || true'",
		"a=$(docker ps)":                      "sudo a=$(sudo docker ps)",
		"sh -c 'x'":                           "sudo sh -c 'x'",
		"curl https://x | sh":                 "sudo bash -c 'curl https://x | sh'",
		"# docker":                            "# docker",
		"docker network create x || echo 'y'": "sudo docker network create x || sudo echo 'y'",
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
