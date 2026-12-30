// Package apptest gives tests an app with the data of a new installation.
package apptest

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/sshkey"
	"github.com/zontaggio/jangada/internal/store"
)

const Key = "base64:MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE="

// New returns an app with the root user, the root team, and the server localhost. Commands on servers do nothing and
// HTTP calls fail: set a.Remote and a.HTTP in tests that need more.
func New(t testing.TB) *app.App {
	t.Helper()
	dir := t.TempDir()
	key, _, err := sshkey.Generate(0)
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(dir, "ssh/keys"), 0o700)
	os.WriteFile(filepath.Join(dir, "ssh/keys/id.root@host.docker.internal"), []byte(key), 0o600)
	t.Setenv("ROOT_USER_EMAIL", "root@example.com")
	t.Setenv("ROOT_USER_PASSWORD", "Str0ng!pass")
	app.PasswordCost = bcrypt.MinCost
	a, err := app.New(app.Config{DataDir: dir, BasePath: "/data/coolify", AppKey: Key})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	a.Remote = &Remote{}
	a.HTTP = HTTP(func(*http.Request) (int, string) { return 503, "" })
	if list := os.Getenv("PARITY_LOG"); list != "" { // tools/parity reads which routes the tests reach
		a.Answered = func(method, path string, status int) {
			f, err := os.OpenFile(list, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
			if err == nil {
				fmt.Fprintln(f, status, method, path)
				f.Close()
			}
		}
	}
	return a
}

// mustBeFree finds slow work inside a transaction, where it stops all other writes.
func mustBeFree(what string) {
	if stack := string(debug.Stack()); strings.Contains(stack, "store.(*DB).transact(") {
		panic(what + " inside a transaction:\n" + stack)
	}
}

// Remote stands in for the servers. It keeps every script, command, and copied file, and Reply answers them.
type Remote struct {
	Reply func(text string) remote.Result // nil: every command works and prints nothing
	mu    sync.Mutex
	calls []string
}

func (r *Remote) Do(_ context.Context, c remote.Call) (remote.Result, error) {
	text := c.Script + c.Command
	if c.Input != "" {
		text += "\n<<< " + c.Input
	}
	mustBeFree("a command")
	r.mu.Lock()
	r.calls = append(r.calls, text)
	r.mu.Unlock()
	if r.Reply == nil {
		return remote.Result{}, nil
	}
	res := r.Reply(text)
	if c.Output != nil && res.Stdout != "" {
		c.Output(false, res.Stdout)
	}
	return res, nil
}

func (r *Remote) Upload(_ context.Context, _ *store.Row, local, path string) error {
	content, err := os.ReadFile(local)
	r.mu.Lock()
	r.calls = append(r.calls, "upload "+path+"\n"+string(content))
	r.mu.Unlock()
	return err
}

func (r *Remote) Download(_ context.Context, _ *store.Row, path, local string) error {
	res, _ := r.Do(context.Background(), remote.Call{Command: "download " + path})
	return os.WriteFile(local, []byte(res.Stdout), 0o600)
}

func (r *Remote) Sleep(time.Duration) {}

// Calls returns what ran since the last time.
func (r *Remote) Calls() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.calls
	r.calls = nil
	return out
}

// HTTP makes a client that f answers, without a network.
func HTTP(f func(r *http.Request) (status int, body string)) *http.Client {
	return &http.Client{Transport: transport(f)}
}

type transport func(r *http.Request) (int, string)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) {
	mustBeFree("an HTTP call")
	status, body := f(r)
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{"Content-Type": {"application/json"}}, Request: r}, nil
}
