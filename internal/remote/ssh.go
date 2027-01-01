package remote

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/zontaggio/lighter/internal/store"
)

// shell runs a script from stdin. Some login shells, such as fish, cannot read POSIX scripts, and Alpine has no bash.
const shell = `sh -c "if command -v bash >/dev/null 2>&1; then exec bash -se; else exec sh -se; fi"`

const (
	sessionsPerConnection = 8 // sshd allows 10
	idleTime              = 10 * time.Minute
	keepAlive             = 20 * time.Second
)

// SSH keeps connections open, so a command needs one round trip instead of a handshake or an ssh process.
type SSH struct {
	DB *store.DB
	// HostKeys is "warn", "enforce", or "off", from SSH_HOST_KEY_CHECKING.
	HostKeys string
	// Address replaces the address of a server. The localhost server is reached by another name in a container.
	Address func(server *store.Row) string

	mu      sync.Mutex
	conns   map[int64][]*conn
	dialing map[int64]chan struct{}
}

type conn struct {
	client                 *ssh.Client
	team, key              int64
	uuid, host, user, port string
	timeout                time.Duration
	busy                   int
	used                   time.Time
	dead                   bool
}

func (s *SSH) Sleep(d time.Duration) { time.Sleep(d) }

// Drop closes the connections of a server after its address, user, or key changed.
func (s *SSH) Drop(server int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.conns[server] {
		c.dead = true
		if c.busy == 0 {
			c.client.Close()
		}
	}
	delete(s.conns, server)
	delete(s.dialing, server)
}

var errTransferred = errors.New("cannot connect to a transferred server")

// Transferred hosts are read-only archives on this instance.
func Transferred(server *store.Row) bool {
	if server == nil {
		return false
	}
	transfer, _ := server.Map("server_metadata")["transfer"].(map[string]any)
	return transfer["status"] == "transferred"
}

func (s *SSH) acquire(ctx context.Context, server *store.Row) (*conn, error) {
	id := server.ID()
	mux := os.Getenv("MUX_ENABLED")
	if mux == "" {
		mux = os.Getenv("SSH_MUX_ENABLED")
	}
	enabled, e := strconv.ParseBool(mux)
	pool := (e != nil || enabled) && ctx.Value(ownerWrite{}) != server
	var pending chan struct{}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		current := s.DB.Find("servers", id)
		if current == nil && !server.Null("deleted_at") { // its resources go before it does
			current = s.DB.One("servers", "id=? AND deleted_at IS NOT NULL", id)
		}
		if current == nil || current.UUID() != server.UUID() {
			return nil, errors.New("SSH server no longer exists")
		}
		if (Transferred(server) || Transferred(current)) && ctx.Value(ownerWrite{}) != server {
			return nil, errTransferred
		}
		if !pool {
			settings := s.DB.One("server_settings", "server_id=?", id)
			client, err := s.dial(ctx, server, settings)
			if err != nil {
				return nil, err
			}
			return &conn{client: client, timeout: connectionTimeout(settings), busy: 1, dead: true, used: time.Now()}, nil
		}
		s.mu.Lock()
		for _, c := range s.conns[id] {
			if !c.dead && c.busy < sessionsPerConnection && c.team == server.Int("team_id") && c.key == server.Int("private_key_id") && c.uuid == server.UUID() && c.host == server.Str("ip") && c.user == server.Str("user") && c.port == server.Str("port") {
				c.busy++
				s.mu.Unlock()
				return c, nil
			}
		}
		if wait := s.dialing[id]; wait != nil {
			s.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-wait:
				continue
			}
		}
		if s.dialing == nil {
			s.dialing = map[int64]chan struct{}{}
		}
		pending = make(chan struct{})
		s.dialing[id] = pending
		s.mu.Unlock()
		break
	}
	dialed := false
	defer func() {
		if dialed {
			return
		}
		// The database panicked. Without this, every later call to the server waits for this dial.
		s.mu.Lock()
		defer s.mu.Unlock()
		close(pending)
		if s.dialing[id] == pending {
			delete(s.dialing, id)
		}
	}()
	settings := s.DB.One("server_settings", "server_id = ?", id)
	client, err := s.dial(ctx, server, settings)
	dialed = true
	s.mu.Lock()
	close(pending)
	if s.dialing[id] != pending {
		s.mu.Unlock()
		if client != nil {
			client.Close()
		}
		return nil, errors.New("SSH settings changed during connection")
	}
	delete(s.dialing, id)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	c := &conn{client: client, team: server.Int("team_id"), key: server.Int("private_key_id"), uuid: server.UUID(), host: server.Str("ip"), user: server.Str("user"), port: server.Str("port"), timeout: connectionTimeout(settings), busy: 1, used: time.Now()}
	if s.conns == nil {
		s.conns = map[int64][]*conn{}
	}
	s.conns[id] = append(s.conns[id], c)
	s.mu.Unlock()
	go s.watch(id, c)
	return c, nil
}

func (s *SSH) release(c *conn) {
	s.mu.Lock()
	c.busy--
	c.used = time.Now()
	closing := c.dead && c.busy == 0
	s.mu.Unlock()
	if closing {
		c.client.Close()
	}
}

// watch notices a broken connection and closes one that nobody uses.
func (s *SSH) watch(id int64, c *conn) {
	gone := make(chan struct{})
	go func() { c.client.Wait(); close(gone) }()
	tick := time.NewTicker(keepAlive)
	defer tick.Stop()
	for alive := true; alive; {
		select {
		case <-gone:
			alive = false
		case <-tick.C:
			s.mu.Lock()
			idle := c.busy == 0 && time.Since(c.used) > idleTime
			s.mu.Unlock()
			answered := make(chan error, 1)
			go func() { _, _, err := c.client.SendRequest("keepalive@openssh.com", true, nil); answered <- err }()
			select {
			case err := <-answered:
				alive = err == nil && !idle
			case <-time.After(keepAlive):
				alive = false
			}
		}
	}
	c.client.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	c.dead = true
	list := s.conns[id][:0]
	for _, o := range s.conns[id] {
		if o != c {
			list = append(list, o)
		}
	}
	if s.conns[id] = list; len(list) == 0 {
		delete(s.conns, id)
	}
}

func connectionTimeout(settings *store.Row) time.Duration {
	if seconds := settings.Int("connection_timeout"); seconds > 0 {
		return time.Duration(seconds) * time.Second
	}
	return 10 * time.Second
}

func (s *SSH) dial(ctx context.Context, server, settings *store.Row) (*ssh.Client, error) {
	key := s.DB.One("private_keys", "id=? AND team_id=?", server.Get("private_key_id"), server.Get("team_id"))
	if settings == nil || key == nil {
		return nil, errors.New("The server has no private key.")
	}
	signer, err := ssh.ParsePrivateKey([]byte(key.Str("private_key")))
	if err != nil {
		return nil, fmt.Errorf("SSH key: %w", err)
	}
	timeout := connectionTimeout(settings)
	host := server.Str("ip")
	if s.Address != nil {
		host = s.Address(server)
	}
	address := net.JoinHostPort(host, server.Str("port"))
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var c net.Conn
	if settings.Bool("is_cloudflare_tunnel") {
		c, err = tunnel(ctx, "https://"+host)
	} else {
		c, err = (&net.Dialer{KeepAlive: keepAlive}).DialContext(ctx, "tcp", address)
	}
	if err != nil {
		return nil, fmt.Errorf("SSH connection failed: %w", err)
	}
	c.SetDeadline(time.Now().Add(timeout))
	// A second factor may complete out of band, without a password or code prompt.
	push := ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
		if len(questions) != 0 {
			return nil, errors.New("SSH login requires interactive input")
		}
		return nil, nil
	})
	config := &ssh.ClientConfig{User: server.Str("user"), Auth: []ssh.AuthMethod{ssh.PublicKeys(signer), push}, Timeout: timeout}
	s.checkHostKey(config, settings)
	client, chans, reqs, err := ssh.NewClientConn(c, address, config)
	if err != nil {
		c.Close()
		if errors.Is(err, ErrHostKey) || strings.Contains(err.Error(), ErrHostKey.Error()) {
			return nil, ErrHostKey
		}
		// The server refused the key and then the login without a prompt. The library has no better words for that.
		if strings.Contains(err.Error(), "unexpected message type 51") {
			err = errors.New("ssh: unable to authenticate with the key of this server")
		}
		return nil, fmt.Errorf("SSH connection failed: %w", err)
	}
	c.SetDeadline(time.Time{})
	return ssh.NewClient(client, chans, reqs), nil
}

func (s *SSH) mode(settings *store.Row) string {
	switch {
	case s.HostKeys == "off" || settings.Bool("is_ssh_host_key_check_disabled"):
		return "off"
	case s.HostKeys == "enforce" || settings.Bool("is_ssh_host_key_check_enforced"):
		return "enforce"
	}
	return "warn"
}

// checkHostKey trusts the key of the first connection and compares it with the later ones.
func (s *SSH) checkHostKey(config *ssh.ClientConfig, settings *store.Row) {
	mode := s.mode(settings)
	known := settings.Str("ssh_host_key")
	if mode == "off" {
		config.HostKeyCallback = ssh.InsecureIgnoreHostKey()
		return
	}
	for _, line := range strings.Split(known, "\n") { // ask for a key that can be compared
		if kind, _, ok := strings.Cut(line, " "); ok {
			if kind == ssh.KeyAlgoRSA {
				config.HostKeyAlgorithms = append(config.HostKeyAlgorithms, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256)
			} else {
				config.HostKeyAlgorithms = append(config.HostKeyAlgorithms, kind)
			}
		}
	}
	if config.HostKeyAlgorithms != nil {
		config.HostKeyAlgorithms = append(config.HostKeyAlgorithms, ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoRSASHA512)
	}
	config.HostKeyCallback = func(_ string, _ net.Addr, key ssh.PublicKey) (err error) {
		defer func() { // the library calls this in its own goroutine, where a panic ends the program
			if e := recover(); e != nil {
				err = fmt.Errorf("check the host key: %v", e)
			}
		}()
		line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
		current := s.DB.Find("server_settings", settings.ID())
		if current == nil {
			return ErrHostKey
		}
		mode := s.mode(current)
		if mode == "off" {
			return nil
		}
		known := current.Str("ssh_host_key")
		if known == "" {
			if s.DB.Exec("UPDATE server_settings SET ssh_host_key = ?, ssh_host_key_source = 'tofu', ssh_host_key_trusted_at = ? WHERE id = ? AND ssh_host_key IS NULL", line, store.Now(), settings.ID()) == 1 {
				return nil
			}
			known = store.String(s.DB.Value("SELECT ssh_host_key FROM server_settings WHERE id=?", settings.ID()))
			if known == "" {
				return ErrHostKey
			}
		}
		for _, k := range strings.Split(known, "\n") {
			if k == line {
				return nil
			}
		}
		if s.DB.Exec("UPDATE server_settings SET ssh_host_key_pending = ? WHERE id = ? AND ssh_host_key=? AND ssh_host_key_pending IS NOT ?", line, settings.ID(), known, line) > 0 {
			slog.Warn("the SSH host key of a server changed", "server_id", settings.Int("server_id"), "mode", mode)
		}
		if mode == "enforce" {
			return ErrHostKey
		}
		return nil
	}
}

type writer struct {
	mu   *sync.Mutex
	all  bytes.Buffer
	out  func(bool, string)
	fail bool
	last bool // keep only the last output
}

func (w *writer) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.last && w.all.Len() > 64<<10 {
		w.all.Reset()
	}
	w.all.Write(b)
	if w.out != nil {
		func() { // the library calls this in its own goroutine, where a panic ends the program
			defer func() {
				if e := recover(); e != nil {
					slog.Error("handle the output of a command", "error", e)
				}
			}()
			w.out(w.fail, string(b))
		}()
	}
	return len(b), nil
}

func (s *SSH) Do(ctx context.Context, c Call) (Result, error) {
	command, input := c.Command, io.Reader(strings.NewReader(c.Input))
	if c.Reader != nil {
		input = c.Reader
	}
	if command == "" {
		command, input = shell, strings.NewReader(c.Script+"\n")
	}
	var mu sync.Mutex
	out, fail := &writer{mu: &mu, out: c.Output, last: c.Stream}, &writer{mu: &mu, out: c.Output, fail: true, last: c.Stream}
	code, err := s.exec(ctx, c.Server, command, input, out, fail, c.Timeout)
	return Result{out.all.String(), fail.all.String(), code}, err
}

func commandTimeout() time.Duration {
	seconds, err := strconv.ParseInt(os.Getenv("SSH_COMMAND_TIMEOUT"), 10, 32)
	if err != nil || seconds <= 0 {
		return DefaultTimeout
	}
	return time.Duration(seconds) * time.Second
}

// Opening a channel on a pooled connection has no deadline in the SSH library.
// Retire the connection on timeout, leaving existing sessions to drain.
func (c *conn) newSession(ctx context.Context) (*ssh.Session, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	type result struct {
		session *ssh.Session
		err     error
	}
	done := make(chan result)
	go func() {
		session, err := c.client.NewSession()
		select {
		case done <- result{session, err}:
		case <-ctx.Done():
			if session != nil {
				session.Close()
			}
		}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-done:
		return r.session, r.err
	}
}

func (s *SSH) exec(ctx context.Context, server *store.Row, command string, in io.Reader, out, fail io.Writer, timeout time.Duration) (int, error) {
	if timeout <= 0 {
		timeout = commandTimeout()
	}
	var session *ssh.Session
	for attempt := 0; ; attempt++ { // an idle connection can be gone without a notice
		c, err := s.acquire(ctx, server)
		if err != nil {
			return 0, err
		}
		if session, err = c.newSession(ctx); err == nil {
			defer s.release(c)
			break
		}
		s.mu.Lock()
		fresh := time.Since(c.used) < time.Second && c.busy == 1
		c.dead = true
		s.mu.Unlock()
		s.release(c)
		if fresh || attempt > 0 {
			return 0, fmt.Errorf("SSH connection failed: %w", err)
		}
	}
	defer session.Close()
	session.Stdin, session.Stdout, session.Stderr = in, out, fail
	if err := session.Start(command); err != nil {
		return 0, fmt.Errorf("SSH connection failed: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- session.Wait() }()
	limit := time.NewTimer(timeout)
	defer limit.Stop()
	select {
	case err := <-done:
		var exit *ssh.ExitError
		switch {
		case err == nil:
			return 0, nil
		case errors.As(err, &exit):
			return exit.ExitStatus(), nil
		}
		return 0, &Lost{err}
	case <-limit.C:
		session.Signal(ssh.SIGKILL)
		return 124, &Error{fmt.Sprintf("The command on the server timed out after %d seconds.", int(timeout.Seconds())), 124}
	case <-ctx.Done():
		session.Signal(ssh.SIGTERM)
		return 0, ctx.Err()
	}
}

func (s *SSH) Upload(ctx context.Context, server *store.Row, local, path string) error {
	f, err := os.Open(local)
	if err != nil {
		return err
	}
	defer f.Close()
	return s.copy(ctx, server, "cat > "+Quote(path), f, io.Discard)
}

func (s *SSH) Download(ctx context.Context, server *store.Row, path, local string) error {
	f, err := os.OpenFile(local, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	return s.copy(ctx, server, "cat "+Quote(path), nil, f)
}

func (s *SSH) copy(ctx context.Context, server *store.Row, command string, in io.Reader, out io.Writer) error {
	var fail bytes.Buffer
	code, err := s.exec(ctx, server, command, in, out, &fail, 0)
	if err == nil && code != 0 {
		err = Failure(Result{Stderr: fail.String(), Code: code})
	}
	return err
}

// Shell is an interactive shell on a server or in a container.
type Shell interface {
	io.ReadWriteCloser
	Resize(columns, rows int) error
}

type terminal struct {
	io.Reader
	io.WriteCloser
	session *ssh.Session
	end     func()
}

func (t *terminal) Close() error                   { err := t.session.Close(); t.end(); return err }
func (t *terminal) Resize(columns, rows int) error { return t.session.WindowChange(rows, columns) }

func (s *SSH) Open(ctx context.Context, server *store.Row, command string, columns, rows int) (Shell, error) {
	c, err := s.acquire(ctx, server)
	if err != nil {
		return nil, err
	}
	end := sync.OnceFunc(func() { s.release(c) })
	session, err := c.newSession(ctx)
	if err != nil {
		s.mu.Lock()
		c.dead = true
		s.mu.Unlock()
	}
	if err == nil {
		err = session.RequestPty("xterm-256color", rows, columns, ssh.TerminalModes{ssh.ECHO: 1})
	}
	t := &terminal{session: session, end: end}
	if err == nil {
		t.WriteCloser, err = session.StdinPipe()
	}
	if err == nil {
		t.Reader, err = session.StdoutPipe()
	}
	if err == nil {
		err = session.Start(command)
	}
	if err != nil {
		if session != nil {
			session.Close()
		}
		end()
		return nil, err
	}
	return t, nil
}
