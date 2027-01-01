// Package terminal keeps the open shells of users on servers and in containers.
package terminal

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

const (
	longest = 8 * time.Hour
	history = 200 // lines that a console shows first

	NotAllowed = "You are not allowed to open a terminal for this resource."
)

// Intervals that tests shorten: how often the access is checked again, and how long a shell waits for its browser.
var (
	Recheck = time.Minute
	Grace   = 20 * time.Second
)

// Terminals are all open shells.
type Terminals struct {
	app  *app.App
	mu   sync.Mutex
	open map[string]*Shell
}

func New(a *app.App) *Terminals { return &Terminals{app: a, open: map[string]*Shell{}} }

// Shell is one open shell. Only the user who opened it can use it.
type Shell struct {
	ID string
	// Mode is "host", "shell" for a new shell in a container, or "attach" for the main process of a container.
	Mode      string
	CanAttach bool
	Output    chan []byte
	Done      chan struct{} // closed when the shell ended; Reason and Notice are set then
	Reason    string
	Notice    string

	all       *Terminals
	db        *store.DB // with the user, for the audit log
	user      int64
	server    *store.Row
	container string
	shell     remote.Shell
	started   time.Time
	once      sync.Once
	mu        sync.Mutex
	alive     func() bool // the browser session of the viewer; nil without a viewer
	left      time.Time
}

// Allowed tells whether the user can have a terminal on the server now. The team of the server counts, not the one that
// the user selected, because the user can switch teams while a terminal is open.
func Allowed(db *store.DB, actor *access.Actor, server *store.Row) bool {
	team := server.Int("team_id")
	return actor.Admin(team) && !(actor.User.Null("two_factor_confirmed_at") && db.Exists("teams", "id = ? AND is_two_factor_required = 1", team))
}

// Enabled tells whether the server lets terminals in.
func Enabled(db *store.DB, server *store.Row) bool {
	set := app.SettingsOf(db, server)
	meta, _ := server.Get("server_metadata").(map[string]any)
	transfer, _ := meta["transfer"].(map[string]any)
	return set != nil && set.Bool("is_terminal_enabled") && !set.Bool("force_disabled") && transfer["status"] != "transferred"
}

// Open starts a shell on a server, or in a container of it. An empty mode is a console when the container has one.
func (t *Terminals) Open(ctx context.Context, db *store.DB, actor *access.Actor, team int64, server, container, mode string, columns, rows int) *Shell {
	host := db.One("servers", "uuid = ? AND team_id = ?", server, team)
	if host == nil || !Allowed(db, actor, host) || !actor.Allow("view", host) {
		panic(app.Fail(403, NotAllowed))
	}
	if !Enabled(db, host) {
		panic(app.Fail(403, "Terminal access is disabled on this server."))
	}
	if key := db.Find("private_keys", host.Get("private_key_id")); key == nil || key.Int("team_id") != team {
		panic(app.Fail(403, "Terminal target is not authorized."))
	}
	s := &Shell{ID: app.Secret(48), Mode: "host", Output: make(chan []byte), Done: make(chan struct{}), all: t, db: db, user: actor.User.ID(),
		server: host, container: container, started: store.Now(), left: time.Now()}
	command := login
	if container != "" {
		command = s.enter(ctx, mode)
	}
	shell, err := t.app.OpenShell(ctx, host, command, columns, rows)
	if err != nil {
		panic(app.Fail(502, err.Error()))
	}
	s.shell = shell
	t.mu.Lock()
	t.open[s.ID] = s
	t.mu.Unlock()
	func() {
		defer func() {
			if e := recover(); e != nil {
				s.close()
				panic(e)
			}
		}()
		s.audit("started", nil)
	}()
	go s.read()
	go s.watch()
	return s
}

// enter checks the container and returns the command that opens it.
func (s *Shell) enter(ctx context.Context, mode string) string {
	if !valid.ContainerPattern.MatchString(s.container) {
		panic(app.Fail(422, "The container name is not valid."))
	}
	sudo := ""
	if u := s.server.Str("user"); u != "" && u != "root" {
		sudo = "sudo "
	}
	name := remote.Quote(s.container)
	try := func(line string) string {
		res, _ := remote.RunRaw(ctx, s.all.app.Remote, s.server, line)
		return res
	}
	state, stdin, _ := strings.Cut(try(sudo+"docker inspect --format '{{.State.Status}} {{.Config.OpenStdin}}' "+name+" 2>/dev/null"), " ")
	if state != "running" {
		panic(app.Fail(422, "The container is not running."))
	}
	s.CanAttach, s.Mode = stdin == "true", "shell"
	if s.CanAttach && mode != "shell" {
		s.Mode = "attach"
		// Ctrl-P Ctrl-Q leaves the console, and no signal of the client gets to the process.
		return fmt.Sprintf("%sdocker logs --tail %d %s 2>&1; exec %sdocker attach --detach-keys=ctrl-p,ctrl-q --sig-proxy=false %s", sudo, history, name, sudo, name)
	}
	shell := strings.TrimSpace(try(fmt.Sprintf("for s in bash sh; do %sdocker exec %s $s -c 'exit 0' >/dev/null 2>&1 && echo $s && break; done", sudo, name)))
	if shell != "bash" && shell != "sh" {
		panic(app.Fail(422, "No shell is available in this container."))
	}
	return sudo + "docker exec -it " + name + " " + shell + " -c " + remote.Quote(login)
}

const login = `PATH=$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin && if [ -f ~/.profile ]; then . ~/.profile; fi && ` +
	`if [ -n "$SHELL" ] && [ -x "$SHELL" ] && [ "${SHELL##*/}" != nologin ] && [ "${SHELL##*/}" != false ]; then exec $SHELL; ` +
	`elif command -v bash >/dev/null 2>&1; then exec bash; else sh; fi`

func (s *Shell) read() {
	defer app.Recover("terminal")
	for {
		b := make([]byte, 32<<10)
		n, err := s.shell.Read(b)
		if n > 0 {
			select { // without a viewer the shell waits
			case s.Output <- b[:n]:
			case <-s.Done:
				return
			}
		}
		if err != nil {
			s.End("exited", "")
			return
		}
	}
}

func (s *Shell) watch() {
	defer app.Recover("terminal")
	defer func() {
		if e := recover(); e != nil { // nobody would check the access from here on
			slog.Error("check the access to a terminal", "error", e)
			s.End("error", "access to this terminal could not be checked.")
		}
	}()
	check, left := time.NewTicker(Recheck), time.NewTicker(Grace/4)
	defer check.Stop()
	defer left.Stop()
	for {
		select {
		case <-s.Done:
			return
		case <-check.C:
			switch {
			case store.Now().Sub(s.started) > longest:
				s.End("max_duration", "it reached the maximum duration of 8 hours.")
			case !s.allowed():
				s.End("revoked", "access to this terminal was revoked.")
			}
		case <-left.C:
			s.mu.Lock()
			gone := s.alive == nil && time.Since(s.left) > Grace
			s.mu.Unlock()
			if gone {
				s.End("disconnected", "")
			}
		}
	}
}

func (s *Shell) allowed() bool {
	db := s.all.app.DB
	user, server := db.Find("users", s.user), db.Find("servers", s.server.ID())
	s.mu.Lock()
	alive := s.alive
	s.mu.Unlock()
	return user != nil && server != nil && (alive == nil || alive()) && Enabled(db, server) && Allowed(db, &access.Actor{DB: db, User: user}, server)
}

// Get returns an open shell of the user, or nil.
func (t *Terminals) Get(id string, user int64) *Shell {
	t.mu.Lock()
	defer t.mu.Unlock()
	if s := t.open[id]; s != nil && s.user == user {
		return s
	}
	return nil
}

// Watch says that a browser shows the shell. It returns false when another one does already. Leave ends that.
func (s *Shell) Watch(alive func() bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.alive != nil {
		return false
	}
	s.alive = alive
	return true
}

func (s *Shell) Leave() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.alive, s.left = nil, time.Now()
}

func (s *Shell) Write(b []byte) error           { _, err := s.shell.Write(b); return err }
func (s *Shell) Resize(columns, rows int) error { return s.shell.Resize(columns, rows) }

// End closes the shell and records why.
func (s *Shell) End(reason, notice string) {
	s.once.Do(func() {
		s.Reason, s.Notice = reason, notice
		s.forget()
		if s.Mode == "attach" && reason != "exited" { // let go of the process before the connection closes
			s.shell.Write([]byte("\x10\x11"))
			time.Sleep(200 * time.Millisecond)
		}
		s.shell.Close()
		s.audit("ended", map[string]any{"reason": reason, "duration_seconds": int(store.Now().Sub(s.started).Seconds())})
	})
}

func (s *Shell) forget() {
	s.all.mu.Lock()
	delete(s.all.open, s.ID)
	s.all.mu.Unlock()
	close(s.Done)
}

// close ends a shell that did not start properly.
func (s *Shell) close() {
	s.once.Do(func() { s.forget(); s.shell.Close() })
}

func (s *Shell) audit(action string, more map[string]any) {
	target, container := "host", any(nil)
	if s.container != "" {
		target, container = s.container, s.container
	}
	context := map[string]any{"resource": "server", "team_id": s.server.Get("team_id"), "user_id": s.user, "server_uuid": s.server.UUID(), "server_name": s.server.Str("name"),
		"container": container, "mode": s.Mode, "audit_description": fmt.Sprintf("Terminal session %s on %s (%s)", action, s.server.Str("name"), target)}
	for k, v := range more {
		context[k] = v
	}
	s.all.app.Audit(s.db, "terminal.session."+action, context)
}
