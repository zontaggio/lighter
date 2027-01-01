// Package remote runs commands on managed servers over SSH.
package remote

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/store"
)

// Call is one command on a server. The zero values give a script that runs with the default time limit.
type Call struct {
	Server *store.Row
	// Script goes to a shell through stdin, so it is not limited in size and no secret is in a process list.
	Script string
	// Command runs instead of a script, with Input as its stdin.
	Command string
	Input   string
	Reader  io.Reader // Streaming command input. Call Do directly, since retries cannot rewind a stream.
	Timeout time.Duration
	// Output gets the output while the command runs. It can be nil.
	Output func(stderr bool, text string)
	// Stream keeps only the last output for the result, for a command that runs for a long time.
	Stream bool
}

type Result struct {
	Stdout, Stderr string
	Code           int
}

// Runner is the connection to servers. SSH is the real one; the golden tests use one that records the calls.
type Runner interface {
	// Do returns an error only when the command did not run or the connection broke. A failed command is a Code.
	Do(ctx context.Context, c Call) (Result, error)
	// Upload copies a local file to the server, Download copies the other way.
	Upload(ctx context.Context, server *store.Row, local, path string) error
	Download(ctx context.Context, server *store.Row, path, local string) error
	// Sleep waits between tries. A test does not wait.
	Sleep(d time.Duration)
}

// Error is a command that failed on the server.
type Error struct {
	Message string
	Code    int
}

func (e *Error) Error() string { return e.Message }

var ErrHostKey = errors.New("The SSH host key of this server changed, so Lighter did not connect. An admin must check the new key on the Security page of the server.")

const DefaultTimeout = time.Hour

func root(server *store.Row) bool { return server.Str("user") == "" || server.Str("user") == "root" }

// Run runs a script, with sudo when the SSH user is not root, and returns its output without space at the ends.
func Run(ctx context.Context, r Runner, server *store.Row, lines ...string) (string, error) {
	if !root(server) {
		lines = Sudo(lines, server.Str("user"))
	}
	return RunRaw(ctx, r, server, lines...)
}

// RunRaw is Run without sudo.
func RunRaw(ctx context.Context, r Runner, server *store.Row, lines ...string) (string, error) {
	return output(Retry(ctx, r, Call{Server: server, Script: strings.Join(lines, "\n")}))
}

// Try is Run for a command that can fail: it returns "" then.
func Try(ctx context.Context, r Runner, server *store.Row, lines ...string) string {
	out, _ := Run(ctx, r, server, lines...)
	return out
}

// Input runs one command with data on its stdin. Add sudo yourself.
func Input(ctx context.Context, r Runner, server *store.Row, command, input string) error {
	_, err := output(Retry(ctx, r, Call{Server: server, Command: command, Input: input}))
	return err
}

// Write stores a file on the server.
func Write(ctx context.Context, r Runner, server *store.Row, path, content string) error {
	command := "tee " + Quote(path) + " > /dev/null"
	if !root(server) {
		command = "sudo " + command
	}
	return Input(ctx, r, server, command, content)
}

func output(res Result, err error) (string, error) {
	if err != nil {
		return "", err
	}
	if res.Code != 0 {
		return "", Failure(res)
	}
	out := strings.ToValidUTF8(strings.TrimSpace(res.Stdout), "\uFFFD")
	if out == "null" {
		out = ""
	}
	return out, nil
}

// Failure turns a result into the error that the user sees.
func Failure(res Result) error {
	text := strings.TrimSpace(res.Stderr)
	if text == "" {
		text = fmt.Sprintf("SSH command failed with exit code: %d", res.Code)
	}
	return &Error{strings.ToValidUTF8(text, "\uFFFD"), res.Code}
}

// Tries is how often a call runs when the connection fails. A command that ran is never run again.
const Tries = 3

// Retry only repeats calls that failed before the command ran.
func Retry(ctx context.Context, r Runner, c Call) (Result, error) {
	for try := 1; ; try++ {
		res, err := r.Do(ctx, c)
		if err == nil || errors.Is(err, ErrHostKey) || errors.Is(err, errTransferred) || ctx.Err() != nil || c.Reader != nil {
			return res, err
		}
		message := strings.ToLower(err.Error())
		limit := Tries
		if strings.Contains(message, "kex_exchange_identification") || strings.Contains(message, "ssh_exchange_identification") || strings.Contains(message, "handshake failed") && (strings.Contains(message, "reset by peer") || strings.Contains(message, "eof")) {
			limit = 5
		}
		if try >= limit || strings.Contains(message, "unable to authenticate") || strings.Contains(message, "permission denied") {
			return res, err
		}
		var lost *Lost
		var failure *Error
		if errors.As(err, &lost) || errors.As(err, &failure) {
			return res, err
		}
		r.Sleep(time.Duration(2<<(try-1)) * time.Second)
	}
}

// Lost means that the connection broke while the command ran, so nobody knows whether it finished.
type Lost struct{ Err error }

func (e *Lost) Error() string {
	return "The SSH connection closed while the command ran: " + e.Err.Error()
}
func (e *Lost) Unwrap() error { return e.Err }

// Only a deliberate reclaim may write to an archived server.
type ownerWrite struct{}

func WriteOwnership(ctx context.Context, r Runner, server *store.Row, marker string) error {
	ctx = context.WithValue(ctx, ownerWrite{}, server)
	if _, err := Run(ctx, r, server, "mkdir -p /data/coolify/transfer"); err != nil {
		return errors.New("Could not create the server ownership directory.")
	}
	if err := Write(ctx, r, server, "/data/coolify/transfer/owner.json", marker); err != nil {
		return errors.New("Could not write the ownership marker.")
	}
	return nil
}
