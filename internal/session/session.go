// Package session keeps browser sessions. They are stored in the database and read from memory.
package session

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/store"
)

const (
	Lifetime = 7 * 24 * time.Hour
	// Confirmed is how long a password confirmation counts.
	Confirmed = 3 * time.Hour
)

// Session is one browser. User is -1 until the login is complete. Read and change it through the Store.
type Session struct {
	original    *Session
	id          string // the hash of the cookie: the database does not help to take over a session
	User        int64
	Team        int64 // -1: the user must select one
	ConfirmedAt int64
	Data        map[string]string // values of a step that is not finished, such as a login that waits for the second factor
	seen        int64
	stored      int64
}

func (s *Session) PasswordConfirmed() bool {
	return s.ConfirmedAt > 0 && store.Now().Sub(time.Unix(s.ConfirmedAt, 0)) < Confirmed
}

type Store struct {
	app *app.App
	mu  sync.Mutex
	all map[string]*Session
}

func New(a *app.App) *Store {
	s := &Store{app: a, all: map[string]*Session{}}
	a.DB.Exec("DELETE FROM sessions WHERE last_activity < ?", store.Now().Add(-Lifetime).Unix())
	a.EndSessions = func(d *store.DB, user int64) {
		d.Exec("DELETE FROM sessions WHERE user_id = ?", user)
		d.AfterCommit(func() { s.forget(user) })
	}
	// A new password ends every session of the user, also the one that changed it.
	a.DB.On("users", func(d *store.DB, e store.Event, u *store.Row) {
		if e == store.Updated && u.Dirty("password") || e == store.Deleting {
			a.EndSessions(d, u.ID())
		}
	})
	return s
}

func (s *Store) forget(user int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, x := range s.all {
		if x.User == user {
			delete(s.all, id)
		}
	}
}

// cookieName differs without HTTPS, because a browser does not let plain HTTP replace a Secure cookie of the same host.
func cookieName(r *http.Request) string {
	if _, err := strconv.ParseBool(os.Getenv("SESSION_SECURE_COOKIE")); err == nil || app.Secure(r) {
		return "jangada_session"
	}
	return "jangada_session_http"
}

func hash(token string) string { h := sha256.Sum256([]byte(token)); return hex.EncodeToString(h[:]) }

// Get returns a copy of the session of the request, or nil.
func (s *Store) Get(r *http.Request) *Session {
	c, err := r.Cookie(cookieName(r))
	if err != nil || c.Value == "" {
		return nil
	}
	id, now := hash(c.Value), store.Now().Unix()
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.all[id]
	if x == nil {
		row := s.app.DB.Rows("SELECT user_id, payload, last_activity FROM sessions WHERE id = ?", id)
		if len(row) == 0 {
			return nil
		}
		x = &Session{}
		if json.Unmarshal([]byte(store.String(row[0][1])), x) != nil {
			return nil
		}
		x.id, x.seen = id, store.ToInt(row[0][2])
		x.stored = x.seen
		s.all[id] = x
	}
	if now-x.seen > int64(Lifetime/time.Second) {
		delete(s.all, id)
		s.app.DB.Exec("DELETE FROM sessions WHERE id = ?", id)
		return nil
	}
	x.seen = now
	if now-x.stored > 300 { // the time of the last request does not need a write each time
		x.stored = now
		s.app.DB.Exec("UPDATE sessions SET last_activity = ? WHERE id = ?", now, id)
	}
	out := *x
	out.original = x
	out.Data = maps.Clone(x.Data)
	return &out
}

// StillOnTeam checks an open stream without extending the session lifetime.
func (s *Store) StillOnTeam(x *Session) bool {
	return s.app.DB.Exists("sessions", "id=? AND user_id=? AND last_activity>=? AND json_extract(payload,'$.Team')=? AND EXISTS (SELECT 1 FROM team_user WHERE user_id=? AND team_id=?)", x.id, x.User, store.Now().Add(-Lifetime).Unix(), x.Team, x.User, x.Team)
}

// User checks the session row too, since the operator can revoke it from the command line.
func (s *Store) User(x *Session) *store.Row {
	return s.app.DB.One("users", "id=? AND EXISTS(SELECT 1 FROM sessions WHERE id=? AND user_id=users.id)", x.User, x.id)
}

// Start gives the browser a new session and ends the one that it had, so nobody can prepare a session for a user.
func (s *Store) Start(w http.ResponseWriter, r *http.Request, x Session) {
	s.drop(r)
	token := app.Secret(48)
	x.id, x.seen = hash(token), store.Now().Unix()
	x.stored = x.seen
	x.original = nil
	x.Data = maps.Clone(x.Data)
	var user any
	if x.User >= 0 {
		user = x.User
	}
	raw, _ := json.Marshal(x)
	s.app.DB.Exec("INSERT INTO sessions (id, user_id, ip_address, user_agent, payload, last_activity) VALUES (?,?,?,?,?,?)",
		x.id, user, app.ClientIP(r), cut(r.UserAgent(), 500), string(raw), x.seen)
	s.mu.Lock()
	s.all[x.id] = &x
	s.mu.Unlock()
	s.cookie(w, r, token, int(Lifetime/time.Second))
}

func cut(s string, n int) string { return s[:min(len(s), n)] }

func (s *Store) cookie(w http.ResponseWriter, r *http.Request, value string, age int) {
	secure, err := strconv.ParseBool(os.Getenv("SESSION_SECURE_COOKIE"))
	if err != nil {
		secure = app.Secure(r)
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName(r), Value: value, Path: "/", MaxAge: age, HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: secure})
}

// Save merges only what this request changed. An older request must not undo
// a team switch or restore a challenge consumed by another request.
func (s *Store) Save(x *Session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.all[x.id]
	if current == nil {
		return
	}
	next := *current
	if x.Team != x.original.Team {
		next.Team = x.Team
	}
	if x.ConfirmedAt != x.original.ConfirmedAt {
		next.ConfirmedAt = x.ConfirmedAt
	}
	if !maps.Equal(x.Data, x.original.Data) {
		next.Data = maps.Clone(x.Data)
	}
	raw, _ := json.Marshal(next)
	s.app.DB.Exec("UPDATE sessions SET payload = ? WHERE id = ?", string(raw), x.id)
	s.all[x.id] = &next
	x.original = &next
	x.Team, x.ConfirmedAt, x.Data = next.Team, next.ConfirmedAt, maps.Clone(next.Data)
}

// End deletes the session of the browser.
func (s *Store) End(w http.ResponseWriter, r *http.Request) {
	s.drop(r)
	s.cookie(w, r, "", -1)
}

func (s *Store) drop(r *http.Request) {
	if c, err := r.Cookie(cookieName(r)); err == nil {
		id := hash(c.Value)
		s.mu.Lock()
		delete(s.all, id)
		s.mu.Unlock()
		s.app.DB.Exec("DELETE FROM sessions WHERE id = ?", id)
	}
}
