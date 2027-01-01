// Package api is the HTTP API under /api/v1. It has the paths, the permissions, and the answers of the Coolify API.
package api

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/env"
	"github.com/zontaggio/lighter/internal/session"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

// Handler returns the status and the body of the answer. A body is JSON, except for a Text. A handler can also end
// early: Fail, Check, Authorize, and the other guards panic with an *app.Problem.
type Handler func(c *Ctx) (int, any)

// Text is a plain text answer.
type Text string

// Sent tells that the handler wrote the answer itself, for example a stream or a file.
type Sent struct{}

type Server struct {
	*app.App
	Sessions   *session.Store
	routes     router
	used       lastUsed
	secretKeys sync.Map // browser autocomplete names only, for one minute
}

func New(a *app.App) *Server {
	s := &Server{App: a, Sessions: session.New(a)}
	s.register()
	app.Go("token usage", s.storeUsage)
	return s
}

// on registers a route below /api/v1. The token needs all listed abilities, separated by a space.
func (s *Server) on(pattern, abilities string, h Handler) *route {
	method, path, _ := strings.Cut(pattern, " ")
	rt := &route{method: method, parts: strings.Split(strings.Trim(path, "/"), "/"), ability: strings.Fields(abilities), run: h}
	s.routes.add(rt)
	return rt
}

// UI registers an action of the web interface that the public API does not have, below /api/ui. Only a browser session
// can use it.
func (s *Server) UI(pattern string, when UseWhen, h Handler) {
	method, path, _ := strings.Cut(pattern, " ")
	rt := s.on(method+" /ui"+path, "", h)
	rt.ui, rt.when = true, when
}

// UseWhen tells which sessions can use an action of the web interface.
type UseWhen int

const (
	Ready   UseWhen = iota // a user whose account and team are set up
	InSetup                // a signed-in user who still must set a password, a team, or the second factor
	Always                 // everybody, also before the login
)

// Open makes the context of a request that is not an API request, for the pages of the web interface.
func (s *Server) Open(w http.ResponseWriter, r *http.Request) *Ctx {
	c := &Ctx{App: s.App, W: w, R: r, API: s, In: map[string]any{}, Team: -1}
	c.Actor = &access.Actor{DB: s.App.DB}
	c.DB = s.App.DB.As(&app.By{Actor: c.Actor, IP: app.ClientIP(r), Agent: r.UserAgent(), Method: r.Method, Path: strings.Trim(r.URL.Path, "/")})
	return c
}

// Ctx is one request.
type Ctx struct {
	*app.App
	W     http.ResponseWriter
	R     *http.Request
	DB    *store.DB // changes through it are recorded for the actor
	Actor *access.Actor
	Team  int64
	In    map[string]any // the JSON body and the query, with trimmed strings and nil for ""

	Session *session.Session // of a browser; nil for an API token
	API     *Server

	params    map[string]string
	body      []byte
	isJSON    bool
	mcpOrigin bool

	Sensitive       bool // the token shows secrets of the team
	MaybeSensitive  bool // the token has the ability; a member still needs a grant on the resource
	ServerSensitive bool
}

func (c *Ctx) Param(name string) string {
	if v, ok := c.params[name]; ok {
		return v
	}
	return c.R.PathValue(name)
}

func (c *Ctx) Str(name string) string { return store.String(c.In[name]) }
func (c *Ctx) Has(name string) bool   { _, ok := c.In[name]; return ok }

// Filled tells whether the request has a value for the field that is not empty.
func (c *Ctx) Filled(name string) bool { v := c.In[name]; return v != nil && v != "" }

// Bool reads a flag, or the default when the request does not have it.
func (c *Ctx) Bool(name string, fallback bool) bool {
	if v, ok := c.In[name]; ok && v != nil {
		return store.ToBool(v)
	}
	return fallback
}

func (c *Ctx) Fail(status int, message string) { panic(app.Fail(status, message)) }

func msg(text string) map[string]any { return map[string]any{"message": text} }

// NeedJSON refuses a request without a JSON object that has fields.
func (c *Ctx) NeedJSON() {
	bad := func(text string) {
		panic(&app.Problem{Status: 400, Body: map[string]any{"message": "Invalid request.", "error": text}})
	}
	var v any
	switch {
	case !c.isJSON:
		bad("Content-Type must be application/json.")
	case json.Unmarshal(c.body, &v) != nil:
		bad("Invalid JSON.")
	}
	switch x := v.(type) {
	case map[string]any:
		if len(x) == 0 {
			bad("Empty JSON.")
		}
	case []any:
		if len(x) == 0 {
			bad("Invalid JSON.")
		}
	case nil:
		bad("Invalid JSON.")
	}
}

// Check validates the input. When allowed is not nil, every other field is an error.
func (c *Ctx) Check(allowed []string, rules valid.Rules, messages ...valid.Messages) {
	if errs := c.Errors(allowed, rules, messages...); len(errs) > 0 {
		panic(app.InvalidAll(errs))
	}
}

func (c *Ctx) Errors(allowed []string, rules valid.Rules, messages ...valid.Messages) valid.Errors {
	errs := valid.Check(c.In, rules, messages...)
	if allowed != nil {
		for k := range c.In {
			if !slices.Contains(allowed, k) {
				if errs == nil {
					errs = valid.Errors{}
				}
				errs.Add(k, "This field is not allowed.")
			}
		}
	}
	return errs
}

// Only returns the fields that the request has.
func (c *Ctx) Only(fields ...string) map[string]any {
	out := map[string]any{}
	for _, f := range fields {
		if v, ok := c.In[f]; ok {
			out[f] = v
		}
	}
	return out
}

// Authorize ends the request when a policy forbids the ability on the row.
func (c *Ctx) Authorize(ability string, r *store.Row) { c.deny(c.Actor.Deny(ability, r)) }

// AuthorizeCreate checks the right to create rows of the table. The parent can be nil.
func (c *Ctx) AuthorizeCreate(table string, parent *store.Row) {
	c.deny(c.Actor.DenyCreate(table, c.Team, parent))
}

func (c *Ctx) deny(why string) {
	if why == "" {
		return
	}
	c.Audit("api.auth.policy_denied", map[string]any{"reason": why, "route": strings.Trim(c.R.URL.Path, "/")}, "warning")
	panic(&app.Problem{Status: 403, Body: map[string]any{"message": why, "error": "Unauthorized"}})
}

func (c *Ctx) Audit(event string, context map[string]any, level ...string) {
	if rest, ok := strings.CutPrefix(event, "api."); ok && c.Session != nil {
		event = "ui." + rest
	}
	c.App.Audit(c.DB, event, context, level...)
}

// Show prepares a row for the answer. Secrets are visible when the token can read them.
func (c *Ctx) Show(r *store.Row, except ...string) store.Show {
	s := store.Show{Row: r, Secrets: c.Sensitive}
	if len(except) > 0 {
		s.Except = map[string]bool{}
		for _, e := range except {
			s.Except[e] = true
		}
	}
	if r != nil && (r.T.Name == "applications" || r.T.Name == "services") && !r.Blank("docker_compose") && c.CanReadSecrets(r) {
		s.Redacted = map[string]string{"docker_compose": env.New(c.DB, r).DisplayCompose(c.Actor)}
	}
	if r != nil && r.T.Name == "applications" { // write-only
		if s.Except == nil {
			s.Except = map[string]bool{}
		}
		s.Except["git_https_password"] = true
	}
	if r != nil && r.T.Name == "servers" && !c.ServerSensitive {
		if s.Except == nil {
			s.Except = map[string]bool{}
		}
		s.Except["validation_logs"] = true
		if p := r.Map("proxy"); p["last_saved_proxy_configuration"] != nil {
			p = maps.Clone(p)
			delete(p, "last_saved_proxy_configuration")
			r.With("proxy", p)
		}
		if m, ok := r.Map("server_metadata")["migration"].(map[string]any); ok && (m["log"] != nil || m["error"] != nil) {
			meta, m := maps.Clone(r.Map("server_metadata")), maps.Clone(m)
			delete(m, "log")
			delete(m, "error")
			meta["migration"] = m
			r.With("server_metadata", meta)
		}
	}
	return s
}

func (c *Ctx) ShowAll(rows []*store.Row, except ...string) []store.Show {
	out := make([]store.Show, len(rows))
	for i, r := range rows {
		out[i] = c.Show(r, except...)
	}
	return out
}

// pick shows only the named columns.
func pick(rows []*store.Row, columns ...string) []store.Show {
	only := map[string]bool{}
	for _, c := range columns {
		only[c] = true
	}
	out := make([]store.Show, len(rows))
	for i, r := range rows {
		out[i] = store.Show{Row: r, Only: only}
	}
	return out
}

const maxBody = 32 << 20

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/ui/canvas/") {
		s.ServeCanvas(w, r)
		return
	}
	c := s.Open(w, r)
	status, body := s.answer(c, app.ClientIP(r))
	if s.Answered != nil {
		s.Answered(r.Method, r.URL.Path, status)
	}
	if _, ok := body.(Sent); ok {
		return
	}
	c.write(status, body)
}

func (c *Ctx) write(status int, body any) {
	h := c.W.Header()
	h.Set("Cache-Control", "no-cache, private")
	if status == http.StatusNoContent {
		c.W.WriteHeader(status)
		return
	}
	if t, ok := body.(Text); ok {
		h.Set("Content-Type", "text/html; charset=UTF-8")
		c.W.WriteHeader(status)
		io.WriteString(c.W, string(t))
		return
	}
	raw := store.AppendJSON(make([]byte, 0, 1024), body)
	h.Set("Content-Type", "application/json")
	Send(c.W, c.R, status, raw)
}

var packers = sync.Pool{New: func() any { w, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed); return w }}

// Send writes an answer, compressed when it is longer than a packet and the client can read that.
func Send(w http.ResponseWriter, r *http.Request, status int, body []byte) {
	if len(body) < 1400 || !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(status)
		w.Write(body)
		return
	}
	w.Header().Set("Content-Encoding", "gzip")
	w.Header().Add("Vary", "Accept-Encoding")
	w.WriteHeader(status)
	z := packers.Get().(*gzip.Writer)
	z.Reset(w)
	z.Write(body)
	z.Close()
	packers.Put(z)
}

// answer runs the request through the limits, the token checks, and the handler.
func (s *Server) answer(c *Ctx, ip string) (status int, body any) {
	defer func() {
		if e := recover(); e != nil {
			status, body = problem(e)
			if err, ok := e.(error); ok && c.fromPage() && strings.HasPrefix(err.Error(), "store: ") {
				body = msg("A database error occurred.")
			}
		}
	}()
	path := strings.TrimPrefix(c.R.URL.Path, "/api")
	if c.fromPage() {
		return s.answerPage(c, path)
	}
	health := path == "/health" || path == "/v1/health"
	bearer, _ := strings.CutPrefix(c.R.Header.Get("Authorization"), "Bearer ")
	failKey := "api-fail:ip:" + ip
	if bearer != "" {
		failKey = "api-fail:token:" + hash(bearer)
	}
	if s.FailedLimit > 0 && !health {
		if left := s.Limits.Left(failKey + ":blocked"); left > 0 {
			seconds := int(left/time.Second) + 1
			c.W.Header().Set("Retry-After", strconv.Itoa(seconds))
			return 429, msg(fmt.Sprintf("Too many failed API requests. Retry after %d seconds.", seconds))
		}
		defer func() {
			if status == 401 || status == 403 || status == 404 && bearer == "" {
				s.countFailure(failKey, c, status)
			}
		}()
	}
	if health {
		return 200, Text("OK")
	}
	if rest, ok := strings.CutPrefix(path, "/v1"); ok {
		path = rest
	} else if path != "/feedback" {
		path = "/"
	}
	rt, params, allow := s.routes.find(c.R.Method, path)
	if c.R.URL.Path == "/mcp" {
		if !s.Settings().Bool("is_mcp_server_enabled") {
			return 404, msg("")
		}
		if c.R.Method != "POST" {
			return 405, msg("Method Not Allowed")
		}
		c.DB.By.(*app.By).Bridge = true
		rt = &route{run: mcpRequest}
	}
	if rt == nil || rt.ui {
		if len(allow) > 0 && c.R.Method != "OPTIONS" {
			c.W.Header().Set("Allow", strings.Join(allow, ", "))
		}
		return 404, map[string]any{"message": "Not found.", "docs": "https://coolify.io/docs"}
	}
	c.params = params
	c.read()
	limitKey := "ip:" + ip
	if !rt.noAuth {
		if status, body := s.authenticate(c, bearer); status != 0 {
			return status, body
		}
		limitKey = "user:" + strconv.FormatInt(c.Actor.User.ID(), 10)
	}
	if s.RateLimit > 0 {
		n, left := s.Limits.Hit("api:"+limitKey, time.Minute)
		h := c.W.Header()
		h.Set("X-RateLimit-Limit", strconv.Itoa(s.RateLimit))
		h.Set("X-RateLimit-Remaining", strconv.Itoa(max(0, s.RateLimit-n)))
		if n > s.RateLimit {
			h.Set("Retry-After", strconv.Itoa(int(left/time.Second)+1))
			return 429, msg("Too Many Attempts.")
		}
	}
	if !rt.noAuth {
		if c.R.URL.Path == "/mcp" {
			return mcpRequest(c)
		}
		if status, body := s.authorize(c, rt); status != 0 {
			return status, body
		}
	}
	return rt.run(c)
}

// fromPage tells whether a page of this program sent the request. Another site cannot send the header, because we answer
// no preflight request, so the header also protects the session from forged requests.
func (c *Ctx) fromPage() bool {
	return c.R.Header.Get("X-Requested-With") == "Lighter" && c.R.Header.Get("Authorization") == ""
}

// answerPage runs a request of a browser session. The session can do what its user can do, so the switch and the
// allowed addresses of the public API do not matter.
func (s *Server) answerPage(c *Ctx, path string) (int, any) {
	path, public := strings.CutPrefix(path, "/v1")
	rt, params, _ := s.routes.find(c.R.Method, path)
	if rt == nil {
		return 404, msg("Not found.")
	}
	c.params = params
	c.read()
	s.SignIn(c)
	if c.Session == nil || c.Session.User < 0 {
		if !rt.noAuth && rt.when != Always {
			return 401, msg("Your session has ended. Log in again.")
		}
	} else if rt.when == Ready {
		if team := c.R.Header.Get("X-Page-Team"); team != "" && team != strconv.FormatInt(c.Team, 10) && c.R.Method != "GET" {
			id, err := strconv.ParseInt(team, 10, 64)
			if err == nil && c.Actor.Member(id) && strings.HasPrefix(path, "/ui/databases/") && strings.Contains(path, "/connections") {
				c.setTeam(id)
			}
			if err == nil && c.Actor.Member(id) && c.R.Method == "POST" {
				if path == "/team/envs" || strings.HasSuffix(path, "/envs") && (strings.HasPrefix(path, "/projects/") || strings.HasPrefix(path, "/servers/")) || strings.HasPrefix(path, "/ui/variables/") && slices.Contains([]string{"team", "server", "project", "environment"}, params["kind"]) {
					c.setTeam(id)
				}
			}
			switch strings.TrimSuffix(path, "/"+params["uuid"]) {
			case "/security/integration-tokens", "/cloud-tokens", "/cloud-init-scripts":
				if params["uuid"] != "" && (c.R.Method == "PATCH" || c.R.Method == "DELETE") && err == nil && c.Actor.Member(id) {
					c.setTeam(id)
				}
			}
			if c.Team != id || err != nil {
				return 409, msg("You switched to another team after this page was opened. Nothing was created. Reload the page and try again.")
			}
		}
		if why := c.Blocked(); why != "" {
			return 403, msg(why)
		}
		if public && !c.Actor.WholeTeam(c.Team) && !slices.Contains(scopedRoutes, rt.parts[0]) {
			return 403, msg("Your access is limited to selected projects, environments, or resources.")
		}
	}
	return rt.run(c)
}

func problem(e any) (int, any) {
	if p, ok := e.(*app.Problem); ok {
		return p.Status, p.Body
	}
	if err, ok := e.(error); ok && strings.Contains(err.Error(), "UNIQUE constraint") {
		slog.Warn("duplicate record", "error", err)
	} else {
		slog.Error("request failed", "error", e, "stack", string(debug.Stack()))
	}
	return 500, msg("Server Error")
}

// keepSpace are the fields whose text is stored as it was sent.
var keepSpace = []string{"current_password", "password", "password_confirmation", "value"}

func clean(v any, key string) any {
	switch x := v.(type) {
	case string:
		if !slices.Contains(keepSpace, key) {
			x = strings.TrimSpace(x)
		}
		if x == "" {
			return nil
		}
		return x
	case map[string]any:
		for k, item := range x {
			x[k] = clean(item, k)
		}
	case []any:
		for i, item := range x {
			x[i] = clean(item, "")
		}
	}
	return v
}

func (c *Ctx) read() {
	for k, v := range c.R.URL.Query() {
		if base, ok := strings.CutSuffix(k, "[]"); ok {
			list := make([]any, len(v))
			for i := range v {
				list[i] = clean(v[i], "")
			}
			c.In[base] = list
		} else {
			c.In[k] = clean(v[len(v)-1], k)
		}
	}
	if c.R.Body == nil || c.R.Method == "GET" || c.R.Method == "HEAD" {
		return
	}
	kind := c.R.Header.Get("Content-Type")
	if strings.HasPrefix(kind, "multipart/") {
		return // the handler reads the files
	}
	raw, err := io.ReadAll(http.MaxBytesReader(c.W, c.R.Body, maxBody))
	if err != nil {
		c.Fail(413, "Payload too large.")
	}
	c.body = raw
	c.isJSON = strings.Contains(kind, "/json") || strings.Contains(kind, "+json")
	if c.isJSON {
		d := json.NewDecoder(strings.NewReader(string(raw)))
		d.UseNumber()
		var v any
		if d.Decode(&v) == nil {
			if m, ok := store.Normalize(v).(map[string]any); ok {
				// A transfer contains verbatim file contents and empty environment values.
				for k, value := range m {
					if k != "bundle" || !strings.HasSuffix(c.R.URL.Path, "/servers/import") {
						m[k] = clean(value, k)
					}
				}
				maps.Copy(c.In, m)
			}
		}
		return
	}
	if strings.HasPrefix(kind, "application/x-www-form-urlencoded") {
		form, _ := url.ParseQuery(string(raw))
		for k, v := range form {
			c.In[k] = clean(v[len(v)-1], k)
		}
	}
}
