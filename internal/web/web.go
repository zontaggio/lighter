// Package web is the interface in the browser. A page is made on the server from the database; its forms send JSON to
// the API with the session of the user, so a rule exists only once.
package web

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"path"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/zontaggio/lighter/internal/account"
	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/oauth"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/terminal"
)

type pageMux interface {
	http.Handler
	HandleFunc(string, func(http.ResponseWriter, *http.Request))
}

type Server struct {
	fileTickets sync.Map
	providers   oauth.Cache
	*app.App
	api       *api.Server
	mux       pageMux
	tabs      []*tab
	terminals *terminal.Terminals
	// Mail sends a mail of the instance, such as a link to reset a password.
	Mail func(to, event string, data map[string]string) error
	// RootWindowEnds is when the first visitor can no longer become the root user.
	RootWindowEnds time.Time
}

// View makes a page. It can end early like an API handler, with c.Fail and c.Authorize.
type View func(c *api.Ctx) *Page

func New(a *app.App, s *api.Server) *Server {
	return newServer(a, s, http.NewServeMux())
}
func newServer(a *app.App, s *api.Server, mux pageMux) *Server {
	w := &Server{App: a, api: s, mux: mux, terminals: terminal.New(a)}
	if a.DB.Count("users", "1") == 0 {
		w.RootWindowEnds = time.Now().Add(account.SetupWindow)
	}
	w.mux.HandleFunc("GET /assets/{name}", serveAsset)
	for _, icon := range strings.Fields("site.webmanifest favicon.ico apple-touch-icon.png icon-192.png icon-512.png icon-maskable-512.png") {
		w.mux.HandleFunc("GET /"+icon, func(w http.ResponseWriter, r *http.Request) {
			r.SetPathValue("name", icon)
			serveAsset(w, r)
		})
	}
	w.mux.HandleFunc("GET /events", w.events)
	w.mux.HandleFunc("GET /logs", w.containerLog)
	w.mux.HandleFunc("/canvas/api/", s.ServeCanvas)
	w.accountPages()
	w.page("/help", w.helpPage)
	s.UI("POST /help", api.Ready, w.feedback)
	s.UI("POST /reminders/{key}", api.Ready, dismissReminder)
	w.picturePages()
	w.teamPages()
	w.tokenPages()
	w.securityPages()
	w.runnerPages()
	w.settingsPages()
	w.notificationPages()
	w.updatePages()
	w.projectPages()
	w.serverPages()
	w.sourcePages()
	w.page("/project/{project}/environment/{environment}/new", w.newResource)
	w.terminalPages()
	w.applicationPages()
	w.servicePages()
	w.commonPages()
	w.variablePages()
	w.databasePages()
	w.filePages()
	w.page("/backups/{kind}/{uuid}/{schedule}/{execution}", w.archivePage)
	w.resourcePages()
	w.canvasPages()
	w.scanPages()
	w.analyticsPages()
	w.sortTabs()
	w.mux.HandleFunc("/", func(rw http.ResponseWriter, r *http.Request) {
		w.show(rw, r, true, func(c *api.Ctx) *Page { c.Fail(404, "This page does not exist."); return nil })
	})
	return w
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
	h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'self'")
	s.mux.ServeHTTP(w, r)
}

// page adds a page for signed-in users, guest one for everybody.
func (s *Server) page(pattern string, v View) {
	v = rememberCanvas(pattern, v)
	s.mux.HandleFunc("GET "+pattern, func(w http.ResponseWriter, r *http.Request) { s.show(w, r, false, v) })
}

func (s *Server) guest(pattern string, v View) {
	s.mux.HandleFunc("GET "+pattern, func(w http.ResponseWriter, r *http.Request) { s.show(w, r, true, v) })
}

// Redirect ends a view and sends the browser to another page.
type redirect string

func goTo(url string) *Page { panic(redirect(url)) }

func (s *Server) show(w http.ResponseWriter, r *http.Request, guest bool, v View) {
	c := s.api.Open(w, r)
	status := 200
	page := func() (p *Page) {
		defer func() {
			switch e := recover().(type) {
			case nil:
			case redirect:
				http.Redirect(w, r, string(e), http.StatusFound)
				status = 0
			case *app.Problem:
				status, p = e.Status, &Page{Title: fmt.Sprintf("Error %d", e.Status), Heading: http.StatusText(e.Status), Body: errorBody(store.String(e.Body["message"]))}
			default:
				if e == http.ErrAbortHandler {
					panic(e)
				}
				slog.Error("page failed", "path", r.URL.Path, "error", e, "stack", string(debug.Stack()))
				status, p = 500, &Page{Title: "Error 500", Heading: "Something went wrong", Body: errorBody("The reason is in the log of the program.")}
			}
		}()
		s.api.SignIn(c)
		if !guest {
			s.enter(c)
		}
		return v(c)
	}()
	if status == 0 || page == nil {
		return
	}
	s.write(c, status, page)
}

// A direct resource link follows its team. A background refresh must never switch the user's team.
func (s *Server) followTeam(c *api.Ctx) {
	if c.R.Header.Get("X-Page-Team") != "" || c.R.Method != "GET" || c.Actor.User.Bool("force_password_reset") {
		return
	}
	parts := strings.Split(strings.TrimPrefix(c.R.URL.Path, "/"), "/")
	id := c.Param("uuid")
	var row *store.Row
	switch parts[0] {
	case "shared-variables":
		if id == "" || len(parts) < 3 {
			return
		}
		switch parts[1] {
		case "server", "project":
			row = c.DB.ByUUID(parts[1]+"s", id)
		case "environments":
			row = c.DB.ByUUID("projects", c.Param("project"))
		}
	case "project":
		row = c.DB.ByUUID("projects", c.Param("project"))
	case "server":
		row = c.DB.ByUUID("servers", id)
	case "destination":
		row = c.DB.ByUUID("standalone_dockers", id)
		if row == nil {
			row = c.DB.ByUUID("swarm_dockers", id)
		}
	case "storages":
		row = c.DB.ByUUID("s3_storages", id)
	case "source":
		if len(parts) < 3 || id == "" || !slices.Contains(gitProviders, parts[1]) {
			return
		}
		row = c.DB.ByUUID(parts[1]+"_apps", id)
		if row != nil && row.Bool("is_system_wide") {
			return
		}
	default:
		return
	}
	if team, ok := s.TeamOf(c.DB, row); ok && team != c.Team && c.Actor.Member(team) && c.Actor.Allow("view", row) {
		c.SwitchTeam(team)
	}
}

// enter sends guests to the login and lets a user finish the setup of the account first.
func (s *Server) enter(c *api.Ctx) {
	at := c.R.URL.Path
	if !signedIn(c) {
		if s.DB.Count("users", "1") == 0 {
			goTo("/register")
		}
		http.SetCookie(c.W, &http.Cookie{Name: "next", Value: url.QueryEscape(c.R.URL.RequestURI()), Path: "/", MaxAge: 600, SameSite: http.SameSiteLaxMode, HttpOnly: true})
		goTo("/login")
	}
	s.followTeam(c)
	need := func(p string) {
		if at != p {
			goTo(p)
		}
	}
	switch {
	case c.Actor.User.Bool("force_password_reset"):
		need("/force-password-reset")
	case c.Team < 0:
		need("/select-team")
	case at == "/user/confirm-password" || at == "/profile/passkeys/confirm":
	case at == "/profile" || at == "/two-factor-required" || at == "/select-team":
	case c.NeedsTwoFactor():
		need("/two-factor-required")
	case c.Actor.Admin(c.Team) && at != "/onboarding" && at != "/team" && !strings.HasPrefix(at, "/invitations/") && s.DB.Exists("teams", "id = ? AND show_boarding = 1", c.Team):
		need("/onboarding")
	}
}

func errorBody(message string) []any {
	back := Button{Label: "Back to the dashboard", URL: "/"}
	return []any{Empty{"light", []any{Text(message), back}}}
}

func signedIn(c *api.Ctx) bool { return c.Session != nil && c.Session.User >= 0 }

type frame struct {
	UpdateAvailable                     bool
	TeamID                              int64
	Page                                *Page
	Instance, Theme, TeamName, UserName string
	Appearance                          map[string]string
	Style                               template.CSS
	Initial, Avatar, TeamAvatar         string
	Teams                               []Button
	Nav                                 []menuGroup
	Projects                            []Link
	Notice, NewTeam, Deployments        any
	CanDeleteTeam                       bool
}

func (s *Server) write(c *api.Ctx, status int, p *Page) {
	f := frame{Page: p, Instance: "Lighter", TeamID: c.Team}
	if n := s.Settings().Str("instance_name"); n != "" {
		f.Instance = n
	}
	f.Appearance = appearance(c)
	f.Style = customStyle(f.Appearance)
	if f.Appearance["theme"] != "system" {
		f.Theme = f.Appearance["theme"]
	}
	name := "page"
	if p.Plain || !signedIn(c) || c.Team < 0 {
		name = "plain"
	} else {
		f.UpdateAvailable = c.Actor.InstanceAdmin() && s.Settings().Bool("new_version_available")
		s.navigation(c, &f)
		if len(p.Crumbs) > 0 && p.Crumbs[0].URL == "/projects" {
			for _, project := range s.visible(c, "projects", "team_id=? ORDER BY name COLLATE NOCASE,id", c.Team) {
				f.Projects = append(f.Projects, Link{URL: "/project/" + project.UUID(), Label: project.Str("name")})
			}
		}
	}
	var b bytes.Buffer
	if err := templates.ExecuteTemplate(&b, name, f); err != nil {
		slog.Error("template failed", "path", c.R.URL.Path, "error", err)
		http.Error(c.W, "The page could not be made. The reason is in the log.", 500)
		return
	}
	h := c.W.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "private, no-cache, no-store, no-transform")
	api.Send(c.W, c.R, status, b.Bytes())
}

// menuGroup is an entry of the main menu, or a name with entries below it.
type menuGroup struct {
	Link
	Below []Link
	Open  bool
}

// nav is an entry of the main menu. One without an address starts a group, which has all entries up to the next one.
type nav struct {
	label, url string
	show       func(c *api.Ctx) bool
	also       []string // paths of pages below this entry
}

var (
	everyone = func(*api.Ctx) bool { return true }
	whole    = func(c *api.Ctx) bool { return c.Actor.WholeTeam(c.Team) }
	admin    = func(c *api.Ctx) bool { return c.Actor.Admin(c.Team) }
	root     = func(c *api.Ctx) bool { return c.Actor.InstanceAdmin() && c.Team == 0 }
	menu     = []nav{
		{"Dashboard", "/", everyone, nil},
		{"Projects", "/projects", everyone, []string{"/project/"}},
		{"Servers", "/servers", whole, []string{"/server/"}},
		{"Connections", "", whole, nil},
		{"Sources", "/sources", whole, []string{"/source/"}},
		{"Storages", "/storages", whole, nil},
		{"Destinations", "/destinations", whole, []string{"/destination/"}},
		{"Shared variables", "/shared-variables", everyone, nil},
		{"Keys and tokens", "/security/api-tokens", everyone, []string{"/security/"}},
		{"Operations", "", everyone, nil},
		{"Terminal", "/terminal", admin, nil},
		{"Metrics", "/metrics", whole, nil},
		{"Analytics", "/analytics", whole, nil},
		{"Security", "/vulnerabilities", everyone, nil},
		{"Notifications", "/notifications", whole, nil},
		{"Administration", "", everyone, nil},
		{"Team", "/team", everyone, nil},
		{"Tags", "/tags", whole, nil},
		{"Settings", "/settings", root, nil},
	}
)

func (s *Server) navigation(c *api.Ctx, f *frame) {
	at := c.R.URL.Path
	var open []string // the groups that this person left open
	if cookie, err := c.R.Cookie("menu"); err == nil {
		open = strings.Split(cookie.Value, ".")
	}
	f.CanDeleteTeam = c.Team > 0 && c.Actor.Role(c.Team) == "owner"
	for _, n := range menu {
		if !n.show(c) {
			continue
		}
		active := at == n.url || n.url != "" && n.url != "/" && strings.HasPrefix(at, n.url+"/")
		for _, p := range n.also {
			active = active || strings.HasPrefix(at, p)
		}
		link := Link{n.label, n.url, active}
		switch last := len(f.Nav) - 1; {
		case n.url == "":
			f.Nav = append(f.Nav, menuGroup{Link: link, Open: slices.Contains(open, slug(n.label))})
		case last >= 0 && f.Nav[last].URL == "":
			f.Nav[last].Below = append(f.Nav[last].Below, link)
			f.Nav[last].Open = f.Nav[last].Open || active
		default:
			f.Nav = append(f.Nav, menuGroup{Link: link})
		}
	}
	f.Nav = slices.DeleteFunc(f.Nav, func(g menuGroup) bool { return g.URL == "" && g.Below == nil })
	f.Deployments = s.deploymentMenu(c)
	f.Avatar = pictureURL(c, c.Actor.User)
	f.UserName = c.Actor.User.Str("name")
	f.Initial = strings.ToUpper(string([]rune(f.UserName + "?")[:1]))
	for _, t := range s.DB.All("teams", "id IN (SELECT team_id FROM team_user WHERE user_id=?) ORDER BY name", c.Actor.User.ID()) {
		id := t.ID()
		avatar := pictureURL(c, t)
		if id == c.Team {
			f.TeamName, f.TeamAvatar = t.Str("name"), avatar
		}
		f.Teams = append(f.Teams, Button{Label: t.Str("name"), Image: avatar, Body: map[string]any{"team": id}})
	}
	f.NewTeam = Dialog{ID: "new-team", Title: "New team", Body: []any{Form{Action: "POST /ui/team", Submit: "Create team", Then: "/team",
		Fields: []any{Field{Name: "name", Label: "Name", Required: true}, Field{Name: "description", Label: "Description"}}}}}
}

// ---- files

var assets = sync.OnceValue(func() map[string]string {
	out := map[string]string{}
	list, _ := files.ReadDir("assets")
	for _, f := range list {
		raw, _ := files.ReadFile("assets/" + f.Name())
		sum := sha256.Sum256(raw)
		out[f.Name()] = hex.EncodeToString(sum[:5])
	}
	return out
})

func asset(name string) string { return "/assets/" + name + "?" + assets()[name] }

func serveAsset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	raw, err := files.ReadFile("assets/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", mime.TypeByExtension(path.Ext(name)))
	if strings.HasPrefix(r.URL.Path, "/assets/") {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	if name == "site.webmanifest" {
		w.Header().Set("Content-Type", "application/manifest+json")
	}
	api.Send(w, r, 200, raw)
}

// ---- live messages

// events tells an open page when something of the team changed.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	c := s.api.Open(w, r)
	s.api.SignIn(c)
	if !signedIn(c) || c.Blocked() != "" {
		http.Error(w, "Log in again.", http.StatusUnauthorized)
		return
	}
	messages, stop := s.Events.SubscribeUser(c.Team, c.Actor.User.ID())
	defer stop()
	stream(w, r, func(send func(event string, v any)) {
		beat := time.NewTicker(25 * time.Second)
		defer beat.Stop()
		for {
			select {
			case m, ok := <-messages:
				if !ok || !s.api.Sessions.StillOnTeam(c.Session) {
					return
				}
				send("", m)
			case <-beat.C:
				send("beat", 1)
			case <-r.Context().Done():
				return
			}
		}
	})
}

// stream sends server-sent events.
func stream(w http.ResponseWriter, r *http.Request, run func(send func(event string, v any))) {
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	control := http.NewResponseController(w)
	io.WriteString(w, ": ok\n\n")
	control.Flush()
	run(func(event string, v any) {
		if event != "" {
			fmt.Fprintf(w, "event: %s\n", event)
		}
		raw, _ := json.Marshal(v)
		fmt.Fprintf(w, "data: %s\n\n", raw)
		control.Flush()
	})
}
