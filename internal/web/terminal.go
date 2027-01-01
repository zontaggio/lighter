package web

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/terminal"
	"github.com/zontaggio/lighter/internal/valid"
)

// Terminal is a terminal with a choice of targets: "server uuid" or "server uuid:container". With Containers, the page
// adds the running containers of all servers.
type Terminal struct {
	Target     Field
	Containers bool
}

func terminalOf(value string, options []Option, containers bool) Terminal {
	return Terminal{Field{Name: "target", Label: "Target", Type: "select", Value: value, Options: options, Placeholder: "Choose a target…"}, containers}
}

func (s *Server) terminalPages() {
	s.page("/terminal", s.terminalPage)
	s.api.UI("GET /terminal/targets", api.Ready, s.terminalTargets)
	s.api.UI("POST /terminal", api.Ready, func(c *api.Ctx) (int, any) {
		c.Check([]string{"server", "container", "mode", "columns", "rows"}, valid.Rules{"server": {"required", "string"}, "container": {"nullable", "string", "max:255"},
			"mode": {"nullable", "in:shell,attach"}, "columns": {"required", "integer", "min:1", "max:1000"}, "rows": {"required", "integer", "min:1", "max:1000"}})
		x := s.terminals.Open(c.R.Context(), c.DB, c.Actor, c.Team, c.Str("server"), c.Str("container"), c.Str("mode"), int(store.ToInt(c.In["columns"])), int(store.ToInt(c.In["rows"])))
		return 201, map[string]any{"id": x.ID, "mode": x.Mode, "can_attach": x.CanAttach}
	})
	// These work also after the user switched to a team that needs a setup step. Another check watches the access.
	open := func(c *api.Ctx) *terminal.Shell {
		x := s.terminals.Get(c.Param("id"), c.Actor.User.ID())
		if x == nil {
			c.Fail(404, "This terminal session has ended.")
		}
		return x
	}
	s.api.UI("POST /terminal/{id}/input", api.InSetup, func(c *api.Ctx) (int, any) {
		if open(c).Write([]byte(c.Str("value"))) != nil {
			c.Fail(410, "This terminal session has ended.")
		}
		return 204, nil
	})
	s.api.UI("POST /terminal/{id}/size", api.InSetup, func(c *api.Ctx) (int, any) {
		c.Check([]string{"columns", "rows"}, valid.Rules{"columns": {"required", "integer", "min:1", "max:1000"}, "rows": {"required", "integer", "min:1", "max:1000"}})
		open(c).Resize(int(store.ToInt(c.In["columns"])), int(store.ToInt(c.In["rows"])))
		return 204, nil
	})
	s.api.UI("DELETE /terminal/{id}", api.InSetup, func(c *api.Ctx) (int, any) { open(c).End("disconnected", ""); return 204, nil })
	s.mux.HandleFunc("GET /terminal/{id}", s.terminalOutput)
}

func (s *Server) terminalOutput(w http.ResponseWriter, r *http.Request) {
	c := s.api.Open(w, r)
	s.api.SignIn(c)
	var x *terminal.Shell
	if signedIn(c) {
		x = s.terminals.Get(r.PathValue("id"), c.Session.User)
	}
	if x == nil || !x.Watch(func() bool { now := s.api.Sessions.Get(r); return now != nil && now.User == c.Session.User }) {
		w.WriteHeader(204) // the browser does not try again
		return
	}
	defer x.Leave()
	stream(w, r, func(send func(event string, v any)) {
		beat := time.NewTicker(25 * time.Second)
		defer beat.Stop()
		for {
			select {
			case b := <-x.Output:
				send("", b)
			case <-x.Done:
				send("end", map[string]any{"reason": x.Reason, "notice": x.Notice})
				return
			case <-beat.C:
				send("beat", 1)
			case <-r.Context().Done():
				return
			}
		}
	})
}

func (s *Server) terminalServers(c *api.Ctx) []*store.Row {
	if !c.Actor.Admin(c.Team) || !c.Actor.WholeTeam(c.Team) {
		c.Fail(403, "Access to terminal functionality is restricted to team administrators")
	}
	return slices.DeleteFunc(s.DB.All("servers", "team_id = ? ORDER BY name COLLATE NOCASE", c.Team), func(r *store.Row) bool {
		return !app.SettingsOf(s.DB, r).Bool("is_reachable") || !terminal.Enabled(s.DB, r)
	})
}

func (s *Server) terminalPage(c *api.Ctx) *Page {
	var options []Option
	for _, r := range s.terminalServers(c) {
		options = append(options, Option{Value: r.UUID(), Label: r.Str("name")})
	}
	if options == nil {
		return &Page{Title: "Terminal", Body: []any{Text("No server lets you open a terminal. Add a server, or turn on terminal access in its security settings.")}}
	}
	return &Page{Title: "Terminal", Body: []any{terminalOf("", options, true)}}
}

// terminalTargets asks all servers at once for their running containers.
func (s *Server) terminalTargets(c *api.Ctx) (int, any) {
	ctx, cancel := context.WithTimeout(c.R.Context(), 45*time.Second)
	defer cancel()
	type target struct {
		Label string `json:"label"`
		Value string `json:"value"`
	}
	out := []target{}
	var mu sync.Mutex
	var all sync.WaitGroup
	for _, r := range s.terminalServers(c) {
		if !app.Functional(s.DB, r) {
			continue
		}
		all.Go(func() {
			defer app.Recover("terminal targets")
			for line := range strings.Lines(remote.Try(ctx, s.Remote, r, "docker ps --format '{{json .Names}}'")) {
				var name string
				if json.Unmarshal([]byte(line), &name) == nil {
					mu.Lock()
					out = append(out, target{name + " · " + r.Str("name"), r.UUID() + ":" + name})
					mu.Unlock()
				}
			}
		})
	}
	all.Wait()
	slices.SortFunc(out, func(a, b target) int { return strings.Compare(a.Label, b.Label) })
	return 200, map[string]any{"targets": out}
}
