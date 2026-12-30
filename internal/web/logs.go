package web

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"jangada/internal/access"
	"jangada/internal/app"
	"jangada/internal/remote"
	"jangada/internal/store"
	"jangada/internal/valid"
)

const logLines = 200

// logsTab shows the log of one container of a resource and follows it.
func (s *Server) logsTab(x *place) []any {
	list, body := s.containers(x)
	if len(list) == 0 {
		return append(body, Text("No container is running."))
	}
	q := x.R.URL.Query()
	now, options := list[0], []Option{}
	for _, c := range list {
		if c.Name == q.Get("container") {
			now = c
		}
		label := c.Name
		if len(list) > 0 && list[0].Server.ID() != list[len(list)-1].Server.ID() {
			label += " · " + c.Server.Str("name")
		}
		if c.Preview != "" && c.Preview != "0" {
			label += " (pull request " + c.Preview + ")"
		}
		options = append(options, Option{Value: c.Name, Label: label})
	}
	lines := within(q.Get("lines"), 1, 50000, logLines)
	source := url.Values{"server": {now.Server.UUID()}, "container": {now.Name}, "lines": {store.String(lines)}}
	if q.Get("times") == "true" {
		source.Set("times", "1")
	}
	return append(body, Query{Fields: []any{
		Field{Name: "container", Label: "Container", Type: "select", Value: now.Name, Options: options},
		Field{Name: "lines", Label: "Lines", Type: "number", Value: lines},
		Field{Name: "times", Label: "Show timestamps", Type: "check", Value: q.Get("times") == "true"},
	}}, logOf("Log of "+now.Name, "/logs?"+source.Encode()))
}

// logOf is a log with its tools: a filter, a button to stop following, and a download.
func logOf(label, source string) Log { return Log{Label: label, Source: source, Tools: true} }

var ansi = regexp.MustCompile(`\x1b(\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(\x07|\x1b\\))`)

// containerLog streams the log of a container that belongs to a resource, or to the program itself on a server.
func (s *Server) containerLog(w http.ResponseWriter, r *http.Request) {
	c := s.api.Open(w, r)
	s.api.SignIn(c)
	q := r.URL.Query()
	name := q.Get("container")
	server := s.DB.One("servers", "team_id = ? AND uuid = ?", c.Team, q.Get("server"))
	if !signedIn(c) || c.Blocked() != "" || server == nil || !valid.ContainerPattern.MatchString(name) {
		http.Error(w, "Not found.", 404)
		return
	}
	if !c.Actor.Admin(c.Team) || !c.Actor.WholeTeam(c.Team) {
		if owner := s.ownerOf(r.Context(), server, name); owner == nil || !c.Actor.Allow("viewSensitive", owner) {
			http.Error(w, "You may not see this log.", http.StatusForbidden)
			return
		}
	}
	command := "docker logs --follow --tail " + store.String(within(q.Get("lines"), 1, 50000, logLines))
	if q.Get("times") != "" {
		command += " --timestamps"
	}
	if server.Str("user") != "root" {
		command = "sudo " + command
	}
	stream(w, r, func(send func(event string, v any)) {
		s.followCommand(r.Context(), server, command+" "+remote.Quote(name), send)
	})
}

// followCommand runs a command and sends its lines until it ends or the browser leaves.
func (s *Server) followCommand(ctx context.Context, server *store.Row, command string, send func(event string, v any)) {
	type part struct {
		err  bool
		text string
	}
	parts, done := make(chan part, 64), make(chan error, 1)
	go func() {
		res, err := s.Remote.Do(ctx, remote.Call{Server: server, Command: command, Timeout: 24 * time.Hour, Stream: true, Output: func(stderr bool, text string) {
			select {
			case parts <- part{stderr, text}:
			case <-ctx.Done():
			}
		}})
		if err == nil && res.Code != 0 {
			err = remote.Failure(res)
		}
		done <- err
		close(parts)
	}()
	beat := time.NewTicker(25 * time.Second)
	defer beat.Stop()
	rest := map[bool]string{}
	for {
		select {
		case p, open := <-parts:
			if !open {
				for err, text := range rest {
					if text != "" {
						send("", body{"text": text, "err": err})
					}
				}
				if err := <-done; err != nil && ctx.Err() == nil {
					send("", body{"text": err.Error(), "err": true})
				}
				send("end", 1)
				return
			}
			lines := strings.Split(rest[p.err]+ansi.ReplaceAllString(p.text, ""), "\n")
			rest[p.err] = lines[len(lines)-1]
			if len(lines) > 1 {
				send("", body{"text": strings.Join(lines[:len(lines)-1], "\n"), "err": p.err})
			}
		case <-beat.C:
			send("beat", 1)
		case <-ctx.Done():
			return
		}
	}
}

var ownerLabels = map[string]string{"coolify.applicationId": "applications", "coolify.serviceId": "services", "coolify.databaseUuid": ""}

// ownerOf returns the resource that the labels of a container name.
func (s *Server) ownerOf(ctx context.Context, server *store.Row, name string) *store.Row {
	// Database proxies carry a config version instead of a resource label.
	if uuid, ok := strings.CutSuffix(name, "-proxy"); ok && uuid != "" {
		for _, table := range access.DatabaseTables {
			if r := s.DB.ByUUID(table, uuid); r != nil {
				host := app.ServerOf(s.DB, r)
				if host == nil || host.ID() != server.ID() || !r.Bool("is_public") {
					return nil
				}
				version := remote.Try(ctx, s.Remote, server, `docker inspect --format '{{index .Config.Labels "coolify.databaseProxyConfigVersion"}}' `+remote.Quote(name))
				if store.ToInt(version) > 0 {
					return r
				}
				return nil
			}
		}
	}
	for label, table := range ownerLabels {
		id := remote.Try(ctx, s.Remote, server, `docker inspect --format '{{index .Config.Labels "`+label+`"}}' `+remote.Quote(name))
		if id == "" || id == "<no value>" {
			continue
		}
		if table != "" {
			return s.DB.Find(table, id)
		}
		for _, table := range access.DatabaseTables {
			if r := s.DB.ByUUID(table, id); r != nil {
				return r
			}
		}
	}
	return nil
}

// within reads a number of a query.
func within(text string, low, high, fallback int) int {
	n, err := strconv.Atoi(text)
	if err != nil {
		return fallback
	}
	return min(max(n, low), high)
}
