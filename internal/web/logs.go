package web

import (
	"cmp"
	"context"
	"jangada/internal/env"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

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
	lines := logCount(q.Get("lines"))
	source := url.Values{"server": {now.Server.UUID()}, "container": {now.Name}, "lines": {store.String(lines)}}
	selected := now.Name
	if len(list) > 1 {
		options = append(options, Option{Value: "*", Label: "All containers"})
		if q.Get("container") == "*" {
			selected = "*"
			source.Del("server")
			source.Del("container")
			for _, item := range list {
				source.Add("server", item.Server.UUID())
				source.Add("container", item.Name)
			}
		}
	}
	if q.Get("times") == "true" {
		source.Set("times", "1")
	}
	return append(body, Query{Fields: []any{
		Field{Name: "container", Label: "Container", Type: "select", Value: selected, Options: options},
		Field{Name: "lines", Label: "Lines (-1 for all)", Type: "number", Value: lines},
		Field{Name: "times", Label: "Show timestamps", Type: "check", Value: q.Get("times") == "true"},
	}}, logOf("Log of "+selected, "/logs?"+source.Encode()))
}

// logOf is a log with its tools: a filter, a button to stop following, and a download.
func logOf(label, source string) Log { return Log{Label: label, Source: source, Tools: true} }

var ansi = regexp.MustCompile(`\x1b(\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(\x07|\x1b\\))`)

// containerLog streams the log of a container that belongs to a resource, or to the program itself on a server.
func (s *Server) containerLog(w http.ResponseWriter, r *http.Request) {
	c := s.api.Open(w, r)
	s.api.SignIn(c)
	q := r.URL.Query()
	names, hosts := q["container"], q["server"]
	if !signedIn(c) || c.Blocked() != "" || len(names) == 0 || len(names) != len(hosts) || len(names) > 100 {
		http.NotFound(w, r)
		return
	}
	sources := make([]logSource, len(names))
	// Validate the complete selection before running even an inspection command.
	for i, name := range names {
		host := s.DB.One("servers", "team_id=? AND uuid=?", c.Team, hosts[i])
		if host == nil || !valid.ContainerPattern.MatchString(name) {
			http.NotFound(w, r)
			return
		}
		sources[i] = logSource{host: host, name: name}
	}
	admin := c.Actor.Admin(c.Team) && c.Actor.WholeTeam(c.Team)
	var owner *store.Row
	for _, src := range sources {
		row := s.ownerOf(r.Context(), src.host, src.name)
		if row == nil && admin && len(sources) == 1 {
			break
		}
		if row == nil || !c.Actor.Allow("viewSensitive", row) || owner != nil && (row.T != owner.T || row.ID() != owner.ID()) {
			http.Error(w, "You may not see this log.", http.StatusForbidden)
			return
		}
		owner = row
	}
	var known, locked []string
	if owner != nil {
		vars := s.DB.All("environment_variables", "resourceable_type=? AND resourceable_id=?", app.Class(owner.T.Name), owner.ID())
		known, locked = env.New(s.DB, owner).LogSecrets(vars, true)
	}
	lines := logCount(q.Get("lines"))
	times := q.Get("times") != ""
	stream(w, r, func(send func(string, any)) {
		clean := func(event string, v any) {
			if chunk, ok := v.(body); ok && event == "" {
				chunk["text"] = env.RedactText(store.String(chunk["text"]), known, locked)
			}
			send(event, v)
		}
		if len(sources) == 1 {
			src := sources[0]
			s.followCommand(r.Context(), src.host, src.command(lines, times, true), clean)
			return
		}
		for {
			text, err := s.mergedLogs(r.Context(), sources, lines, times)
			if err != nil {
				clean("", body{"text": err.Error(), "err": true})
				send("complete", 1)
				return
			}
			if text != "" {
				clean("", body{"text": text})
			} else {
				send("beat", 1)
			}
			select {
			case <-r.Context().Done():
				return
			case <-time.After(3 * time.Second):
			}
		}
	})
}

func logCount(v string) int {
	if v == "-1" {
		return -1
	}
	return within(v, 1, 50000, logLines)
}

type logSource struct {
	host        *store.Row
	name, since string
}

func (l logSource) command(lines int, times, follow bool) string {
	cmd := "docker logs"
	if l.host.Str("user") != "root" {
		cmd = "sudo " + cmd
	}
	if follow {
		cmd += " --follow"
	}
	if l.since != "" {
		cmd += " --since " + remote.Quote(l.since)
		lines = 50000
	}
	if lines < 0 {
		cmd += " --tail all"
	} else {
		cmd += " --tail " + strconv.Itoa(lines)
	}
	if times {
		cmd += " --timestamps"
	}
	return cmd + " " + remote.Quote(l.name)
}

func (s *Server) mergedLogs(ctx context.Context, sources []logSource, lines int, times bool) (string, error) {
	type entry struct {
		at          time.Time
		label, text string
	}
	var entries []entry
	const limit = 5 << 20
	size := 0
	for i, src := range sources {
		if size > limit {
			break
		}
		raw, err := remote.Run(ctx, s.Remote, src.host, src.command(lines, true, false)+" 2>&1")
		if err != nil {
			return "", err
		}
		prev, _ := time.Parse(time.RFC3339Nano, src.since)
		latest := prev
		for line := range strings.SplitSeq(raw, "\n") {
			stamp, msg, ok := strings.Cut(line, " ")
			at, err := time.Parse(time.RFC3339Nano, stamp)
			if !ok || err != nil || !at.After(prev) {
				continue
			}
			if at.After(latest) {
				latest = at
				sources[i].since = stamp
			}
			if times {
				msg = line
			}
			label := src.host.Str("name") + " / " + src.name
			entries = append(entries, entry{at, label, msg})
			size += len(label) + len(msg) + 4
			if size > limit {
				break
			}
		}
	}
	slices.SortStableFunc(entries, func(a, b entry) int {
		if d := a.at.Compare(b.at); d != 0 {
			return d
		}
		return cmp.Compare(a.label, b.label)
	})
	var out strings.Builder
	for _, e := range entries {
		if out.Len() > 0 {
			out.WriteByte('\n')
		}
		out.WriteString(e.label + " | " + e.text)
		if out.Len() > limit {
			text := out.String()[:limit]
			for len(text) > 0 && !utf8.RuneStart(out.String()[len(text)]) {
				text = text[:len(text)-1]
			}
			return strings.ToValidUTF8(text, "�") + "\n[... Output truncated at 5MB limit ...]", nil
		}
	}
	return strings.ToValidUTF8(out.String(), "�"), nil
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
