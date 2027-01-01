package web

import (
	"cmp"
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/env"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/server"
	"github.com/zontaggio/lighter/internal/store"
	"github.com/zontaggio/lighter/internal/valid"
)

const logLines = 100
const maxDisplay = 5 << 20

// Group replicas of a Compose service, keeping production and previews separate.
func logSelection(list []container, q url.Values) ([]container, []any) {
	if len(list) == 0 {
		return nil, nil
	}
	previews := map[string]bool{}
	pr := q.Get("pull_request_id")
	for _, c := range list {
		previews[c.Preview] = true
		if c.Name == q.Get("container") && pr == "" {
			pr = c.Preview
		}
	}
	ids := slices.SortedFunc(maps.Keys(previews), func(a, b string) int {
		if a == "0" || b == "0" {
			return strings.Compare(a, b)
		}
		return cmp.Compare(store.ToInt(b), store.ToInt(a))
	})
	if !previews[pr] {
		pr = ids[0]
	}
	var fields []any
	if len(ids) > 1 || pr != "0" {
		var opts []Option
		for _, id := range ids {
			label := "Production"
			if id != "0" {
				label = "Preview #" + id
			}
			opts = append(opts, Option{Value: id, Label: label})
		}
		fields = append(fields, Field{Name: "pull_request_id", Label: "Deployment", Type: "select", Value: pr, Options: opts})
	}
	groups := map[string][]container{}
	selected := q.Get("service")
	for _, c := range list {
		if c.Preview != pr {
			continue
		}
		key := c.Service
		if key == "" {
			key = c.Name
			if i := strings.LastIndexByte(key, '-'); i > 0 {
				key = key[:i]
			}
			key = app.Headline(key)
			if key == "" {
				key = c.Name
			}
		}
		if c.Name == q.Get("container") {
			selected = key
		}
		groups[key] = append(groups[key], c)
	}
	names := slices.SortedFunc(maps.Keys(groups), func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	var options []Option
	first := ""
	for _, key := range names {
		group := groups[key]
		running, starting, restarting := 0, false, false
		for _, c := range group {
			switch c.State {
			case "running":
				running++
			case "starting":
				starting = true
			case "restarting":
				restarting = true
			}
		}
		if first == "" && running > 0 {
			first = key
		}
		label := key

		if group[0].Service == "" && pr != "0" {
			label += " · " + group[0].Name + " (pull request " + pr + ")"
		}
		switch {
		case restarting:
			label += " · Restarting"
		case starting:
			label += " · Starting"
		case running == 0:
			label += " · Stopped"
		case running < len(group):
			label += " · Degraded"
		}
		if len(group) > 1 {
			label += " · " + strconv.Itoa(len(group)) + " containers"
		}
		options = append(options, Option{Value: key, Label: label})
	}
	if len(groups[selected]) == 0 {
		selected = first
	}
	if selected == "" {
		selected = names[0]
	}
	fields = append(fields, Field{Name: "service", Type: "select", Label: "Service", Value: selected, Options: options})
	return groups[selected], fields
}

func (s *Server) logsTab(x *place) []any {
	list, body := s.resourceContainers(x, "logs")
	if len(list) == 0 {
		if len(body) > 0 {
			return body
		}
		return []any{Text("No container is running.")}
	}
	q := x.R.URL.Query()
	group, fields := logSelection(list, q)
	now := group[0]
	lines := within(q.Get("lines"), 1, 50000, logLines)
	source := url.Values{"server": {now.Server.UUID()}, "container": {now.Name}, "lines": {store.String(lines)}}
	for _, c := range group[1:] {
		source.Add("also", c.Server.UUID()+":"+c.Name)
	}
	if q.Get("times") == "true" {
		source.Set("times", "1")
	}
	if q.Get("all") == "true" {
		source.Set("all", "1")
	}
	if q.Get("stream") == "false" {
		source.Set("stream", "false")
	}
	fields = append(fields, Field{Name: "stream", Label: "Stream logs", Type: "select", Value: strconv.FormatBool(q.Get("stream") != "false"), Options: []Option{{Value: "true", Label: "On"}, {Value: "false", Label: "Off"}}})
	fields = append(fields, Field{Name: "lines", Label: "Lines", Type: "number", Value: lines},
		Field{Name: "all", Label: "Show all logs", Type: "check", Value: q.Get("all") == "true"},
		Field{Name: "times", Label: "Show timestamps", Type: "check", Value: q.Get("times") == "true"})
	return append(body, Query{Fields: fields}, logOf("Log of "+now.Name, "/logs?"+source.Encode()))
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
	owner := s.ownerOf(r.Context(), server, name)
	if owner == nil {
		if !c.Actor.Admin(c.Team) || !c.Actor.WholeTeam(c.Team) {
			http.Error(w, "You may not see this log.", 403)
			return
		}
	} else if team, ok := s.TeamOf(s.DB, owner); !ok || team != c.Team || !c.Actor.Allow("viewSensitive", owner) {
		http.Error(w, "You may not see this log.", 403)
		return
	}
	var known, locked []string
	if owner != nil {
		vars := s.DB.All("environment_variables", "resourceable_type=? AND resourceable_id=?", app.Class(owner.T.Name), owner.ID())
		known, locked = env.New(s.DB, owner).LogSecrets(vars, true)
	}
	targets := []container{{Server: server, Name: name}}
	for _, extra := range q["also"] {
		uuid, containerName, _ := strings.Cut(extra, ":")
		other := s.DB.One("servers", "team_id=? AND uuid=?", c.Team, uuid)
		if owner == nil || other == nil || !valid.ContainerPattern.MatchString(containerName) || len(targets) >= 64 {
			http.Error(w, "Invalid log source.", 404)
			return
		}
		resource := s.ownerOf(r.Context(), other, containerName)
		if resource == nil || resource.T.Name != owner.T.Name || resource.ID() != owner.ID() {
			http.Error(w, "You may not see this log.", 403)
			return
		}
		targets = append(targets, container{Server: other, Name: containerName})
	}
	tail := store.String(within(q.Get("lines"), 1, 50000, logLines))
	if q.Get("all") == "1" || q.Get("lines") == "-1" {
		tail = "all"
	}
	allowed := func() bool { // a stream stays open for hours
		if !s.api.Sessions.StillOnTeam(c.Session) {
			return false
		}
		actor := &access.Actor{DB: s.DB, User: s.DB.Find("users", c.Actor.User.ID())}
		if actor.User == nil {
			return false
		}
		if owner == nil {
			return actor.Admin(c.Team) && actor.WholeTeam(c.Team)
		}
		return actor.Allow("viewSensitive", owner)
	}
	download := q.Get("download") == "1"
	since := q["since"]
	command := func(index int) string {
		cmd := "docker logs"
		if !download {
			if q.Get("stream") != "false" {
				cmd += " --follow"
			}
			limit := tail
			if len(since) == 1 || index < len(since) {
				stamp := since[min(index, len(since)-1)]
				if _, err := time.Parse(time.RFC3339Nano, stamp); err == nil && strings.HasSuffix(stamp, "Z") {
					cmd += " --since " + remote.Quote(stamp)
					limit = "50000"
				}
			}
			cmd += " --tail " + limit
		}
		if q.Get("times") != "" || len(targets) > 1 {
			cmd += " --timestamps"
		}
		return cmd
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	run := func(send func(event string, v any)) {
		var mu sync.Mutex
		var wg sync.WaitGroup
		remaining := maxDisplay
		for index, target := range targets {
			wg.Go(func() {
				defer app.Recover("runtime log")
				cmd := command(index) + " " + remote.Quote(target.Name)
				if app.SettingsOf(s.DB, target.Server).Bool("is_swarm_manager") {
					cmd = strings.Replace(cmd, "docker logs", "docker service logs", 1)
				}
				if target.Server.Str("user") != "root" {
					cmd = "sudo " + cmd
				}
				if !download && q.Get("stream") == "false" {
					cmd += " 2>&1 | head -c 5242881"
				}
				keys := map[bool]*env.PrivateKeyFilter{false: {}, true: {}}
				s.followCommand(ctx, target.Server, cmd, allowed, func(event string, value any) {
					if event == "end" {
						return
					}
					mu.Lock()
					defer mu.Unlock()
					if ctx.Err() != nil {
						return
					}
					if line, ok := value.(body); ok {
						if !download && q.Get("stream") == "false" && len(targets) > 1 {
							remaining -= len(store.String(line["text"])) + 1
							if remaining < 0 {
								send("", body{"text": "[... Output truncated at 5MB limit ...]", "err": true})
								cancel()
								return
							}
						}
						text := keys[store.ToBool(line["err"])].Filter(store.String(line["text"]))
						line["text"] = env.RedactText(text, known, locked)
						if len(targets) > 1 {
							line["source"] = index
							line["origin"] = target.Server.Str("name") + " / " + target.Name
						}
					}
					send(event, value)
				})
			})
		}
		wg.Wait()
		send("end", 1)
	}
	if !download {
		stream(w, r, run)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", "attachment; filename=logs.txt")
	type entry struct {
		at     time.Time
		source int
		text   string
	}
	var merged []entry
	remaining := 50 << 20
	truncated := false
	run(func(event string, value any) {
		if event != "" || ctx.Err() != nil {
			return
		}
		line := value.(body)
		text := strings.ToValidUTF8(store.String(line["text"]), "�")
		if origin, ok := line["origin"].(string); ok {
			for part := range strings.SplitSeq(text, "\n") {
				stamp, message, _ := strings.Cut(part, " ")
				at, err := time.Parse(time.RFC3339Nano, stamp)
				if err == nil && q.Get("times") == "" {
					part = message
				}
				remaining -= len(origin) + len(part) + 4
				if remaining < 0 || len(merged) >= 500000 {
					truncated = true
					cancel()
					return
				}
				merged = append(merged, entry{at, line["source"].(int), "[" + origin + "] " + part + "\n"})
			}
			return
		}
		remaining -= len(text) + 1
		if remaining < 0 {
			truncated = true
			cancel()
			return
		}
		if _, err := w.Write([]byte(text + "\n")); err != nil {
			cancel()
		}
	})
	slices.SortStableFunc(merged, func(a, b entry) int {
		if order := a.at.Compare(b.at); order != 0 {
			return order
		}
		return cmp.Compare(a.source, b.source)
	})
	for _, line := range merged {
		if _, err := w.Write([]byte(line.text)); err != nil {
			return
		}
	}
	if truncated {
		_, _ = w.Write([]byte("Log download exceeded size limit.\n"))
	}
}

// logBeat is how often an open log checks that its reader still has access.
var logBeat = 25 * time.Second

// followCommand runs a command and sends its lines until it ends or the browser leaves.
func (s *Server) followCommand(ctx context.Context, server *store.Row, command string, allowed func() bool, send func(event string, v any)) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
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
		done <- err // parts stays open: a command that was cut off can still print
	}()
	beat := time.NewTicker(logBeat)
	defer beat.Stop()
	rest := map[bool]string{}
	show := func(p part) bool {
		if len(rest[p.err])+len(p.text) > maxDisplay {
			send("", body{"text": "[... Output truncated at 5MB limit ...]", "err": true})
			return false
		}
		lines := strings.Split(rest[p.err]+p.text, "\n")
		rest[p.err] = lines[len(lines)-1]
		if len(lines) > 1 {
			send("", body{"text": ansi.ReplaceAllString(strings.Join(lines[:len(lines)-1], "\n"), ""), "err": p.err})
		}
		return true
	}
	for {
		select {
		case p := <-parts:
			if !show(p) {
				return
			}
		case failure := <-done:
			for range len(parts) {
				if !show(<-parts) {
					return
				}
			}
			for err, text := range rest {
				if text != "" {
					send("", body{"text": ansi.ReplaceAllString(text, ""), "err": err})
				}
			}
			if failure != nil && ctx.Err() == nil {
				send("", body{"text": failure.Error(), "err": true})
			}
			send("end", 1)
			return
		case <-beat.C:
			if !allowed() {
				send("", body{"text": "You no longer have access to this log.", "err": true})
				send("end", 1)
				return
			}
			send("beat", 1)
		case <-ctx.Done():
			return
		}
	}
}

// ownerOf returns the resource that the labels of a container name.
func (s *Server) ownerOf(ctx context.Context, host *store.Row, name string) *store.Row {
	database := func(uuid string) *store.Row {
		for _, table := range access.DatabaseTables {
			if r := s.DB.ByUUID(table, uuid); r != nil {
				if h := app.ServerOf(s.DB, r); h != nil && h.ID() == host.ID() {
					return r
				}
			}
		}
		return nil
	}
	// Database proxies carry a config version instead of a resource label.
	if uuid, ok := strings.CutSuffix(name, "-proxy"); ok && uuid != "" {
		if r := database(uuid); r != nil {
			version := remote.Try(ctx, s.Remote, host, `docker inspect --format '{{index .Config.Labels "coolify.databaseProxyConfigVersion"}}' `+remote.Quote(name))
			if r.Bool("is_public") && store.ToInt(version) > 0 {
				return r
			}
			return nil
		}
	}
	labels := map[string]string{}
	if uuid, _, ok := strings.Cut(name, "_"); ok && app.SettingsOf(s.DB, host).Bool("is_swarm_manager") {
		labels["coolify.applicationUuid"] = uuid
	} else if raw := remote.Try(ctx, s.Remote, host, "docker inspect --format '{{json .Config.Labels}}' "+remote.Quote(name)); json.Unmarshal([]byte(raw), &labels) != nil {
		return nil
	}
	apps := append(server.Resources(s.DB, host, "applications"), s.DB.All("applications", "id IN (SELECT application_id FROM additional_destinations WHERE server_id=?)", host.ID())...)
	if r := server.Owner(labels, "application", apps); r != nil {
		return r
	}
	if r := server.Owner(labels, "service", server.Resources(s.DB, host, "services")); r != nil {
		return r
	}
	return database(labels["coolify.databaseUuid"])
}

// within reads a number of a query.
func within(text string, low, high, fallback int) int {
	n, err := strconv.Atoi(text)
	if err != nil {
		return fallback
	}
	return min(max(n, low), high)
}
