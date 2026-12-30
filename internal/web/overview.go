package web

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/api"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/store"
)

// running is a resource with what the overview needs to know about it.
type running struct {
	*store.Row
	Badge Badge
}

// resourcesOf gives the visible resources of the team, for each environment.
func (s *Server) resourcesOf(c *api.Ctx) map[int64][]running {
	out := map[int64][]running{}
	for _, t := range access.ResourceTables {
		for _, r := range s.visible(c, t, "environment_id IN (SELECT e.id FROM environments e JOIN projects p ON p.id=e.project_id WHERE p.team_id=?) ORDER BY name COLLATE NOCASE", c.Team) {
			e := r.Int("environment_id")
			out[e] = append(out[e], running{r, s.resourceBadge(r)})
		}
	}
	return out
}

// marks shows the first resources of a project, and how many more there are.
func marks(list []running) (out []Mark) {
	const most = 6
	for i, r := range list {
		if i == most && len(list) > most+1 {
			more := strconv.Itoa(len(list) - most)
			return append(out, Mark{Logo: HTML("+" + more), Kind: "more", Title: more + " more"})
		}
		out = append(out, Mark{Logo: kindOf(r.Row, ""), Kind: r.Badge.Kind, Title: r.Str("name") + ": " + r.Badge.Short()})
	}
	return out
}

// overview answers the first question of a visit: does everything run, and if not, what is wrong?
func (s *Server) overview(c *api.Ctx, all map[int64][]running, hosts []*store.Row) []any {
	const failedLast = `SELECT q.application_id,q.deployment_uuid FROM application_deployment_queues q
 WHERE q.status='failed' AND q.id IN (SELECT MAX(id) FROM application_deployment_queues WHERE pull_request_id=0 AND status NOT IN ('queued','in_progress') GROUP BY application_id)`
	failed := map[int64]string{}
	for _, r := range s.DB.Rows(failedLast) {
		failed[store.ToInt(r[0])] = store.String(r[1])
	}
	places := map[int64][2]*store.Row{}
	for _, p := range s.DB.All("projects", "team_id=?", c.Team) {
		for _, e := range s.DB.All("environments", "project_id=?", p.ID()) {
			places[e.ID()] = [2]*store.Row{p, e}
		}
	}
	var count struct{ up, stopped, wrong, total int }
	trouble := Cards{}
	wrong := func(logo HTML, title, where, url, reason, kind string, action any) {
		trouble.Items = append(trouble.Items, Card{Logo: logo, Title: title, URL: url, Note: where, Badges: []any{Badge{reason, kind}, action}})
	}
	for _, h := range hosts {
		if b := serverBadge(s.DB, h); b.Kind != "ok" {
			wrong(icon("server"), h.Str("name"), "Server", "/server/"+h.UUID(), b.Label, b.Kind, nil)
		}
	}
	reachable := len(hosts) - len(trouble.Items)
	for id, list := range all {
		at := places[id]
		if at[0] == nil {
			continue
		}
		for _, r := range list {
			count.total++
			url, where := resourceURL(at[0], at[1], r.Row), at[0].Str("name")+" / "+at[1].Str("name")
			logs := any(nil)
			if c.Actor.Allow("viewSensitive", r.Row) {
				logs = Button{Label: "Logs", Name: "Logs of " + r.Str("name"), URL: url + "/logs"}
			}
			deployment := failed[r.ID()]
			switch {
			case r.T.Name == "applications" && r.Bool("restart_limit_reached"):
				wrong(kindOf(r.Row, ""), r.Str("name"), where, url, "Keeps crashing", "bad", logs)
			case r.T.Name == "applications" && deployment != "":
				wrong(kindOf(r.Row, ""), r.Str("name"), where, url, "Last deployment failed", "bad", Button{Label: "See why", Name: "See why the deployment of " + r.Str("name") + " failed", URL: url + "/deployment/" + deployment})
			case r.Badge.Kind == "warn" || r.Badge.Kind == "bad":
				wrong(kindOf(r.Row, ""), r.Str("name"), where, url, r.Badge.Short(), r.Badge.Kind, logs)
			case r.Badge.Kind == "ok" || r.Badge.Kind == "busy":
				count.up++
				continue
			default:
				count.stopped++
				continue
			}
			count.wrong++
		}
	}
	if count.total == 0 && len(trouble.Items) == 0 {
		return nil
	}
	sortCards(trouble.Items)
	p := Pulse{Kind: "ok", Icon: "circle-check", Title: "Everything is running", Shares: []Share{{"ok", count.up}, {"bad", count.wrong}, {"", count.stopped}}}
	if n := len(trouble.Items); n > 0 {
		p.Kind, p.Icon, p.Title = "bad", "triangle-alert", plural(int64(n), "thing")+" "+map[bool]string{true: "needs", false: "need"}[n == 1]+" your attention"
	} else if count.up == 0 {
		p.Kind, p.Icon, p.Title = "", "circle-stop", "Nothing is running"
	} else if count.stopped > 0 {
		p.Title = "Everything you started is running"
	}
	var words []string
	for _, v := range []struct {
		n    int
		word string
	}{{count.up, "running"}, {count.wrong, "with a problem"}, {count.stopped, "stopped"}} {
		if v.n > 0 {
			words = append(words, fmt.Sprint(v.n, " ", v.word))
		}
	}
	if len(hosts) > 0 {
		words = append(words, fmt.Sprintf("%d of %s reachable", reachable, plural(int64(len(hosts)), "server")))
	}
	p.Text = strings.Join(words, " · ")
	out := []any{p}
	if len(trouble.Items) > 0 {
		out = append(out, trouble)
	}
	return out
}

func sortCards(items []Card) {
	slices.SortFunc(items, func(a, b Card) int { return cmp.Compare(strings.ToLower(a.Title), strings.ToLower(b.Title)) })
}

// guide shows a new team the way to its first deployment.
func (s *Server) guide(c *api.Ctx, hosts, projects []*store.Row) any {
	ready := false
	for _, h := range hosts {
		ready = ready || app.Functional(s.DB, h)
	}
	steps := Steps{
		{Icon: "server", Title: "Connect a server", Note: "Any Linux machine that you can reach over SSH.", Action: Button{Label: "Add server", Kind: "primary", URL: "/servers/new"}},
		{Icon: "folder", Title: "Create a project", Note: "It keeps an application together with its databases.", Action: s.newProject(c)},
		{Icon: "rocket", Title: "Deploy something", Note: "A Git repository, a Docker image, a database, or a ready-made service."},
	}
	done := []bool{ready, len(projects) > 0, false}
	if len(projects) > 0 {
		if e := s.DB.One("environments", "project_id=? ORDER BY id", projects[0].ID()); e != nil {
			steps[2].Action = Button{Label: "Choose what to deploy", Kind: "primary", URL: environmentURL(projects[0], e) + "/new"}
		}
	}
	now := false
	for i := range steps {
		switch {
		case done[i]:
			steps[i].State = "done"
		case !now:
			steps[i].State, now = "now", true
		default:
			steps[i].State = "later"
		}
	}
	return Section{Title: "Get started", Body: []any{steps}}
}
