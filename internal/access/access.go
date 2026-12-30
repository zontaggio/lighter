// Package access decides what a member and an API token can see and do, as app/Services/Access does.
//
// Owners and admins of a team have full access there. A member has the grants on the team_user row; a member
// without stored grants has team-wide read. A token with scopes is a second layer: both must allow an action.
package access

import (
	"slices"

	"github.com/zontaggio/jangada/internal/store"
)

type Level string

const (
	Read          Level = "read"
	ReadSensitive Level = "read:sensitive"
	Deploy        Level = "deploy"
	Write         Level = "write"
	Delete        Level = "delete"
	Root          Level = "root"
)

var includes = map[Level][]Level{
	Root:          {Read, ReadSensitive, Deploy, Write, Delete, Root},
	Write:         {Write, Deploy, ReadSensitive, Read},
	Delete:        {Delete, Read},
	Deploy:        {Deploy, Read},
	ReadSensitive: {ReadSensitive, Read},
	Read:          {Read},
}

// ParseLevels ignores values that are no access level.
func ParseLevels(values []any) []Level {
	var out []Level
	for _, v := range values {
		if l := Level(store.String(v)); includes[l] != nil && !slices.Contains(out, l) {
			out = append(out, l)
		}
	}
	return out
}

// Grant gives levels on a team, project, environment, or resource. Levels also apply to everything below it.
type Grant struct {
	Scope  string
	UUID   string
	Levels []Level
}

func ParseGrants(stored []any) []Grant {
	var out []Grant
	for _, v := range stored {
		m, _ := v.(map[string]any)
		scope := store.String(m["scope"])
		if !slices.Contains([]string{"team", "project", "environment", "resource"}, scope) || scope != "team" && store.String(m["uuid"]) == "" {
			continue
		}
		levels, _ := m["levels"].([]any)
		out = append(out, Grant{scope, store.String(m["uuid"]), ParseLevels(levels)})
	}
	return out
}

// ResourceTables hold the resources of an environment.
var ResourceTables = append([]string{"applications", "services"}, DatabaseTables...)

var DatabaseTables = []string{"standalone_postgresqls", "standalone_redis", "standalone_mongodbs", "standalone_mysqls", "standalone_mariadbs",
	"standalone_keydbs", "standalone_dragonflies", "standalone_clickhouses", "standalone_sqlites"}

type levels map[Level]bool

func (l levels) add(list []Level) {
	for _, level := range list {
		for _, i := range includes[level] {
			l[i] = true
		}
	}
}

// Layer is the grants of one member or token in one team, with the UUIDs resolved to ids.
type Layer struct {
	team                                levels
	projects, environments              map[int64]levels
	resources                           map[string]levels
	visibleProjects, visibleEnvs, fulls []int64
}

func NewLayer(db *store.DB, team int64, grants []Grant) *Layer {
	l := &Layer{levels{}, map[int64]levels{}, map[int64]levels{}, map[string]levels{}, nil, nil, nil}
	see := func(list *[]int64, id int64) {
		if !slices.Contains(*list, id) {
			*list = append(*list, id)
		}
	}
	for _, g := range grants {
		if len(g.Levels) == 0 {
			continue
		}
		switch g.Scope {
		case "team":
			l.team.add(g.Levels)
		case "project":
			if p := db.One("projects", "team_id = ? AND uuid = ?", team, g.UUID); p != nil {
				if l.projects[p.ID()] == nil {
					l.projects[p.ID()] = levels{}
				}
				l.projects[p.ID()].add(g.Levels)
				see(&l.visibleProjects, p.ID())
				for _, id := range db.Ints("SELECT id FROM environments WHERE project_id = ?", p.ID()) {
					see(&l.fulls, id)
					see(&l.visibleEnvs, id)
				}
			}
		case "environment":
			for _, r := range db.Rows("SELECT e.id, e.project_id FROM environments e JOIN projects p ON p.id = e.project_id WHERE p.team_id = ? AND e.uuid = ?", team, g.UUID) {
				id := store.ToInt(r[0])
				if l.environments[id] == nil {
					l.environments[id] = levels{}
				}
				l.environments[id].add(g.Levels)
				see(&l.fulls, id)
				see(&l.visibleEnvs, id)
				see(&l.visibleProjects, store.ToInt(r[1]))
			}
		case "resource":
			for _, table := range ResourceTables {
				for _, r := range db.Rows("SELECT e.id, e.project_id FROM "+table+" x JOIN environments e ON e.id = x.environment_id JOIN projects p ON p.id = e.project_id WHERE p.team_id = ? AND x.uuid = ? AND x.deleted_at IS NULL", team, g.UUID) {
					if l.resources[g.UUID] == nil {
						l.resources[g.UUID] = levels{}
					}
					l.resources[g.UUID].add(g.Levels)
					see(&l.visibleEnvs, store.ToInt(r[0]))
					see(&l.visibleProjects, store.ToInt(r[1]))
				}
			}
		}
	}
	return l
}

// WholeTeam is true when a team-wide grant exists.
func (l *Layer) WholeTeam() bool { return len(l.team) > 0 }

func (l *Layer) allows(level Level, at Place) bool {
	return l.team[level] || at.Project != 0 && l.projects[at.Project][level] || at.Environment != 0 && l.environments[at.Environment][level] ||
		at.Resource != "" && l.resources[at.Resource][level]
}

// Place is where a record is. Zero values mean "not below the team", "not below the project", and so on.
type Place struct {
	Team, Project, Environment int64
	Resource                   string
}

// Locate returns the place of a project, an environment, or a resource with an environment_id.
func Locate(db *store.DB, r *store.Row) (Place, bool) {
	if r == nil {
		return Place{}, false
	}
	if r.T.Name == "projects" {
		return Place{Team: r.Int("team_id"), Project: r.ID()}, !r.Null("team_id")
	}
	p := Place{}
	if r.T.Name == "environments" {
		p.Environment = r.ID()
	} else if !r.Has("environment_id") || r.Null("environment_id") {
		return p, false
	} else {
		p.Environment, p.Resource = r.Int("environment_id"), r.UUID()
	}
	rows := db.Rows("SELECT p.team_id, p.id FROM environments e JOIN projects p ON p.id = e.project_id WHERE e.id = ?", p.Environment)
	if len(rows) == 0 {
		return p, false
	}
	p.Team, p.Project = store.ToInt(rows[0][0]), store.ToInt(rows[0][1])
	return p, true
}

// Actor is a user, with the token of the request when there is one.
type Actor struct {
	DB     *store.DB
	User   *store.Row // nil for a guest
	Token  *store.Row // nil in a browser session
	roles  map[int64]*store.Row
	member map[int64]*Layer
	scopes *Layer
}

func (a *Actor) membership(team int64) *store.Row {
	if a.User == nil {
		return nil
	}
	if m, ok := a.roles[team]; ok {
		return m
	}
	if a.roles == nil {
		a.roles = map[int64]*store.Row{}
	}
	m := a.DB.One("team_user", "team_id = ? AND user_id = ?", team, a.User.ID())
	a.roles[team] = m
	return m
}

// Role returns owner, admin, member, or "" when the user is not in the team.
func (a *Actor) Role(team int64) string {
	if m := a.membership(team); m != nil {
		return m.Str("role")
	}
	return ""
}

func (a *Actor) Member(team int64) bool { return a.membership(team) != nil }
func (a *Actor) Admin(team int64) bool  { return a.Role(team) == "owner" || a.Role(team) == "admin" }

// InstanceAdmin is an owner or admin of the root team.
func (a *Actor) InstanceAdmin() bool { return a.Admin(0) }

func memberGrants(m *store.Row) []Grant {
	if m == nil {
		return nil
	}
	if m.Null("access") {
		return []Grant{{Scope: "team", Levels: []Level{Read}}}
	}
	return ParseGrants(m.List("access"))
}

// TokenGrants returns the grants of a token with scopes, and false for a token that is not limited.
func TokenGrants(token *store.Row) ([]Grant, bool) {
	if token == nil || token.Null("scopes") {
		return nil, false
	}
	grants := ParseGrants(token.List("scopes"))
	for i := range grants {
		grants[i].Levels = ParseLevels(token.List("abilities"))
	}
	return grants, true
}

// Layers returns what limits the actor in the team. Empty means no limits.
func (a *Actor) Layers(team int64) []*Layer {
	var out []*Layer
	if m := a.membership(team); m == nil || m.Str("role") != "owner" && m.Str("role") != "admin" {
		if a.member == nil {
			a.member = map[int64]*Layer{}
		}
		if a.member[team] == nil {
			a.member[team] = NewLayer(a.DB, team, memberGrants(m))
		}
		out = append(out, a.member[team])
	}
	if a.Token != nil && a.Token.Int("team_id") == team {
		if a.scopes == nil {
			if grants, limited := TokenGrants(a.Token); limited {
				a.scopes = NewLayer(a.DB, team, grants)
			}
		}
		if a.scopes != nil {
			out = append(out, a.scopes)
		}
	}
	return out
}

// Can tells whether the actor has the level on the record.
func (a *Actor) Can(level Level, r *store.Row) bool {
	if level == "" {
		return false
	}
	at, ok := Locate(a.DB, r)
	return ok && a.at(level, at)
}

func (a *Actor) at(level Level, at Place) bool {
	for _, l := range a.Layers(at.Team) {
		if !l.allows(level, at) {
			return false
		}
	}
	return a.Member(at.Team)
}

// CanOpen tells whether the actor can open a project or environment: it is granted, or it has a granted child.
func (a *Actor) CanOpen(r *store.Row) bool {
	at, ok := Locate(a.DB, r)
	if !ok {
		return false
	}
	for _, l := range a.Layers(at.Team) {
		visible := slices.Contains(l.visibleProjects, at.Project)
		if r.T.Name == "environments" {
			visible = slices.Contains(l.visibleEnvs, at.Environment)
		}
		if !l.WholeTeam() && !visible {
			return false
		}
	}
	return a.Member(at.Team)
}

// CanTeam tells whether the actor has the level on the whole team.
func (a *Actor) CanTeam(level Level, team int64) bool { return a.at(level, Place{Team: team}) }

// Somewhere tells whether a grant of the member gives the level on any part of the team.
func (a *Actor) Somewhere(level Level, team int64) bool {
	return a.Admin(team) || slices.ContainsFunc(memberGrants(a.membership(team)), func(g Grant) bool {
		return slices.ContainsFunc(g.Levels, func(l Level) bool { return slices.Contains(includes[l], level) })
	})
}

func (a *Actor) WholeTeam(team int64) bool {
	for _, l := range a.Layers(team) {
		if !l.WholeTeam() {
			return false
		}
	}
	return true
}

// Holds tells whether the user has every level of every grant. A token never gets more than its user has.
func (a *Actor) Holds(team int64, grants []Grant) bool {
	if a.Admin(team) {
		return true
	}
	layer := NewLayer(a.DB, team, memberGrants(a.membership(team)))
	for _, g := range grants {
		at := Place{Team: team}
		if g.Scope != "team" {
			one := NewLayer(a.DB, team, []Grant{{g.Scope, g.UUID, []Level{Read}}})
			if len(one.visibleProjects) == 0 {
				return false
			}
			at.Project = one.visibleProjects[0]
			if g.Scope != "project" {
				at.Environment = one.visibleEnvs[0]
			}
			if g.Scope == "resource" {
				at.Resource = g.UUID
			}
		}
		for _, level := range g.Levels {
			if !layer.allows(level, at) {
				return false
			}
		}
	}
	return true
}

// OnServer tells whether the actor has the level on a resource that runs on the server.
func (a *Actor) OnServer(level Level, server *store.Row) bool {
	team := server.Int("team_id")
	if !a.Member(team) {
		return false
	}
	if len(a.Layers(team)) == 0 {
		return true
	}
	for _, table := range ResourceTables {
		where := `(destination_type='App\Models\StandaloneDocker' AND destination_id IN (SELECT id FROM standalone_dockers WHERE server_id=?))
 OR (destination_type='App\Models\SwarmDocker' AND destination_id IN (SELECT id FROM swarm_dockers WHERE server_id=?))`
		args := []any{server.ID(), server.ID()}
		if table == "applications" {
			where += " OR id IN (SELECT application_id FROM additional_destinations WHERE server_id=?)"
			args = append(args, server.ID())
		}
		for _, r := range a.DB.All(table, "("+where+") AND environment_id IN (SELECT e.id FROM environments e JOIN projects p ON p.id=e.project_id WHERE p.team_id=?)", append(args, team)...) {
			if a.Can(level, r) {
				return true
			}
		}
	}
	return false
}

// Visible returns SQL that keeps the rows of a list that the actor can see, for projects, environments, and resources.
func (a *Actor) Visible(table string, team int64) (string, []any) {
	where, args := "1", []any{}
	for _, l := range a.Layers(team) {
		if l.WholeTeam() {
			continue
		}
		switch table {
		case "projects":
			where, args = where+" AND "+table+".id IN (?)", append(args, l.visibleProjects)
		case "environments":
			where, args = where+" AND "+table+".id IN (?)", append(args, l.visibleEnvs)
		default:
			uuids := make([]string, 0, len(l.resources))
			for uuid := range l.resources {
				uuids = append(uuids, uuid)
			}
			where, args = where+" AND ("+table+".environment_id IN (?) OR "+table+".uuid IN (?))", append(args, l.fulls, uuids)
		}
	}
	return where, args
}
