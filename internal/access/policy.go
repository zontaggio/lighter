package access

import (
	"slices"
	"strings"

	"github.com/zontaggio/lighter/internal/store"
)

const denied = "You are not authorized to perform this action."

// levelOf maps the abilities on projects, environments, and resources to levels.
var levelOf = map[string]Level{"view": Read, "viewSharedVariables": Read, "viewSensitive": ReadSensitive, "update": Write, "manage": Write, "manageEnvironment": Write,
	"manageBackups": Write, "uploadBackup": Write, "deploy": Deploy, "stop": Deploy, "delete": Delete}

// Deny returns why the actor cannot use the ability on the record, or "". The names of the abilities are those of
// app/Policies.
func (a *Actor) Deny(ability string, r *store.Row) string {
	if r == nil || ability == "restore" || ability == "forceDelete" {
		return denied
	}
	yes := func(ok bool) string {
		if ok {
			return ""
		}
		return denied
	}
	table := r.T.Name
	team := int64(-1)
	if r.Has("team_id") && !r.Null("team_id") {
		team = r.Int("team_id")
	}
	view := ability == "view"
	if table == "environment_variables" || table == "environments" || slices.Contains(DatabaseTables, table) {
		switch ability {
		case "viewAny":
			return yes(a.User != nil)
		case "restore", "forceDelete":
			return denied
		}
	}
	switch table {
	case "projects", "environments":
		if view {
			return yes(a.CanOpen(r))
		}
		return yes(a.Can(levelOf[ability], r))
	case "applications", "services":
		return a.resource(ability, r, map[string]string{"applications": "application", "services": "service"}[table])
	case "application_settings", "application_previews":
		if r.Null("application_id") || ability == "deploy" && table == "application_settings" {
			return denied
		}
		parent := a.DB.Find("applications", r.Get("application_id"))
		if parent == nil {
			return denied
		}
		if table == "application_previews" {
			return a.resource(ability, parent, "preview")
		}
		return yes(a.Can(levelOf[ability], parent))
	case "service_applications", "service_databases":
		return a.Deny(ability, a.DB.Find("services", r.Get("service_id")))
	case "environment_variables":
		on := map[string]string{"view": "view", "viewSensitive": "viewSensitive"}[ability]
		if on == "" {
			on = "manageEnvironment"
		}
		return a.Deny(on, a.parent(r, "resourceable"))
	case "shared_environment_variables":
		level := levelOf[ability]
		if ability == "delete" {
			level = Write
		}
		if t := r.Str("type"); t == "project" || t == "environment" {
			target := a.DB.Find(t+"s", r.Get(t+"_id"))
			return yes(target != nil && a.Can(level, target))
		}
		return yes((level == Read || a.Admin(team)) && a.CanTeam(level, team))
	case "scheduled_tasks":
		parent := a.DB.Find("applications", r.Get("application_id"))
		if parent == nil {
			parent = a.DB.Find("services", r.Get("service_id"))
		}
		if view {
			if parent == nil {
				return yes(a.CanTeam(Read, team))
			}
			return a.Deny("view", parent)
		}
		if parent == nil && a.Admin(team) || parent != nil && a.Deny("update", parent) == "" {
			return ""
		}
		if ability == "update" {
			return "You need at least admin or owner permissions to update this scheduled task."
		}
		return denied
	case "servers":
		switch ability {
		case "view":
			return yes(a.Member(team))
		case "viewSharedVariables", "viewTrafficAnalytics":
			return yes(a.CanTeam(Read, team))
		case "transfer":
			return yes(a.Role(team) == "owner")
		case "placeResource":
			whole := a.CanTeam(Write, team)
			if Localhost(r) {
				if whole && a.Admin(team) {
					return ""
				}
				return "Only an admin can place resources on the server that runs Lighter."
			}
			if whole || a.OnServer(Write, r) {
				return ""
			}
			return "You need write access on the whole team, or on a resource that already runs on this server, to place resources on it."
		}
		return yes(a.Admin(team))
	case "teams":
		switch ability {
		case "view":
			return yes(a.Member(r.ID()))
		case "viewSharedVariables":
			return yes(a.CanTeam(Read, r.ID()))
		case "delete":
			return yes(a.Role(r.ID()) == "owner")
		}
		return yes(a.Admin(r.ID()))
	case "private_keys":
		if team < 0 {
			return denied
		}
		if ability == "useAsDeployKey" {
			if !a.CanTeam(Write, team) {
				return denied
			}
			if a.Admin(team) || r.ID() != 0 && !a.DB.Exists("servers", "private_key_id = ? AND (id = 0 OR ip = 'host.docker.internal')", r.ID()) {
				return ""
			}
			return "Only an admin can use the private key of the server that runs Lighter as a deploy key."
		}
		if view && team != 0 {
			return yes(a.Member(team))
		}
		return yes(a.Admin(team))
	case "github_apps", "gitlab_apps", "gitea_apps":
		if ability == "viewAny" {
			return yes(a.User != nil)
		}
		if view {
			return yes(r.Bool("is_system_wide") || r.Bool("is_public") || a.Member(team))
		}
		if r.Bool("is_system_wide") {
			return yes(a.InstanceAdmin())
		}
		return yes(a.Admin(team))
	case "standalone_dockers", "swarm_dockers":
		server := a.DB.Find("servers", r.Get("server_id"))
		return yes(server != nil && (view && a.Member(server.Int("team_id")) || a.Admin(server.Int("team_id"))))
	case "tags":
		if view {
			return yes(a.Member(team))
		}
		return yes(a.CanTeam(Write, team))
	case "cloud_provider_tokens", "cloud_init_scripts", "integration_tokens":
		return yes(a.Admin(team))
	case "instance_settings":
		return yes(a.InstanceAdmin())
	case "personal_access_tokens":
		return yes(a.User != nil && r.Str("tokenable_type") == `App\Models\User` && !r.Null("tokenable_id") && r.Int("tokenable_id") == a.User.ID() && a.Member(team))
	}
	if slices.Contains(DatabaseTables, table) {
		if r.Has("id") && r.ID() == 0 { // the database of the instance itself
			if view {
				return yes(a.Member(0))
			}
			return yes(a.Admin(0) && a.CanTeam(levelOf[ability], 0))
		}
		return a.resource(ability, r, "database")
	}
	if strings.HasSuffix(table, "_notification_settings") || table == "s3_storages" {
		return yes(view && a.Member(team) || a.Admin(team))
	}
	return denied
}

func (a *Actor) resource(ability string, r *store.Row, kind string) string {
	if a.Can(levelOf[ability], r) {
		return ""
	}
	switch {
	case ability == "update" && kind != "service":
		return "You need at least admin or owner permissions to update this " + kind + "."
	case ability == "uploadBackup" && kind != "service":
		return "You need at least admin or owner permissions to upload backups for this " + kind + "."
	}
	return denied
}

func (a *Actor) parent(r *store.Row, name string) *store.Row {
	class := r.Str(name + "_type")
	class = class[strings.LastIndexByte(class, '\\')+1:]
	for _, t := range ResourceTables {
		if strings.ReplaceAll(strings.TrimSuffix(strings.TrimSuffix(t, "ies"), "s"), "_", "") == strings.ToLower(strings.TrimSuffix(class, "y")) ||
			strings.ReplaceAll(t, "_", "") == strings.ToLower(class) {
			return a.DB.Find(t, r.Get(name+"_id"))
		}
	}
	return nil
}

// Allow tells whether the actor can use the ability on the record.
func (a *Actor) Allow(ability string, r *store.Row) bool { return a.Deny(ability, r) == "" }

// DenyCreate returns why the actor cannot create rows of the table in the team, or "". The parent is the project of
// a new environment or the environment of a new resource, when it is known.
func (a *Actor) DenyCreate(table string, team int64, parent *store.Row) string {
	ok := false
	switch table {
	case "projects", "environments", "applications", "services", "databases", "tags":
		ok = parent != nil && a.Can(Write, parent) || parent == nil && a.CanTeam(Write, team)
	case "teams", "personal_access_tokens":
		ok = true
	case "credentials":
		if !a.CanTeam(Write, team) {
			return "You need write access on the whole team to use team credentials, such as private keys, git sources, and S3 storages."
		}
		ok = true
	case "build_servers":
		if !a.CanTeam(Write, team) {
			return "You need write access on the whole team to build on the build servers of the team."
		}
		ok = true
	default:
		ok = a.Admin(team)
	}
	if ok {
		return ""
	}
	return denied
}

// Localhost tells whether the server is the machine that runs this instance.
func Localhost(server *store.Row) bool {
	return server.ID() == 0 || server.Str("ip") == "host.docker.internal"
}
