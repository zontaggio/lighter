package app

import (
	"strings"

	"github.com/zontaggio/jangada/internal/store"
)

// classes are the PHP class names that Coolify stores in the *_type columns. Keeping them lets an existing Coolify
// database be used without a rewrite of its rows.
var classes = map[string]string{
	"scheduled_database_backups": "ScheduledDatabaseBackup", "scheduled_volume_backups": "ScheduledVolumeBackup",
	"applications": "Application", "services": "Service", "standalone_postgresqls": "StandalonePostgresql", "standalone_redis": "StandaloneRedis",
	"standalone_mongodbs": "StandaloneMongodb", "standalone_mysqls": "StandaloneMysql", "standalone_mariadbs": "StandaloneMariadb",
	"standalone_keydbs": "StandaloneKeydb", "standalone_dragonflies": "StandaloneDragonfly", "standalone_clickhouses": "StandaloneClickhouse",
	"standalone_sqlites": "StandaloneSqlite", "service_applications": "ServiceApplication", "service_databases": "ServiceDatabase",
	"application_previews": "ApplicationPreview", "standalone_dockers": "StandaloneDocker", "swarm_dockers": "SwarmDocker",
	"github_apps": "GithubApp", "gitlab_apps": "GitlabApp", "gitea_apps": "GiteaApp", "servers": "Server", "teams": "Team", "projects": "Project",
	"environments": "Environment", "users": "User", "private_keys": "PrivateKey", "tags": "Tag", "s3_storages": "S3Storage",
	"environment_variables": "EnvironmentVariable", "shared_environment_variables": "SharedEnvironmentVariable", "scheduled_tasks": "ScheduledTask",
	"local_persistent_volumes": "LocalPersistentVolume", "local_file_volumes": "LocalFileVolume",
}

var tables = func() map[string]string {
	out := map[string]string{}
	for t, c := range classes {
		out[c] = t
	}
	return out
}()

// Class returns the value of a *_type column for rows of the table.
func Class(table string) string {
	if classes[table] == "" {
		panic("app: no class for " + table)
	}
	return `App\Models\` + classes[table]
}

// TableOf is the opposite of Class. It returns "" for an unknown class.
func TableOf(class string) string { return tables[class[strings.LastIndexByte(class, '\\')+1:]] }

// Snake returns the name that the audit log has for rows of the table, such as "private_key".
func Snake(table string) string {
	var b strings.Builder
	for i, r := range classes[table] {
		if r >= 'A' && r <= 'Z' {
			if i > 0 {
				b.WriteByte('_')
			}
			r += 'a' - 'A'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Headline turns "private_key" into "Private Key".
func Headline(s string) string {
	words := strings.Fields(strings.NewReplacer("_", " ", "-", " ").Replace(s))
	for i, w := range words {
		words[i] = strings.ToUpper(w[:1]) + w[1:]
	}
	return strings.Join(words, " ")
}

// Morph loads the row that a pair of *_type and *_id columns names, or nil.
func Morph(db *store.DB, r *store.Row, name string) *store.Row {
	if r == nil || r.Null(name+"_id") {
		return nil
	}
	if t := TableOf(r.Str(name + "_type")); t != "" {
		return db.Find(t, r.Get(name+"_id"))
	}
	return nil
}
