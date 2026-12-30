package apptest

import (
	"testing"
)

// PathSample supplies syntax for router and middleware tests. These values
// are intentionally independent of the database and do not imply ownership.
func PathSample(t testing.TB, param string) string {
	t.Helper()
	switch param {
	case "{$}":
		return ""
	case "{id}", "{activity}", "{pr}", "{user_id}", "{team_id}":
		return "17"
	case "{uuid}", "{project}", "{project_uuid}", "{environment}", "{environment_uuid}", "{environment_name_or_uuid}",
		"{deployment}", "{deployment_uuid}", "{application}", "{parent_uuid}", "{service_uuid}", "{database_uuid}",
		"{execution}", "{execution_uuid}", "{destination}", "{scheduled_backup_uuid}", "{storage}", "{storage_uuid}",
		"{task}", "{task_uuid}", "{variable}", "{part}", "{tag}", "{link}", "{record}", "{schedule}", "{file}", "{key}":
		return "abcdefghijklmnopqrstuvwx"
	case "{token}", "{hash}", "{owner}", "{repo}", "{name}":
		return "sample"
	case "{provider}":
		return "github"
	case "{registry}", "{hostname}":
		return "example.org"
	case "{scope}":
		return "project"
	case "{kind}":
		return "application"
	case "{action}", "{op}", "{operation}":
		return "update"
	}
	t.Fatalf("missing route sample for %s", param)
	return ""
}
