package deploy

import "github.com/zontaggio/lighter/internal/store"

// LogSkipped uses the deployment log format even when the worker never starts.
func LogSkipped(db *store.DB, q *store.Row, reason string, details []string) {
	appendLog(db, q, reason, "stdout", nil, false, 1)
	for _, line := range details {
		appendLog(db, q, line, "stdout", nil, false, 1)
	}
}
