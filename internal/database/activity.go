package database

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"strings"

	"jangada/internal/app"
	"jangada/internal/env"
	"jangada/internal/remote"
	"jangada/internal/store"
)

func QueueStart(a *app.App, d *store.DB, r *store.Row, action string) error {
	return d.Tx(func(tx *store.DB) error {
		key := "database-operation:" + r.UUID()
		if tx.Value("SELECT 1 FROM jobs WHERE key=?", key) != nil {
			return app.Fail(409, "Another start, restart or import of this database is already in progress.")
		}
		server := app.ServerOf(tx, r)
		if server == nil {
			return app.Fail(400, "Server not found.")
		}
		x := tx.Create("activity_log", map[string]any{"description": "[]", "subject_type": app.Class(r.T.Name), "subject_id": r.ID(), "event": "inline", "properties": map[string]any{"server_uuid": server.UUID(), "type": "inline", "type_uuid": r.UUID(), "status": "queued", "team_id": server.Int("team_id"), "operation": "database-start"}})
		a.Jobs.Enqueue(tx, store.Now(), key, "database_"+action, map[string]any{"table": r.T.Name, "id": r.ID(), "activity_id": x.ID()})
		return nil
	})
}

type startOutput struct {
	remote.Runner
	db            *store.DB
	row           *store.Row
	known, locked []string
	pending       [2]string
	entries       []map[string]any
}

func (o *startOutput) Do(ctx context.Context, c remote.Call) (remote.Result, error) {
	c.Output = o.write
	res, err := o.Runner.Do(ctx, c)
	for i := range o.pending {
		o.append(i, o.pending[i])
		o.pending[i] = ""
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return remote.Result{Code: 124, Stderr: "The command on the server timed out."}, nil
	}
	return res, err
}
func (o *startOutput) write(stderr bool, text string) {
	i := 0
	if stderr {
		i = 1
	}
	o.pending[i] += text
	end := strings.LastIndexAny(o.pending[i], "\r\n") + 1
	o.append(i, o.pending[i][:end])
	o.pending[i] = o.pending[i][end:]
}
func (o *startOutput) append(i int, text string) {
	if text == "" {
		return
	}
	output := env.RedactText(text, o.known, o.locked)
	o.entries = append(o.entries, map[string]any{"type": []string{"stdout", "stderr"}[i], "output": output, "timestamp": store.Now().UnixNano(), "batch": 1, "order": len(o.entries) + 1})
	raw, err := json.Marshal(o.entries)
	if err != nil {
		panic(err)
	}
	o.db.Update(o.row, map[string]any{"description": string(raw)})
}

func runStart(a *app.App, j app.Job, r *store.Row) (err error) {
	x := a.DB.Find("activity_log", j.Int("activity_id"))
	if x == nil {
		return Start(j.Context, a, r)
	}
	p := maps.Clone(x.Map("properties"))
	p["status"] = "in_progress"
	a.DB.Update(x, map[string]any{"properties": p})
	output := &startOutput{Runner: a.Remote, db: a.DB, row: x}
	defer func() {
		p = maps.Clone(p)
		p["status"], p["exitCode"] = "finished", 0
		if err != nil {
			p["status"], p["exitCode"] = "error", 1
			var exit *remote.Error
			if errors.As(err, &exit) {
				p["exitCode"] = exit.Code
			}
			output.append(1, err.Error())
		}
		a.DB.Update(x, map[string]any{"properties": p})
	}()
	return startDatabase(j.Context, a, r, output)
}
