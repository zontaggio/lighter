package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"sync"
	"time"

	"github.com/zontaggio/lighter/internal/store"
)

// Job is one unit of background work. Args must survive JSON: the row in the jobs table is all that is left after
// a restart.
type Job struct {
	Context context.Context
	Args    map[string]any
	Attempt int
}

func (j Job) Str(name string) string { return store.String(j.Args[name]) }
func (j Job) Int(name string) int64  { return store.ToInt(j.Args[name]) }
func (j Job) Bool(name string) bool  { return store.ToBool(j.Args[name]) }

type Kind struct {
	Run       func(Job) error
	PendingBy string        // collapse waiting jobs with the same argument for up to one minute
	Tries     int           // default 1
	Backoff   time.Duration // wait before the next try
	Timeout   time.Duration // default 1 hour
	// Once is for work that can have had effects when the process dies: it does not run again after a restart.
	// Whoever owns the work reports the interrupted run.
	Once bool
}

// Later ends a run that has to wait for something, such as a lock. The job runs again after a while with these args and
// a higher Attempt, whatever Tries says; it keeps its key until then.
type Later struct {
	After time.Duration
	Args  map[string]any
}

func (l Later) Error() string { return "runs again in " + l.After.String() }

// Jobs is a queue in the database with workers in this process. It replaces Redis and Horizon. A job is stored
// before it runs, so a restart continues it. Nothing polls: a new job wakes the queue, and a timer waits for the
// next job that is due.
type Jobs struct {
	app     *App
	kinds   map[string]Kind
	wake    chan struct{}
	slots   chan struct{}
	ctx     context.Context
	cancel  context.CancelFunc
	running sync.WaitGroup
	mu      sync.Mutex
	active  map[int64]context.CancelFunc
	started bool
}

func NewJobs(a *App) *Jobs {
	a.DB.Exec(`CREATE TABLE IF NOT EXISTS jobs (id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, args TEXT NOT NULL, key TEXT UNIQUE, attempt INTEGER NOT NULL DEFAULT 0, run_at INTEGER NOT NULL)`)
	a.DB.Exec(`CREATE INDEX IF NOT EXISTS jobs_run_at ON jobs (run_at)`)
	ctx, cancel := context.WithCancel(context.Background())
	return &Jobs{app: a, kinds: map[string]Kind{}, wake: make(chan struct{}, 1), slots: make(chan struct{}, 16), ctx: ctx, cancel: cancel, active: map[int64]context.CancelFunc{}}
}

// Register names a kind of job. Do this before Start.
func (q *Jobs) Register(name string, kind Kind) {
	if kind.Tries == 0 {
		kind.Tries = 1
	}
	if kind.Timeout == 0 {
		kind.Timeout = time.Hour
	}
	q.kinds[name] = kind
}

func (q *Jobs) Push(kind string, args map[string]any) { q.PushAt(time.Now(), "", kind, args) }

// PushOnce queues the job unless one with the same key waits or runs.
func (q *Jobs) PushOnce(key, kind string, args map[string]any) { q.PushAt(time.Now(), key, kind, args) }

func (q *Jobs) PushAt(at time.Time, key, kind string, args map[string]any) {
	q.Enqueue(q.app.DB, at, key, kind, args)
}

// Kind returns a copy of a registration before workers start.
func (q *Jobs) Kind(name string) Kind { return q.kinds[name] }

func (q *Jobs) Has(kind string) bool { _, ok := q.kinds[kind]; return ok }

// Enqueue lets a scheduler commit the job and its occurrence in one transaction.
func (q *Jobs) Enqueue(db *store.DB, at time.Time, key, kind string, args map[string]any) {
	if !q.Has(kind) {
		panic("app: unknown job " + kind)
	}
	raw, err := json.Marshal(args)
	if err != nil {
		panic(fmt.Errorf("app: args of job %s: %w", kind, err))
	}
	if field := q.kinds[kind].PendingBy; field != "" {
		key = kind + ":" + store.String(args[field])
		db.Exec("UPDATE jobs SET key=NULL WHERE key=? AND run_at<=?", key, time.Now().Add(-time.Minute).UnixMilli())
	}
	var unique any
	if key != "" {
		unique = key
	}
	db.Exec("INSERT INTO jobs (kind, args, key, run_at) VALUES (?,?,?,?) ON CONFLICT (key) DO NOTHING", kind, string(raw), unique, at.UnixMilli())
	db.AfterCommit(q.poke)
}

func (q *Jobs) poke() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

func (q *Jobs) Start() {
	q.started = true
	// Keep the dispatcher in the wait group until it can no longer add
	// workers or read from the database during shutdown.
	q.running.Add(1)
	go func() {
		defer q.running.Done()
		for q.ctx.Err() == nil { // it starts again after a database error
			func() { defer Recover("jobs"); q.loop() }()
			q.pause()
		}
	}()
}

func (q *Jobs) pause() {
	select {
	case <-q.ctx.Done():
	case <-time.After(time.Second):
	}
}

// settle stores how a job ended. It tries until the database takes it, because a job that is still in the queue runs again.
func (q *Jobs) settle(sql string, args ...any) {
	for stored := false; !stored && q.ctx.Err() == nil; {
		func() { defer Recover("jobs"); q.app.DB.Exec(sql, args...); stored = true }()
		if !stored {
			q.pause()
		}
	}
}

func (q *Jobs) loop() {
	for {
		wait := time.Hour
		// A worker can finish after the SELECT but before we reach its row.
		// Only this loop starts workers, so exclude the jobs active before the read.
		q.mu.Lock()
		active := maps.Clone(q.active)
		q.mu.Unlock()
		for _, r := range q.app.DB.Rows("SELECT id, kind, args, attempt, run_at FROM jobs ORDER BY run_at, id LIMIT 200") {
			id := store.ToInt(r[0])
			if _, busy := active[id]; busy {
				continue
			}
			if due := time.Until(time.UnixMilli(store.ToInt(r[4]))); due > 0 {
				wait = min(wait, due)
				break
			}
			select {
			case q.slots <- struct{}{}:
			case <-q.ctx.Done():
				return
			}
			q.run(id, store.String(r[1]), store.String(r[2]), int(store.ToInt(r[3]))+1)
		}
		timer := time.NewTimer(wait)
		select {
		case <-q.wake:
		case <-timer.C:
		case <-q.ctx.Done():
			timer.Stop()
			return
		}
		timer.Stop()
	}
}

func (q *Jobs) run(id int64, name, raw string, attempt int) {
	kind, known := q.kinds[name]
	if !known {
		slog.Error("unknown job dropped", "kind", name)
		<-q.slots
		q.app.DB.Exec("DELETE FROM jobs WHERE id = ?", id)
		return
	}
	if kind.Once {
		if q.app.DB.Exec("UPDATE jobs SET args=json_set(args,'$.started',1) WHERE id=? AND json_extract(args,'$.started') IS NULL", id) == 0 {
			slog.Warn("an interrupted job does not run again", "kind", name)
			<-q.slots
			q.app.DB.Exec("DELETE FROM jobs WHERE id=?", id)
			return
		}
	}
	ctx, cancel := context.WithTimeout(q.ctx, kind.Timeout)
	q.mu.Lock()
	q.active[id] = cancel
	q.mu.Unlock()
	q.running.Add(1)
	go func() {
		defer q.running.Done()
		var args map[string]any
		json.Unmarshal([]byte(raw), &args)
		err := func() (err error) {
			defer func() {
				if e := recover(); e != nil {
					err = fmt.Errorf("panic: %v\n%s", e, stack())
				}
			}()
			if kind.PendingBy != "" {
				// A request made during this run needs a fresh snapshot afterwards.
				q.app.DB.Exec("UPDATE jobs SET key=NULL WHERE id=?", id)
			}
			q.app.settings.Store(nil) // another process may have saved settings since the last job
			return kind.Run(Job{ctx, args, attempt})
		}()
		cancel()
		var later Later
		switch {
		case q.ctx.Err() != nil: // the process stops: the row stays and the next start runs the job again
		case errors.As(err, &later):
			raw, _ := json.Marshal(later.Args)
			q.settle("UPDATE jobs SET attempt = ?, run_at = ?, args = ? WHERE id = ?", attempt, time.Now().Add(later.After).UnixMilli(), string(raw), id)
		case err != nil && attempt < kind.Tries:
			q.settle("UPDATE jobs SET attempt = ?, run_at = ? WHERE id = ?", attempt, time.Now().Add(kind.Backoff).UnixMilli(), id)
		default:
			if err != nil {
				slog.Error("job failed", "kind", name, "attempt", attempt, "error", err)
			}
			q.settle("DELETE FROM jobs WHERE id = ?", id)
		}
		q.mu.Lock()
		delete(q.active, id)
		q.mu.Unlock()
		<-q.slots
		q.poke()
	}()
}

// Stop ends the workers and waits a moment for the jobs that run.
func (q *Jobs) Stop() {
	q.cancel()
	done := make(chan struct{})
	go func() { q.running.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
	}
}

// Drain runs until no job is due. For tests and for commands that end the process.
func (q *Jobs) Drain() {
	if !q.started {
		q.Start()
	}
	for {
		// The clock is read after the row: a job may queue another one during the query.
		next := q.app.DB.Value("SELECT min(run_at) FROM jobs")
		if next == nil || store.ToInt(next) > time.Now().UnixMilli() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
}
