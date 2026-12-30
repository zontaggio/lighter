# Working on Jangada

Jangada is a rewrite of Coolify 4.7.13 in one Go program with SQLite. `upstream/` holds the official source at commit
`521498a8` (not in git). It decides what is correct: same API answers, same commands on servers, same files.

## Rules

- A feature counts only when a passing test covers it. Never weaken a test or edit a recorded answer to make it pass.
- No Postgres, Redis, or second process. State is in SQLite, live state is in memory.
- Small code. No wrapper, option, or abstraction without a second user. Comments say why, not what.
- A new dependency needs a strong reason. Today: `modernc.org/sqlite`, `golang.org/x/crypto`, `go.yaml.in/yaml/v3`.
- Tests remove what they make: rows, containers, volumes, networks, temporary files.
- Commits stay local. Nobody pushes.

## Packages

| Package | Holds |
|---|---|
| `internal/store` | schema (`schema.json`), rows, encryption, one writer and many readers |
| `internal/valid` | validation with the messages of Laravel |
| `internal/access` | who may do what (policies), and SQL filters for what is visible |
| `internal/app` | settings, model hooks, audit, jobs, live messages, limits |
| `internal/remote` | commands on servers over SSH |
| `internal/doc` | ordered YAML and JSON, byte-equal to Symfony's `Yaml::dump` |
| `internal/env` | values, escaping, and references of environment variables; hiding secrets in logs |
| `internal/api` | `/api/v1` |
| `internal/apptest` | an app for tests, with fake servers and HTTP |

A feature has its own package (`internal/database`, `internal/deploy`, ...) with `func Register(a *app.App)` for its
jobs and hooks, and its API routes in `internal/api/<feature>.go` with one `func (s *Server) <feature>Routes()`. Add both
to `internal/api/routes.go`.

## Conventions

- Database methods panic on SQL errors. `app.Fail` and `app.Invalid` make a `*app.Problem`; code panics with it and the
  API turns it into an answer.
- A handler is `func(c *Ctx) (int, any)`. Register it with `s.on("GET /things/{uuid}", "read", getThing)`. The first
  route that fits wins, so fixed paths come before parameters.
- Use `c.DB` in handlers. It carries the actor, and the hooks write the audit rows. `app.Mute(db)` skips them.
- Effects of a model event (upstream: `booted`, observers) belong in hooks, not in handlers.
- Slow work is a job. Its kind is the upstream class in snake case without `Job` (`docker_cleanup`), args are ids and
  plain values. Slices call each other with `a.Jobs.Push(kind, args)`, so a kind may be registered by other code.
- Remote commands go through `a.Remote`, HTTP to other services through `a.HTTP`, waiting through `a.Remote.Sleep`, the
  time through `store.Now`. Tests replace them.
- Quote every value from a user in a shell command with `remote.Quote`, the same places as upstream or more.

## Tests

- **Contract:** `internal/contract/testdata/<name>.yaml` lists requests. `SLOT=n bench/baseline/run.sh up`, then
  `SLOT=n bench/contract.sh <name>` records the answers of the official image. `go test ./internal/contract` replays
  them here. Cover success, validation, missing rows, another team, a token without the ability, and secrets hidden and
  shown. A scenario deletes what it makes. Jobs do not run in the replay: list the kinds that a request must queue in
  `jobs`, and what commands and other services answer in `remote` and `http`. `ignore` is only for values that differ on each run.
- **Golden:** `internal/golden` replays upstream's fixtures of commands, files, and HTTP calls. Fill `operations`.
- **Ported:** port upstream tests of behavior that the API does not show. Prefer a table to many functions.

Slots 1 to 9 let several people run the official image at once. End with `SLOT=n bench/baseline/run.sh down`.

`go run ./tools/parity upstream/openapi.yaml > PARITY.md` counts the API operations that a recorded answer covers.
