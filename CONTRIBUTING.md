# Working on Lighter

Lighter is a rewrite of Coolify 4.7.13 in one Go program with SQLite. `upstream/` holds the official source at commit
`521498a8` (not in git). It decides what is correct: same API answers, same commands on servers, same files.

## Rules

- A feature counts only when a passing test covers it. Never weaken a test or edit a recorded answer to make it pass.
- No Postgres, Redis, or second process. State is in SQLite, live state is in memory.
- Small code. No wrapper, option, or abstraction without a second user. Comments say why, not what.
- A new dependency needs a strong reason. Today: `modernc.org/sqlite`, `golang.org/x/crypto`, `go.yaml.in/yaml/v3`.
- Tests remove what they make: rows, containers, volumes, networks, temporary files.
- Commits follow [Conventional Commits](https://www.conventionalcommits.org): `type(scope): what it does`, in lower case, without a
  period, at most 72 characters before the body. The scope is the package. `tools/commits.sh origin/main..HEAD` checks them, and so does CI.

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
| `internal/web` | the pages in the browser and their own actions below `/api/ui` |
| `internal/account`, `internal/session` | users, invitations, two-factor authentication, browser sessions |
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

## Pages

- A page is a `func(c *api.Ctx) *Page` in `internal/web/<feature>.go`, registered with `s.page("/thing/{uuid}", s.thingPage)`
  in `func (s *Server) thingPages()`, which `web.New` calls. It is data: parts such as `Form`, `Table`, `Section`, `Button`,
  and `Dialog` from `ui.go`. Do not write HTML or JavaScript for one page. When no part fits, add one that others can use.
- Forms and buttons call the public API (`"PATCH /servers/"+uuid`), so a rule exists only once. What the API does not
  have is an action: `s.api.UI("POST /thing", api.Ready, h)`, called as `"POST /ui/thing"`. It must check the rights itself.
- A form sends a `PATCH` with only the changed fields. An answer can have `redirect`, `toast`, or `show` (a value to copy).
- `c.NeedPassword()` in an action, with `Password: true` in its `Confirm`, asks for the password before something dangerous.
- `Live: true` loads the page again when a row of the team changes. A `Log` follows a stream of server-sent events.
- A page of one application, database, service, or server is a tab: `s.tab("application service", config, "Domains", "domains",
  show, view)` in `resource.go`'s style, in a file per feature. `x *place` gives the row, its project, `x.URL`, and `x.API`.
  Tabs with the group `config` are in the menu beside the page, tabs without a group are above it, tabs without a label are
  only linked. `TestTabs` opens all of them. `s.containers(x)` asks the servers for the containers of a resource, `logOf`
  shows a log that `/logs` or `s.followCommand` streams, and `terminalOf` shows a terminal.
- Space and one line keep things apart, not boxes: `Cards` and `Table` are rows, a `Section` has no border, and `Tiles` offer
  choices. A setting is a row with its name and help on the left and its value on the right; `app.css` does that alone.
- A page starts quiet. One button is `primary`, the others in the header have no border, and *Save* gets its color when something
  changed. Say a thing once: a state that is as expected, an empty field, or a value from the title does not need its own line.
- The main menu shows what people open each day. The rest waits in the groups of `menu` in `web.go`, and an open group stays open.
- A theme is one rule `[data-look=name]` in `app.css` with a color for day and night, and one line in `preferences`
  (`appearance.go`). All other colors are mixed from these. `TestThemes` computes whether people can read it.
- The main menu, tabs, and buttons get the icon of their label from `icons.txt`, so one word looks the same everywhere. The menu beside a page is text. An icon only
  decorates: words or a name say the same. `assets/icons.svg` holds the symbols, from [Lucide](https://lucide.dev); `TestIcons`
  fails for a name that is not there.
- Use the labels, titles, and messages of upstream: `upstream/e2e/ui` finds elements by role and name.
- Show only what the user may see: `c.Actor.Allow(...)`, `c.Actor.Visible(...)`, `wholeTeam(c)`. Never put a secret in a
  page for a user without `viewSensitive`.
- Add each page to `TestPages`, and test actions with the helpers of `web_test.go`.

## Tests

- **Contract:** `internal/contract/testdata/<name>.yaml` lists requests. `SLOT=n bench/baseline/run.sh up`, then
  `SLOT=n bench/contract.sh <name>` records the answers of the official image. `go test ./internal/contract` replays
  them here. Cover success, validation, missing rows, another team, a token without the ability, and secrets hidden and
  shown. A scenario deletes what it makes. Jobs do not run in the replay: list the kinds that a request must queue in
  `jobs`, and what commands and other services answer in `remote` and `http`. `ignore` is only for values that differ on each run.
- **Golden:** `internal/golden` replays upstream's fixtures of commands, files, and HTTP calls. Fill `operations`.
- **Ported:** port upstream tests of behavior that the API does not show. Prefer a table to many functions.
- **Real:** the tests above answer for Docker themselves. `bench/e2e.sh` runs upstream's black-box suite, and
  `bench/smoke.mjs` uses logs, terminals, and files of real containers. Run both after changes to commands or labels.

Slots 1 to 9 let several people run the official image at once. End with `SLOT=n bench/baseline/run.sh down`.

## Parity

`go run ./tools/parity upstream > PARITY.md` runs all tests and lists what they cover. Every file of Coolify below
`app/Livewire`, `app/Jobs`, `app/Notifications`, `app/Console/Commands`, and `app/Mcp/Tools`, and every test file needs a line in
`docs/parity/<slice>.txt` with the tests that prove its behavior, or the reason why it is not here:

    Livewire/Project/Database/Import.php = TestImportPage TestRestore
    Livewire/Subscription/Index.php = not here: sells Coolify Cloud
    tests/Feature/ApplicationRedirectTest.php = TestRedirect

A test proves a page when it opens it and uses its actions. A line without such a test is a lie: leave the file out of the
list, and it counts as missing. "Not here" is only for Coolify Cloud, for development tools, and for what the design makes
needless (Horizon, Redis), never for work that is not done.
