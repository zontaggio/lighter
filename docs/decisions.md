# Decisions

Each one has the facts that led to it. The measurements are in `bench/results`, made with `bench/bench.py`.

## 1. One Go program instead of PHP, Node, and nginx

Official Coolify runs PHP-FPM, Horizon, a scheduler, Reverb, a Node terminal server, and nginx in one container of 841 MB. Idle, that
container uses 385 MiB; with Postgres and Redis, 422 MiB. Every request starts the framework again: `GET /api/v1/version`, which does
almost nothing, takes 8 ms. The Go program uses 16 MiB and takes 0.1 ms.

Go or Rust would both remove that. Go won because the work is SSH, HTTP, YAML, and text, where the standard library and `x/crypto/ssh`
cover nearly everything, builds take seconds, and more people who run servers can read it. Rust would save a few more megabytes,
which does not matter next to the containers that the product manages.

The cost: every behavior had to be written again. Recorded answers of the official image, its own fixtures, and its browser tests
are what holds the copy to the original.

## 2. SQLite instead of Postgres

- One instance manages servers, not customers' data. The tables are small: a team with 100 applications has a few thousand rows.
- Two kinds of rows grow: deployments with their logs, and executions of tasks. The product deletes old ones.
- There is one process, so there is one writer, and a write is short: it does not wait for a network.
- Upstream uses `pg_advisory_xact_lock` in two models. A write transaction (`BEGIN IMMEDIATE`) does the same here.
- The test suite of upstream runs on SQLite already, so its queries do not depend on Postgres.
- A query is a function call instead of a round trip. That is why a page can ask for many small things and still
  be fast: a write through the API takes 1.5 ms instead of 26.

WAL mode, one connection that writes, and up to eight that read. A backup is `VACUUM INTO`, one file. What it rules out: two instances
of the program on one database. Coolify does not offer that either.

The columns that upstream encrypts stay encrypted, in the same format and with the same `APP_KEY`, so `jangada import` copies a
Coolify database without a change to them.

## 3. No Redis: queue, cache, locks, and live messages in the process

Upstream calls `Redis::` in two files. The rest is Laravel's drivers: the queue with Horizon, about 300 uses of `Cache`, locks, and the
WebSocket broadcast. With one process, a map with a mutex does the work of the last three, and restarts may forget it.

The queue must not be forgotten. Jobs are rows in SQLite, so a job and the change that caused it are one transaction: upstream can store
a deployment and lose its job, or run a job before the row is there. Workers are goroutines and cost nothing while they wait. Official
Coolify uses 2.5% of a core while nobody uses it, mostly for polling Redis; this program uses 0.06%.

## 4. Pages from the server, live by server-sent events

Livewire sends the state of a component to the browser and back for each click, and the page polls. Here a page is made from Go data with
one set of templates, its forms call the public API, and a page loads itself again when a row of the team changed. Each rule exists
once, in the API. Logs and the terminal use server-sent events for output and requests for input, which work through any proxy
without a second port or a WebSocket.

The script is one small file without a build step or packages. The exceptions are in `internal/web/assets`: xterm.js for the terminal.

## 5. SSH in the process

Upstream starts an `ssh` program per command and shares connections with ControlMaster files. Here a server has open connections in
memory, so a command is one round trip, and a broken connection is noticed at once.
Cloudflare tunnels need no `cloudflared` for this: the connection is a WebSocket, which `internal/remote/tunnel.go` speaks.
