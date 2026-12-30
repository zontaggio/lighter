![Jangada sailing at sunset](docs/banner.svg)

# Jangada

Deploy applications, databases, and 400 one-click services on your own servers. Jangada is [Coolify](https://coolify.io) 4.7.13
rewritten as one Go program with SQLite: no PHP, no Postgres, no Redis, no Node.

A *jangada* is the light sailing raft of Brazil's northeast.

<!-- numbers -->

## Install

On a Linux server with Docker and SSH, as root:

```sh
ROOT_USER_EMAIL=you@example.com ROOT_USER_PASSWORD='…' ./install.sh
```

It builds the image from this checkout, starts it on port 8000, and adds this machine as the first server. Run it again to update.
Everything is in `/data/jangada`, and the key for the stored secrets in `.env`: keep a copy of both.

## Move from Coolify

The new instance has the same `APP_KEY`, so secrets stay encrypted and are read as before. On the server that runs Coolify:

```sh
grep ^APP_KEY= /data/coolify/source/.env > .env
printf 'APP_PORT=8000\nDATA=/data/jangada\n' >> .env
mkdir -p /data/jangada/ssh && cp -r /data/coolify/ssh/keys /data/jangada/ssh/
docker exec coolify-db pg_dump --data-only -U coolify coolify > coolify.sql

docker build -t jangada .
docker run --rm -i --env-file .env -v /data/jangada:/data/jangada jangada import < coolify.sql
docker stop coolify coolify-db coolify-redis && ./install.sh
```

The import only reads the dump. Your applications keep running, and Coolify works again after
`docker start coolify-db coolify-redis coolify`. Do not
run both at the same time: both would manage the same servers.

## What it does

All of Coolify's API, pages, notifications, MCP tools, and scheduled work, with the same routes and answers.
[docs/openapi.yaml](docs/openapi.yaml) describes the API. [PARITY.md](PARITY.md) lists each part with the state of its test, and what is missing or left out on purpose.

## Know before you use it

- It is new. Its tests cover the behavior of Coolify, but no one has run it in production for months.
- Coolify Cloud's parts are left out: subscriptions, limits, and its administration.
- Hetzner, Hostinger, and the other cloud providers, the sign-in providers, and the messaging services are tested against simulated
  answers, not real accounts. The same goes for S3 Object Lock.
- After a hard kill, a scheduled task does not run twice. The same promise for a deployment or a backup is not proven.
- The program does not look for its own updates unless `VERSIONS_URL`, `UPDATE_URL`, and `CHANGELOG_URL` are set, and the one-click services
  are those of its release unless `TEMPLATES_URL` is. Run `install.sh` again instead.
- The import leaves out the history of old database imports.

A few things differ from Coolify on purpose:

- The nightly cleanup of images waits while a deployment or a start may be downloading one.
- An address that is not a valid IP is refused in more places, and so is a compose service with a space in its name.
- An account that still owns resources cannot be deleted in the browser. `jangada admin:delete-user --delete-resources` does it.
- A resource is added with a form below the canvas, not with a chain of cards.
- The analytics page loads no flags or site icons from other servers.
- WebDAV and S3 go through rclone.

## Develop

```sh
go test ./...
bench/fork/run.sh up      # this program with a disposable server on http://127.0.0.1:18100
bench/fork/run.sh down
```

[CONTRIBUTING.md](CONTRIBUTING.md) has the rules and the layout, [docs/decisions.md](docs/decisions.md) the reasons.

## License

Apache 2.0, like Coolify, whose authors made the product that this copies. See [NOTICE](NOTICE). Jangada is not affiliated with
them.
