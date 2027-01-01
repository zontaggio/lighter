![Lighter: your own cloud, without the weight](docs/banner.svg)

# Lighter

[![CI](https://github.com/zontaggio/lighter/actions/workflows/ci.yml/badge.svg)](https://github.com/zontaggio/lighter/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-0b6e7f)](LICENSE)

Deploy applications, databases, and 400 one-click services on your own servers. Lighter is [Coolify](https://coolify.io) 4.7.13
rewritten as one Go program with SQLite: no PHP, no Postgres, no Redis, no Node.

A *lighter* is the flat barge that carries cargo to the ships. It is also what this is, next to Coolify: 17 MiB of memory instead of 422.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/dashboard-dark.webp">
  <img alt="The dashboard: what needs attention, the projects with their resources, and recent deployments" src="docs/dashboard-light.webp">
</picture>

<details>
<summary>Everything that you can add, behind one search field</summary>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/catalog-dark.webp">
  <img alt="The catalog of repositories, images, databases, and one-click services" src="docs/catalog-light.webp">
</picture>
</details>

<details>
<summary>Live logs of a database</summary>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/logs-dark.webp">
  <img alt="The log of a PostgreSQL database, with search, levels, and download" src="docs/logs-light.webp">
</picture>
</details>

Seven themes come with it, each for day and night, and *Profile > Appearance* also takes your own colors:

![The dashboard in six themes: Lighthouse, Sand, Mangrove, Bougainvillea, Dusk, and Abyss](docs/themes.webp)

## Numbers

Both versions on the same machine, one after the other, with 20 projects and 100 applications:

| | Coolify 4.7.13 | Lighter |
|---|---:|---:|
| Memory, idle | 422 MiB | 17 MiB |
| Memory, after the load below | 596 MiB | 132 MiB |
| CPU while nobody uses it | 2.5% of a core | 0.06% |
| Docker images, unpacked | 1,325 MB | 40 MB |
| Write through the API | 26 ms | 1.4 ms |
| `GET /projects`, median | 8.0 ms | 0.14 ms |
| `GET /applications` with 100 of them, median | 74 ms | 5.1 ms |
| Dashboard page, median | 45 ms | 3.1 ms |
| `GET /projects` with 20 clients | 640 per second | 24,000 per second |
| Deployment of a small image | 9.5 s | 7.8 s |

A deployment is mostly Docker's work and varies by seconds between runs, so expect no gain there. The pages are not the same HTML. All
results are in [bench/results](bench/results), and `bench/bench.py` measures them.

## Install

On a Linux server with Docker and SSH:

```sh
git clone https://github.com/zontaggio/lighter && cd lighter
sudo ROOT_USER_EMAIL=you@example.com ROOT_USER_PASSWORD='…' ./install.sh
```

The password needs 8 characters, with upper and lower case letters, a number, and a symbol. Write both settings after `sudo`, which drops
those before it. Without them, the first visitor of `/register` creates the administrator.

It builds the image from this checkout, starts it on port 8000, and adds this machine as the first server. Run it again to update.
Everything is in `/data/lighter`, and the key for the stored secrets in `.env`: keep a copy of both.

Until the end of 2026 the name was *Jangada*. To update such an installation, run `git pull` and `./install.sh` in the same folder: it keeps
your data where it is, replaces the container, and asks everybody to sign in once more.

## Move from Coolify

The new instance has the same `APP_KEY`, so secrets stay encrypted and are read as before. On the server that runs Coolify:

```sh
grep ^APP_KEY= /data/coolify/source/.env > .env
printf 'APP_PORT=8000\nDATA=/data/lighter\n' >> .env
mkdir -p /data/lighter/ssh && cp -r /data/coolify/ssh/keys /data/lighter/ssh/
docker exec coolify-db pg_dump --data-only -U coolify coolify > coolify.sql

docker build -t lighter .
docker run --rm -i --env-file .env -v /data/lighter:/data/lighter lighter import < coolify.sql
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
- After a hard kill, an interrupted deployment, backup, or scheduled task ends as failed, sends its alert, and does not run again by itself.
  The old version stays online, except for an application with port mappings, which may need a new deployment.
- The program does not look for its own updates unless `VERSIONS_URL`, `UPDATE_URL`, and `CHANGELOG_URL` are set, and the one-click services
  are those of its release unless `TEMPLATES_URL` is. Run `install.sh` again instead.
- The import leaves out the history of old database imports.

A few things differ from Coolify on purpose:

- The nightly cleanup of images waits while a deployment or a start may be downloading one.
- An address that is not a valid IP is refused in more places, and so is a compose service with a space in its name.
- An account that still owns resources cannot be deleted in the browser. `lighter admin:delete-user --delete-resources` does it.
- The main menu stays in place on every page: a resource or a server has its own menu beside its settings.
- The dashboard starts with what needs attention, and a new resource is found with one search field.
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

Apache 2.0, like Coolify, whose authors made the product that this copies. See [NOTICE](NOTICE). Lighter is not affiliated with
them.
