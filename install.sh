#!/bin/sh
# Installs or updates Jangada from this checkout. Run it as root on a Linux server with Docker and an SSH server.
# ROOT_USER_EMAIL and ROOT_USER_PASSWORD make the first account; without them, the first visitor registers it.
# Other settings: APP_PORT (8000), DATA (/data/jangada). An update keeps .env and all data.
set -eu
cd "$(dirname "$0")"
stop() { echo "install.sh: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || stop "run this as root"
docker compose version >/dev/null 2>&1 || stop "install Docker with the compose plugin first: https://docs.docker.com/engine/install/"
command -v ssh-keygen >/dev/null || stop "install OpenSSH first"

umask 077
if [ ! -f .env ]; then
  {
    echo "APP_KEY=base64:$(head -c 32 /dev/urandom | base64)"
    echo "APP_PORT=${APP_PORT:-8000}"
    echo "DATA=${DATA:-/data/jangada}"
    [ -z "${ROOT_USER_EMAIL:-}" ] || printf "ROOT_USER_EMAIL='%s'\nROOT_USER_PASSWORD='%s'\n" "$ROOT_USER_EMAIL" "${ROOT_USER_PASSWORD:?is missing}"
  } > .env
fi
data=$(sed -n 's/^DATA=//p' .env)

# The program manages this machine over SSH, like every other server.
key="$data/ssh/keys/id.root@host.docker.internal"
mkdir -p "$data/ssh/keys" /data/coolify /root/.ssh
chmod 700 "$data" # it holds the database and private keys
if [ ! -f "$key" ] && [ ! -f "$data/jangada.db" ]; then
  ssh-keygen -q -t ed25519 -N '' -C jangada -f "$key"
  cat "$key.pub" >> /root/.ssh/authorized_keys
  rm "$key.pub"
fi

docker network inspect coolify >/dev/null 2>&1 || docker network create --attachable coolify >/dev/null
BUILD=$(git rev-parse --short HEAD 2>/dev/null || echo dev) docker compose up -d --build --wait
echo "Jangada runs on port $(sed -n 's/^APP_PORT=//p' .env). Keep a copy of $PWD/.env: without its APP_KEY, stored secrets are lost."
