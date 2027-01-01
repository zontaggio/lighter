#!/bin/sh
# Installs or updates Lighter from this checkout. Run it as root on a Linux server with Docker and an SSH server.
# ROOT_USER_EMAIL and ROOT_USER_PASSWORD make the first account; without them, the first visitor registers it.
# Other settings: APP_PORT (8000), DATA (/data/lighter). An update keeps .env and all data.
set -eu
cd "$(dirname "$0")"
stop() { echo "install.sh: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || stop "run this as root"
is_arch_based() {
  awk -F= '/^ID_LIKE=/ {gsub(/"/,"",$2); if ($2 ~ /(^|[[:space:]])arch([[:space:]]|$)/) found=1} END {exit !found}' "$1"
}
if ! docker compose version >/dev/null 2>&1; then
  if [ -r /etc/os-release ] && is_arch_based /etc/os-release; then
    stop "install Docker first with pacman -S docker docker-compose"
  fi
  stop "install Docker with the compose plugin first: https://docs.docker.com/engine/install/"
fi
command -v ssh-keygen >/dev/null || stop "install OpenSSH first"

# Compose interpolates dollars inside double quotes. Keep credentials out of argv.
root_credentials() {
  awk '
  function quote(value,    i,c,out) {
    out = "\""
    for (i=1; i<=length(value); i++) {
      c = substr(value,i,1)
      if (c == "\\" || c == "\"") out = out "\\"
      if (c == "$") out = out "$"
      if (c == "\n") c = "\\n"
      if (c == "\r") c = "\\r"
      out = out c
    }
    return out "\""
  }
  BEGIN { split("ROOT_USERNAME ROOT_USER_EMAIL ROOT_USER_PASSWORD", keys, " ") }
  /^ROOT_(USERNAME|USER_EMAIL|USER_PASSWORD)=/ {
    key = substr($0,1,index($0,"=")-1)
    if (ENVIRON[key] != "") next
    value = substr($0,length(key)+2)
    sub(/^[[:space:]]+/, "", value)
    sub(/[[:space:]]+$/, "", value)
    if (value !~ /^["\047]/ && value ~ /[[:space:]]/ && value !~ /[[:space:]]#/) {
      print key "=" quote(value) ($0 ~ /\r$/ ? "\r" : "")
      next
    }
  }
  { print }
  END {
    for (i=1;i<=3;i++) if (ENVIRON[keys[i]] != "") print keys[i] "=" quote(ENVIRON[keys[i]])
  }' .env
}

umask 077
if [ ! -f .env ]; then
  [ -z "${ROOT_USER_EMAIL:-}" ] || : "${ROOT_USER_PASSWORD:?is missing}"
  {
    echo "APP_KEY=base64:$(head -c 32 /dev/urandom | base64)"
    echo "APP_PORT=${APP_PORT:-8000}"
    echo "DATA=${DATA:-/data/lighter}"
  } > .env
fi
tmp=$(mktemp .env.XXXXXX)
trap 'rm -f "$tmp"' EXIT
root_credentials > "$tmp"
mv "$tmp" .env
data=$(sed -n 's/^DATA=//p' .env)

BUILD=$(git rev-parse --short HEAD 2>/dev/null || echo dev) docker compose build

# The program manages this machine over SSH, like every other server.
key="$data/ssh/keys/id.root@host.docker.internal"
mkdir -p "$data/ssh/keys" "$data/images" /data/coolify /root/.ssh
chmod 700 "$data" # it holds the database and private keys
if [ ! -f "$key" ] && [ ! -f "$data/lighter.db" ] && [ ! -f "$data/jangada.db" ]; then
  ssh-keygen -q -t ed25519 -N '' -C lighter -f "$key"
  authorized=/root/.ssh/authorized_keys
  tmp=$(mktemp "$authorized.XXXXXX")
  if [ -f "$authorized" ]; then
    awk '!($1 == "ssh-ed25519" && NF == 3 && ($3 == "lighter" || $3 == "jangada"))' "$authorized" > "$tmp"
  fi
  cat "$key.pub" >> "$tmp"
  mv "$tmp" "$authorized"
  rm "$key.pub"
fi

docker network inspect coolify >/dev/null 2>&1 || docker network create --attachable coolify >/dev/null
docker rm -f jangada >/dev/null 2>&1 || : # the same program under its old name; its data stays in $data
docker compose up -d --no-build --wait
docker compose exec -T lighter /lighter root:check ||
  stop "run it again with other values: sudo ROOT_USER_EMAIL=you@example.com ROOT_USER_PASSWORD='…' ./install.sh"
if [ -n "${SUDO_USER:-}" ] && ! grep -q '^ROOT_USER_EMAIL=' .env; then
  echo "If you gave ROOT_USER_EMAIL and ROOT_USER_PASSWORD, sudo dropped them. Write them after sudo: sudo ROOT_USER_EMAIL=… ./install.sh"
fi
echo "Lighter runs on port $(sed -n 's/^APP_PORT=//p' .env). Keep a copy of $PWD/.env: without its APP_KEY, stored secrets are lost."
