#!/bin/bash
# up: starts official Coolify 4.7.13 seeded for tests. down: removes its containers, volumes and network.
set -euo pipefail
cd "$(dirname "$0")"
C="docker compose -f compose.yml"
case "${1:-}" in
up)
  mkdir -p .keys; [ -f .keys/host ] || ssh-keygen -q -t ed25519 -N '' -C baseline-host -f .keys/host
  $C up -d --wait host postgres redis
  $C up -d coolify
  $C exec -T -u root coolify sh -c 'mkdir -p storage/app/ssh/keys storage/app/ssh/mux; cat > "storage/app/ssh/keys/id.root@host.docker.internal"; chown -R www-data:www-data storage/app/ssh; chmod -R 700 storage/app/ssh' < .keys/host
  for i in $(seq 90); do curl -fsS -m2 -o /dev/null http://127.0.0.1:18000/api/health 2>/dev/null && break; sleep 1; done
  $C restart coolify
  for i in $(seq 90); do curl -fsS -m2 -o /dev/null http://127.0.0.1:18000/api/health 2>/dev/null && break; sleep 1; done
  # The seeder uses host.docker.internal, which here is the Mac itself. Point it at the disposable host.
  $C exec -T postgres psql -qU coolify -c "update servers set ip='host', \"user\"='root' where id=0"
  $C exec -T postgres psql -U coolify -c 'select (select count(*) from users) users,(select count(*) from teams) teams,(select count(*) from servers) servers,(select count(*) from private_keys) keys' ;;
down) $C down -v --remove-orphans; rm -rf .keys ;;
*) echo "usage: $0 up|down"; exit 1 ;;
esac
