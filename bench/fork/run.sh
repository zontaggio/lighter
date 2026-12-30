#!/bin/bash
# up: builds and starts this program on http://127.0.0.1:18100, beside the same disposable server as the baseline.
# down: removes its containers, volumes, and network.
set -euo pipefail
cd "$(dirname "$0")"
C="docker compose -p jangada-bench --env-file ../baseline/.env -f compose.yml"
case "${1:-}" in
up) [ -f ../baseline/.keys/host ] || { mkdir -p ../baseline/.keys; ssh-keygen -q -t ed25519 -N '' -C baseline-host -f ../baseline/.keys/host; }
  $C up -d --build --wait; echo "http://127.0.0.1:18100 is ready" ;;
down) $C down -v --remove-orphans ;;
*) echo "usage: $0 up|down"; exit 1 ;;
esac
