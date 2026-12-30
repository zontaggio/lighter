#!/bin/bash
# Runs the upstream black-box suite unchanged: bench/e2e.sh <base-url> <docker-network> [playwright args]
# Removes its SSH target and reports afterwards. ROOT_USER_EMAIL and ROOT_USER_PASSWORD come from bench/baseline/.env.
set -uo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
export BASE_URL="$1"; net="$2"; shift 2
set -a; . "$root/bench/baseline/.env"; set +a
cd "$root/upstream/e2e"
[ -d node_modules ] || npm ci --silent
trap 'docker rm -fv coolify-e2e-ssh-target >/dev/null 2>&1; rm -rf test-results playwright-report' EXIT
eval "$(./ssh-target.sh start "$net" | sed 's/^/export /')"
npx playwright test --reporter=list "$@"
