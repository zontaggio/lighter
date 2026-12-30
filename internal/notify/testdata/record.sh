#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
SLOT=${SLOT:?choose a baseline slot}
PORT=$((18000+SLOT)) docker compose -p coolify-baseline"$SLOT" -f ../../../bench/baseline/compose.yml exec -T coolify php artisan tinker --execute "$(tail -n +2 server.php)" >server.jsonl
PORT=$((18000+SLOT)) docker compose -p coolify-baseline"$SLOT" -f ../../../bench/baseline/compose.yml exec -T coolify php artisan tinker --execute "$(tail -n +2 mail.php)" >mail.jsonl
